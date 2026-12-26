//! The checks before a mount.
//!
//! The checks read their arguments and the build target alone. They open
//! nothing and start nothing.

use ostrya::OciConfig;

use crate::args::Engine;

/// Refuses an engine that the caller cannot use.
///
/// `privileged` is the result of `ostrya_mount::is_privileged()`: the caller is
/// root in the initial user namespace. The launcher runs Podman with and without
/// this root, and `systemd-nspawn` with this root alone. Without root,
/// `systemd-nspawn` runs no directory tree, or only a tree whose files have
/// owners in the foreign UID range. The mount of a commit is read-only and keeps
/// the owners of its files.
///
/// The error is the text for the user.
pub fn check_privilege(engine: Engine, privileged: bool) -> Result<(), String> {
    if engine == Engine::Nspawn && !privileged {
        return Err(
            "nspawn needs root in the initial user namespace: without root, systemd-nspawn runs \
             no directory tree, or only a tree whose files have owners in the foreign UID \
             range, and a mounted commit keeps the owners of its files"
                .to_owned(),
        );
    }
    Ok(())
}

/// Refuses a caller outside the initial user namespace.
///
/// `initial` is the result of `ostrya_mount::in_initial_user_namespace()`. The
/// check comes before the first start of Podman. In the namespaces of rootless
/// Podman, a mount of an earlier launch hides the directory that the launcher
/// checks. In another user namespace, Podman can remove the file that names the
/// pause process of the user. Root in the initial user namespace passes.
///
/// The error is the text for the user.
pub fn check_user_namespace(initial: bool) -> Result<(), String> {
    if !initial {
        return Err(
            "the launcher starts podman from the initial user namespace alone: run the launcher \
             outside podman unshare and outside each other user namespace"
                .to_owned(),
        );
    }
    Ok(())
}

/// Refuses an image that is not for Linux on the architecture of this build.
///
/// A build for an architecture that has no OCI name here refuses each image. A
/// commit with no image configuration needs no check.
///
/// The error is the text for the user.
pub fn check_platform(config: &OciConfig) -> Result<(), String> {
    check_target(
        config,
        std::env::consts::ARCH,
        cfg!(target_endian = "little"),
    )
}

/// Runs [`check_platform`] for the Rust target architecture `arch`.
fn check_target(config: &OciConfig, arch: &str, little_endian: bool) -> Result<(), String> {
    let Some(native) = oci_architecture(arch, little_endian) else {
        let endian = if little_endian { "little" } else { "big" };
        return Err(format!(
            "the commit has an OCI config, and the launcher supports no OCI config on the \
             architecture {arch} ({endian} endian)"
        ));
    };
    if config.os != "linux" || config.architecture != native {
        let platform = format!("{}/{}", config.os, config.architecture);
        return Err(format!(
            "the image is for the platform {platform:?}, and this launcher runs images for \
             linux/{native} alone"
        ));
    }
    Ok(())
}

/// Returns the OCI name of a Rust target architecture.
fn oci_architecture(arch: &str, little_endian: bool) -> Option<&'static str> {
    Some(match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "x86" => "386",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        "powerpc64" if little_endian => "ppc64le",
        "loongarch64" => "loong64",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each supported target: the Rust architecture, `true` for little endian,
    /// and the OCI architecture.
    const TARGETS: [(&str, bool, &str); 8] = [
        ("x86_64", true, "amd64"),
        ("aarch64", true, "arm64"),
        ("arm", true, "arm"),
        ("x86", true, "386"),
        ("riscv64", true, "riscv64"),
        ("s390x", false, "s390x"),
        ("powerpc64", true, "ppc64le"),
        ("loongarch64", true, "loong64"),
    ];

    fn config(os: &str, architecture: &str) -> OciConfig {
        OciConfig::parse(
            format!(
                r#"{{"architecture":"{architecture}","os":"{os}","rootfs":{{"type":"layers","diff_ids":[]}}}}"#
            )
            .as_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn each_target_accepts_its_own_architecture_alone() {
        for (arch, little_endian, native) in TARGETS {
            for (_, _, image) in TARGETS {
                let expected = if image == native {
                    Ok(())
                } else {
                    Err(format!(
                        "the image is for the platform \"linux/{image}\", and this launcher runs \
                         images for linux/{native} alone"
                    ))
                };
                assert_eq!(
                    check_target(&config("linux", image), arch, little_endian),
                    expected,
                    "{arch} {image}"
                );
            }
        }
    }

    #[test]
    fn another_os_or_architecture_is_refused() {
        for (os, architecture, shown) in [
            ("windows", "amd64", r#""windows/amd64""#),
            ("Linux", "amd64", r#""Linux/amd64""#),
            ("", "amd64", r#""/amd64""#),
            ("linux", "", r#""linux/""#),
            // The Rust name of the architecture.
            ("linux", "x86_64", r#""linux/x86_64""#),
            ("linux", r"a\u001bb", r#""linux/a\u{1b}b""#),
        ] {
            assert_eq!(
                check_target(&config(os, architecture), "x86_64", true),
                Err(format!(
                    "the image is for the platform {shown}, and this launcher runs images for \
                     linux/amd64 alone"
                ))
            );
        }
    }

    #[test]
    fn a_target_outside_the_table_refuses_each_config() {
        for (arch, little_endian, endian) in [
            ("powerpc64", false, "big"),
            ("powerpc", false, "big"),
            ("riscv32", true, "little"),
            ("mips64", false, "big"),
            ("loongarch32", true, "little"),
        ] {
            for image in ["amd64", "ppc64", "ppc64le", arch] {
                assert_eq!(
                    check_target(&config("linux", image), arch, little_endian),
                    Err(format!(
                        "the commit has an OCI config, and the launcher supports no OCI config \
                         on the architecture {arch} ({endian} endian)"
                    )),
                    "{arch} {image}"
                );
            }
        }
    }

    #[test]
    fn the_platform_of_the_build_is_accepted() {
        let little_endian = cfg!(target_endian = "little");
        if let Some(native) = oci_architecture(std::env::consts::ARCH, little_endian) {
            assert_eq!(check_platform(&config("linux", native)), Ok(()));
        }
        assert!(check_platform(&config("linux", "none")).is_err());
    }

    #[test]
    fn a_caller_outside_the_initial_user_namespace_is_refused() {
        assert_eq!(check_user_namespace(true), Ok(()));
        assert_eq!(
            check_user_namespace(false),
            Err(
                "the launcher starts podman from the initial user namespace alone: run the \
                 launcher outside podman unshare and outside each other user namespace"
                    .to_owned()
            )
        );
    }

    #[test]
    fn nspawn_without_root_alone_is_refused() {
        assert_eq!(check_privilege(Engine::Podman, true), Ok(()));
        assert_eq!(check_privilege(Engine::Podman, false), Ok(()));
        assert_eq!(check_privilege(Engine::Nspawn, true), Ok(()));
        assert_eq!(
            check_privilege(Engine::Nspawn, false),
            Err(
                "nspawn needs root in the initial user namespace: without root, systemd-nspawn \
                 runs no directory tree, or only a tree whose files have owners in the foreign \
                 UID range, and a mounted commit keeps the owners of its files"
                    .to_owned()
            )
        );
    }
}
