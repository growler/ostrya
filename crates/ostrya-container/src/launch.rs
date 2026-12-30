//! The launch: the steps from the parsed command line to the start of the
//! engine.

use std::convert::Infallible;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use ostrya_mountd_shared::prepare::Resolved;

use crate::args::{Engine, LaunchArgs};
use crate::{argv, checks, namespaces, root, rootless};

/// Mounts the commit of `args`, and starts the engine in place of the process.
/// The engine is the program `podman` or the program `systemd-nspawn`.
///
/// The function returns only if a step fails. The error is the text for the
/// user.
///
/// The revision resolves one time. The image configuration, the image of the
/// mount, and the mount directory come from the commit of that resolution, so
/// a ref that moves later has no effect.
///
/// Call the function in the main thread, before the process starts another
/// thread. The engine runs in the mount namespace of the calling thread. It
/// gets the environment, the working directory, and the open standard streams
/// of the process, and each descriptor that the caller of the launcher left
/// open for it. Each descriptor of the launcher closes at the start.
pub fn launch(args: &LaunchArgs) -> Result<Infallible, String> {
    let privileged = ostrya_mount::is_privileged();
    checks::check_privilege(args.engine, privileged)?;
    let argv = if privileged {
        mount_as_root(args)?
    } else {
        mount_as_user(args)?
    };
    let program = match args.engine {
        Engine::Podman => "podman",
        Engine::Nspawn => "systemd-nspawn",
    };
    let error = Command::new(program).args(argv).exec();
    Err(format!("start {program}: {error}"))
}

/// Mounts the commit in a mount namespace of the thread, and returns the
/// arguments of the engine.
fn mount_as_root(args: &LaunchArgs) -> Result<Vec<OsString>, String> {
    let run = Path::new(root::RUN_DIR);
    root::enter_mount_namespace()?;
    let (argv, image) = ostrya_rt::block_on(async {
        let resolved = Resolved::open_strict(&args.repo, &args.rev).await?;
        let dir = root::mount_dir(run, &resolved.commit());
        let argv = engine_arguments(args, &resolved, &dir).await?;
        Ok::<_, String>((argv, resolved.prepare_image(false).await?))
    })?;
    root::mount(image, run)?;
    Ok(argv)
}

/// Asks the mount daemon for the mount in the namespaces of rootless Podman,
/// and returns the arguments of Podman.
fn mount_as_user(args: &LaunchArgs) -> Result<Vec<OsString>, String> {
    checks::check_user_namespace(ostrya_mount::in_initial_user_namespace())?;
    let runtime = rootless::runtime_dir(std::env::var_os("XDG_RUNTIME_DIR").as_deref())?;
    let (argv, resolved, source) = ostrya_rt::block_on(async {
        let resolved = Resolved::open(&args.repo, &args.rev).await?;
        let dir = rootless::mount_dir(&runtime, &resolved)?;
        let argv = engine_arguments(args, &resolved, &dir).await?;
        let source = resolved.image_source().await?;
        Ok::<_, String>((argv, resolved, source))
    })?;
    let namespaces = namespaces::discover()?;
    rootless::mount(&resolved, source, namespaces, &runtime)?;
    Ok(argv)
}

/// Reads and checks the image configuration of the commit of `resolved`, and
/// returns the arguments of the engine for the mount directory `dir`.
async fn engine_arguments(
    args: &LaunchArgs,
    resolved: &Resolved,
    dir: &Path,
) -> Result<Vec<OsString>, String> {
    let config = resolved
        .repo()
        .read_oci_config(&resolved.commit())
        .await
        .map_err(|e| format!("read the OCI config: {e}"))?;
    if let Some(config) = &config {
        checks::check_platform(config)?;
    }
    match args.engine {
        Engine::Podman => argv::podman(args, config.as_ref(), dir),
        Engine::Nspawn => argv::nspawn(args, config.as_ref(), dir),
    }
}
