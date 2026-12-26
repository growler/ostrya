# ostrya-container(1) {#ostrya-container-1}

## Name {#ostrya-container-1-name}

ostrya-container -- Run a commit of an ostree repository as a container

## Synopsis {#ostrya-container-1-synopsis}

```text
ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]
```

## Description {#ostrya-container-1-description}

Run a commit of an ostree repository as a container.

The launcher mounts the commit as a read-only composefs tree, and then starts `podman run` with the mount as the root of the container. The attachment `oci/config` of the commit gives the defaults of the container.

Podman takes the place of the launcher. The exit status is that of Podman.

## Arguments {#ostrya-container-1-arguments}

[`ENGINE...`]{#ostrya-container-1-arg-engine}
:   The engine, which is `podman run`, and its arguments.

    The words between `run` and `--rootfs` are options of `podman run`. The word after `--rootfs` is SPEC, in the form REPO:REV or REPO:REV:OPTION. The words after SPEC are the command and the arguments of the container.

## Options {#ostrya-container-1-options}

[`--entrypoint=VALUE`]{#ostrya-container-1-opt-entrypoint}
:   Replace the entrypoint of the image and clear its default arguments. VALUE is the name of a program or a JSON array of strings. An empty VALUE clears the entrypoint.

[`--no-volumes`]{#ostrya-container-1-opt-no-volumes}
:   Do not make the volumes of the image.

[`-V, --version`]{#ostrya-container-1-opt-version}
:   Print version.

## Spec {#ostrya-container-1-spec}

SPEC is `REPO:REV` or
`REPO:REV:OPTION`. The launcher splits the value
at the first colon. REPO is the path of the repository directory, and
cannot hold a colon.

REV is a commit checksum, a ref, `REMOTE:REF`, or
`@ID:REF`, as [ostrya-rev-parse(1)](ostrya-rev-parse.1.md) reads it. It
can also be a revision chain, for example `host/main#container/web`, which
selects the commit of an attachment. The launcher runs the final commit of the
revision chain. A shell can read `#` as the start of a comment, so put such
a SPEC in quotes.

The final commit must be complete: the repository must hold the commit object,
and must have no partial marker of the commit. A commit before the final commit
of a revision chain can be partial.

OPTION is a mount option of Podman. The text after the last colon is a
mount option only if it has one of these forms:

[`O`]{#ostrya-container-1-spec-o}
:   Podman puts a writable layer on the mount for the time of the run. See ROOT
    TREE.

[`idmap`, `idmap=MAP`]{#ostrya-container-1-spec-idmap}
:   The mapping of the user and group ids. The launcher gives the option to Podman
    unchanged. See podman-run(1). A container with this option does not start,
    and Podman exits with the status 126. For root, and for `idmap=MAP` of
    each other user, the kernel refuses the id mapping of the mount. For `idmap`
    of each other user, the kernel refuses the id mapping of the container.

The launcher splits the mount option from SPEC before it reads
REV. A ref with the name of a mount option is therefore ambiguous:

- `repo:O` names the local ref `O`, with no mount option.
- `repo:origin:O` names the local ref `origin` with the mount option
  `O`. To run the commit of the ref `O` of the remote `origin`, give
  the checksum of the commit.
- `repo:origin:O#web` has no mount option. It names the attachment `web`
  of the ref `O` of the remote `origin`.

## Podman options {#ostrya-container-1-podman-options}

`run` must come directly after `podman`. The launcher refuses each
other subcommand, and a global option of Podman before `run`.

The first word that is exactly `--rootfs` ends the options of Podman. A
joined `--rootfs=SPEC` does not end them, and the launcher refuses
a command line that has only this form. The launcher does not interpret the
options of Podman. If the value of a Podman option is `--rootfs`, use the
joined form of that option.

Podman gets the options and the words after SPEC unchanged and in the
same order.

## Image configuration {#ostrya-container-1-image-configuration}

The attachment `oci/config` of the commit names a commit that holds an OCI
image configuration. [ostrya-commit(1)](ostrya-commit.1.md) writes it with the option
`--oci-config`. A commit with no such attachment gives no defaults to
the container.

The `os` of the configuration must be `linux`, and its
`architecture` must be the architecture of the launcher. The launcher
refuses each other platform. It has no platform check for a commit with no
configuration.

Each field of the configuration that is not empty gives these options to
`podman run`:

[`Entrypoint`]{#ostrya-container-1-image-configuration-entrypoint}
:   One option `--entrypoint` with a JSON array.

[`Cmd`]{#ostrya-container-1-image-configuration-cmd}
:   The words after the mount directory, if the command line has no word after
    SPEC.

[`User`]{#ostrya-container-1-image-configuration-user}
:   `--user`

[`WorkingDir`]{#ostrya-container-1-image-configuration-workingdir}
:   `--workdir`

[`Env`]{#ostrya-container-1-image-configuration-env}
:   One option `--env` for each entry.

[`Labels`]{#ostrya-container-1-image-configuration-labels}
:   One option `--label` for each label.

[`ExposedPorts`]{#ostrya-container-1-image-configuration-exposedports}
:   One option `--expose` for each port.

[`Volumes`]{#ostrya-container-1-image-configuration-volumes}
:   One option `--volume` for each path. Podman makes an anonymous volume at
    the path. With `--no-volumes`, the launcher does not give these options.

[`StopSignal`]{#ostrya-container-1-image-configuration-stopsignal}
:   `--stop-signal`

### Command {#ostrya-container-1-command}

The command of the container is the entrypoint and the arguments after it:

- The words after SPEC replace the `Cmd` of the image.
- The launcher option `--entrypoint=VALUE` replaces the
  `Entrypoint` of the image and clears its `Cmd`. A VALUE that
  starts with `[` is a JSON array of strings. Each other VALUE is the
  name of one program, and the launcher does not split it into words.
- The Podman option `--entrypoint`, after `podman run`, replaces the
  `Entrypoint` of the image and keeps its `Cmd`.

### Options that replace a default {#ostrya-container-1-options-that-replace-a-default}

The options of the image come before the options of the command line. Podman
uses the last value of `--entrypoint`, `--user`,
`--workdir`, `--stop-signal`, and of each environment name and
label name. It adds the ports and the volumes together.

The launcher gives the environment of the image as `--env`, which has
precedence over `--env-file`, `--env-host`, and the proxy variables of
the host. To replace a variable of the image, give
`--env=NAME=VALUE`. `--env=NAME` gives the
value of the host. If the host does not have the variable, the value of the
image stays.

Podman refuses a second mount at the path of a volume of the image, with the
error `duplicate mount destination` and the exit status 125. Give
`--no-volumes` to the launcher, and then give each necessary volume to
`podman run`. The Podman option `--volumes-from` gives no error:
the volume of the image stays at the path, in place of the volume of the other
container.

## Root tree {#ostrya-container-1-root-tree}

The mount is a read-only composefs tree. Podman cannot add a path to it, so the
commit must have each path that Podman uses:

- The directories `/proc`, `/sys`, `/dev`, and `/run`.
- The files `/etc/hostname`, `/etc/hosts`, and `/run/.containerenv`,
  which can be empty. With the Podman option `--read-only`,
  `/run/.containerenv` is not necessary.
- The file `/etc/resolv.conf`, which can be empty. With the Podman option
  `--network=none`, the file is not necessary.
- `/etc/mtab`, for example as a symlink to `/proc/mounts`.
- The directories `/tmp` and `/var/tmp`, for the Podman option
  `--read-only` alone.
- The working directory, and the directory of each volume and of each other mount.

If a path is absent, Podman exits with the status 126 or 127. Podman also
writes an entry to `/etc/passwd` for a numeric user that the file does not
have. On the read-only tree, such a run fails with the status 126.

The Podman option `--userns=keep-id` also makes Podman write a passwd
file, with and without the option `--user`. On the read-only tree, such a
run fails with the status 126.

For a directory that the container can write, use one of these:

- A volume, or the Podman option `--tmpfs`.
- The Podman option `--read-only`. Podman then mounts a tmpfs at
  `/run`, `/tmp`, and `/var/tmp`.
- The mount option `:O` of SPEC. The container can then write each
  directory, and Podman removes the changes when it removes the container. Of the
  paths above, only the working directory must then be in the commit.

For a user who is not root, `:O` needs `fuse-overlayfs` as the
`mount_program` of the overlay options in `storage.conf`. With the
overlay of the kernel, Podman reports `invalid argument` and exits with the
status 126.

### SELinux {#ostrya-container-1-selinux}

If the files of the commit have no attribute `security.selinux`, each file of
the mount has the type `unlabeled_t`. The SELinux policy denies a container
process the read of such a file. In the permissive mode, the container runs, and
the audit log records the denials. The launcher is not tested on a host in the
enforcing mode. These options give a run with no such denial:

- The mount option `:O` of SPEC. Podman gives its layer a type that the
  container can read.
- The Podman option `--security-opt label=disable`. The container then runs
  with no SELinux separation from the host.

## Root and other users {#ostrya-container-1-root-and-other-users}

[`Root in the initial user namespace`]{#ostrya-container-1-root-and-other-users-root-in-the-initial-user-namespace}
:   The launcher makes a mount namespace of its own, and mounts the commit in it at
    `/run/ostrya-container/CHECKSUM`. CHECKSUM is the full checksum
    of the commit. The mount is not visible on the host. It goes away with the last
    process of the namespace. The other mounts of the namespace stay peers of the
    mounts of the host, so `podman exec`, `podman stop`,
    `podman kill`, and `podman rm` on the host work on the container. The
    files of the commit are not on the host: `podman mount` gives an empty
    directory, and `podman export` gives an archive without these files, with no
    error. With the mount option `:O`, `podman export` gives the files.

    If `/run` is not a mount point, or if it is a private mount, the launcher
    makes each mount of its namespace private. `podman stop` and
    `podman rm -f` on the host then exit with the status 125 and leave network
    state on the host. They have the same result if the launcher runs in another
    mount namespace than the host, for example in a systemd(1) unit with
    `ProtectHome=yes` or `PrivateMounts=yes`. Use `podman kill` to end
    the container.

    With the mount option `:O`, Podman mounts its writable layer on the host,
    with the commit below the layer. Podman removes the layer when the container
    ends. If conmon(8), the monitor process of the container, is killed, the
    layer and the loop device of the commit stay until `podman rm -f`. The first
    `podman rm -f` can then exit with the status 125. Run it again to remove the
    container.

    If the commit has no composefs image commit, each
    launch by root builds the image again. The time and the memory of the build
    increase with the number of files. The option `--generate-composefs` of
    [ostrya-commit(1)](ostrya-commit.1.md) stores the image.

[`Each other user`]{#ostrya-container-1-root-and-other-users-each-other-user}
:   The launcher finds the namespaces of rootless Podman with
    `podman unshare`. Then it asks the mount daemon [ostrya-mountd(8)](ostrya-mountd.8.md) for
    the mount in these namespaces. The user must have access to the socket of the
    daemon. The mount has `nosuid` and `nodev`.

The mount of the daemon stays after the container ends, also if the start of
Podman fails. A later launch of the same commit uses it again. Each mount keeps
a loop device in use. If the commit has no composefs image commit, the image of
the mount stays in memory. To remove a mount, run `umount` in the namespaces
of rootless Podman:

```text
podman unshare umount "$XDG_RUNTIME_DIR"/ostrya-container/*/*/CHECKSUM
```

The launcher refuses a caller in another user namespace, for example in
`podman unshare`.

## New runs {#ostrya-container-1-new-runs}

The launcher supports `podman run` alone. Podman keeps the path of the mount
directory in the container, and does not mount the commit. Use the launcher
again for each new run. Do not use `podman start`, `podman restart`, or
a restart policy: when the mount does not exist, the container gets an empty
root directory and does not start. For root, the mount does not exist on the
host, so `podman start` fails. `podman restart` works only for a running
container whose SPEC has the mount option `:O`. A restart policy of
root works until `podman stop` or a boot.

Give the option `--rm` to `podman run`. Podman then removes the
container and its anonymous volumes at the end of the run and after a start that
fails.

## Security {#ostrya-container-1-security}

The launcher verifies no signature. It trusts the repository and the image
configuration. The configuration selects the user, the environment, the command,
and the volumes of the container. Verify the signatures when you pull the
commit. See [ostrya-pull(1)](ostrya-pull.1.md).

## Environment {#ostrya-container-1-environment}

Podman gets the full environment of the launcher.

[`PATH`]{#ostrya-container-1-environment-path}
:   The launcher finds `podman` in these directories.

[`XDG_RUNTIME_DIR`]{#ostrya-container-1-environment-xdg-runtime-dir}
:   The runtime directory of a user who is not root. The value must be the absolute
    path of a directory. The user must own the directory, and the group and the
    others must have no write permission. The launcher does not read the variable for
    root in the initial user namespace.

[`OSTRYA_MOUNTD_SOCKET`]{#ostrya-container-1-environment-ostrya-mountd-socket}
:   The path of the socket of the mount daemon. The default is
    `/run/ostrya/mountd.sock`. The launcher does not read the variable for root
    in the initial user namespace.

[`CONTAINER_HOST`, `CONTAINER_CONNECTION`]{#ostrya-container-1-environment-container-host}
:   Podman uses the Podman service that the variable names. Do not set them for a
    launch by root. The service does not run in the mount namespace of the launcher,
    so it finds an empty mount directory. The container does not start, and Podman
    exits with the status 126 or 127.

[`PODMAN_NO_PAUSE_PROCESS`]{#ostrya-container-1-environment-podman-no-pause-process}
:   Podman 6 starts no pause process if the variable is set to a value other than
    `0`, also to an empty value. Do not set it for a user who is not root. If the
    user has no running container and no pause process, the mount goes away before
    the container starts, and Podman exits with the status 127.

## Files {#ostrya-container-1-files}

[`/run/ostrya-container/`]{#ostrya-container-1-files-run-ostrya-container}
:   The mount directories of root.

[`$XDG_RUNTIME_DIR/ostrya-container/`]{#ostrya-container-1-files-xdg-runtime-dir-ostrya-container}
:   The mount directories of a user who is not root.

The launcher creates each directory with the mode 0700. It refuses a directory
that has another mode or another owner, and a symlink. The directories stay after
a run.

## Exit status {#ostrya-container-1-exit-status}

[`0`]{#ostrya-container-1-exit-status-0}
:   The launcher printed the help or the version.

[`125`]{#ostrya-container-1-exit-status-125}
:   The launcher failed, for example on a wrong command line, on a commit that is
    absent, on a refusal of the mount daemon, or on the start of Podman. A failed
    write of the help or of the version to standard output also gives this status.
    `ostrya-container podman run --help` also gives this status, because it
    has no `--rootfs`. For the help of Podman, run `podman run --help`.

After the start of Podman, the exit status is that of `podman run`: the exit
status of the program in the container, 125 for an error of Podman, and 126 or
127 if the program does not start.

## Examples {#ostrya-container-1-examples}

Run the commit of the attachment `container/web` of the ref
`host/main`:

```text
ostrya-container podman run --rm --rootfs '/srv/repo:host/main#container/web'
```

Run the same commit with other arguments:

```text
ostrya-container podman run --rm --rootfs '/srv/repo:host/main#container/web' --verbose
```

Start a shell in place of the entrypoint of the image:

```text
ostrya-container --entrypoint=sh podman run --rm -it --rootfs /srv/repo:container/web
```

Use a directory of the host at the path of a volume of the image:

```text
ostrya-container --no-volumes podman run --rm --volume=/srv/data:/data --rootfs /srv/repo:container/web
```

## See also {#ostrya-container-1-see-also}

[ostrya(1)](ostrya.1.md),
[ostrya-commit(1)](ostrya-commit.1.md),
[ostrya-rev-parse(1)](ostrya-rev-parse.1.md),
[ostrya-mountd(8)](ostrya-mountd.8.md),
[mount.ostrya(8)](mount.ostrya.8.md),
podman-run(1),
podman-unshare(1)
