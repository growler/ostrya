# ostrya-container(1) {#ostrya-container-1}

## Name {#ostrya-container-1-name}

ostrya-container -- Run a commit of an ostree repository as a container

## Synopsis {#ostrya-container-1-synopsis}

```text
ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]
ostrya-container [OPTIONS] nspawn [NSPAWN OPTIONS] -D SPEC [COMMAND...]
```

## Description {#ostrya-container-1-description}

Run a commit of an ostree repository as a container.

The launcher mounts the commit as a read-only composefs tree, and then starts `podman run` or `systemd-nspawn` with the mount as the root of the container. The attachment `oci/config` of the commit gives the defaults of the container.

The engine takes the place of the launcher. The exit status is that of the engine.

## Arguments {#ostrya-container-1-arguments}

[`ENGINE...`]{#ostrya-container-1-arg-engine}
:   The engine, which is `podman run` or `nspawn`, and its arguments.

    For `podman run`, the words between `run` and `--rootfs` are options of `podman run`. The word after `--rootfs` is SPEC, in the form REPO:REV or REPO:REV:OPTION. For `nspawn`, the words before `-D` are options of `systemd-nspawn`. The word after `-D` is SPEC, in the form REPO:REV. The words after SPEC are the command and the arguments of the container.

## Options {#ostrya-container-1-options}

[`--entrypoint=VALUE`]{#ostrya-container-1-opt-entrypoint}
:   Replace the entrypoint of the image and clear its default arguments. VALUE is the name of a program or a JSON array of strings. An empty VALUE clears the entrypoint.

[`--no-volumes`]{#ostrya-container-1-opt-no-volumes}
:   Do not make the volumes of the image.

[`-V, --version`]{#ostrya-container-1-opt-version}
:   Print version.

## Spec {#ostrya-container-1-spec}

SPEC is `REPO:REV`. For `podman run`, it can also
be `REPO:REV:OPTION`. The launcher splits the value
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

OPTION is a mount option of Podman, and `podman run` alone has it. For
`nspawn`, the text after the first colon is REV in full, so
`repo:main:O` names the ref `O` of the remote `main`. For
`podman run`, the text after the last colon is a mount option only if it has
one of these forms:

[`O`]{#ostrya-container-1-spec-o}
:   Podman puts a writable layer on the mount for the time of the run. See ROOT
    TREE.

[`idmap`, `idmap=MAP`]{#ostrya-container-1-spec-idmap}
:   The mapping of the user and group ids. The launcher gives the option to Podman
    unchanged. See podman-run(1). A container with this option does not start,
    and Podman exits with the status 126. For root, and for `idmap=MAP` of
    each other user, the kernel refuses the id mapping of the mount. For `idmap`
    of each other user, the kernel refuses the id mapping of the container.

For `podman run`, the launcher splits the mount option from SPEC
before it reads REV. A ref with the name of a mount option is therefore
ambiguous:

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

Podman itself ends its options at the first word that is no option and no value
of an option. Such a word before `--rootfs` is thus the name of an image
for Podman. `--rootfs` and the directory then become a part of the
command.

Podman gets the options and the words after SPEC unchanged and in the
same order.

## Nspawn options {#ostrya-container-1-nspawn-options}

The words between `nspawn` and `-D` are options of
systemd-nspawn(1). The first word that is exactly `-D` ends these
options. The forms `-DSPEC`, `--directory=SPEC`, and
`--directory` SPEC do not end them, and the launcher refuses a
command line that has only such a form. The launcher does not interpret the
options of `systemd-nspawn`. If the value of an option is `-D`, use
the joined form of that option.

The options of `systemd-nspawn` end at the first word that is no option.
A word before `-D` that is no option and no value of an option thus makes
`-D` and the directory a part of the command. Give the value of an option
in the joined form, for example `--volatile=overlay`, or as the separate
value of an option that takes one.

The launcher starts `systemd-nspawn` with these words, in this order:

1. `--read-only`
2. The options of the image. See IMAGE CONFIGURATION.
3. The options of the command line, unchanged and in the same order.
4. `-D` and the mount directory.
5. `--` and the command of the container, if there is a command.

Each run has `--read-only`, also a run of a commit with no image
configuration. The mount of the commit is read-only with and without the
option. The option has these effects:

- A second container of the same commit can run while the first one runs.
- `systemd-nspawn` mounts the `resolv.conf` file of the host on
  `/etc/resolv.conf` of the container, so the container has the name servers
  of the host.

These options of `systemd-nspawn` have special results with the mount of a
commit:

[`--machine=NAME`]{#ostrya-container-1-nspawn-options-machine-name}
:   The default machine name is the full checksum of the commit, which is the name
    of the mount directory. Each container that runs needs a machine name of its
    own. For a second container of a commit, give `--machine=NAME`.
    Without it, the second run fails with the text
    `Mount point '/run/systemd/nspawn/unix-export/CHECKSUM' exists already, refusing.`
    The first container continues. The refused run removes the mount and the two
    directories of the first container below `/run/systemd/nspawn` on the host.

[`--pipe`]{#ostrya-container-1-nspawn-options-pipe}
:   Give this option if standard input is no terminal. Without it,
    `systemd-nspawn` gives the program a pseudo terminal. The program then
    gets no data and no end of file from a pipe or from a file. Its standard output
    and its standard error go to standard output together, and each line ends with
    a carriage return and a line feed. With `--pipe`, the three standard
    streams of the program are the streams of the launcher, with no pseudo terminal
    between them, and the container has no `/dev/console`.
    systemd-nspawn(1) gives a caution on this mode.

[`--timezone=off`]{#ostrya-container-1-nspawn-options-timezone-off}
:   `systemd-nspawn` mounts the time zone file of the host on
    `/etc/localtime` of the container. If the tree does not have this file,
    `systemd-nspawn` prints a warning and starts the container. With
    `--timezone=off`, the container keeps the time zone of the image, and
    `systemd-nspawn` prints no such warning.

[`--volatile=overlay`]{#ostrya-container-1-nspawn-options-volatile-overlay}
:   The container can write each directory of its root. `systemd-nspawn` keeps
    the changes in memory and removes them at the end of the container. The commit
    does not change.

[`-U`]{#ostrya-container-1-nspawn-options-u}
:   The option alone fails with the error
    `Failed to adjust UID/GID shift of OS tree: Read-only file system`. With
    `--volatile=overlay`, the container starts. In a test with a tree of
    1\.4 MB, the layer in memory then held 1428 KiB at the start, and 4 KiB without
    `-U`.

[`--ephemeral`]{#ostrya-container-1-nspawn-options-ephemeral}
:   The option fails with the error `Read-only file system`.

[`--as-pid2`]{#ostrya-container-1-nspawn-options-as-pid2}
:   The program is not process 1 of the container, and does not get the signal of
    `--kill-signal`. Give `--kill-signal=SIGRTMIN+3` together with
    `--as-pid2`. A SIGTERM to `systemd-nspawn` then ends the container,
    and the program does not get the stop signal of the image. With
    `--as-pid2` and the signal SIGINT, each SIGTERM to `systemd-nspawn`
    starts the container again.

For a container with the default machine name, `systemd-nspawn` reads the
settings files `/run/systemd/nspawn/CHECKSUM.nspawn` and
`/run/ostrya-container/CHECKSUM.nspawn`, if they exist. See
systemd.nspawn(5). `Environment=` of each of the two files sets
variables of the container. One `-E` option on the command line of
`systemd-nspawn` removes all variables of the file, and the launcher gives
one `-E` option for each `Env` entry of the image. In the file in
`/run/ostrya-container`, `systemd-nspawn` uses `KillSignal=`, and
it ignores `Bind=` with a warning.

## Image configuration {#ostrya-container-1-image-configuration}

The attachment `oci/config` of the commit names a commit that holds an OCI
image configuration. [ostrya-commit(1)](ostrya-commit.1.md) writes it with the option
`--oci-config`. A commit with no such attachment gives no defaults to
the container.

The `os` of the configuration must be `linux`, and its
`architecture` must be the architecture of the launcher. The launcher
refuses each other platform. It has no platform check for a commit with no
configuration.

Each field of the configuration that is not empty gives these options to the
engine:

[`Entrypoint`]{#ostrya-container-1-image-configuration-entrypoint}
:   For Podman, one option `--entrypoint` with a JSON array. For
    `systemd-nspawn`, the first words of the command.

[`Cmd`]{#ostrya-container-1-image-configuration-cmd}
:   The words after the entrypoint, if the command line has no word after
    SPEC.

[`User`]{#ostrya-container-1-image-configuration-user}
:   For Podman, `--user`. For `systemd-nspawn`, `-u`.

    `systemd-nspawn` accepts a user name or a user id with no group. For
    `nspawn`, the launcher refuses a user with a group, for example
    `web:www`, and no option of the launcher removes the user of the image.
    `systemd-nspawn` finds a user other than root with the program
    `getent` of the tree, in `/usr/bin` or in `/bin`. The tree must also
    have the home directory of the user.

[`WorkingDir`]{#ostrya-container-1-image-configuration-workingdir}
:   For Podman, `--workdir`. For `systemd-nspawn`, `--chdir`.

    `systemd-nspawn` accepts an absolute path with no `..` component. The
    path must name a directory of the tree that the user of the container can
    enter.

[`Env`]{#ostrya-container-1-image-configuration-env}
:   For Podman, one option `--env` for each entry. For
    `systemd-nspawn`, one option `-E` for each entry.

    `systemd-nspawn` accepts a name of ASCII letters, digits, and `_`
    that does not start with a digit. If one entry has another name,
    `systemd-nspawn` does not start the container, and its error names the
    entry.

[`Labels`]{#ostrya-container-1-image-configuration-labels}
:   For Podman, one option `--label` for each label. For
    `systemd-nspawn`, no option.

[`ExposedPorts`]{#ostrya-container-1-image-configuration-exposedports}
:   For Podman, one option `--expose` for each port. For
    `systemd-nspawn`, no option.

[`Volumes`]{#ostrya-container-1-image-configuration-volumes}
:   For Podman, one option `--volume` for each path. Podman makes an anonymous
    volume at the path. For `systemd-nspawn`, one option
    `--bind=:PATH` for each path. With `--no-volumes`, the
    launcher does not give these options.

    For `--bind=:PATH`, `systemd-nspawn` makes a new empty
    directory below `/var/tmp` on the host and mounts it at the path. The owner
    of the directory is root, and its mode is 0755, so only root of the container
    can write to it. `systemd-nspawn` copies no owner, no mode, and no content
    from the directory of the tree. The directory has no size limit.
    `systemd-nspawn` removes it at a clean end of the container.

[`StopSignal`]{#ostrya-container-1-image-configuration-stopsignal}
:   For Podman, `--stop-signal`. For `systemd-nspawn`,
    `--kill-signal`.

    A SIGTERM to `systemd-nspawn` sends the signal of `--kill-signal` to
    the program. If the program ignores the signal, a second SIGTERM ends the
    container with SIGKILL. With no `--kill-signal`, the first SIGTERM to
    `systemd-nspawn` ends the program with SIGKILL.

### Command {#ostrya-container-1-command}

The command of the container is the entrypoint and the arguments after it:

- The words after SPEC replace the `Cmd` of the image.
- The launcher option `--entrypoint=VALUE` replaces the
  `Entrypoint` of the image and clears its `Cmd`. A VALUE that
  starts with `[` is a JSON array of strings. Each other VALUE is the
  name of one program, and the launcher does not split it into words.
- The Podman option `--entrypoint`, after `podman run`, replaces the
  `Entrypoint` of the image and keeps its `Cmd`.

`systemd-nspawn` gets the word `--`, and then the entrypoint and the
arguments as one command. A program name or an argument can thus start with
`-`. With no command, `systemd-nspawn` gets no `--`, and it
starts a login shell in the container.

For `nspawn`, the launcher refuses a command whose first word is empty,
because an empty word names no program. It exits with the status 125 and mounts
nothing.

### Options that replace a default {#ostrya-container-1-options-that-replace-a-default}

The options of the image come before the options of the command line. Podman
uses the last value of `--entrypoint`, `--user`,
`--workdir`, `--stop-signal`, and of each environment name and
label name. It adds the ports and the volumes together.

For Podman, the launcher gives the environment of the image as `--env`, which has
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

`systemd-nspawn` uses the last value of `-u`, `--chdir`,
`--kill-signal`, `--machine`, and of each environment name. An
empty value of one of the first four options is an error, and does not remove
the value of the image.

To replace a variable of the image for `systemd-nspawn`, give
`-E` `NAME=VALUE`. `-E` NAME gives the value of
the host. If the host does not have the variable, the variable is empty in the
container, and the value of the image is lost.

`systemd-nspawn` accepts a second mount at the path of a volume of the
image. The mount of the command line is on top of the volume, so the container
uses the mount of the command line. A bind mount of the command line at the
directory above a volume of the image has one more effect:
`systemd-nspawn` makes the directory of the volume in the source directory
on the host, and the directory stays there. `--no-volumes` prevents this.

## Root tree {#ostrya-container-1-root-tree}

The mount is a read-only composefs tree. The engine cannot add a path to it, so
the commit must have each path that the engine uses. For Podman, these are:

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

For `systemd-nspawn`, the commit must have these paths:

- The directories `/proc`, `/sys`, `/dev`, `/run`, and
  `/tmp`.
- The working directory, and the directory of each volume and of each other
  mount. A mount at a path below `/tmp`, `/run`, or `/dev` needs no
  directory in the commit.
- For a user other than root, the program `getent` and the home directory of
  the user.

If one of these paths is absent, `systemd-nspawn` exits with the status 1.
A start on a tree with no `/proc` also leaves a machine with no process. See
NSPAWN RECOVERY.
Without `/etc/resolv.conf` in the commit, `systemd-nspawn` prints a
warning and starts the container. With the `systemd-nspawn` option
`--volatile=overlay`, `systemd-nspawn` makes each absent directory in
memory, and the container can write each directory.

### SELinux {#ostrya-container-1-selinux}

If the files of the commit have no attribute `security.selinux`, each file of
the mount has the type `unlabeled_t`. The SELinux policy denies a container
process the read of such a file. In the permissive mode, the container runs, and
the audit log records the denials. The launcher is not tested on a host in the
enforcing mode. These options give a run of Podman with no such denial:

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

    For each container, `systemd-nspawn` makes one mount on the host, at
    `/run/systemd/nspawn/unix-export/NAME`. NAME is the machine
    name. `systemd-nspawn` removes the mount at a clean end of the container.
    A refused second run with the same machine name also removes it. See NSPAWN
    OPTIONS. See NSPAWN RECOVERY for an end that is not clean.

    If the commit has no composefs image commit, each
    launch by root builds the image again. The time and the memory of the build
    increase with the number of files. The option `--generate-composefs` of
    [ostrya-commit(1)](ostrya-commit.1.md) stores the image.

[`Each other user`]{#ostrya-container-1-root-and-other-users-each-other-user}
:   The launcher refuses `nspawn` for each other user, before it opens the
    repository. Without root, `systemd-nspawn` runs no directory tree, or only
    a tree whose files have owners in the foreign UID range, and a mounted commit
    keeps the owners of its files.

    For Podman, the launcher finds the namespaces of rootless Podman with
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

## Nspawn recovery {#ostrya-container-1-nspawn-recovery}

Do not end `systemd-nspawn` with SIGKILL. After a SIGKILL, the container
continues with no `systemd-nspawn`. The mount on the host, the loop device
of the commit, the machine, and the directories of the volumes stay. SIGHUP and
SIGQUIT to `systemd-nspawn` have the same result. The next start of the
commit with the same machine name fails with this text:

```text
Mount point '/run/systemd/nspawn/unix-export/NAME' exists already, refusing.
```

The start after it fails with this text:

```text
Failed to register machine: Machine 'NAME' already exists
```

A second run with the machine name of a container that runs gives the same two
texts. The procedure below ends the program of the container. Before the
procedure, make sure that no `systemd-nspawn` process runs the machine
NAME. Then do these steps as root:

1. Record the names of the volume directories while the program runs:

   ```text
   L=$(machinectl show NAME -p Leader --value)
   grep -o 'nspawn-temp-[^/]*' "/proc/$L/mountinfo"
   ```
2. End the program. The machine and the loop device then go away:

   ```text
   machinectl kill -s KILL NAME
   ```
3. Remove the mount that stays on the host. Without this step, the next start
   fails with the first text and removes the mount, and the start after it works:

   ```text
   umount /run/systemd/nspawn/unix-export/NAME
   ```

   If a start of the commit failed with the first text after the SIGKILL, the
   mount is absent. Then omit this step.
4. Remove each directory that you recorded. It holds the data of a volume, and no
   later run removes it:

   ```text
   rm -r /var/tmp/nspawn-temp-XXXXXX
   ```

If a start of `systemd-nspawn` fails on a tree with no `/proc`, the
machine stays with no process. Each later start then fails with the second
text. `machinectl terminate` NAME removes the machine.

If the terminal of `systemd-nspawn` goes away, `systemd-nspawn` ends,
and the program gets SIGHUP. If the program ends on this signal, the machine
and the loop device go away, and the mount stays on the host. One start then
fails with the first text, and the next start works. A program that ignores
SIGHUP continues, as after a SIGKILL of `systemd-nspawn`.

## New runs {#ostrya-container-1-new-runs}

For Podman, the launcher supports `podman run` alone. Podman keeps the path of the mount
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

`systemd-nspawn` keeps no container after a clean end. Use the launcher
for each run. The mount of the commit is not on the host.

## Security {#ostrya-container-1-security}

The launcher verifies no signature. It trusts the repository and the image
configuration. The configuration selects the user, the environment, the command,
and the volumes of the container. Verify the signatures when you pull the
commit. See [ostrya-pull(1)](ostrya-pull.1.md).

## Environment {#ostrya-container-1-environment}

The engine gets the full environment of the launcher. `systemd-nspawn`
gives the container the variable `TERM` of this environment and no other
variable.

[`PATH`]{#ostrya-container-1-environment-path}
:   The launcher finds `podman` or `systemd-nspawn` in these directories.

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

[`/run/ostrya-container/CHECKSUM.nspawn`]{#ostrya-container-1-files-run-ostrya-container-checksum-nspawn}
:   A settings file that `systemd-nspawn` reads for a container of the commit
    CHECKSUM. The launcher does not write it. See NSPAWN OPTIONS.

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
    absent, on a refusal of the mount daemon, or on the start of the engine. A
    failed write of the help or of the version to standard output also gives this
    status. `ostrya-container podman run --help` also gives this status,
    because it has no `--rootfs`. For the help of Podman, run
    `podman run --help`. `ostrya-container nspawn --help` also gives
    this status, because it has no `-D`. For the help of
    `systemd-nspawn`, run `systemd-nspawn --help`.

After the start of Podman, the exit status is that of `podman run`: the exit
status of the program in the container, 125 for an error of Podman, and 126 or
127 if the program does not start.

After the start of `systemd-nspawn`, the exit status is that of
`systemd-nspawn`. It is the exit status of the program in the container,
with these exceptions:

- 1, if the program exits with the status 133.
- 1 or 255, if a signal ends the program.
- 1 for an error of `systemd-nspawn`, for example a wrong option, a path
  that is absent in the tree, or a program that does not start.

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

Run the commit with `systemd-nspawn`, as root:

```text
ostrya-container nspawn -D '/srv/repo:host/main#container/web'
```

Give a file to the standard input of the program:

```text
ostrya-container --entrypoint=cat nspawn --pipe -D /srv/repo:container/web < /etc/hostname
```

Run a second container of the same commit while the first one runs:

```text
ostrya-container nspawn --machine=web-2 -D '/srv/repo:host/main#container/web'
```

Use a directory of the host at the path of a volume of the image, with
`systemd-nspawn`:

```text
ostrya-container --no-volumes nspawn --bind=/srv/data:/data -D /srv/repo:container/web
```

## See also {#ostrya-container-1-see-also}

[ostrya(1)](ostrya.1.md),
[ostrya-commit(1)](ostrya-commit.1.md),
[ostrya-rev-parse(1)](ostrya-rev-parse.1.md),
[ostrya-mountd(8)](ostrya-mountd.8.md),
[mount.ostrya(8)](mount.ostrya.8.md),
podman-run(1),
podman-unshare(1),
systemd-nspawn(1),
machinectl(1),
systemd.nspawn(5)
