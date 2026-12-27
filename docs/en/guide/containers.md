# Run a commit as a container {#guide-containers}

This page is for the operator who runs the tree of a commit as a container with
Podman or with systemd-nspawn. The procedure commits a tree with an OCI config,
attaches the commit to a host commit, and runs it. The page then describes the
defaults of the container, the read-only tree, and the lifetime of the mount.

## Containers {#guide-containers-concept}

The launcher `ostrya-container` mounts a commit with composefs and starts an
engine on the mount. The engine is `podman run --rootfs` or `systemd-nspawn`.
The container reads each file from the objects of the repository. The launcher
copies no file, and the engine stores no image.

The attachment `oci/config` of the commit holds an OCI image configuration. The
launcher gives the command, the environment, the user, and the other fields of
the configuration to the engine as options. See [Attach an OCI
config](commit.md#guide-commit-oci). A commit with no such attachment also runs,
and the command line then gives the command.

A host commit can name its containers as attachments. The revision chain
`host/main#container/web` selects the commit of the attachment `container/web`
of the ref `host/main`. As a result, the checksum of the host commit selects
each container of the host. See [Revision chains](refs.md#guide-refs-chains).

## Conditions {#guide-containers-conditions}

- A Linux host with the kernel features of a composefs mount. See [Mount a
  commit](composefs.md#guide-composefs-mount).
- The command `ostrya` is installed. See [Install](../intro/install.md).
- The launcher `ostrya-container` is installed. The Debian package
  `ostrya-container` holds it. See [Debian
  packages](../intro/install.md#intro-install-debian). In the root of the source
  tree, `cargo install --locked --path crates/ostrya-container` also builds and
  installs it.
- Podman is installed and can run a container for your user. The output on this
  page is from Podman 5.8.9 for a user who is not root. The output of the
  container that root starts is from Podman 5.4.2. For a user who is not root,
  the tests of the launcher also pass with Podman 5.4.2 and 6.2.1.
- For the section [Run the container with
  systemd-nspawn](#guide-containers-nspawn), you are root, and `systemd-nspawn`
  is installed. On Debian, the package `systemd-container` holds it. The output
  of that section is from systemd 257 on Debian 13, and the test of the launcher
  with `systemd-nspawn` passes with that version.
- For a user who is not root, the mount daemon `ostrya-mountd` runs, and the
  user can use its socket. With the packaged units, each member of the group
  `ostrya-mount` can use the socket. See [Debian
  packages](../intro/install.md#intro-install-debian) and [The mount
  daemon](../intro/install.md#intro-install-nixos-mountd).
- A BusyBox binary that is linked statically. The variable `BUSYBOX` holds its
  path. The tree on this page has no shared library.
- The working directory is empty. Run each command in this directory.
- The file system of the working directory accepts user extended attributes.

The checksums in your output are different from the checksums on this page.

## Make the tree {#guide-containers-tree}

The mount is read-only, so the engine cannot add a directory or a file to the
tree. The commit must have each path that the engine uses.

1. Make the directories, and put BusyBox in the tree:

   ```sh
   mkdir -p rootfs/bin rootfs/etc rootfs/srv/data rootfs/tmp rootfs/var/tmp
   mkdir -p rootfs/dev rootfs/proc rootfs/run rootfs/sys
   cp "$BUSYBOX" rootfs/bin/busybox
   ln -s busybox rootfs/bin/sh
   ```

2. Make the files that Podman uses:

   ```sh
   echo 'root:x:0:0:root:/:/bin/sh' > rootfs/etc/passwd
   echo 'root:x:0:' > rootfs/etc/group
   touch rootfs/etc/hostname rootfs/etc/hosts rootfs/etc/resolv.conf
   touch rootfs/run/.containerenv
   ln -s /proc/mounts rootfs/etc/mtab
   ```

Podman mounts a file of its own on each of the four empty files. It mounts a
file system on `/proc`, `/sys`, and `/dev`. `/etc/mtab` must also be in the
tree. If one of these paths is absent, the container does not start, and Podman
exits with the status 126 or 127. For Podman, `/tmp` and `/var/tmp` are
necessary only for the Podman option `--read-only`. `systemd-nspawn` needs
`/tmp`. See [Root
tree](../man/ostrya-container.1.md#ostrya-container-1-root-tree) for the full
list.

## Commit the tree with its configuration {#guide-containers-commit}

1. Make a repository in the mode `bare-user`. The launcher refuses an `archive`
   repository:

   ```sh
   ostrya init --repo=repo --mode=bare-user
   ```

2. Write the image configuration. The value of `architecture` must be the
   architecture of the launcher:

   ```sh
   cat > oci.json <<'EOF'
   {
     "architecture": "amd64",
     "os": "linux",
     "rootfs": {"type": "layers", "diff_ids": []},
     "config": {
       "Entrypoint": ["busybox", "echo"],
       "Cmd": ["Hello", "from", "the", "image"],
       "Env": ["PATH=/bin", "GREETING=hello"],
       "Volumes": {"/srv/data": {}}
     }
   }
   EOF
   ```

3. Commit the tree. Root of the container owns each file.
   [`--generate-composefs`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-generate-composefs)
   stores the composefs image of the tree. Without a stored image, the image of
   the mount is built in memory:

   ```sh
   ostrya commit --repo=repo --branch=container/web --subject='Web 1' \
     --owner-uid=0 --owner-gid=0 --no-xattrs \
     --generate-composefs --oci-config=oci.json rootfs
   ```

   ```text
   a24173c0b57ed1e6db4057045a871d9388d1b5633636172cb163c7cb147f36ed
   ```

4. Commit a host tree, and attach the container to the host commit:

   ```sh
   mkdir host && echo host > host/name
   ostrya commit --repo=repo --branch=host/main --subject='Host 1' \
     --related=container/web="$(ostrya rev-parse --repo=repo container/web)" host
   ```

   ```text
   c74474ae1e264b7bc8e83ea25acc0d51fc80ba5123ec75cdcfd80d0c34a254c5
   ```

## Run the container {#guide-containers-run}

1. Show the commit that the revision chain selects. Put the revision chain in
   quotes, because a shell can read `#` as the start of a comment:

   ```sh
   ostrya rev-parse --repo=repo 'host/main#container/web'
   ```

   ```text
   a24173c0b57ed1e6db4057045a871d9388d1b5633636172cb163c7cb147f36ed
   ```

2. Run the commit. The value of `--rootfs` is the path of the repository, a
   colon, and the revision. `--rootfs` and its value are two words:

   ```sh
   ostrya-container podman run --rm --rootfs 'repo:host/main#container/web'
   ```

   ```text
   Hello from the image
   ```

3. Give arguments after the value of `--rootfs`. They replace the `Cmd` of the
   image:

   ```sh
   ostrya-container podman run --rm --rootfs 'repo:host/main#container/web' Goodbye
   ```

   ```text
   Goodbye
   ```

4. Start a shell in the tree. The option
   [`--entrypoint`](../man/ostrya-container.1.md#ostrya-container-1-opt-entrypoint)
   of the launcher replaces the `Entrypoint` of the image and clears its `Cmd`:

   ```sh
   ostrya-container --entrypoint=sh podman run --rm \
     --rootfs 'repo:host/main#container/web' -c 'busybox id'
   ```

   ```text
   uid=0(root) gid=0(root)
   ```

The options of the launcher come before the word `podman`. The words between
`run` and `--rootfs` are options of Podman, for example `--rm`, `--name`, and
`--publish`. The exit status is that of `podman run`. If the launcher fails, it
exits with the status 125.

The launcher refuses a partial commit. The host commit can be partial, for
example after a pull of `host/main#container/web` alone.

## Change the defaults {#guide-containers-defaults}

The options of the image come before your options, and Podman uses the last
value of an option such as `--user` or `--env=NAME=VALUE`.

1. Replace a variable of the image:

   ```sh
   ostrya-container --entrypoint=sh podman run --rm --env=GREETING=bye \
     --rootfs 'repo:host/main#container/web' -c 'echo $GREETING'
   ```

   ```text
   bye
   ```

   The environment of the image has precedence over the Podman options
   `--env-file` and `--env-host`.

2. Use a directory of the host at the path of a volume of the image. Podman
   refuses two mounts at one path. As a result, first remove the volumes of the
   image with
   [`--no-volumes`](../man/ostrya-container.1.md#ostrya-container-1-opt-no-volumes):

   ```sh
   mkdir data && echo 'from the host' > data/file
   ostrya-container --no-volumes --entrypoint=sh podman run --rm \
     --volume="$PWD/data:/srv/data" \
     --rootfs 'repo:host/main#container/web' -c 'busybox cat /srv/data/file'
   ```

   ```text
   from the host
   ```

   Without `--no-volumes`, Podman exits with the status 125 and this error:

   ```text
   Error: /srv/data: duplicate mount destination
   ```

See [Image
configuration](../man/ostrya-container.1.md#ostrya-container-1-image-configuration)
for the option that each field gives.

## Write files in the container {#guide-containers-write}

The tree of the container is read-only. The container can write to these places:

- A volume, for example `/srv/data` on this page. Podman makes a new anonymous
  volume for each container, and copies the directory of the tree into it.
- A tmpfs. The Podman option `--tmpfs=PATH` mounts one at PATH. The Podman
  option `--read-only` mounts one at each of `/run`, `/tmp`, and `/var/tmp`.
- The full tree, with the mount option `:O`, for example
  `--rootfs 'repo:host/main#container/web:O'`. Podman puts a writable layer on
  the mount, and removes the layer with the container. The commit does not
  change.

For a user who is not root, `:O` needs `fuse-overlayfs`. Name the program as
`mount_program` in the part `[storage.options.overlay]` of the file
`storage.conf` of Podman. With the overlay of the kernel, Podman reports
`invalid argument` and exits with the status 126.

This run writes a file to a tmpfs:

```sh
ostrya-container --entrypoint=sh podman run --rm --tmpfs=/tmp \
  --rootfs 'repo:host/main#container/web' -c 'echo ok > /tmp/f && busybox cat /tmp/f'
```

```text
ok
```

Podman adds an entry to `/etc/passwd` for a numeric user that the file does not
have. On the read-only tree, such a run fails with the status 126. Put each user
of the container in `/etc/passwd` of the tree.

The Podman option `--userns=keep-id` also makes Podman write a passwd file, with
and without the option `--user`. On the read-only tree, such a run fails with
the status 126.

## The mount and its lifetime {#guide-containers-mount}

The user who runs the launcher selects the mount:

- Root: the launcher mounts the commit in a mount namespace of its own, at a
  directory below `/run/ostrya-container/`. The host does not see this mount,
  and the mount goes away with the container. The launcher does not use the
  mount daemon. If the commit has no stored image, each launch by root builds
  the image again. The time and the memory of the build increase with the number
  of files. The option
  [`--generate-composefs`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-generate-composefs)
  of `ostrya commit` stores the image.
- Each other user: the mount daemon mounts the commit in the namespaces of
  rootless Podman, at a directory below `$XDG_RUNTIME_DIR/ostrya-container/`.
  The mount stays after the container ends, and the next run of the commit uses
  it again. It also stays if Podman fails to start. Each mount keeps a loop
  device in use, and a mount with no stored image keeps the image in memory.

To remove a mount of a user who is not root, run `umount` in the namespaces of
Podman. Do this when no container uses the mount:

```sh
podman unshare umount "$XDG_RUNTIME_DIR"/ostrya-container/*/*/"$(ostrya rev-parse --repo=repo 'host/main#container/web')"
```

Run the launcher as your user in the initial user namespace. It refuses to run
in `podman unshare`.

Root can start a container in the background, and then use the commands of
Podman on the host. As root, do these steps:

1. Start the container with the Podman option `-d`:

   ```sh
   ostrya-container --entrypoint=sh podman run -d --name web \
     --rootfs 'repo:host/main#container/web' \
     -c 'trap "exit 0" TERM; while :; do busybox sleep 1; done'
   ```

2. Run a program in the container:

   ```sh
   podman exec web busybox id
   ```

   ```text
   uid=0(root) gid=0(root)
   ```

3. Stop the container, and remove it with its anonymous volumes:

   ```sh
   podman stop web
   podman rm -v web
   ```

These commands need two conditions:

- `/run` of the host is a shared mount, which is the default of systemd.
- The launcher runs in the mount namespace of the host. A systemd unit with a
  sandbox, for example with `ProtectHome=yes` or `PrivateMounts=yes`, has a
  mount namespace of its own.

If a condition is not true, `podman stop` and `podman rm -f` exit with the
status 125 and leave network state on the host. Use `podman kill` to end the
container.

With the mount option `:O`, Podman mounts its writable layer on the host, with
the commit below the layer. Podman removes the layer when the container ends. If
`conmon`, the monitor process of the container, is killed, the layer and the
loop device of the commit stay until `podman rm -f`. The first `podman rm -f`
can then exit with the status 125. Run it again to remove the container.

See [Root and other
users](../man/ostrya-container.1.md#ostrya-container-1-root-and-other-users).

## Start a container again {#guide-containers-again}

Use the launcher for each new run. The launcher supports `podman run` alone:

```sh
ostrya-container podman start web
```

```text
ostrya-container: podman start is not supported: the launcher supports podman run alone, with run directly after podman
```

A container of Podman holds the path of the mount directory, and Podman does not
mount the commit:

- For a user who is not root, `podman start` and `podman restart` work while the
  mount exists. After a boot or an unmount, the mount directory is empty, and
  the container does not start. A restart policy of Podman has the same limit.
- For root, the mount directory is empty on the host. `podman start` thus exits
  with the status 125, and so does `podman restart` for a root with no `:O`.
  With `:O`, `podman restart` of a running container works, because the layer of
  Podman is on the host. A restart policy works until `podman stop` or a boot,
  because Podman then restarts the program in the namespace of the mount.

Give the option `--rm` to each run, as on this page. Podman then removes the
container and its anonymous volumes when the program ends, and also when the
container does not start. Without `--rm`, each run leaves a container and its
volumes.

`systemd-nspawn` keeps no container after a clean end, so each run is a new
start of the launcher. See [New
runs](../man/ostrya-container.1.md#ostrya-container-1-new-runs).

## Run the container with systemd-nspawn {#guide-containers-nspawn}

Root can run the commit with `systemd-nspawn` in place of Podman. The launcher
refuses `nspawn` for each other user. The tree of this page has each directory
that `systemd-nspawn` uses: `/proc`, `/sys`, `/dev`, `/run`, and `/tmp`. As
root, do these steps:

1. Run the commit. The value of `-D` is the path of the repository, a colon, and
   the revision. `-D` and its value are two words:

   ```sh
   ostrya-container nspawn -q --timezone=off -D 'repo:host/main#container/web'
   ```

   ```text
   Hello from the image
   ```

   The options of the launcher come before the word `nspawn`. The words between
   `nspawn` and `-D` are options of `systemd-nspawn`. `-q` removes the status
   messages of `systemd-nspawn`. The tree has no `/etc/localtime`, and
   `--timezone=off` removes the warning that `systemd-nspawn` prints for such a
   tree.

2. Give the option `--pipe` when standard input is a pipe or a file. Without it,
   the program gets no data from standard input:

   ```sh
   echo 'from a pipe' | ostrya-container --entrypoint=busybox nspawn -q --pipe \
     --timezone=off -D 'repo:host/main#container/web' cat
   ```

   ```text
   from a pipe
   ```

3. Start a container that runs until a signal stops it. The image has no
   `StopSignal`, so the command line gives the signal with `--kill-signal`:

   ```sh
   ostrya-container --entrypoint=sh nspawn -q --pipe --timezone=off \
     --kill-signal=SIGTERM -D 'repo:host/main#container/web' \
     -c 'trap "exit 0" TERM; while :; do busybox sleep 1; done' &
   ```

4. Show the machine of the container. The machine name is the checksum of the
   commit:

   ```sh
   machinectl show "$(ostrya rev-parse --repo=repo 'host/main#container/web')" \
     -p Class -p State
   ```

   ```text
   Class=container
   State=running
   ```

5. Run a second container of the same commit while the first one runs. Give it a
   machine name of its own:

   ```sh
   ostrya-container nspawn -q --timezone=off --machine=web-2 \
     -D 'repo:host/main#container/web' Second container
   ```

   ```text
   Second container
   ```

6. Stop the first container. `machinectl terminate` has the effect of a SIGTERM
   to `systemd-nspawn`, which then sends the signal of `--kill-signal` to the
   program:

   ```sh
   machinectl terminate "$(ostrya rev-parse --repo=repo 'host/main#container/web')"
   wait
   ```

   ```text
   Container termination requested. Attempting to halt container.
   ```

The exit status is that of `systemd-nspawn`. If the launcher fails, it exits
with the status 125.

With no `StopSignal` in the image and no `--kill-signal` on the command line, a
SIGTERM to `systemd-nspawn` ends the program with SIGKILL. Do not send SIGKILL
to `systemd-nspawn`: the container then continues with no `systemd-nspawn`. See
[Nspawn
recovery](../man/ostrya-container.1.md#ostrya-container-1-nspawn-recovery) for
the steps after such an end.

In a systemd service, give the option `--keep-unit` to `systemd-nspawn`. The
program of the container is then in the control group of the service. Without
the option, the program is in a control group outside the service.

`systemd-nspawn` makes each volume of the image as a new empty directory below
`/var/tmp` on the host, and removes it at a clean end of the container. Root
owns the directory, and its mode is 0755, so a user of the image who is not root
cannot write to it. For such a user, use one of these:

- A directory of the host. Remove the volumes of the image with
  [`--no-volumes`](../man/ostrya-container.1.md#ostrya-container-1-opt-no-volumes),
  and give the directory with `--bind`:

  ```sh
  mkdir -p data && echo 'from the host' > data/file
  ostrya-container --no-volumes --entrypoint=sh nspawn -q --pipe --timezone=off \
    --bind="$PWD/data:/srv/data" \
    -D 'repo:host/main#container/web' -c 'busybox cat /srv/data/file'
  ```

  ```text
  from the host
  ```

- A tmpfs with the owner and the mode that the user needs. The tmpfs is on top
  of the volume of the image:

  ```sh
  ostrya-container --entrypoint=sh nspawn -q --pipe --timezone=off \
    --tmpfs=/srv/data:size=16M,uid=1000,gid=1000,mode=0750 \
    -D 'repo:host/main#container/web' -c 'busybox stat -c "%u:%g %a" /srv/data'
  ```

  ```text
  1000:1000 750
  ```

If the image has a `User` other than root, the tree must have the program
`getent` in `/usr/bin` or in `/bin`, and the home directory of the user.
`systemd-nspawn` finds the user with `getent` in the container. The tree of this
page has the user root alone, and needs no `getent`.

The option `--volatile=overlay` of `systemd-nspawn` gives the container a root
that it can write. The changes are in memory, and they go away at the end of the
container. See [Nspawn
options](../man/ostrya-container.1.md#ostrya-container-1-nspawn-options) for the
other options that have special results with the mount of a commit.

## Trust {#guide-containers-trust}

The launcher verifies no signature. It trusts the repository and the image
configuration. The configuration selects the user, the environment, the command,
and the volumes of the container. Verify the signatures when you pull the
commit. See [Sign and verify](signing.md).

## Result {#guide-containers-result}

The repository `repo` holds the commit `container/web` with its image commit and
its OCI config commit. The commit `host/main` names the container as the
attachment `container/web`. Podman has no container and no volume of this page,
and no container of `systemd-nspawn` runs.

## Reference {#guide-containers-reference}

- [ostrya-container(1)](../man/ostrya-container.1.md): the options, the form of
  the value of `--rootfs` and of `-D`, the paths of the tree, and the exit
  status.
- [Nspawn
  options](../man/ostrya-container.1.md#ostrya-container-1-nspawn-options): the
  words that the launcher gives to `systemd-nspawn`, and the options of
  `systemd-nspawn` that have special results with the mount of a commit.
- [ostrya-commit(1)](../man/ostrya-commit.1.md): the options `--oci-config`,
  `--generate-composefs`, and `--related`.
- [ostrya-mountd(8)](../man/ostrya-mountd.8.md): the mount daemon.
- [The OCI config commit](../format/extensions/oci-config-commit.md): the format
  of the attachment `oci/config`.
- [Attachments and supplements](../transfer/related.md): the transfer of a host
  commit and its containers.
