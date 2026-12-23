# mount.ostrya(8) {#mount-ostrya-8}

## Name {#mount-ostrya-8-name}

mount.ostrya -- Mount a commit of an ostrya repository as a read-only composefs tree

## Synopsis {#mount-ostrya-8-synopsis}

```text
mount.ostrya [OPTIONS] <SPEC> <DIR>
```

## Description {#mount-ostrya-8-description}

Mount a commit of an ostrya repository as a read-only composefs tree.

mount(8) runs mount.ostrya for `mount -t ostrya -o ro REPO:REV DIR`. The helper resolves the revision REV in the repository REPO and mounts the commit at DIR.

A caller that is root in the initial user namespace mounts in its own process. Each other caller asks the mount daemon ostrya-mountd for the mount. Such a caller is in a user namespace of its own, for example under `podman unshare`, or gives the mount namespace of such a process with -N.

## Arguments {#mount-ostrya-8-arguments}

[`SPEC`]{#mount-ostrya-8-arg-spec}
:   The repository and the revision, in the form REPO:REV.

    The helper splits the value at the first colon. REPO is the path of the repository directory, and cannot hold a colon. With -N, REPO must be an absolute path. REV is a commit checksum, a ref, `remote:ref`, or `@ID:REF`, as `ostrya rev-parse` reads it. REV can also be a revision chain, for example `os/stable#role/mp`, which selects the commit of an attachment. A shell can read `#` as the start of a comment, so put such a SPEC in quotes.

[`DIR`]{#mount-ostrya-8-arg-dir}
:   The target directory of the mount.

    With -N, DIR must be an absolute path in the target mount namespace.

## Options {#mount-ostrya-8-options}

[`-s`]{#mount-ostrya-8-opt-s}
:   Ignore each mount option that the helper does not know.

    The option does not make the helper accept a known option that it refuses, for example rw.

[`-f`]{#mount-ostrya-8-opt-f}
:   Do each check and the lookup of the image, and mount nothing.

    The helper builds no image. On the daemon path it does not connect to the daemon.

[`-n`]{#mount-ostrya-8-opt-n}
:   Has no effect. The helper writes no mtab and no utab.

[`-v`]{#mount-ostrya-8-opt-v}
:   Write the commit, the source of the image, and the path of the mount to standard error.

[`-N NS`]{#mount-ostrya-8-opt-N}
:   Mount in the mount namespace NS.

    A value of digits alone is a process id, and the namespace is `/proc/NS/ns/mnt`. Each other value is the path of a mount namespace file.

[`-o OPTIONS`]{#mount-ostrya-8-opt-o}
:   The mount options, as a list with commas.

    The helper accepts ro, nosuid, nodev, noexec, suid, dev, and exec. It refuses rw, because each mount is read-only. On the daemon path, it also refuses noexec, suid, and dev. The helper joins the values of more than one -o.

[`-t TYPE`]{#mount-ostrya-8-opt-t}
:   The file system type. The helper accepts `ostrya` alone.

[`-V, --version`]{#mount-ostrya-8-opt-version}
:   Print version.

## Paths {#mount-ostrya-8-paths}

The helper selects one of two paths when it starts.

[`In-process`]{#mount-ostrya-8-paths-in-process}
:   The caller is root in the initial user namespace: its real and effective
    user ids are 0, and `/proc/self/uid_map` maps the full range of ids
    from 0 to 0. The helper opens the repository with its own credentials,
    refuses an `archive` repository, reads the key
    `[ex-integrity] fsverity`, finds or builds the image, and mounts it in
    its own process. The overlay mounts with `verity=require` if the key is
    `yes`, and with `verity=off` for each other value. A built image
    larger than 100 MiB is refused before the helper writes it.

[`Daemon`]{#mount-ostrya-8-paths-daemon}
:   Each other caller. The helper opens the repository with the credentials
    of the caller, resolves the revision, checks that the commit is complete,
    and reads the relations of the commit. It then asks the mount daemon
    [ostrya-mountd(8)](ostrya-mountd.8.md) for the mount, and sends the absolute path of the
    repository, the commit checksum, the absolute path of the target, a user
    namespace, and a mount namespace. The daemon opens the repository again
    with the credentials of the caller, checks the image, and mounts the tree.
    Each mount of the daemon has `nosuid` and `nodev`.

The source label of the mount, which `/proc/self/mountinfo` shows, is
the commit checksum on each path.

## Namespaces {#mount-ostrya-8-namespaces}

With no `-N`, the mount goes into the mount namespace of the helper.
On the daemon path, the helper sends its own user namespace and mount
namespace. The daemon refuses the initial user namespace. A user who is
not root, in the initial user namespace, and with no `-N` therefore
gets a refusal from the helper before it connects. Such a user runs the
mount in a user namespace of its own, for example with `podman unshare`,
or gives `-N` to a direct run of the helper.

With `-N` NS, the mount goes into the mount namespace of
NS. A value of digits alone is a process id, and the namespace file
is `/proc/NS/ns/mnt`. Each other value is the path of a
mount namespace file. The helper refuses a file that is not a mount
namespace. With `-N`, DIR must be an absolute path, and the
helper resolves it in the target namespace. With no `-N`, the helper
makes a relative DIR absolute against its working directory.

With `-N`, REPO must also be an absolute path. With `-N`,
mount(8) runs the helper with its working directory at `/`, so a
relative REPO resolves against `/`. The helper refuses a relative
REPO with `-N` on each path, also on a direct run.

[`In-process path with -N`]{#mount-ostrya-8-namespaces-in-process-path-with-n}
:   The helper opens the repository, the image, and the `objects`
    directory, and mounts the tree in its own mount namespace. It then gives
    its thread its own file system attributes, enters the target namespace
    with setns(2), opens DIR there, and moves the mount onto it.
    The mount takes no ID mapping. In a mount namespace that another user
    namespace owns, the files show the owners that the image records.

[`Daemon path with -N`]{#mount-ostrya-8-namespaces-daemon-path-with-n}
:   The helper sends the mount namespace of NS and the user namespace
    that owns it. The helper reads the repository path in its own mount
    namespace. The daemon opens the repository and the target in the target
    namespace, so the repository path must name the same repository there.

## Image {#mount-ostrya-8-image}

If REV is a revision chain, the commit is the final commit of the
revision chain. The rules of this section apply to the final commit.

The commit must be complete: the repository must hold the commit object,
and must have no partial marker of the commit. On each path, also with
`-f`, the helper checks this before it selects the image and before it
connects to the daemon. The error for a partial commit gives the commit
checksum. Pull the complete commit, and then run the mount again. A commit
before the final commit of a revision chain can be partial.

The helper mounts the image of the image commit that the commit names as
the attachment `composefs`. If the commit has no such attachment, the
helper mounts the image of the supplement `composefs`. If the commit
has neither, the helper builds the image in a sealed memory file.

The image commit must be in the repository with no partial marker, and its
tree must hold the regular file `/root.cfs` and no other entry. For a
supplement, the commit must carry the key
`ostree.composefs.digest.v0`, and the fs-verity digest of
`/root.cfs` must be the value of the key. For an attachment, the
helper does not compare the key. If the repository sets
`[ex-integrity] fsverity=yes`, the file object of `/root.cfs`
must be sealed with fs-verity. The size of the image must be a positive
multiple of 4096 bytes. A defect of the selected
image commit stops the mount, and the helper does not try the next
source.

For a built image, if the repository sets `[ex-integrity] fsverity=yes`,
the image takes the fs-verity digest of each backing object from the
kernel, and an object with no fs-verity seal stops the mount. If the commit
also carries the key `ostree.composefs.digest.v0`, the fs-verity digest
of the built image must be the value of the key. With another value of
`fsverity`, the helper does not compare a built image with the key.

On the daemon path, the helper reads the two fields of the commit. If one
of them has an entry `composefs`, the helper asks the daemon for the
image of the image commit. Else it asks the daemon to build the image.

## Mount options {#mount-ostrya-8-mount-options}

[`ro`]{#mount-ostrya-8-mount-options-ro}
:   The mount is read-only. Each mount of the helper is read-only, also with
    no `ro`.

[`nosuid`, `nodev`]{#mount-ostrya-8-mount-options-nosuid}
:   The mount sets the flag. The daemon sets both flags on each mount.

[`noexec`]{#mount-ostrya-8-mount-options-noexec}
:   The mount sets the flag. The daemon path refuses the option, because the
    daemon cannot set it.

[`suid`, `dev`, `exec`]{#mount-ostrya-8-mount-options-suid}
:   The option clears the flag `nosuid`, `nodev`, or `noexec`
    that an earlier option sets. The daemon path accepts `exec`, and
    refuses `suid` and `dev`.

[`rw`]{#mount-ostrya-8-mount-options-rw}
:   The helper refuses the option, also with `-s`.

The helper refuses each other option. With `-s`, it ignores an option
that it does not know. The options `nofail`, `_netdev`, `user`,
`users`, `owner`, and `group` are not in the scope of the
helper. It refuses them, and ignores them with `-s`.

## mount(8) {#mount-ostrya-8-mount-8}

mount(8) runs the helper as `/sbin/mount.ostrya` SPEC DIR
\[`-sfnv`\] \[`-o` options\] \[`-N` ns\]. On NixOS, it
also looks in `/run/wrappers/bin` and `/run/current-system/sw/bin`.
mount(8) changes the arguments before it runs the helper:

- With no `-o`, mount(8) gives `-o rw`. `-w` and
  `-o defaults` also give `-o rw`, and `-r` gives `-o ro`.
  The helper refuses `rw`, so give `-o ro` or `-r`.
- mount(8) merges the options into one list, and the last option of a name
  wins. `user` and `users` add `noexec`, `nosuid`, and
  `nodev`. `owner` and `group` add `nosuid` and `nodev`.
  mount(8) removes the options `comment=`, `x-`, `X-`,
  `auto`, `noauto`, and the propagation options, and gives the helper
  the other options. `nouser` reaches the helper. With `loop`,
  `offset=`, or `sizelimit=`, mount(8) tries to set up a loop device
  for SPEC. It writes `failed to setup loop device`, exits 32, and
  runs no helper. `bind` and `rbind` also stop mount(8) with exit
  status 32 before it runs the helper.
- mount(8) opens the namespace of `-N` itself, and gives the helper
  `-N /proc/pid/fd/N`, where pid is the process id
  of mount(8). The helper runs in the mount namespace of mount(8), with its
  working directory at `/`. If a relative DIR resolves at the root
  of the target namespace, mount(8) makes it absolute against that root. A
  relative DIR that does not resolve there reaches the helper as the
  user writes it, and the helper refuses it. A user who is
  not root in the initial user namespace cannot give `-N` to mount(8):
  mount(8) fails to enter the namespace and runs no helper.
- mount(8) gives `-t` only for a subtype, as `-t ostrya.sub`.
  The helper refuses each type other than `ostrya`.
- A user who is not root runs mount(8) with no setuid rights, so the helper
  runs as that user. mount(8) removes `PATH` and `HOME` from the
  environment of a root caller, and keeps `OSTRYA_MOUNTD_SOCKET`.

The exit status of the helper is the exit status of mount(8).

## Unmount {#mount-ostrya-8-unmount}

Run `umount` DIR in the mount namespace of the mount. umount(8)
runs no helper for an overlay mount. After the unmount, the kernel releases
the layers of the tree and detaches the loop device of the image. The
memory of a built image is free when no descriptor of its memory file is
open. The helper writes no mtab and no utab.

## Examples {#mount-ostrya-8-examples}

As root, mount the commit of the ref `os/stable`:

```text
mount -t ostrya -o ro /srv/repo:os/stable /mnt/os
umount /mnt/os
```

As root, mount the commit of the attachment `role/mp` of the commit of
the ref `os/stable`. The quotes stop the shell from reading `#` as
the start of a comment:

```text
mount -t ostrya -o ro '/srv/repo:os/stable#role/mp' /mnt/mp
```

As a user who is not root, mount a commit in the user namespace of
rootless podman, with `/mnt/os` in the mount namespace of podman:

```text
podman unshare mount -t ostrya -o ro /srv/repo:os/stable /mnt/os
podman unshare ls /mnt/os
podman unshare umount /mnt/os
```

As a user who is not root, mount a commit in the namespaces of the process
pid, which runs in a user namespace of that user:

```text
mount.ostrya /srv/repo:os/stable /mnt/os -o ro -N pid
nsenter --target pid --user --mount --preserve-credentials ls /mnt/os
```

## Environment {#mount-ostrya-8-environment}

[`OSTRYA_MOUNTD_SOCKET`]{#mount-ostrya-8-environment-ostrya-mountd-socket}
:   The path of the socket of the daemon, for the daemon path. The default is
    `/run/ostrya/mountd.sock`. A helper that is root in the initial user
    namespace does not read it, and a helper whose real user or group id is
    not its effective one does not read it.

## Exit status {#mount-ostrya-8-exit-status}

[`0`]{#mount-ostrya-8-exit-status-0}
:   The mount is in place, or `-f` found each argument valid.

[`1`]{#mount-ostrya-8-exit-status-1}
:   An argument is not valid or is refused, for example `rw`, an option
    that the helper does not know, a spec with no colon, or a mount with no
    `-N` in the initial user namespace on the daemon path.

[`32`]{#mount-ostrya-8-exit-status-32}
:   The mount failed after the check of the arguments, for example on the
    open of the repository, the resolve of the revision, an absent or a
    partial commit, the lookup of the image, a mount step, or a refusal of the
    daemon.

## See also {#mount-ostrya-8-see-also}

mount(8),
umount(8),
[ostrya-mountd(8)](ostrya-mountd.8.md),
[ostrya(1)](ostrya.1.md),
[ostrya-repo(5)](ostrya-repo.5.md),
podman-unshare(1),
nsenter(1)
