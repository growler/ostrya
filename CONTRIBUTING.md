# Contributing to Ostrya

This file gives the procedures for work on the Ostrya source tree. The design
documents in `docs/` are the source of truth. A change that alters behavior
changes the related document in the same commit.

## Development environment

The workspace builds on stable Rust, edition 2024, minimum version 1.97.1.

The Nix flake supplies the development shell:

```sh
nix develop
```

The shell holds Rust 1.97.1, the `ostree` tool, GnuPG, and the other binaries
that the test suite runs. On macOS, the shell has no `ostree`, `setfattr`,
`strace`, and `unshare`.

## Tests

The test suite runs under both runtime backends:

```sh
cargo test                                        # smol (default)
cargo test -p ostrya --no-default-features --features tokio
```

The mount tests of `ostrya-sys`, `ostrya-mount`, `ostrya-mountd`, and
`ostrya-container` need root in the initial user namespace, loop devices, EROFS,
and overlayfs. Some tests also need fs-verity: tests of `ostrya-mount` on the
file system of `target`, one test of `ostrya-mountd` on the file system of
`/var/tmp`, and three tests of `ostrya-sys` on the file system of `TMPDIR`. If a
requirement is missing, the tests that need it skip. On a host with no loop
devices or no overlayfs, the tests of `ostrya-mountd` that mount fail for root.
If `OSTRYA_REQUIRE_MOUNT` is set, each missing requirement fails the tests. A
mainline kernel must have the version 6.15 or later. The tests do not check this
version.

Build the tests as your user. Cargo then starts each test binary with `sudo`.
`TMPDIR` names a file system with fs-verity, because `/tmp` can be a tmpfs:

```sh
run_as_root="sudo env TMPDIR=/var/tmp OSTRYA_REQUIRE_MOUNT=1"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$run_as_root" \
    cargo test -p ostrya-sys -p ostrya-mount -p ostrya-mountd \
    -p ostrya-container --lib --bins --tests
```

The name of the variable has the target of the build. On a 64-bit Arm host, use
`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER`.

The host must have these settings:

- An ext4 file system needs the feature `verity`. The command
  `sudo tune2fs -O verity <device>` turns it on.
- If the host has the sysctl `kernel.apparmor_restrict_unprivileged_userns`, its
  value must be 0. Ubuntu sets it to 1.

The tests of `ostrya-mountd` also need `setpriv`, `unshare`, `nsenter`, and
user namespaces for an unprivileged user. They run each client as the user
65534 in its own user namespace, and keep their repositories and targets in
`/var/tmp`, where that user can reach them. `tests/daemon.rs` tests the
daemon, and `tests/helper.rs` tests the mount helper `mount.ostrya` on each
of its paths. Two tests of `tests/helper.rs` run mount(8) in a private mount
namespace with the helper bound over `/sbin`. They need the directory `/sbin`,
which NixOS does not have. The tests of `tests/helper.rs` keep a copy of the
helper in the directory `/var/tmp/ostrya-mountd-helper-bin-<pid>`, which stays
after the run. The next run as root removes it and makes its own.
`tests/prepare.rs` tests the resolution of a revision and the preparation of its
image. The fixtures of the three files are in `tests/common/mod.rs`.

`tests/root_mount.rs` of `ostrya-container` tests the mount of the launcher
for a root caller. It keeps its files in `/var/tmp` on shared mounts of its
own. One test needs `nsenter` and mount(8). The tests do not need fs-verity.

`tests/podman_namespaces.rs` of `ostrya-container` compares the namespaces that
the launcher finds with those of `podman unshare`. It needs rootless Podman and
the initial user namespace, so it skips for root, in another user namespace, and
on a host with no Podman. One test makes private Podman directories in the temp
directory for a first start of Podman, with a configuration that keeps the locks
of Podman in files there. At its end, it stops the pause process of these
directories and removes them. These directories are the type `Private` in
`tests/common/podman.rs`. The tests also run the Podman of the user. If that
Podman has no pause process, the tests start one, and it stays. If
`OSTRYA_REQUIRE_PODMAN` is set, a missing requirement fails the tests:

```sh
OSTRYA_REQUIRE_PODMAN=1 cargo test -p ostrya-container \
    --test podman_namespaces
```

`tests/rootless_mount.rs` of `ostrya-container` tests the mount directory and
the request of the launcher for rootless Podman. A test that needs the mount
daemon plays it at a socket of its own, so the tests need no Podman, no daemon,
and no privilege, and they make no mount. They keep their files in `/var/tmp`.
The four tests of the request skip for root in the initial user namespace,
because such a process does not read the variable `OSTRYA_MOUNTD_SOCKET`.

`tests/launch.rs` of `ostrya-container` tests the program with two shell
scripts, one in place of Podman and one in place of `systemd-nspawn`. No test of
this file starts the real `systemd-nspawn`. The four tests that reach the mount
of a user who is not root play the daemon. They need `unshare`, a user
namespace, and a user who is not root in the initial user namespace. The test of
an absent Podman needs such a user, and no user namespace. So does the test of
the refusal of nspawn without root. These six tests skip for root, also with a
variable set. The two tests of a run in another user namespace, one for each
engine, need `unshare` and a user namespace. If `OSTRYA_REQUIRE_USERNS` is set,
a missing user namespace fails the tests that need one. The test of a wrong
commit and a wrong configuration needs the initial user namespace alone, and
also runs for root. The two tests of a root run, one for each script, need
`CAP_SYS_ADMIN`, and are tests of `OSTRYA_REQUIRE_MOUNT`. Each one mounts a
commit of its own below `/run/ostrya-container`, in the mount namespace of the
launcher, and removes the directory of this commit. Two tests need a kernel with
memory pages of 4 KiB, because they pass an argument of 128 KiB. The tests keep
their files in `/var/tmp`.

`tests/podman_root.rs` of `ostrya-container` runs containers with the program
and the real Podman, as root. The tests cover these points:

- each field of the image configuration, and the options that replace it;
- a second mount at the path of a volume;
- a commit with no image configuration, with and without `:O`;
- the exit status of the program;
- `exec`, `run --replace`, `stop`, and `rm` for a detached container;
- the refusal of `podman create`.

They need `CAP_SYS_ADMIN` in the initial user namespace, loop devices, EROFS,
overlayfs, Podman, and a static `busybox` in a directory of `PATH`. The search
ignores a `busybox` that is dynamic or is for another architecture. The `busybox`
must have the applet `awk`. The tests do not check this before they start. If a
requirement is missing, the tests skip. If `OSTRYA_REQUIRE_PODMAN` is set, a
missing requirement fails them. A `podman --version` that does not end in 60
seconds always fails them:

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo env OSTRYA_REQUIRE_PODMAN=1" \
    cargo test -p ostrya-container --test podman_root
```

If the configuration of `sudo` sets `secure_path`, that path replaces your
`PATH`. If `secure_path` has no static `busybox`, set `PATH` in the variable, with
the directory of the static `busybox` first:

```sh
root_path=<directory>:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
run_as_root="sudo env PATH=$root_path OSTRYA_REQUIRE_PODMAN=1"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$run_as_root" \
    cargo test -p ostrya-container --test podman_root
```

Each test keeps its repository in `/var/tmp`, and Podman uses its default storage
for root. At its end, a test removes its container, the mount directory of its
commit, and the repository. The directory `/run/ostrya-container` stays. The
first run of Podman as root makes its storage, its state in `/run`, and its
firewall chains, and these also stay. Podman can write records of the container
to the journal, and these records also stay.

A test removes its container with `podman rm -f`, with a limit of 60 seconds.
If the cleanup is not complete, the test writes a message and does not fail. If
the test passes, the message shows only with `--nocapture`.

`tests/nspawn.rs` of `ostrya-container` runs two containers of one commit at the
same time with the program and the real `systemd-nspawn`, as root. The test
covers these points:

- each field of the image configuration that the launcher uses for
  `systemd-nspawn`, and the options and the command that replace the user, the
  working directory, the environment variables, the entrypoint, and the command
  of the image, and `--no-volumes`, which removes its volumes;
- the machine name that is the checksum of the commit, and the option
  `--machine`;
- a volume of the image on the read-only root;
- the stop signal of the image, and the exit status of the program;
- the host while the first container runs: a loop device of the repository of
  the test, and a directory in `/var/tmp` for each of the two volumes;
- the host after the end of the containers: no mount whose path has the checksum
  of the commit or the name of the second machine, no directory of the two
  volumes, and no loop device of the repository of the test.

It needs root in the initial user namespace, loop devices, EROFS, overlayfs,
`systemd-nspawn`, and a static `busybox` with the applet `awk` in a directory of
`PATH`. On Debian, the package `systemd-container` holds `systemd-nspawn`. If a
requirement is missing, the test skips. If `OSTRYA_REQUIRE_NSPAWN` is set, a missing
requirement fails it. The check for `systemd-nspawn` is the success of the
command `systemd-nspawn --version` alone. A `systemd-nspawn --version` that does
not end in 60 seconds always fails the test:

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo env OSTRYA_REQUIRE_NSPAWN=1" \
    cargo test -p ostrya-container --test nspawn
```

If the `secure_path` of `sudo` has no static `busybox`, set `PATH` in the variable,
as for `tests/podman_root.rs`.

The test keeps its repository and the output of its containers in `/var/tmp`.
At its end, it removes them and the mount directory of its commit. The
directory `/run/ostrya-container` stays. `systemd-nspawn` makes the directory
`/run/systemd/nspawn` with three empty directories, and they stay until the
next boot. `systemd-nspawn` registers each container with `systemd-machined`,
and that service is active after a run.

The test stops `systemd-nspawn` with SIGTERM alone, also at its limit of 60
seconds. Each launcher of the test runs in a process group of its own, so a
signal from the terminal to the process group of the test does not go to
`systemd-nspawn`. If the test process ends with no cleanup, the first container
continues. Its program ends 300 seconds after its start, and `systemd-nspawn`
then ends: the machine, the loop device, and the directories of the volumes go
away. The files of the test in `/var/tmp` and the mount directory of the commit
in `/run/ostrya-container` stay.

After a SIGKILL of `systemd-nspawn`, its container continues with a mount on
the host, a loop device, and the directories of its volumes in `/var/tmp`. If
`systemd-nspawn` of a test gets a SIGKILL, do the procedure of the section
NSPAWN RECOVERY of the man page `ostrya-container(1)`.

`tests/podman_rootless.rs` of `ostrya-container` runs containers with the
program, the real Podman, and a real mount daemon, for a user who is not root.
The tests cover these points:

- a second launch on the mount of the first, for a stored image that a revision
  chain selects and for a built image;
- a launch after the unmount of the commit, and after the end of the pause
  process of Podman;
- the mounts of one commit in two repositories and with two verity settings;
- a run with `:O` and `fuse-overlayfs`;
- the refusal of `podman create`.

They need rootless Podman in the initial user namespace, a static `busybox` with
the applet `awk` in a directory of `PATH`, and a mount daemon whose socket the
user can write. The test of `:O` also needs `fuse-overlayfs` in a directory of
`PATH`. If a requirement is missing, each test that needs it skips. If
`OSTRYA_REQUIRE_PODMAN` is set, the missing requirement fails these tests. A
`podman unshare` that does not end in 60 seconds always fails the tests. The
path of the temp directory must be UTF-8:

```sh
OSTRYA_REQUIRE_PODMAN=1 cargo test -p ostrya-container --test podman_rootless
```

The tests start no daemon. They use the socket `/run/ostrya/mountd.sock` of an
installed daemon, or the socket of the variable `OSTRYA_MOUNTD_SOCKET`, which
must be an absolute path. To use the daemon of the source tree, start it as root
in a shell, and set the variable for the tests in a second shell. Each user of
the host can connect to this socket. The daemon ends and removes the socket when
the first shell ends:

```sh
cargo build -p ostrya-mountd
sudo target/debug/ostrya-mountd --listen /run/ostrya-test.sock \
    --parent-pid $$ --idle-timeout 3600
```

Each test has a Podman with private directories in the temp directory, and a
repository in `/var/tmp`. The storage, the containers, and the namespaces of the
user do not change. The `systemd` of the user gets a scope for each pause
process, and the scope ends with the process. At its end, a test removes its
container, waits for the cleanup processes of Podman, and ends its pause
process. The mounts and the loop devices go away with the namespaces of that
process. If this cleanup is not complete, the test writes a message and does not
fail. But a loop device of a built image that stays, or a pause process that
does not end, fails the test that checks it.

The unit tests of the protocol are in `ostrya-mount`, and the unit tests of
the daemon handler and of the parse of the arguments of the mount helper are
in `ostrya-mountd`. These tests and the tests of `tests/prepare.rs` need no
privilege. The tests of `tests/helper.rs` that mount nothing and check a
refusal or the daemon path of `-f` with `-N` also run for a user who is not
root in the initial user namespace:

```sh
cargo test -p ostrya-mount -p ostrya-mountd
```

`ostrya-mount` has no features. Its integration tests make repositories with
`ostrya` on the `smol` backend.

The test `exports_onto_vfat_and_exfat` in
`crates/ostrya/tests/media_export.rs` makes a vfat and an exFAT volume in an
image file, mounts each one on a loop device, and exports onto it. It needs
root, loop devices, `mkfs.vfat` of dosfstools, and `mkfs.exfat` of
exfatprogs. Without them it skips. If `OSTRYA_REQUIRE_MEDIA_FS` is set, a
missing requirement or a volume that does not mount fails it:

```sh
cargo test -p ostrya --test media_export --no-run
sudo env OSTRYA_REQUIRE_MEDIA_FS=1 target/debug/deps/media_export-<hash> \
    exports_onto_vfat_and_exfat
```

The test `a_copy_checkout_to_an_exfat_volume_puts_each_file_in_place` in
`crates/ostrya/tests/checkout.rs` runs on macOS. It makes an exFAT disk
image with `hdiutil`, attaches it, and does a copy checkout onto the volume.
If `hdiutil` cannot create or attach the image, the test skips. If
`OSTRYA_REQUIRE_HDIUTIL` is set, a failure of `hdiutil` fails it:

```sh
OSTRYA_REQUIRE_HDIUTIL=1 cargo test -p ostrya --test checkout \
    a_copy_checkout_to_an_exfat_volume_puts_each_file_in_place
```

The test `create_on_an_exfat_volume_refuses_each_mode` in
`crates/ostrya/tests/repo.rs` uses the same image and the same rule. It
creates a repository of each mode on the volume, and expects a refusal.

The unit test
`the_name_checks_read_the_directory_on_a_volume_that_keeps_the_name_of_the_first_lookup`
in `crates/ostrya/src/repo_fs/os.rs` uses an exFAT image and the same rule.
It detaches the image and attaches it again, looks up a name in another
letter case first, and then checks the stored name of the entry:

```sh
OSTRYA_REQUIRE_HDIUTIL=1 cargo test -p ostrya --lib -- \
    the_name_checks_read_the_directory_on_a_volume
```

The tests in `crates/ostrya/tests/clone_macos.rs` run on macOS. They check
the `fclonefileat` clone of a copy checkout and of a local pull. The tests
that measure the free space of a volume make a sparse APFS disk image of
1 GiB with `hdiutil`, and one test makes a sparse HFS+ disk image of 64 MiB.
The skip and the failure under `OSTRYA_REQUIRE_HDIUTIL` are those of the
exFAT image:

```sh
OSTRYA_REQUIRE_HDIUTIL=1 cargo test -p ostrya --test clone_macos
```

The test `a_clone_as_root_takes_the_owner_of_the_process` in the same file
needs root. It checks that a clone gets the owner of the process and not
the owner of the object. As another user it skips. If `OSTRYA_REQUIRE_ROOT`
is set, a run as another user fails it. Build the test binary as your user,
and run it under `sudo -E` with the switch set:

```sh
bin=$(cargo test -p ostrya --test clone_macos --no-run 2>&1 |
    sed -n 's/.*Executable .*(\(.*\))$/\1/p')
sudo -E env OSTRYA_REQUIRE_ROOT=1 "$bin" --exact \
    a_clone_as_root_takes_the_owner_of_the_process
```

The test `bare_commit_as_root_keeps_each_owner` in
`crates/ostrya/tests/bare_macos.rs` runs on macOS and needs root. It commits
into a `bare` repository with the owner 0:0 and with an owner that is not
the user of the process. As another user it skips. If `OSTRYA_REQUIRE_ROOT`
is set, a run as another user fails it. Build the test binary as your user.
Cargo writes its path in the line `Executable tests/bare_macos.rs (<path>)`.
Then run that binary under `sudo -E` with the switch set:

```sh
bin=$(cargo test -p ostrya --test bare_macos --no-run 2>&1 |
    sed -n 's/.*Executable .*(\(.*\))$/\1/p')
sudo -E env OSTRYA_REQUIRE_ROOT=1 "$bin" --exact \
    bare_commit_as_root_keeps_each_owner
```

Two tests in `crates/ostrya/tests/checkout_normal_macos.rs` run on macOS and
need root:

- `a_checkout_as_root_applies_the_owner_mode_and_xattrs_of_each_entry`
  checks out a commit with the owner 0:0 and with an owner that is not the
  user of the process, from a repository of each mode.
- `a_commit_of_the_checkout_tree_as_root_with_a_foreign_owner_gives_the_source_commit`
  checks out a commit with an owner that is not the user of the process,
  commits the checkout tree, and compares the checksum with the checksum of
  the source commit. It does this in a repository of each mode.

As another user each test skips. If `OSTRYA_REQUIRE_ROOT` is set, a run as
another user fails it. Build the test binary as your user, and run it under
`sudo -E` with the switch set:

```sh
bin=$(cargo test -p ostrya --test checkout_normal_macos --no-run 2>&1 |
    sed -n 's/.*Executable .*(\(.*\))$/\1/p')
sudo -E env OSTRYA_REQUIRE_ROOT=1 "$bin" --exact \
    a_checkout_as_root_applies_the_owner_mode_and_xattrs_of_each_entry \
    a_commit_of_the_checkout_tree_as_root_with_a_foreign_owner_gives_the_source_commit
```

The test `receive_one_way_allow_privileged_as_root` in
`crates/ostrya-cli/tests/cli.rs` needs root and the features `send`, `push`,
and `receive`. It receives a commit with a setuid file into a `bare`
repository. The repository refuses the file, and takes it with
`--allow-privileged`. As another user the test skips. If
`OSTRYA_REQUIRE_ROOT` is set, a run as another user fails it. Build the test
binary as your user, and run it under `sudo -E` with the switch set:

```sh
bin=$(cargo test -p ostrya-cli --all-features --test cli --no-run 2>&1 |
    sed -n 's/.*Executable .*(\(.*\))$/\1/p')
sudo -E env OSTRYA_REQUIRE_ROOT=1 "$bin" --exact \
    receive_one_way_allow_privileged_as_root
```

The tests of the bucket client in `ostrya-remote` need the `s3` feature. The
tests in `crates/ostrya-remote/tests/s3_bucket.rs` run `rclone serve s3` on a
scratch directory, with a key pair and a port that the server picks. They
skip if `rclone` is not on `PATH`. If `OSTRYA_REQUIRE_S3` is set, a missing
`rclone` fails them:

```sh
OSTRYA_REQUIRE_S3=1 cargo test -p ostrya-remote --features s3
```

The tests of a pull from an `s3://` address in `crates/ostrya/tests/pull_s3.rs`
need the `s3` and `verify-gpg` features. They serve a copy of the `archive`
fixture with `rclone serve s3`. One test signs the summary of the copy with
the `ostree` command and a new key of `gpg`. A test skips if `rclone`, the
`ostree` command, or `gpg` is absent. `OSTRYA_REQUIRE_S3`,
`OSTRYA_REQUIRE_OSTREE`, and `OSTRYA_REQUIRE_GNUPG` turn each skip into a
failure:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_OSTREE=1 OSTRYA_REQUIRE_GNUPG=1 \
    cargo test -p ostrya --features s3,verify-gpg --test pull_s3
```

The tests of the writer lock and of the object listing of a bucket
repository in `crates/ostrya/tests/bucket_lock.rs` need the `s3` feature.
Most of them run against a stand-in S3 server in the test process, and they
never skip. The other tests run against `rclone serve s3` and against
`weed mini` of SeaweedFS. A SeaweedFS test starts `weed mini` with a data
directory in a scratch directory, one bucket, the key pair of the tests, and
a free port for each component that it picks, so it never uses a default
port. The harness waits until a read of the bucket stops getting
`NoSuchBucket`. A drop of the server kills it and removes its sockets in
`/tmp`. A
test skips if `rclone` or `weed` is not on `PATH`. `OSTRYA_REQUIRE_S3` and
`OSTRYA_REQUIRE_SEAWEEDFS` turn each skip into a failure:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_SEAWEEDFS=1 \
    cargo test -p ostrya --features s3 --test bucket_lock
```

The tests of the init of a bucket repository and of the push to a bucket
repository in `crates/ostrya/tests/push_s3.rs` need the `push` and `s3`
features. They call the library alone and read no AWS variable. Most of
them run against the stand-in S3 server, which can refuse or delay the
requests of one method to a key and change its objects before a request,
so the tests cover each failure state of a push. The tests of a push and a pull, of a
multipart upload, and of a wrong secret key run against `weed mini` of
SeaweedFS. The tests of an init and of a push and a pull also run against
`rclone serve s3`. Other tests pull a pushed
bucket with the `ostree` command over HTTP with no signature: from the
stand-in, which answers 403 for the keys of a test, and from the S3 port of
`weed mini`, which the harness starts with the identity `anonymous` and the
action `Read`. They run `ostree fsck` on a dump of the bucket, which the S3
client of Ostrya writes to a scratch directory, because SeaweedFS keeps no
tree of files on disk. A test skips if `rclone`, `weed`, the `ostree`
command, or the ed25519 engine of the `ostree` command is absent, and the
four variables turn each skip into a failure:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_SEAWEEDFS=1 OSTRYA_REQUIRE_OSTREE=1 \
    OSTRYA_REQUIRE_OSTREE_ED25519=1 \
    cargo test -p ostrya --features push,s3 --test push_s3
```

The tests of the tree push to a bucket repository in
`crates/ostrya/tests/push_tree_s3.rs` need the `push` and `s3` features.
Most of them run against the stand-in S3 server, and the others against
`weed mini` and `rclone serve s3`:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_SEAWEEDFS=1 \
    cargo test -p ostrya --features push,s3 --test push_tree_s3
```

The tests of the reachability walk, of the fsck, of the prune, and of the
summary update of a bucket repository in
`crates/ostrya/tests/bucket_walk.rs`, `bucket_fsck.rs`, `bucket_prune.rs`,
and `bucket_summary.rs` need the `s3` feature. The tests against `weed mini`
also need the `push` feature, and the GPG test of the summary update needs
the `sign-gpg` feature. Most of the tests copy the files of a local
`archive` repository into the stand-in S3 server, and then change the
bucket. The others run against `rclone serve s3` and `weed mini`. A test of
`bucket_fsck.rs` compares the findings of the fsck with the findings of
`ostree fsck -a` on a dump of the stand-in, and a test of `bucket_prune.rs`
runs `ostree fsck` on such a dump. A test skips if `rclone`, `weed`, the
`ostree` command, or `gpg` is absent, and the four variables turn each skip
into a failure:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_SEAWEEDFS=1 OSTRYA_REQUIRE_OSTREE=1 \
    OSTRYA_REQUIRE_GNUPG=1 cargo test -p ostrya --features push,s3,sign-gpg \
    --test bucket_walk --test bucket_fsck --test bucket_prune --test bucket_summary
```

The module `s3_remote` of `crates/ostrya/tests/pull_collection.rs` needs the
`s3` feature. It pulls collection refs from a bucket repository on the
stand-in S3 server and on `rclone serve s3`, each case in a child process
with the key pair of the tests:

```sh
OSTRYA_REQUIRE_S3=1 cargo test -p ostrya --features s3 --test pull_collection s3_remote
```

The tests of the `ostrya` command with a bucket repository in
`crates/ostrya-cli/tests/s3.rs` need the `s3` feature, and most of them the
`push` feature. They run the built `ostrya` with the key pair of the tests,
the shared AWS files at absent paths in a scratch directory, a scratch
`HOME`, and no other AWS variable and no proxy variable. Most of them run
against the stand-in S3 server, which keeps the `Authorization` header of
each request, so the tests of `--s3-region` and `--s3-profile` need no
rclone. One test reads a copy of the `archive` fixture through `rclone
serve s3`, and one test runs an init, a push, and a pull against `weed
mini`. That test also pulls the push from the S3 port of `weed mini` with
the `ostree` command, and skips this part if the `ostree` command is
absent. The three variables turn each skip into a failure:

```sh
OSTRYA_REQUIRE_S3=1 OSTRYA_REQUIRE_SEAWEEDFS=1 OSTRYA_REQUIRE_OSTREE=1 \
    cargo test -p ostrya-cli --test s3
```

The tests in `crates/ostrya-cli/tests/s3_absent.rs` run in a build without
the `s3` feature alone. They check that a pull and a push refuse an `s3://`
address with a message that names the feature:

```sh
cargo test -p ostrya-cli --no-default-features --features smol,push --test s3_absent
```

The tests of `ostrya receive --one-way` are in
`crates/ostrya-cli/tests/cli.rs`. Two of them keep standard input of the
command open after the stream. The smol backend reads standard input ahead
on a pool thread, and the tokio backend does not. A build with
`--all-features` selects tokio. The default set of `ostrya-cli` selects smol,
so CI also runs these two tests with the default set:

```sh
cargo test -p ostrya-cli --test cli receive_one_way_open_input
```

The test of `--allow-privileged` runs only as root, because only root can
receive into a `bare` repository. As another user, the test writes a skip
line to standard error and passes.

## Golden fixtures

The golden fixtures are in `tests/fixtures/`. The `ostree` tool wrote them,
run as a black box. This directory is outside every crate root, so a crate
on crates.io holds no fixture: `cargo package -p ostrya --list --allow-dirty`
lists no path under `tests/fixtures/`, and the same is true for
`ostrya-composefs`. Git tracks each fixture, so a checkout has all of them,
and the tests that read them do not need the `ostree` tool.

### Fixture layout

- `generated/MANIFEST` -- the `key=value` facts that the generator records:
  the commit checksum that all modes share, the owner of the `bare` fixture,
  and the commit checksums and digests of each fixture family.
- `generated/.gitattributes` -- marks the tarballs, the composefs images,
  and the two `summary` files as binary, so git applies no text
  normalization or diff to them.
- `generated/<name>/repo/` -- the `archive`, `bare`, `sizes`, `summary`, and
  `summary-collection` repositories. Each is a plain tree of `config`,
  `objects`, and `refs`. The `archive` repository also holds
  `tmp/cache/.placeholder`, because `ostree cat` and `ostree ls` in
  `crates/ostrya/tests/read.rs` run on it in place and make `tmp/cache`.
  Git does not keep the empty `refs/mirrors` and `refs/remotes`
  directories. A test that runs an `ostree` command that lists refs (for
  example `fsck`, `refs`, `summary -u`, or `prune`) on a copy of a fixture
  repository creates them in the copy.
- `generated/<name>.tar` -- the `bare-user`, `canon`, and `xattr`
  repositories. Each file keeps its metadata in a `user.ostreemeta` xattr,
  which git does not track. Thus these fixtures are tarballs that keep the
  xattrs. `unpack_fixture` in `crates/ostrya/tests/common/mod.rs` unpacks
  each one when a test needs it. `bare_user_copy` in
  `crates/ostrya-cli/tests/send.rs` unpacks `bare-user.tar` into the
  directory of a test. On Linux, these helpers unpack with GNU tar. On
  macOS, they unpack with `bsdtar`, because GNU tar on macOS does not write
  xattrs.
- `generated/export.tar` -- the `ostree export` of the shared commit, a
  plain tar that the tar import tests read.
- `generated/composefs/` -- four EROFS images: `tree.cfs`,
  `tree-noverity.cfs`, `tree-rich.cfs`, and `tree-rich-noverity.cfs`. Each
  image has a `composefs-info dump` text file with the same stem, for
  example `tree.dump`.
- `tls/` -- the TLS certificates and keys of the HTTPS tests.
  `tls/generate.sh` writes them, separately from `generate.sh`. Run it only
  to replace the certificates. Their validity is 100 years.
- `spki/<type>/` -- the spki signature fixtures of one key type, now `p256`,
  `p384`, `ed25519`, `rsa`, `mldsa44`, `mldsa65`, `mldsa87`,
  `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-shake-128s`, and
  `slh-dsa-shake-128f`.
  `spki/generate.sh` writes them, separately from `generate.sh`.
  `spki/.gitattributes` marks the repository objects, the deltas, the delta
  indexes, and the two `summary` files as binary.
- `spki/keys/` -- the key files of the tests of the spki engine.
  `spki/keys/generate.sh` writes them with OpenSSL 3, separately from the
  other generators. `spki/keys/` is not a key type of `spki/generate.sh`.
- `x509/` -- the X.509 certificates, keys, and CRLs of the tests of the X.509
  chains. `x509/generate.sh` writes them with OpenSSL 3.5 or later,
  separately from the other generators.

### The fixture generator

`tests/fixtures/generate.sh` deletes `generated/` and writes it again in one
run. It takes no argument, and it cannot write one fixture family alone:

```sh
tests/fixtures/generate.sh
```

The script needs the `ostree` tool on `PATH`. If the tool is absent, the
script stops before it writes anything. The script also runs `tar` (with
`--xattrs` and the POSIX pax format), `setfattr`, and `python3`. It needs no
root privilege. The composefs fixtures need `composefs-info` and an `ostree`
build that shows `composefs` in `ostree --version`. If one of the two is
absent, the script writes a warning, skips the composefs fixtures, and
writes all other fixture families.

A fixed branch, a fixed commit timestamp, a fixed owner, and no xattrs where
the fixture does not need them make each content-addressed object and each
ref stable. Thus a second run writes the same bytes into each tracked file.
The script commits the same tree in each mode, and it fails if the commit
checksums are different.

### The spki fixtures

Each `spki/<type>/` directory holds one key type. It holds these files:

- `secret.pem` -- the secret key, one PKCS#8 `PRIVATE KEY` block. The key
  is a test key and signs nothing else. For the ML-DSA key types, the key
  is in the form `both` of RFC 9881, the form that OpenSSL writes. For the
  SLH-DSA key types, the key is the raw key of RFC 9909, the form that
  OpenSSL writes.
- `public.pem` -- the public key, one `PUBLIC KEY` block.
- `repo/` -- a copy of `generated/archive/repo`, to which the tool added
  these items:
  - the `.commitmeta` of the commit, with two spki signatures for `p256`
    and `p384`, and one for `ed25519`, `rsa`, the ML-DSA key types, and
    the SLH-DSA key types;
  - a signed static delta from scratch to the commit, in the layout of a
    superblock and one part;
  - the delta index in `delta-indexes/`;
  - the `summary` and its signature, `summary.sig`;
  - the key `indexed-deltas=true` in `config`.
- `MANIFEST` -- the key type, the `ostree` and `openssl` versions, the
  commit, the delta, and the class of each signature. For `p256` and
  `p384`, the class is the s class (`low` or `high`). For `ed25519`, the
  class is the length of the signature in bytes, `64`. For `rsa`, the class
  is the length of the signature in bytes, `256`, and `modulus_bits` gives
  the size of the key, 2048 bits. For `mldsa44`, `mldsa65`, and `mldsa87`,
  the class is the length of the signature in bytes: `2420`, `3309`, and
  `4627`. For the SLH-DSA key types, the class is the length of the
  signature in bytes: `7856` for `slh-dsa-sha2-128s` and
  `slh-dsa-shake-128s`, and `17088` for `slh-dsa-sha2-128f` and
  `slh-dsa-shake-128f`.

The tool read a different signing input for each signature. For the commit,
`ostree sign --keys-file` read `secret.pem`. For the delta and the summary,
`--sign` read the base64 body of `secret.pem` inline.

These fixtures are separate from `generate.sh`. Each run makes a new key,
and ECDSA takes a random nonce for each signature. Ed25519 and RSA PKCS#1
v1.5 are deterministic, but their key is also new in each run. The tool
hedges each ML-DSA signature and each SLH-DSA signature with random bytes.
Thus a run cannot write the same bytes again. Run the script only to
replace the fixtures of one key type. The script deletes and writes
`spki/<type>/` alone:

```sh
tests/fixtures/spki/generate.sh p256
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh p384
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh ed25519
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh rsa
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh mldsa44
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh mldsa65
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh mldsa87
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh slh-dsa-sha2-128s
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh slh-dsa-sha2-128f
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh slh-dsa-shake-128s
OPENSSL=/path/to/openssl tests/fixtures/spki/generate.sh slh-dsa-shake-128f
```

The script also takes the other eight SLH-DSA sets, from
`slh-dsa-sha2-192s` to `slh-dsa-shake-256f`. No fixture of these sets is
committed.

The `OPENSSL` variable names the `openssl` command. The default is the
`openssl` command on `PATH`. Run each key type other than `p256` with the
OpenSSL 3 library that the tool on the NixOS development host links.
`MANIFEST` records the version that wrote each fixture.

The script needs an `ostree` build that shows `openssl` and `sign-spki` in
`ostree --version`. The build on the NixOS development host has both. If one
of the two is absent, the script stops before it writes anything. The script
also runs `openssl` (OpenSSL 3 or LibreSSL) and `python3`. The ML-DSA and
SLH-DSA key types need OpenSSL 3.5 or later. LibreSSL cannot make their
keys. It reads `generated/archive/repo`. If that directory is absent, the
script stops before it writes anything.

The script makes these checks, and it stops if one fails:

- `openssl` verifies each signature over the bytes that it signs: the commit
  object, the `summary` file, and the superblock bytes in the signed
  envelope. The `ostree` verify accepts blobs that no key signed, so this
  check does not use the tool.
- For `ed25519`, the ML-DSA key types, and the SLH-DSA key types, `openssl
  pkeyutl -verify -rawin` verifies each signature over the bytes
  themselves. ECDSA and RSA verify with `openssl dgst -sha256`.
- For `ed25519`, `openssl pkeyutl -sign -rawin` signs the same bytes with
  `secret.pem`. For `rsa`, `openssl dgst -sha256 -sign` signs them. The
  signature must be the same bytes as the signature of the tool.
- For `ed25519`, each signature is 64 bytes, and the commit holds one
  signature.
- For `rsa`, the key has 2048 bits, each signature is 256 bytes, and the
  commit holds one signature.
- For the ML-DSA key types and the SLH-DSA key types, each signature has
  the length of its set, and the commit holds one signature. `openssl` does
  not sign the bytes again, because the tool hedges each signature.
- The delta and the summary each hold one signature.
- `ostree static-delta verify` verifies the delta with `public.pem`.
- `ostree fsck` accepts the repository. The script runs it before it writes
  `spki/<type>/`.

Git does not keep the empty `refs/mirrors` and `refs/remotes` directories.
Before you run the tool on `spki/<type>/repo` in a checkout, create them.
The script makes them in its copy of `generated/archive/repo`. It writes no
empty directory and no file of mode 0600 into `spki/<type>/`.

ECDSA gives a signature with a low s or with a high s, where a high s is
greater than n/2 and n is the order of the curve. The first commit signature
has a low s, and the second has a high s. The script signs again until it
gets this order, and it stops after 64 tries. The tests
`p256_tool_commit_verifies_low_and_high_s` and
`p384_tool_commit_verifies_low_and_high_s` assert the s class of each
signature and that each signature verifies. Thus the test shows that
Ostrya accepts a high s that the tool writes. The s class of the delta and
summary signatures is random. `MANIFEST` records it.

The `p384` fixture also shows the digest. The tool signs the SHA-256 of the
data with a P-384 key, and Ostrya verifies a P-384 signature over the
SHA-256 of the data. A round trip of Ostrya alone does not find a wrong
digest. The key of the `p384` fixture is not the P-384 key of the unit
tests. The `p384` tests use that key, the key of RFC 6979, appendix A.2.6,
as a key that signed no fixture.

Ed25519 and RSA have no s class. The `ed25519` case of the script sets
`kind=ed25519`, and the `rsa` case sets `kind=rsa`. The script signs the
commit one time, and the class of each signature is its length in bytes.
The ML-DSA cases set `kind=mldsa`, and the one case of the 12 SLH-DSA sets
sets `kind=slhdsa`. The script signs the commit one time, and the class of
each signature is its length in bytes.

A later ECDSA curve adds these items:

- a case in the script, with `kind=ecdsa`, its `genpkey` options, and its
  group order in `param`;
- a `spki/<type>/` directory;
- a test module, with n/2 of the curve for the s class;
- a bullet in the fixture layout.

The tests are in `crates/ostrya/tests/sign_spki_fixtures.rs`, under the
`cfg` of the feature `sign-spki`. The tests of each key type are in one
module, `p256`, `p384`, `ed25519`, `rsa`, `ml_dsa`, or `slh_dsa`. The
`ml_dsa` module holds the tests of the three ML-DSA sets, and the `slh_dsa`
module holds the tests of the four SLH-DSA sets. The items that the modules
share are at the top level of the file. The commit, summary, and delta
checks of the ML-DSA and SLH-DSA tests are among them. Run the tests:

```sh
cargo test -p ostrya --no-default-features --features smol,sign-spki \
    --test sign_spki_fixtures
```

Ed25519 and RSA PKCS#1 v1.5 are deterministic. Thus the `ed25519` and `rsa`
tests also sign with Ostrya and compare the bytes with the signatures of
the tool:

- Ostrya signs the commit in a copy of the fixture repository, without
  the `.commitmeta` of the tool. The signature and the whole `.commitmeta`
  file must be the same bytes as the ones that the tool wrote.
- Ostrya signs the `summary` file and the signed superblock bytes. Each
  signature must be the same bytes as the signature in `summary.sig` or in
  the superblock.

The key of the `rsa` fixture is not one of the keys in `spki/keys/`. The
`rsa` tests use `spki/keys/rsa-2048.pub.pem` as a key that signed no
fixture. The `ed25519` tests use the public key of test 1 in RFC 8032, a
constant in the tests, as a key that signed no fixture. The ML-DSA tests use
the keys of the seed `00 01 .. 1f`, the keys of `sign_spki_ml_dsa.rs`, as
keys that signed no fixture. The SLH-DSA tests use the keys of the seeds
`00 01 .. (3n - 1)` as keys that signed no fixture. The tests hold the
SubjectPublicKeyInfo of each such key as a base64 constant, and make no key.

The test `<type>_tool_verifies_port_signatures` of each module checks the
other direction. Ostrya signs a copy of `generated/archive/repo` with
`secret.pem` of the fixture. It signs the commit, writes a signed static
delta from scratch to the commit, and writes a signed summary. The tool then
verifies each signature with `public.pem` of the fixture:

- the commit with `ostree sign --verify -s spki --keys-file`;
- the delta with `ostree static-delta verify --sign-type=spki --keys-file`;
- the summary with `ostree remote summary`, through a client repository with
  a `file://` remote that sets `sign-verify-summary=true` and
  `verification-spki-file`.

A key of the same type that signed no fixture must fail each verify, with
the message of a signature that does not verify. The test uses the key that
the other tests of the module use for this purpose. The tool part needs an
`ostree` build that shows `openssl` and `sign-spki` in `ostree --version`.
Without this build, the tool part skips. The variable
`OSTRYA_REQUIRE_OSTREE_SPKI` turns the skip into a failure:

```sh
OSTRYA_REQUIRE_OSTREE=1 OSTRYA_REQUIRE_OSTREE_SPKI=1 \
    cargo test -p ostrya --features sign-spki --test sign_spki_fixtures
```

The ML-DSA and SLH-DSA tests also need a tool that links OpenSSL 3.5 or
later. With an earlier OpenSSL, these tests fail.

### The spki key fixtures

`spki/keys/` holds the keys that the tests of the spki engine read. The
tests do not make keys, because a large RSA key takes a long time to make.
The directory holds these files:

- `rsa-<bits>.pem` and `rsa-<bits>.pub.pem` -- two-prime RSA keys as a
  PKCS#8 `PRIVATE KEY` block and a `PUBLIC KEY` block. `<bits>` is 1024,
  2047, 2048, 8192, 16384, and 16386. The engine takes 2048 to 16384 bits,
  so 2047 and 16386 are outside the range. OpenSSL 3.6.4 writes a key of
  16384 bits for the request of 16385 bits, so 16386 bits is the smallest
  size above the range.
- `rsa-2048.pkcs1.pem` -- the 2048-bit key as a PKCS#1 `RSA PRIVATE KEY`
  block.
- `rsa-3prime.pem`, `rsa-3prime.pkcs1.pem`, and `rsa-3prime.pub.pem` -- a
  2048-bit RSA key of three primes, in the PKCS#8 and the PKCS#1 form, and
  its public key.
- `rsa-pss.pem` and `rsa-pss.pub.pem` -- an `id-RSASSA-PSS` key.
- `vector.data` and `rsa-2048.vector.sig` -- a test vector: a buffer, and the
  signature of `openssl dgst -sha256 -sign rsa-2048.pem` over it. The tests
  sign the buffer and compare the bytes, so `spki/.gitattributes` marks the
  two files as binary.
- `slh-dsa-sha2-128s.vector.sig` and `slh-dsa-shake-128s.vector.sig` -- pure
  SLH-DSA signatures of `openssl pkeyutl -sign -rawin` over `vector.data`,
  with an empty context, by the keys of the seeds `00 01 .. 2f`. The tests of
  `crates/ostrya-sign/src/spki/slh_dsa.rs` make these keys from their seeds.
- `slh-dsa-sha2-128s.context.sig` -- the same SLH-DSA-SHA2-128s signature
  with the context `x`, which the engine refuses.
- `MANIFEST` -- the OpenSSL version that wrote the files, and the OpenSSL
  version that wrote the SLH-DSA signatures.

Each run makes new keys, so the files are committed. Run the script only to
replace them. It needs OpenSSL 3, because LibreSSL cannot make a key of more
than two primes. The SLH-DSA signatures need OpenSSL 3.5 or later. The
`OPENSSL` variable names the `openssl` command:

```sh
OPENSSL=/path/to/openssl tests/fixtures/spki/keys/generate.sh
```

The script stops if `$OPENSSL version` does not start with `OpenSSL 3`, if a
key does not have the number of bits that it asks for, or if `openssl` does
not verify a test vector. The tests pin the fingerprint of
`rsa-2048.pub.pem` in the constant `FINGERPRINT_2048`, in
`crates/ostrya-sign/src/spki/rsa.rs` and in
`crates/ostrya/tests/sign_spki_rsa.rs`. After a run, set the two constants to
the new fingerprint.

### The X.509 fixtures

`x509/` holds the certificate authority of the tests of the X.509 chains that
an spki signature carries. The integration tests and the CLI tests make no
certificate. The unit tests of `ostrya-sign` make their certificates in the
test, with the validity periods and the extensions that each case needs. The
directory holds these files:

- `root.pem` and `root.key.pem` -- a self-signed root, ECDSA P-256.
- `intermediate.pem` and `intermediate.key.pem` -- an intermediate that the
  root signs, ECDSA P-256, with `pathLenConstraint` 0.
- `leaf-<type>.pem`, `leaf-<type>.key.pem`, and `leaf-<type>.pub.pem` -- a
  leaf that the intermediate signs, its PKCS#8 `PRIVATE KEY`, and its
  `PUBLIC KEY`, for the P-256, P-384, Ed25519, and RSA key types of the
  spki engine: `p256`, `p384`, `ed25519`, and `rsa` (2048 bits). Each leaf
  has the EKU codeSigning, the `keyUsage` digitalSignature, and the URI SAN
  `https://example.org/leaf-<type>`.
- `chain-<type>.pem` -- the chain of the leaf: the leaf, then the
  intermediate.
- `leaf-expired.pem`, `leaf-expired.key.pem`, `leaf-expired.pub.pem`, and
  `chain-expired.pem` -- a P-256 leaf in the form of `leaf-p256`, with the URI
  SAN `https://example.org/leaf-expired`, valid from 2000-01-01 to
  2001-01-01, and its chain. The tests of the path check use it as an
  expired leaf.
- `leaf-revoked.pem`, `leaf-revoked.key.pem`, `leaf-revoked.pub.pem`, and
  `chain-revoked.pem` -- a P-256 leaf in the form of `leaf-p256`, with the
  serial 0x15 and the URI SAN `https://example.org/leaf-revoked`, and its
  chain. `intermediate-2.crl.pem` revokes it.
- `root.crl.pem` -- a CRL that the root signs, with `cRLNumber` 1 and no
  entry.
- `intermediate.crl.pem` -- a CRL that the intermediate signs, with
  `cRLNumber` 1, that revokes the serial 0x7f. No fixture certificate has
  that serial. The tests use it as an older CRL.
- `intermediate-2.crl.pem` -- a CRL that the intermediate signs, with
  `cRLNumber` 2, that revokes the serial 0x15 of `leaf-revoked`.
- `intermediate-stale.crl.pem` -- a CRL that the intermediate signs, with
  `cRLNumber` 3 and no entry, issued at 2000-01-01, with the `nextUpdate`
  2001-01-01. The tests use it as a CRL past its `nextUpdate`. Its number is
  the highest of the intermediate, so a test that also reads
  `intermediate-2.crl.pem` keeps the two CRLs in separate repositories.
- `crl-no-number.pem` -- a CRL that the intermediate signs, with no entry
  and no `cRLNumber`. Ostrya does not use it, and refuses a file that
  holds it.

The ML-DSA files are a second certificate authority of two levels:

- `mldsa-root.pem` and `mldsa-root.key.pem` -- a self-signed root,
  ML-DSA-87.
- `mldsa-intermediate.pem` and `mldsa-intermediate.key.pem` -- an
  intermediate that the ML-DSA root signs, ML-DSA-65, with
  `pathLenConstraint` 0.
- `leaf-mldsa44.pem`, `leaf-mldsa44.key.pem`, and `leaf-mldsa44.pub.pem` --
  an ML-DSA-44 leaf that the ML-DSA intermediate signs, with the serial 0x20,
  in the form of the other leaves.
- `chain-mldsa44.pem` -- the chain of the leaf: the leaf, then the ML-DSA
  intermediate.
- `mldsa-intermediate.crl.pem` -- a CRL that the ML-DSA intermediate signs,
  with `cRLNumber` 1, that revokes the serial 0x20 of `leaf-mldsa44`.

The SLH-DSA files are a third certificate authority of two levels:

- `slhdsa-root.pem` and `slhdsa-root.key.pem` -- a self-signed root,
  SLH-DSA-SHAKE-256f.
- `slhdsa-intermediate.pem` and `slhdsa-intermediate.key.pem` -- an
  intermediate that the SLH-DSA root signs, SLH-DSA-SHA2-128s, with
  `pathLenConstraint` 0. The SLH-DSA-SHAKE-256f signature of the root makes
  it larger than 16 KiB.
- `leaf-slh-dsa-sha2-128f.pem`, `leaf-slh-dsa-sha2-128f.key.pem`, and
  `leaf-slh-dsa-sha2-128f.pub.pem` -- an SLH-DSA-SHA2-128f leaf that the
  SLH-DSA intermediate signs, with the serial 0x30, in the form of the other
  leaves.
- `chain-slh-dsa-sha2-128f.pem` -- the chain of the leaf: the leaf, then the
  SLH-DSA intermediate.
- `slhdsa-intermediate.crl.pem` -- a CRL that the SLH-DSA intermediate
  signs, with `cRLNumber` 1, that revokes the serial 0x30 of
  `leaf-slh-dsa-sha2-128f`.

One function of the script writes the ML-DSA files and the SLH-DSA files,
with the algorithms of each certificate authority as arguments.

Each other certificate is valid from 2000-01-01 to 2100-01-01. Each run makes
new keys, so the files are committed. Run the script only to replace them. It
needs OpenSSL 3.5 or later, for the ML-DSA and SLH-DSA files. The `OPENSSL`
variable names the `openssl` command. With no argument, the script writes
all the files. With the argument `mldsa`, it replaces the ML-DSA files
alone. With the argument `slhdsa`, it replaces the SLH-DSA files alone:

```sh
OPENSSL=/path/to/openssl tests/fixtures/x509/generate.sh [mldsa | slhdsa]
```

Before it writes a file, the script stops if `$OPENSSL version` does not
start with `OpenSSL 3.5` or a later version of OpenSSL 3. It also stops if
`openssl` does not verify a leaf or a CRL. The tests that read the files are
in these places:

- the unit tests of `crates/ostrya/src/sign.rs`, `crates/ostrya/src/verify.rs`,
  and `crates/ostrya/src/verify/trust.rs`;
- the unit tests of `crates/ostrya/src/sign/crl_cache.rs`;
- `sign_x509.rs`, `pull_http.rs`, `pull_local.rs`, `media_import.rs`,
  `one_way.rs`, and `receive_commit.rs` in `crates/ostrya/tests/`;
- `cli.rs` and `s3.rs` in `crates/ostrya-cli/tests/`.

### Fixtures that the tool cannot write

The `ostree` tool does not write the two modes of Ostrya, so the tests make
these repositories in other ways.

A `bare-user-shared` repository is made from a `bare-user` repository: the
test changes the mode of the objects and the `[core] mode` key.

No fixture of a `bare-user-private` repository exists. The tests write such
a repository with Ostrya and compare each object with the object of a
`bare-user` repository of the same tree. The write-order tests
`bare_user_private_modes_under_umask_0077` in `crates/ostrya/tests/write.rs`
and `bare_user_private_seals_before_mode_0400` in
`crates/ostrya/tests/fsverity.rs` prove the order only for a user that is
not root. Under root, each of them writes a note to standard error.

### Absent fixtures

A test that reads a composefs fixture, and
`imports_tool_export_into_matching_tree` in `crates/ostrya/tests/tar.rs`,
skip when their fixture is absent. Each writes a message to standard error,
for example `composefs fixture tree absent; skipping`, and passes. Cargo
shows the output of a test only when the test fails. To tell a skip from a
pass, run the test with `--nocapture` and look for the message:

```sh
cargo test -p ostrya-composefs --test golden -- --nocapture
cargo test -p ostrya --test composefs -- --nocapture
```

No environment variable makes such a skip a failure.

Each other test that reads a fixture fails when its fixture is absent. The
tests that use the TLS fixtures compile them in with `include_bytes!`, so
they do not build without them.

This difference is not visible in a checkout, where each fixture is present.
It applies to the published packages:

- The package of `ostrya-composefs` holds only `tests/golden.rs`, which
  skips. Its tests pass without the fixtures.
- The package of `ostrya` also holds tests that fail without the fixtures.
- The unit tests of `ostrya-fetch` include the TLS fixtures from outside the
  package, so they do not build from the package. The library build includes
  no fixture.

## Test gates

### Cross-compatibility

A change that writes a repository format passes two checks: the `ostree`
tool reads what Ostrya writes, and Ostrya reads what the tool writes.
The commit checksum is the oracle where one exists. The golden fixtures
cover the second check. A test that runs the tool covers the first check,
and it needs the tool on `PATH`.

An Ostrya extension that has no counterpart in the tool and does not change
the format compares its result with the result of an Ostrya path that the tool
checks. For example, an overlay changeset merged over a base tree gives the
same root checksum as the ingest of the expected merged tree, which the test
builds by hand (`crates/ostrya/tests/overlay.rs`).

### Skips that a harness can make a failure

A test that needs a program or a privilege that is absent skips and writes
the reason to standard error. A skipped test passes, so a harness that
lacks the program reports the test as tested. A harness that has the
program sets the related variable, and then an absent program fails the
test:

- `OSTRYA_REQUIRE_OSTREE` -- the `ostree` tool, for the cross-checks. Some
  of these tests are the `evidence:` of a conformance record. The
  cross-checks include the pull and the fsck of a bucket repository by the
  tool.
- `OSTRYA_REQUIRE_OSTREE_ED25519` -- the ed25519 engine of the `ostree`
  tool, which `ostree --version` shows as `sign-ed25519`. The ed25519
  cross-checks include the verify of the signed summary of a bucket
  repository by the tool.
- `OSTRYA_REQUIRE_OSTREE_SPKI` -- the spki engine of the `ostree` tool,
  which `ostree --version` shows as `openssl` and `sign-spki`. The spki
  cross-checks include the verify by the tool of a commit, a summary, and a
  static delta that Ostrya signs with the key of each fixture in
  `tests/fixtures/spki/`: P-256, P-384, Ed25519, RSA, ML-DSA-44, ML-DSA-65,
  ML-DSA-87, SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f, SLH-DSA-SHAKE-128s, and
  SLH-DSA-SHAKE-128f. The ML-DSA and SLH-DSA cross-checks need a tool that
  links OpenSSL 3.5 or later.
- `OSTRYA_REQUIRE_GNUPG` -- `gpg` and `gpgv`, for each GPG test.
- `OSTRYA_REQUIRE_MULTIGROUP` -- a second group of the process, for the
  ownership tests of `pull-local`. These tests are the only coverage of the
  ownership gate.
- `OSTRYA_REQUIRE_MOUNT` -- root in the initial user namespace, loop devices,
  EROFS, overlayfs, and fs-verity, for the mount tests of `ostrya-sys`,
  `ostrya-mount`, `ostrya-mountd`, and `ostrya-container`. For the tests of
  `ostrya-mountd`, it is also `setpriv`, `unshare`, a user namespace for the user
  65534, and the directory `/sbin`. Some tests also run `nsenter`, mount(8), and
  umount(8). Without the program, such a test fails, also with the variable not
  set. The variable does not require Podman, `systemd-nspawn`, and `busybox` (see
  "Tests").
- `OSTRYA_REQUIRE_USERNS` -- `unshare`, a user namespace, a mount
  namespace, and an overlay mount on `/etc` in them, for four CLI tests of the
  system key store in `/etc/ostree`. The CLI test of `fsck` with no `/proc`
  needs `unshare`, the two namespaces, and a tmpfs mount on `/proc`.
  `ostrya-sys` and `ostrya-container` each have a test of a new mount
  namespace that needs `unshare` and a user namespace, and so do two unit tests
  of the search for the namespaces of Podman and six tests of
  `tests/launch.rs` in `ostrya-container`.
- `OSTRYA_REQUIRE_PODMAN` -- `podman unshare` for a user who is not root, in the
  initial user namespace, for the tests of the namespaces of rootless Podman.
  For `tests/podman_root.rs` of `ostrya-container`, it is root, loop devices,
  EROFS, overlayfs, Podman, and a static `busybox` on `PATH`. For
  `tests/podman_rootless.rs`, it is rootless Podman, a static `busybox` and
  `fuse-overlayfs` on `PATH`, and the socket of `ostrya-mountd`. If the variable
  is set, `podman_root` fails for a user who is not root, and `podman_namespaces`
  and `podman_rootless` fail for root. Set the variable only for a command that
  selects `podman_root` alone, or one or the two of the other targets, with
  `--test` (see "Tests").
- `OSTRYA_REQUIRE_NSPAWN` -- root, loop devices, EROFS, overlayfs,
  `systemd-nspawn`, and a static `busybox` on `PATH`, for `tests/nspawn.rs` of
  `ostrya-container`. If the variable is set, the test fails for a user who is
  not root. Set the variable only for a command that selects the target with
  `--test nspawn` (see "Tests").
- `OSTRYA_REQUIRE_MEDIA_FS` -- root, loop devices, `mkfs.vfat`, and
  `mkfs.exfat`, for the export onto a vfat and an exFAT volume (see
  "Tests").
- `OSTRYA_REQUIRE_HDIUTIL` -- macOS with `hdiutil` that can create and
  attach exFAT, HFS+, and APFS disk images, for the copy checkout onto an
  exFAT volume, for the create and the name checks on it, and for the clone
  tests on APFS and HFS+ volumes (see "Tests").
- `OSTRYA_REQUIRE_ROOT` -- root, for the tests that need root and call the
  helper `running_as_root()` in `crates/ostrya/tests/common/mod.rs`, in
  `crates/ostrya/src/test_support.rs`, or in
  `crates/ostrya-cli/tests/cli.rs`. These tests run on Linux and on macOS
  (see "Tests"). If the process does not run as root, such a test
  skips. If the switch is set, the test fails.
- `OSTRYA_REQUIRE_S3` -- `rclone`, for the tests of the bucket client, of
  the pull from an `s3://` address, of the pull of collection refs, and of
  a bucket repository against `rclone serve s3`: the writer lock, the
  listing, the init, the push, the tree push, the fsck, the prune, and the
  commands of the `ostrya` command (see "Tests").
- `OSTRYA_REQUIRE_SEAWEEDFS` -- `weed` of SeaweedFS, for the tests of a
  bucket repository against `weed mini`: the writer lock, the object
  listing, the init, the push, the tree push, the fsck, the prune, the
  summary update, and the pull of the `ostree` command, through the library
  and through the `ostrya` command (see "Tests").

The CI test job on Linux sets `OSTRYA_REQUIRE_GNUPG`,
`OSTRYA_REQUIRE_MULTIGROUP`, `OSTRYA_REQUIRE_S3`, and
`OSTRYA_REQUIRE_USERNS`. It installs `rclone` 1.76.0 from the release
archive of the rclone project, because the `rclone` package of the runner
has no `serve s3`. The tests of a writer on `rclone
serve s3` need a version that honors `If-None-Match` and `If-Match`, and
rclone 1.75.1 honors neither.

The CI job "Linux / tests as root" runs the mount tests, `podman_root`, and
`nspawn` on the runner `ubuntu-26.04`. It builds each test binary as the user of
the runner, and Cargo starts the binary with `sudo`. The job sets
`OSTRYA_REQUIRE_MOUNT`, `OSTRYA_REQUIRE_PODMAN`, and `OSTRYA_REQUIRE_NSPAWN`,
each for its own suite. Before the tests, it makes the host settings of the
section "Tests", with `verity` on the root file system. For the two engines, it
installs `podman`, `systemd-container`, and `busybox-static`. A failed assertion
is a defect.

The runner supports all three suites. They pass on the runner image
20261214.36.1, which has the kernel 7.0.0-1024-azure, an ext4 root file system,
Podman 5.7.0, systemd 259.9, and BusyBox 1.37.0.

No CI job sets `OSTRYA_REQUIRE_PODMAN` for `podman_namespaces` and
`podman_rootless`. Each release needs a run of the two on a development host, as
a user who is not root, with the requirements of the section "Tests":

```sh
OSTRYA_REQUIRE_PODMAN=1 cargo test -p ostrya-container \
    --test podman_namespaces --test podman_rootless
```

The CI job on macOS sets `OSTRYA_REQUIRE_GNUPG`,
`OSTRYA_REQUIRE_MULTIGROUP`, and `OSTRYA_REQUIRE_HDIUTIL`. It installs
GnuPG with Homebrew if the runner has no `gpg` or no `gpgv`. After the
tests, the job runs a second time each test that needs root and that runs
on macOS. It runs the test binary of the test with `sudo -E` and
`OSTRYA_REQUIRE_ROOT=1`, in the directory of its crate. The list of these
tests is in the step "The root tests pass as root" of
`.github/workflows/ci.yml`. A test with the `#[ignore]` attribute is not in
the list. The job builds each test binary as the user of the runner, and
its last step fails if `target/` holds a file that root owns.

### GPG verification against `gpgv`

`crates/ostrya/tests/verify_gpg_agreement.rs` is the differential gate of
the GPG verify engine. Each case builds its fixtures with `gpg` in a private
GnuPG home. It puts the same keyring, signature, and payload through the
public verify path and through `gpgv`, and it compares the two reports field
by field. The module doc of the file lists the axes of the matrix and the
differences that it declares and does not compare.

The gate also gives the parser a corpus of keyrings and signatures made from
the good fixtures by truncation and by single-bit flips. A changed input can
still hold a full certificate or a full signature, so the corpus asserts
these three properties and no verdict per input:

- No changed input gets a valid verdict over a payload that no key signed.
- A valid verdict over the signed payload names the key of the fixture.
- No case panics. A panic hook counts the panics and passes each one to the
  hook that was installed before it, so the message of a panic is written.
  The test asserts that the count is zero.

`gpg` builds the fixtures and `gpgv` is the reference, so the gate skips
when one of the two is absent. The gate is the only check of the engine
against GnuPG, so CI sets `OSTRYA_REQUIRE_GNUPG`.

## Documentation

The documentation site is <https://growler.github.io/ostrya/>. docbake 0.5.0
builds it from Markdown files in this tree. The parent document is
`docs/en/index.md`, and each page of the site is one Markdown file:

- The user guide is `docs/en/user-guide.md` and the pages in `docs/en/intro/`,
  `docs/en/repository/`, `docs/en/config/`, `docs/en/guide/`, and
  `docs/en/transfer/`.
- The library guide is in `docs/en/library/`. Each Rust block of the library
  guide is a doctest of the crate `ostrya-guide`, which is not published.
- The manual pages are in `docs/en/man/`. The man page tests write them, as the
  section "Man pages" states.
- The format reference is in `docs/en/format/`.
- The project pages are `docs/en/project.md`, `docs/roadmap.md`, `CHANGELOG.md`,
  and this file.
- The images of the site are in `docs/assets/`.

A change to behavior changes the pages that describe it in the same commit.

Before a commit, run these commands from the repository root. Each command must
complete with no error and no warning:

```sh
docbake check -f html -i docs/en/index.md -b .
docbake build -f site -i docs/en/index.md -o target/site -b .
find docs -name '*.md' -not -path 'docs/en/man/*' -print0 \
  | xargs -0 -n 1 docbake fmt --check
cargo test --doc -p ostrya-guide
```

The build writes the site in `target/site`. docbake does not delete a file from
the output directory, so remove `target/site` before a build.

A push of a `v*` tag publishes the site to GitHub Pages through
`.github/workflows/docs.yml`.

## Man pages

The man pages of the `ostrya` command are in `crates/ostrya-cli/man/`. A unit
test of `ostrya-cli` generates the pages from the `clap` definition. The test
writes each page in two forms: the roff page in `crates/ostrya-cli/man/` and
the Markdown page of the documentation site in `docs/en/man/`. It also writes
`docs/en/man/index.md`, the list of the pages. The test fails if a checked-in
file is different. Do not edit a file in `docs/en/man/`.

After a change to the help text, write the pages again:

```sh
OSTRYA_BLESS_MAN=1 cargo test -p ostrya-cli --bin ostrya man_pages
```

The hand-written sections, for example ENVIRONMENT and EXAMPLES, are in
`crates/ostrya-cli/man/extra/<page>.roff`.

The man pages `ostrya-mountd(8)` and `mount.ostrya(8)` are in
`crates/ostrya-mountd/man/`, and their Markdown pages are in `docs/en/man/`.
Their hand-written sections are in
`crates/ostrya-mountd/man/extra/ostrya-mountd.8.roff` and
`crates/ostrya-mountd/man/extra/mount.ostrya.8.roff`. Write them again with:

```sh
OSTRYA_BLESS_MAN=1 cargo test -p ostrya-mountd man_page
```

The man page `ostrya-container(1)` is in `crates/ostrya-container/man/`, and its
Markdown page is in `docs/en/man/`. Its hand-written sections are in
`crates/ostrya-container/man/extra/ostrya-container.1.roff`. Write it again with:

```sh
OSTRYA_BLESS_MAN=1 cargo test -p ostrya-container man_page
```
