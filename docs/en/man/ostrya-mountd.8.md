# ostrya-mountd(8) {#ostrya-mountd-8}

## Name {#ostrya-mountd-8-name}

ostrya-mountd -- Mount composefs trees of ostrya repositories for unprivileged callers

## Synopsis {#ostrya-mountd-8-synopsis}

```text
ostrya-mountd [OPTIONS]
```

## Description {#ostrya-mountd-8-description}

Mount composefs trees of ostrya repositories for unprivileged callers.

ostrya-mountd mounts a commit of an ostrya repository as a composefs tree for a caller in its own user namespace. The caller is the `Helper` client of the ostrya-mount library. It connects to the socket of the daemon and sends the repository path, the commit, the target path, and descriptors of its user namespace and its mount namespace. The daemon mounts the tree, moves the mount onto the target in the mount namespace of the caller, and sends back a descriptor of the root of the mount.

The daemon must run as root in the initial user namespace. Systemd starts it through socket activation, or a parent process starts it with --listen.

## Options {#ostrya-mountd-8-options}

[`--listen PATH`]{#ostrya-mountd-8-opt-listen}
:   Create a socket at PATH and serve it (standalone mode).

    The daemon refuses PATH if a file that is not a socket is there. It removes an old socket at PATH, binds a new `SOCK_SEQPACKET` socket, gives it the mode 0666, and removes it when it exits. The option is refused when `LISTEN_PID` or `LISTEN_FDS` is set.

[`--parent-pid PID`]{#ostrya-mountd-8-opt-parent-pid}
:   Exit when the process PID exits (standalone mode).

    The daemon watches the process through a pidfd. It exits with status 1 when the process exits. The option needs --listen.

[`--idle-timeout SECS`]{#ostrya-mountd-8-opt-idle-timeout}
:   Exit after SECS seconds with no connection.

    The time starts again after each connection. The option applies to the standalone mode and to socket activation with `Accept=no`. Default: 300.

[`--max-image-size BYTES`]{#ostrya-mountd-8-opt-max-image-size}
:   Refuse to build an image larger than BYTES bytes.

    A request for a built image fails with the code `repository` if the image is larger. The daemon computes the size before it writes the image, so a refused image takes no memory. The limit does not apply to the image of an image commit. The default is 100 MiB. Default: 104857600.

[`-V, --version`]{#ostrya-mountd-8-opt-version}
:   Print version.

## Modes {#ostrya-mountd-8-modes}

The daemon serves connections from one of three sources. It selects the
source from the options and from the environment.

[`Socket activation with Accept=no`]{#ostrya-mountd-8-modes-socket-activation-with-accept-no}
:   systemd passes the listening socket as descriptor 3. The daemon accepts
    the connections and serves each one in turn. It exits with status 0 when
    no connection comes in the idle time of `--idle-timeout`. systemd
    starts it again at the next connection.

[`Socket activation with Accept=yes`]{#ostrya-mountd-8-modes-socket-activation-with-accept-yes}
:   systemd passes one connection as descriptor 3. The daemon serves the
    request of the connection and exits. The exit status is 0 if the daemon
    replies with a mount, and 1 if it replies with an error.

[`Standalone`]{#ostrya-mountd-8-modes-standalone}
:   `--listen` gives the path of a new socket. The daemon accepts the
    connections and serves each one in turn. It exits with status 0 when no
    connection comes in the idle time, and with status 1 when the process of
    `--parent-pid` exits. It removes the socket when it exits.

The daemon tells the two modes of socket activation apart by the
`SO_ACCEPTCONN` option of descriptor 3. In each mode, the daemon serves
one connection at a time. A request that fails does not stop the daemon.

The package installs the units `ostrya-mountd.socket`,
`ostrya-mountd@.service`, and `ostrya-mountd.service`, and does not
enable them. The socket unit listens at `/run/ostrya/mountd.sock` with
the mode 0660 and the group `ostrya-mount`. It has `Accept=yes`, so
systemd starts one instance of `ostrya-mountd@.service` for each
connection. To serve all connections with one process and
`Accept=no`, add a drop-in to the socket unit:

```text
# /etc/systemd/system/ostrya-mountd.socket.d/accept.conf
[Socket]
Accept=no
```

Then run `systemctl daemon-reload` and restart the socket unit. With
`Accept=no`, systemd starts `ostrya-mountd.service`.

## Requests {#ostrya-mountd-8-requests}

The client is the `Helper` mounter of the `ostrya-mount` library.
Each connection carries one request. The request gives the image, the
image of an image commit or a built image, the access, read-only or read-write, the commit, the source
label, and the absolute paths of the repository and of the target as the
caller sees them. It also carries a descriptor of a user namespace and a
descriptor of a mount namespace.

The daemon does these steps:

1. It refuses the request if the user namespace is the initial user
   namespace, or if the user namespace does not own the mount namespace.
2. A worker process enters the mount namespace. With the user, the group,
   and the supplementary groups of the caller, it opens the target, the
   repository directory, and its `objects` directory. The opens of the
   repository and of `objects` follow no symlink in the last component.
   The worker refuses a target or a repository on FUSE, and an
   `objects` directory that is the root of a mount or that is on another
   mount than the repository directory.
3. The daemon reads the repository through a copy of its mount that holds no
   mount below it. Each read of a file of the repository opens it with
   openat2(2), `RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS`, so a
   symlink at any component of its path stops the read. The read does not
   wait on a FIFO, and it refuses a file that is not a regular file. The
   daemon has no fallback for a kernel without openat2(2).
   The daemon checks that the `objects` directory of the repository is the
   directory that the worker opened, and refuses an `archive` repository.
   For the image of an image commit, it finds the image commit that the
   commit names as the attachment `composefs` in field 2 of the commit
   object, or else as the supplement `composefs` in its detached
   metadata. The image commit must be in the repository with no partial
   marker, and its tree must hold the regular file `/root.cfs` and no
   other entry. For a supplement, the commit must carry the key
   `ostree.composefs.digest.v0`, and the fs-verity digest of
   `/root.cfs` must be the value of the key. If the two are different,
   the reply names the commit, the field, and the image commit, and neither
   digest. For an attachment, the daemon does not compare the key. If the
   repository sets `[ex-integrity] fsverity=yes`, the file object of
   `/root.cfs` must be sealed with fs-verity. The size of the image must
   be a positive multiple of 4096 bytes.
   A defect of the selected image commit fails the request, and the daemon
   does not try the other field. If the commit names no image commit, the
   daemon refuses the request with the code `repository` and the text
   `commit` checksum `has no attachment or supplement composefs`.
   The daemon does not copy the image. If the file object of
   `/root.cfs` is not sealed with fs-verity, a process that can write it
   can change the image while it is mounted. For a built image, the daemon
   writes the image to a sealed memory file. It refuses a built image larger
   than `--max-image-size` before it writes the image. If the
   repository sets `[ex-integrity] fsverity=yes`, the built image takes
   the fs-verity digest of each backing object from the kernel, and an object
   with no fs-verity seal fails the request. If the commit also carries the key
   `ostree.composefs.digest.v0`, the fs-verity digest of the built image
   must be the value of the key. If the two are different, the daemon refuses
   the request with the code `repository` and the text
   `composefs image of commit` `checksum: the built image does not match the key of the commit`.
   The text holds neither digest. With
   another value of `fsverity`, the daemon does not compare a built image
   with the key. The daemon builds and mounts the image of a commit that
   carries no key with no check of the image.
4. The daemon attaches the image to a loop device and mounts it as EROFS
   with the ID mapping of the user namespace of the request. It stacks the
   composefs overlay on it, with the `objects` directory as the data
   layer.
5. The worker enters the user namespace as its user 0 and mounts the top
   overlay on the composefs overlay, with the `userxattr` option. For a
   read-only request, the top overlay is read-only. For a read-write request,
   it has the upper directory `target/overlay` and the work directory
   `target/work`. The worker moves the top overlay onto the target.

A connection has 60 seconds for the request and the reply. At that time,
the daemon kills the worker and replies with an error of the code
`timeout`.

If the target already carries an overlay mount with the source label and
the access of the request, the daemon mounts nothing and replies with the
root of that mount. The client unmounts in its own process, with no
request to the daemon.

## Files {#ostrya-mountd-8-files}

[`/run/ostrya/mountd.sock`]{#ostrya-mountd-8-files-run-ostrya-mountd-sock}
:   The socket of the packaged socket unit.

[`/usr/lib/systemd/system/ostrya-mountd.socket`]{#ostrya-mountd-8-files-usr-lib-systemd-system-ostrya-mountd-socket}
:   The socket unit.

[`/usr/lib/systemd/system/ostrya-mountd@.service`]{#ostrya-mountd-8-files-usr-lib-systemd-system-ostrya-mountd-service}
:   The service of one connection, for `Accept=yes`.

[`/usr/lib/systemd/system/ostrya-mountd.service`]{#ostrya-mountd-8-files-usr-lib-systemd-system-ostrya-mountd-service-2}
:   The service of the listening socket, for `Accept=no`.

[`/usr/lib/sysusers.d/ostrya-mountd.conf`]{#ostrya-mountd-8-files-usr-lib-sysusers-d-ostrya-mountd-conf}
:   Creates the system group `ostrya-mount`.

## Environment {#ostrya-mountd-8-environment}

[`LISTEN_PID`, `LISTEN_FDS`]{#ostrya-mountd-8-environment-listen-pid}
:   systemd sets these variables for socket activation. The daemon accepts
    them only if `LISTEN_PID` is its process id and `LISTEN_FDS` is 1.
    If one of them is set, the daemon refuses `--listen`. The worker
    process does not get them.

[`OSTRYA_MOUNTD_SOCKET`]{#ostrya-mountd-8-environment-ostrya-mountd-socket}
:   The client reads this variable, and the daemon does not. It gives the
    path of the socket. The default is `/run/ostrya/mountd.sock`. A client
    that is root in the initial user namespace does not read it, and a client
    whose real user or group id is not its effective one does not read it.

## Security {#ostrya-mountd-8-security}

- The access to the socket is the trust boundary. The daemon reads the
  repository with its own credentials, as overlayfs reads the data layer
  with the credentials of the mounter. A member of the group of the socket
  can make the daemon read these files of a repository directory whose
  `objects` directory it can open: each file below `objects` and
  the file `config`. The daemon also checks if the partial marker of an
  image commit exists in `state`. The modes of these files, and of the
  directories between them and the repository directory, do not stop the
  read. This includes objects of other commits.
- The daemon mounts the image of a supplement only if the commit carries
  the key `ostree.composefs.digest.v0` and the digest of the image
  matches the key. For an attachment, the checksum chain from the commit to
  `/root.cfs` binds the image to the commit, and the daemon does not
  compare the key. If the repository sets `[ex-integrity] fsverity=yes`,
  the daemon mounts a built image of a commit that carries the key only if
  the digest of the image matches the key. With another value of
  `fsverity`, the daemon does not compare a built image with the key. A
  writer of the repository can then change the mode, the owner, or the
  xattrs of a loose object, and the built image shows the change. A built
  image of a commit with no key gets no comparison under each value of
  `fsverity`, and has the same exposure. fs-verity seals the content of a
  file. It does not seal the mode, the owner, or the xattrs. The checks
  guard against damage and against a writer of the repository other than the
  caller. They do not guard against the caller, who can write both the image
  commit and the commit. A refusal tells the caller if the image commit
  exists.
- Each mount of the daemon has `nosuid` and `nodev`. The top overlay
  belongs to the user namespace of the caller, so the caller can clear the
  two flags on it. A device node in the tree then still does not open, and
  a setuid file changes no id outside that user namespace.
- The daemon reads the repository with blocking calls that the time limit
  of a connection cannot stop. It therefore refuses a repository and a
  target on FUSE, reads the repository through a copy of its mount with no
  mount below it, and does not wait on a FIFO. The daemon serves one
  connection at a time, so a client can delay the other clients for at most
  60 seconds.
- The daemon refuses a request from the initial user namespace. A root
  caller on the host mounts with the `Direct` mounter of the library.
- The daemon does not check a signature of the commit.
- A built image stays in a memory file of the daemon until the unmount. Its
  memory counts against the memory cgroup of the daemon.
  `--max-image-size` limits the size of one image.

## Exit status {#ostrya-mountd-8-exit-status}

[`0`]{#ostrya-mountd-8-exit-status-0}
:   The daemon stopped after the idle time, or served the connection of
    `Accept=yes`.

[`1`]{#ostrya-mountd-8-exit-status-1}
:   The daemon failed, the process of `--parent-pid` exited, or the
    request of `Accept=yes` failed.

[`2`]{#ostrya-mountd-8-exit-status-2}
:   The options or the environment are not valid.

## See also {#ostrya-mountd-8-see-also}

[mount.ostrya(8)](mount.ostrya.8.md),
[ostrya(1)](ostrya.1.md),
[ostrya-repo(5)](ostrya-repo.5.md),
systemd.socket(5),
sysusers.d(5)
