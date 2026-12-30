# The mount daemon protocol {#format-extensions-mountd-protocol}

`ostrya-mountd` mounts a commit as a composefs tree for a client in its own user
namespace. The client is the `Helper` mounter of `ostrya-mount`. The tool has no
such daemon. A run of the daemon and a client, with a trace of the system calls
of both, can verify each fact.

The transport:

- The socket is a Unix socket of the type `SOCK_SEQPACKET`. The path of the
  packaged socket is `/run/ostrya/mountd.sock`. A client that is not root in the
  initial user namespace reads another path from the environment variable
  `OSTRYA_MOUNTD_SOCKET`.
- Each packet holds one message. The first byte of a message is its kind. Each
  integer is big-endian.
- A connection carries one request. The daemon ends the connection after the
  reply, and the client closes it. The daemon serves one connection at a time.
- A connection has 60 seconds from the accept to the reply. The daemon waits for
  each message of the client at most until the end of that time. At the end of
  that time, it stops the request, kills its worker process, and sends `Error`
  with `timeout`. The daemon does not wait for the close of the client.

The messages:

- `Hello`, from the client: `[0x01][version: u8]`.
- `HelloReply`, from the daemon: `[0x02][version: u8]`.
- `Request`, from the client: `[0x03][op: u8][access: u8][commit: 32
  bytes][repo_len: u16][source_len: u16][target_len: u16][repo][source]
  [target]`. One `SCM_RIGHTS` control message goes with the bytes. It holds two
  descriptors in this order: a user namespace and a mount namespace.
  - `op` selects the image:
    - 1 is the image of the image commit that the commit names as the attachment
      or the supplement `composefs` ([The composefs image
      commit](composefs-image-commit.md)).
    - 2 is an image that the daemon builds.
  - `access` is 0 for read-only and 1 for read-write.
  - `commit` is the binary checksum of the commit.
  - `repo` and `target` are absolute paths, as the client sees them. `source` is
    the source label of the mount in UTF-8. An empty `source` is the checksum of
    the commit in hex.
  - `repo` and `target` are at most 4096 bytes each. `source` is at most 255
    bytes, the longest string option that the kernel takes. No field holds a NUL
    byte.
- `Mounted`, from the daemon: `[0x04]`. One `SCM_RIGHTS` control message holds a
  read-only descriptor of the root of the mount.
- `Error`, from the daemon: `[0x05][code: u8][errno: i32][text]`. `errno` is the
  error number of the call that failed, or 0. `text` is UTF-8 and at most 4096
  bytes. The client reads an `errno` outside the range from 1 to 4095 as no
  error number.

`Hello`, `HelloReply`, and `Error` carry no descriptor.

The codes of `Error`:

- 1, `protocol`: a message that breaks the protocol.
- 2, `version`: the client speaks another version.
- 3, `namespace`: the namespaces of the request fail a check.
- 4, `access`: the client cannot open the repository, its `objects` directory,
  or the target, or the daemon refuses one of them. Examples are a target on
  FUSE and an `objects` directory that is the root of a mount.
- 5, `repository`: the repository refuses the mount. Examples:
  - a repository on FUSE
  - an `archive` repository
  - a commit that names no image commit for op 1
  - an image commit with a defect
  - an image commit or a built image whose digest is not the key
  - an image whose size is not a positive multiple of 4096 bytes
  - a built image larger than the limit of the daemon
- 6, `mount`: a system call of the mount failed.
- 7, `internal`: the daemon failed for another reason.
- 8, `timeout`: no message of the client in time, or a request that does not
  complete in the 60 seconds of its connection.

The exchange:

1. The client sends `Hello` with its version.
2. If the daemon does not speak that version, it sends `Error` with `version`.
   If it speaks that version, it sends `HelloReply` with its version.
3. If the version of `HelloReply` is not the version of the client, the client
   closes the connection.
4. The client sends `Request`.
5. The daemon sends `Mounted` or `Error`.
6. The daemon closes its descriptor of the root of the mount, and then ends its
   side of the connection with `shutdown`. An open descriptor of the root keeps
   the mount in use, and an unmount then fails with `EBUSY`.
7. After `Mounted`, the client waits for the end of the connection, and then
   gives the root to its caller. The mount exists at this point. A message or an
   error in place of the end stops the wait, and the client does not report it.

Each side refuses these messages:

- a message that the kernel truncated (`MSG_TRUNC` or `MSG_CTRUNC`)
- a message longer than the longest message of its kind
- a message with a wrong count of descriptors
- a message of an unknown kind
- a message with a field that breaks a rule above

The daemon answers such a message with `Error` and `protocol`. A first message
that is not `Hello` is `protocol`. Each side receives descriptors with the
close-on-exec flag.

The checks of the daemon, in order:

1. It sets the receive timeout of the socket (`SO_RCVTIMEO`) to the end of the
   time of the connection. Then it reads the user, the group, and the
   supplementary groups of the client from the socket (`SO_PEERCRED` and
   `SO_PEERGROUPS`). A client with more than 4096 supplementary groups is
   `access`.

2. The first descriptor must be a user namespace and the second a mount
   namespace. The user namespace must not be the user namespace of the daemon,
   which is the initial one. It must own the mount namespace. The daemon
   compares the namespaces by device and inode. A failed check is `namespace`.
   The daemon does not check that the client is a member of the two namespaces.

3. In the mount namespace of the request, with the user, the group, and the
   supplementary groups of the client, it opens `target`, `repo`, and the
   `objects` directory in `repo`. The opens of `repo` and `objects` follow no
   symlink in the last component. A failed open is `access`.

4. A target on FUSE (`statfs` type `0x65735546`) is `access`. A repository on
   FUSE is `repository`.

5. The `objects` directory must not be the root of a mount, and it must be on
   the mount of `repo`. The daemon compares the mount ids that `statx` gives. A
   failed check is `access`.

6. The daemon reads the repository through an `open_tree(OPEN_TREE_CLONE)` copy
   of the mount of `repo`, which holds no mount below `repo`. The `objects`
   directory that the repository opens must have the device and the inode of the
   directory that the client opened. If not, the request is `access`.

   The open of the repository opens `objects` and reads `config` with `openat2`,
   `RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS`, as each open does. Each read of
   an object and the read of the image open the file with `openat2`,
   `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK`. These reads
   refuse a file that is not a regular file, as [Object store
   layout](../object-store-layout.md) states. As a result, a symlink at a
   directory component of the path stops the read. A symlink at a file that the
   repository mode stores as a regular file also stops the read. Then the
   request is `repository`. An error of `openat2`, `ENOSYS` included, fails the
   read: the daemon has no fallback to `openat`.

   For op 1, the daemon reads these objects under `objects`:

   - the commit object and the `.commitmeta` of the commit
   - the commit object, the root dirtree, and the file object of `root.cfs` of
     the image commit

   It also checks the partial marker of the image commit under `state`.

7. For op 1, the daemon runs the lookup of [The composefs image
   commit](composefs-image-commit.md). The daemon checks no signature of the
   commit. The checks guard against damage and against a writer of the
   repository other than the client. They do not guard against the client, who
   can write both the commit and the image commit. Each failure is `repository`:

   - If the commit names no image commit, the text is `commit <commit> has no
     attachment or supplement composefs`. The daemon does not build an image in
     place of the absent one.
   - If the digest of the `/root.cfs` of a supplement is not the key, the text
     is `composefs image of commit <commit>: supplement composefs names commit
     <image>, whose /root.cfs does not match the key of the commit`. The text
     holds neither digest.
   - Each other defect of the image commit gives the text of the lookup.
   - The size of the image must be more than 0 and a multiple of 4096 bytes.
     Else the text is `the image of commit <image> has the size <size>, which is
     not a positive multiple of 4096 bytes`.

   The daemon gives the loose object of `root.cfs` to the loop device and copies
   no byte of it. With `[ex-integrity] fsverity=yes`, the lookup requires a
   sealed object. With another value, if the object is not sealed with
   fs-verity, a process that can write the object can change the image while the
   image is mounted. The limit of the size of a built image does not apply to
   op 1.

8. For op 2, the daemon builds the image of the commit. A built image larger
   than the limit of the daemon is `repository`. The default limit is 104857600
   bytes. The daemon computes the size before it writes the image.

   - With `[ex-integrity] fsverity=yes`, the image takes the fs-verity digest of
     each backing object from the kernel. An object with no seal is
     `repository`. If the commit carries the key, the daemon computes the
     fs-verity digest of the image as it writes the image. Then it compares the
     digest with the key. If the two are different, the failure is `repository`
     with the text `composefs image of commit <commit>: the built image does not
     match the key of the commit`. The text holds neither digest. A key that is
     not a variant of type `ay` with 32 bytes fails the request before the
     build. The text is then the text of the library.
   - With another value, the daemon does not compare the built image with the
     key.
   - For a commit with no key, the daemon builds and mounts the image with no
     check of the image.

The mount:

- The image goes on a read-only, auto-clearing loop device with 4096-byte
  blocks.
- The EROFS mount has the flags `ro`, `nosuid`, `nodev`, and `noatime`, and the
  ID mapping of the user namespace of the request.
- The composefs overlay has the flags `ro`, `nosuid`, `nodev`, and `noatime`.
  Its options are `metacopy=on`, `redirect_dir=on`, the `verity` value that the
  repository selects, `lowerdir+` with the EROFS mount, and `datadir+` with the
  `objects` directory. Its source is the label.
- User 0 and group 0 of the user namespace of the request mount the top overlay
  in that namespace. The top overlay has the flags `nosuid`, `nodev`, and
  `noatime`. Its options are `userxattr`, `metacopy=off`,
  `redirect_dir=nofollow`, and `lowerdir+` with a copy of the composefs overlay.
  Its source is the label. Each layer goes to the kernel as a descriptor
  (`FSCONFIG_SET_FD`).
  - A read-only request adds the flag `ro` and a second `lowerdir+` with an
    empty, read-only tmpfs. overlayfs refuses a mount with one lower layer and
    no upper directory.
  - A read-write request adds the upper directory `<target>/overlay` and the
    work directory `<target>/work`.
- The daemon moves the top overlay onto `target` in the mount namespace of the
  request.

The superblock of the top overlay belongs to the user namespace of the request.
The client can clear `nosuid` and `nodev` on the mount. The kernel then still
refuses to open a device node in the tree. A setuid file changes no id outside
that user namespace.

If all of these conditions are true, the daemon mounts nothing and sends
`Mounted` with the root of that mount:

- `target` is the root of an overlay mount.
- The line of that mount in `/proc/self/mountinfo` has the label as its source.
  The daemon finds the line by the mount id that `statx` gives.
- The superblock options of the line hold the access of the request: `ro` for a
  read-only request, or `rw` for a read-write request.

The client unmounts in its own process. The protocol has no unmount message.
