# Write path: fs-verity (ex-integrity) {#format-fs-verity}

A repository can seal its loose objects with fs-verity when it writes them. A
seal makes the inode immutable and gives the kernel a digest that it enforces on
reads. The object bytes and the checksums do not change. A verity repository is
thus a normal repository whose regular-file objects are sealed.

The keys `fsverity` and `composefs` of the group `[ex-integrity]` set the
policy: `no`, `maybe`, or `yes`. `ostrya-config(1)`, "INTEGRITY KEYS", gives the
keys, their defaults, and the refused values. In the tool, `composefs` also
controls deployments.

The write seals each loose object that is a regular file, in every repository
mode, `archive-z2` included:

- content objects: `.file` (bare family) and `.filez` (archive);
- metadata objects: `.dirtree`, `.dirmeta`, and `.commit`;
- symlink objects stored as regular files: `bare-user`, `bare-user-shared`,
  `bare-user-private`, and `archive` keep the content of a symlink in a regular
  file, so these objects are sealed.

fs-verity applies to regular files, so the write skips the real symlink objects
of `bare` and `bare-user-only`. A deduplicated write (the object is already in
`objects/`) does not touch the object. fs-verity is a property of the inode, and
a seal of a hardlinked object also seals the copy in the source repository. The
port does not hardlink an object that it imports into a repository whose
effective `fsverity` is not `no`. It copies the object and seals the copy
(`conformance/cli-surface.md`, "P2", `pull-local`).

Under `no`, the write seals nothing, and the staging path does not change. On a
filesystem without verity, `FS_IOC_ENABLE_VERITY` returns `ENOTTY`. Under
`maybe`, a commit then completes with unsealed objects. Under `yes`, the write
fails. The tool then reports that fs-verity is required and that the filesystem
does not support it.

Under `maybe`, the port probes the seal one time for each repository handle, and
the clones of the handle share the result. The probe makes a temp file in
`tmp/`, writes one byte, seals the file, and removes it. If the seal of the
probe fails, the effective `fsverity` of each transaction of the handle is `no`:
the transaction seals no object and makes no seal attempt. Else each object
write tries the seal and keeps an object that the seal refuses. Under `yes`,
each failure of the seal fails the write, also a failure of the read-only reopen
through `/proc/self/fd`.

A local pull into a repository with `maybe` whose probe fails thus links the
objects of the source as a repository with `no` does. A linked object shares the
inode of the source object, so a later change of that inode in place is visible
in both repositories.

`FS_IOC_ENABLE_VERITY` needs write permission on the inode, also through a
read-only descriptor. Without it the kernel returns `EACCES`. A caller with
`CAP_DAC_OVERRIDE` passes the check. For a content object with the logical mode
0444, 0555, or 0400, the order of the mode and the seal thus decides the result
(`conformance/cli-surface.md`, "P2", `commit`).

The argument of `FS_IOC_ENABLE_VERITY` is `fsverity_enable_arg { version 1,
hash_algorithm 1 (SHA-256), block_size 4096, salt_size 0 }`. It is a 128-byte
struct with the other fields zero. "fs-verity digest" (under "composefs") gives
the digest. The kernel's `FS_IOC_MEASURE_VERITY` result for a sealed object
equals the `FsVerityHasher` digest of the on-disk bytes of that object. A
`.file` outside `archive` holds the raw payload, so its measured digest is the
digest that the composefs export records ("File backing"). An `archive` `.filez`
holds compressed bytes, so its measured digest is a different value.

Observed behavior: the tool writes each object in this order, while the inode is
still an anonymous `O_TMPFILE` staging file:

1. open `O_TMPFILE|O_WRONLY` in the staging directory;
2. write or reflink the payload;
3. apply `fchmod`/`fchown` and the xattrs;
4. reopen the inode read-only through `/proc/self/fd/N`;
5. close the writable descriptor (the kernel refuses `FS_IOC_ENABLE_VERITY`
   while a writable descriptor to the inode is open);
6. `ioctl(ro_fd, FS_IOC_ENABLE_VERITY)`;
7. `linkat` the read-only descriptor into the staging directory.

The tool uses a named temp file where the filesystem refuses `O_TMPFILE`. It
also uses one for the small bodies of symlink and metadata objects that the
caller holds. The named temp file follows the same close, reopen, and seal
steps. The tool then renames it into place. Publication into `objects/` does not
change.

The port writes a regular-file content object in this order:

1. Before the seal, on the writable descriptor: `user.ostreemeta` in `bare-user`
   and `bare-user-private`, the fixed mode 0644 in `archive`, and the fixed mode
   0644 and `user.ostreemeta` in `bare-user-shared`. In `bare`, `bare-user`,
   `bare-user-only`, and `bare-user-private`, the port first sets the temp to
   0600 if its create mode has no owner read or no owner write. It does this
   step only when the effective `fsverity` is not `no`.
2. The seal, on a read-only reopen, after the writable descriptor closes.
3. After the seal, on the read-only descriptor and before the link:
   - in `bare`: the owner, then the logical xattrs, then the logical mode;
   - in `bare-user` and `bare-user-only`: the canonical mode;
   - in `bare-user-private`: the mode 0400.

In `bare-user-private`, a symlink object takes the same three steps. Its content
is the target and one NUL.

`fork` copies the file descriptor table. A child process thus holds a copy of
the writable staging descriptor until its `exec` closes it. While that copy is
open, the kernel refuses `FS_IOC_ENABLE_VERITY` with `ETXTBSY`, also after the
writer closes its own descriptor. A process that spawns children from one thread
while another thread stages objects meets this window. The port retries a seal
that fails with `ETXTBSY` for up to 50 ms, which is longer than a fork-to-exec
gap. It reports every other error on the first attempt.

The `FS_IOC_ENABLE_VERITY` ioctl is the one syscall in the write path that needs
`unsafe`. It is in the audited `ostrya-sys` crate. This crate also holds
`FS_IOC_MEASURE_VERITY` and `FS_IOC_READ_VERITY_METADATA` for the read path, and
the read-only memory map that static-delta apply uses.
