# Write path: fs-verity {#format-fs-verity}

A repository can seal its loose objects with fs-verity when it writes them. A
seal makes the inode immutable. It also gives the kernel a digest that the
kernel enforces on reads. The object bytes and the checksums do not change. A
verity repository is thus a normal repository whose regular-file objects are
sealed.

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
`objects/`) does not touch the object.

fs-verity is a property of the inode. A seal of a hardlinked object thus also
seals the object in the source repository. Ostrya does not hardlink an object
that it imports into a repository whose effective `fsverity` is not `no`. It
copies the object and seals the copy.

Under `no`, the write seals nothing and makes no read-only reopen. Each step of
the write uses the writable descriptor. On a filesystem without verity,
`FS_IOC_ENABLE_VERITY` returns `ENOTTY`. Under `maybe`, a commit then completes
with unsealed objects. Under `yes`, the write fails. The tool then reports that
fs-verity is required and that the filesystem does not support it.

Under `maybe`, Ostrya probes the seal one time for each repository handle. The
clones of the handle share the result. The probe makes a temp file in `tmp/`,
writes one byte, seals the file, and removes it. If the seal of the probe fails,
the effective `fsverity` of each transaction of the handle is `no`. The
transaction then seals no object and makes no seal attempt. If the seal of the
probe succeeds, each object write tries the seal. The write keeps an object that
the seal refuses.

Under `yes`, each failure of the seal fails the write. A failure of the
read-only reopen through `/proc/self/fd` also fails the write.

If the probe of a repository with `maybe` fails, a local pull into that
repository links the objects of the source. A repository with `no` does the
same. A linked object shares the inode of the source object. A later change of
that inode in place is thus visible in both repositories.

macOS has no fs-verity. On macOS, `maybe` makes no probe and no temp file, and
the effective `fsverity` of each transaction is `no`. A local pull into such a
repository thus links the objects of the source, as under `no`. Under `yes`, the
store of a new object that the repository stores as a regular file fails before
the write, with an `Unsupported` error that states `macOS has no fs-verity`. The
store writes no byte of the object, and the transaction puts no loose object in
place. The store of an object that the repository holds succeeds, because that
object needs no seal, and the store writes no byte of it. A streaming write
hashes the stream and writes no byte of it to disk. With an expected checksum of
an object that the repository does not hold, the write fails before it reads the
stream. Each other streaming write compares the checksum of the stream with the
expected checksum, if one is given. At its end, the write records the object if
the repository holds it, and fails otherwise. A `bare-user-private` repository
on macOS thus has no sealed object.

`FS_IOC_ENABLE_VERITY` needs write permission on the inode. This applies also
when the call uses a read-only descriptor. Without this permission, the kernel
returns `EACCES`. A caller with `CAP_DAC_OVERRIDE` passes the check. For a
content object with the logical mode 0444, 0555, or 0400, the order of the mode
change and the seal thus decides the result.

The argument of `FS_IOC_ENABLE_VERITY` is `fsverity_enable_arg { version 1,
hash_algorithm 1 (SHA-256), block_size 4096, salt_size 0 }`. It is a 128-byte
struct with the other fields zero.

[fs-verity digest](composefs.md "fs-verity digest") (under
[composefs](composefs.md)) gives the digest. The result of
`FS_IOC_MEASURE_VERITY` for a sealed object equals the `FsVerityHasher` digest
of the on-disk bytes of that object. A `.file` outside `archive` holds the raw
payload. Its measured digest is thus the digest that the composefs export
records ([File backing](composefs.md "File backing")). An `archive` `.filez`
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

If the filesystem refuses `O_TMPFILE`, the tool uses a named temp file. It also
uses one for the small bodies of symlink and metadata objects that the caller
holds. The tool applies the same close, reopen, and seal steps to the named temp
file. The tool then renames it into place. It then moves the object into
`objects/` as [Durability and staging](write-path.md "Durability and staging")
states.

Ostrya writes a regular-file content object in this order:

1. Before the seal, on the writable descriptor:

   - in `bare-user` and `bare-user-private`: `user.ostreemeta`;
   - in `archive`: the fixed mode 0644;
   - in `bare-user-shared`: the fixed mode 0644 and `user.ostreemeta`.

   In `bare`, `bare-user`, `bare-user-only`, and `bare-user-private`, Ostrya
   first examines the create mode of the temp file. If the effective `fsverity`
   is not `no` and this mode has no owner read or no owner write, Ostrya sets
   the temp file to 0600.

2. The seal, on a read-only reopen, after the writable descriptor closes.

3. After the seal, on the read-only descriptor and before the link:

   - in `bare`: the owner, then the logical xattrs, then the logical mode;
   - in `bare-user` and `bare-user-only`: the canonical mode;
   - in `bare-user-private`: the mode 0400.

In `bare-user-private`, a symlink object takes the same three steps. Its content
is the target and one NUL.

`fork` copies the file descriptor table. A child process thus holds a copy of
the writable staging descriptor until its `exec` closes it. While that copy is
open, the kernel refuses `FS_IOC_ENABLE_VERITY` with `ETXTBSY`. This applies
also after the writer closes its own descriptor. This window occurs in a process
that spawns children from one thread while another thread stages objects. Ostrya
retries a seal that fails with `ETXTBSY` for up to 50 ms. This time is longer
than a fork-to-exec gap. Ostrya reports every other error on the first attempt.

The `FS_IOC_ENABLE_VERITY` ioctl is the one syscall in the write path that needs
`unsafe`. It is in the audited `ostrya-sys` crate. This crate also holds
`FS_IOC_MEASURE_VERITY` and `FS_IOC_READ_VERITY_METADATA` for the read path. It
also holds the read-only memory map that static-delta apply uses.
