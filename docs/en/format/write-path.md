# Write path: loose-object inode modes and durability {#format-write-path}

The checksum of an object does not depend on the repository mode, except in
`bare-user-only` ([Checksum computation](checksums.md)). The inode of a loose
object does: its permission bits, its owner, and the syscalls that make it
durable. This section gives these rules.

Inode permission bits, by object class and repository mode:

- Metadata objects (`.dirtree`, `.dirmeta`, `.commit`, and the other metadata
  types) are 0644 in every repository mode.

- `archive`: every content object (`.filez`) is 0644. The `.filez` header holds
  the logical uid, gid, mode, and xattrs.

- `bare`: the inode of a content object carries the full logical uid, gid, mode,
  and xattrs. A symlink is a real symlink that the logical uid/gid own. Ostrya
  applies the owner first, then the xattrs, then the mode:

  - A chown of a regular file removes `security.capability` and clears the
    setuid bit, also when the ids do not change. When group execute is set, it
    also clears the setgid bit.
  - A mode change keeps `security.capability`.
  - The kernel checks a `user.*` xattr against the write permission of the
    inode. A logical mode with no owner-write bit (0444, 0555) does not give
    that permission, so the mode goes on last.

  Observed behavior: the tool keeps the `security.capability` value of a file on
  its `bare` object, with and without `--owner-uid` and `--owner-gid`. Ostrya
  gives the same commit checksum.

  On macOS, a content object that records the xattr `com.apple.provenance` gives
  an error before Ostrya writes a file for it, so the repository gets no object
  ([Extended attributes](xattrs.md)).

- `bare-user`: the inode mode of a regular-file content object is `(logical_perm
  & 0o775) | 0o400`. The owner bits and the group and other read and execute
  bits stay, owner read is set, and other write is removed (`0666` stores as
  `0664`, `0777` as `0775`). A symlink is a regular file whose inode is 0644.
  The writing process owns the inode. `user.ostreemeta` holds the logical uid,
  gid, mode, and xattrs. A logical mode with no owner-write bit (0444, 0555)
  gives an inode with no write permission. The kernel checks a `user.*` xattr
  against that permission, so `user.ostreemeta` goes on before the mode.

- `bare-user-shared`: `bare-user` storage, with every content inode at a fixed
  0644 ([bare-user-shared mode](extensions/bare-user-shared.md)).

- `bare-user-private`: `bare-user` storage, with every content inode at a fixed
  0400, a symlink object included. `user.ostreemeta` goes on before the
  fs-verity seal, and the mode goes on after the seal ([bare-user-private
  mode](extensions/bare-user-private.md)).

- `bare-user-only`: the inode mode of a regular-file content object is the
  canonical `logical_perm & 0o755`. Group write and other write are removed, and
  no special bit stays (`0664` stores as `0644`, `0666` as `0644`, `0775` as
  `0755`). The uid/gid are discarded and no xattrs are stored. A symlink is a
  real symlink. The reduction does not change the mode of a symlink. On macOS
  the symlink object has the permission bits of that mode. On Linux each symlink
  has the mode `0777`.

  This mode stores no header. The identity of an object covers the reduced
  header that [Checksum computation](checksums.md) states, and the dirmeta of a
  directory takes the same reduction. An entry already in that form keeps the
  identity it has in the other modes. Any other entry gets a different identity.

  Observed behavior: a tree holds a 0777 file with a `user.demo` xattr, a 04755
  file, a 0640 file, and a 0777 subdirectory. The tree is committed in
  `bare-user-only` with no ownership options. This commit gives the content,
  dirmeta, and dirtree checksums of a `bare-user` commit of the tree with
  canonical modes and owner 0:0. The 0777 file gets the checksum of the 0755
  file, and the file with the xattr gets the checksum of the same file without
  it. The checksums are the same with and without `--owner-uid`/`--owner-gid`,
  because the mode discards the ownership.

Observed behavior: in `bare-user`, a symlink object stored as a regular file
holds the target bytes followed by one NUL. The `user.ostreemeta` value is the
`(uuua(ayay))` stat form with the uid/gid of the symlink, the mode `S_IFLNK |
0o777` (`0o120777`), and its xattr set.

Archive `.filez` layout (the framing is in [File content object
header](metadata-objects.md "File content object header")):

- A regular file is the framed archive header `(tuuuusa(ayay))` followed by the
  raw-DEFLATE payload. An empty payload compresses to the two-byte empty DEFLATE
  stream `03 00`.

- A symlink is the framed archive header alone: the target is in field 5 and the
  uncompressed size is 0. No payload byte follows, and there is no empty DEFLATE
  stream.

- The object checksum covers the uncompressed bytes, so the stored compressed
  bytes can differ between writers. For the small fixture payloads, the
  raw-DEFLATE bytes of Ostrya (miniz_oxide) are the same as the bytes of the
  zlib of the tool at each level 1-9.

- Golden SHA-256 vectors pin the bytes of the encoder of Ostrya (the unit tests
  of the `ostrya-core` crate):

  - There is one vector per level 1-9, over a payload of one and a half output
    chunks. The nine vectors differ, so a change to the map from `[archive]
    zlib-level` to the encoder parameters fails these tests.
  - A tenth vector holds a flush in the middle of a payload. The flush ends the
    DEFLATE block, so the stored bytes change and the object checksum does not.
  - The vectors also hold for a sink that `reset` started on a new stream.
  - The vectors hold for writes of one byte, of 4093 bytes, and of the whole
    payload, so the write size does not change the stored bytes. The ingest path
    streams through a 64 KiB copy buffer, and one larger buffer given to
    `write_regfile_inline` stores the same bytes.

The fanout directories `objects/<xx>/` are created with the request mode 0777,
which the umask reduces. `objects/` itself is 0775. This is the same in every
mode the tool writes. In `bare-user-shared` Ostrya sets each directory it
creates to 02770 with an `fchmod` after the create, whatever the umask
([bare-user-shared mode](extensions/bare-user-shared.md)). In
`bare-user-private` Ostrya forces no directory mode, and the umask applies as in
`bare-user`.

## Durability and staging

Observed behavior: the tool ingests each object into an unnamed temp file
(`O_TMPFILE` in the staging directory). It then links the file with
`linkat("/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW)`. The keys `[core] fsync` and
`[core] per-object-fsync` set the syncs:

- Default (`fsync=true`, `per-object-fsync=false`): the objects are linked into
  the staging directory under their loose path. Then `syncfs(repo)` runs once.
  Then the tool runs `renameat` on each object into `objects/<xx>/`. Then each
  touched `objects/<xx>` and `objects/` gets an `fsync`.
- `per-object-fsync=true`: the temp file of each content object gets an `fsync`
  at ingest. A metadata object gets no sync at ingest, and neither does an
  object that `pull-local` links from another repository. The `syncfs(repo)` and
  the directory `fsync`s still run at publication.
- `fsync=false`: the tool issues no `syncfs`, `fsync`, or `fdatasync`.

Ostrya makes the temp file of each object of a transaction in the staging
directory. The temp file is an `O_TMPFILE` file, which Ostrya links at its
staging name with `linkat("/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW)`. In this
section, fsync is on when `[core] fsync` is true. A pull with `--disable-fsync`
turns fsync off.

Where the `O_TMPFILE` open gives `EOPNOTSUPP`, `EISDIR`, or `EINVAL`, the temp
file is a named file `.ostrya-tmp-<pid>-XXXXXX`. `XXXXXX` is six random
characters from `[A-Za-z0-9]`. Ostrya moves the named file to its staging name
with `renameat2` and `RENAME_NOREPLACE`. Any other error of the open fails the
write.

A symlink object of `bare` and `bare-user-only` is always a temp symlink
`.ostrya-tmp-<pid>-XXXXXX`, which Ostrya moves to its staging name in the same
way. In `bare`, the temp symlink gets the owner and the xattrs before its move.
In the two modes, the temp symlink then gets the permission bits of the recorded
mode before its move. On macOS this is one `fchmodat` with
`AT_SYMLINK_NOFOLLOW`, and the load reads this mode with `lstat`. The mode goes
on after the owner and the xattrs. On macOS, a change of the owner by a user who
is not root clears the setuid and setgid bits. An xattr write opens the symlink
itself, and for a user who is not root, a mode with no owner write bit makes the
write fail. On Linux each symlink has the mode `0777`, and this step makes no
call.

On macOS, `readlink` and an open of a symlink itself check the read permission
of the symlink. If the recorded mode of a symlink object has no owner read bit
(`0400`) and the process is not root, Ostrya refuses the store before it writes
anything, and gives an `Unsupported` error. A user who is not root cannot read
such an object. Root stores it. Ostrya reads the owner of a new file in the
staging directory, and the owner 0 is root.

On macOS, `fchmodat` with `AT_SYMLINK_NOFOLLOW` does not keep the setgid bit if
the user is not in the group of the symlink. macOS 26 gives `EPERM`, and Ostrya
gives an `Unsupported` error. macOS 27 clears the bit and gives no error. A new
symlink gets the group of its directory, and in `bare` it gets the group of the
header. So if the recorded mode has the setgid bit, Ostrya reads the staged
symlink with `lstat` after its move. If the permission bits differ from the
recorded mode, Ostrya removes the staged symlink and gives an `Unsupported`
error. For each other mode, Ostrya makes no `lstat`.

When the transaction already staged an entry under the staging name, that entry
stays, and Ostrya removes the new temp file.

Ostrya always stages and then renames. It applies these three rules to the syncs
that it issues:

- At ingest, Ostrya does not sync an object that it hardlinks from another
  repository.
- At ingest, Ostrya also does not sync a content object that it stores as a
  symlink inode (a symlink in `bare` and `bare-user-only`).
- The `syncfs` that starts publication makes every staged object durable,
  metadata included.

A push session that receives objects runs that `syncfs` before it takes the
update lock ([The update lock](object-store-layout.md "The update lock")). When
fsync is on, it then syncs the file of each metadata object that it stages under
the lock. Its publication runs no second `syncfs`. Every other transaction takes
the update lock after publication ([The update
lock](object-store-layout.md "The update lock")).

A pull stages each `.commitmeta` that it copies as a file in the staging
directory, with no sync of its own. At the step that writes detached metadata
and refs, it renames the file into `objects/<xx>/`. When fsync is on, the
`syncfs` that starts publication makes the staged file durable. Where
publication runs no `syncfs`, the step runs one before the rename. When the open
of `objects/<xx>` for the rename gives `ENOENT`, the step makes the directory
and renames the file one more time. After the renames, the step syncs once each
fanout directory that gained a `.commitmeta`. If the step created a fanout
directory, the step also syncs `objects/` once.

Every other `.commitmeta` write, and each `.tombstone-commit` write, creates a
named temp file `.ostrya-tmp-<pid>-XXXXXX` in `tmp/`. The write then moves the
temp file over the target in `objects/<xx>/` with one `renameat`. The write
needs no `/proc`. The write tries the move first. When the open of
`objects/<xx>` for the move gives `ENOENT`, the write makes the directory,
writes a new temp file, and moves it one more time. If `tmp/` is on a different
filesystem from `objects/`, the move fails with `EXDEV` and the write fails.

When fsync is on, Ostrya runs `fsync` on the temp file before the move, and on
`objects/<xx>` after the move. When the write makes `objects/<xx>`, it also runs
`fsync` on `objects/`.

A write outside a transaction uses the `tmp/` that the repository handle keeps
([Repository lock and
staging](object-store-layout.md "Repository lock and staging")). A write at the
commit of a transaction uses the `tmp/` that the transaction opened at its
start. The write fails when `tmp`, `tmp/cache`, or `objects/<xx>` is a symlink
or is not a directory.

Ostrya stages the `.commitmeta` of a pull in the same way: a named temp file in
the staging directory, moved to its staging name with one `renameat`.

On macOS, a plain `fsync` leaves the data in the drive cache. A full fsync, one
`fcntl` with `F_FULLFSYNC`, drains the drive cache to the device and orders the
writes before it. On macOS the sequence has these changes. Each full fsync in
the list runs only when fsync is on.

- macOS has no `O_TMPFILE`. Each temp file of an object is a named file
  `.ostrya-tmp-<pid>-XXXXXX`. Ostrya moves it to its staging name with
  `renameatx_np` and `RENAME_EXCL`.
- When fsync is on, each staged file gets `fsync` when its write ends.
  `[core] per-object-fsync` has no effect. A symlink object of `bare` and
  `bare-user-only` and an object that Ostrya hardlinks from another repository
  get no `fsync` of their own.
- Where Linux runs `syncfs`, Ostrya runs one full fsync. A full fsync flushes
  the cache of the full drive. At the start of publication and in a push session
  before it takes the update lock, Ostrya runs it on the repository root. A push
  session with no staged object runs no full fsync at that step. Linux runs its
  `syncfs` there also when no object is staged. In the step that installs the
  `.commitmeta` of a pull, Ostrya runs it on the staging directory, if the
  publication step ran none.
- At the commit of a transaction with a ref or a detached edit, Ostrya runs one
  full fsync after the syncs of the fanout directories and of the detached
  metadata, before the first ref rename. It runs this full fsync only if the
  publication step put one or more objects in `objects/` or the commit wrote a
  detached-metadata file. An object that is already in `objects/` thus gets no
  full fsync before a ref names it. The object can be from an earlier write
  with fsync off. It can also be from another writer with fsync on, in this
  process or in another process, that has not run its full fsync yet. If a
  crash occurs before the last full fsync of the commit, the new ref can name
  an object that is not on the device. Ostrya runs one more full fsync after
  the last sync of a ref directory ([Ref durability](object-store-layout.md
  "Ref durability")). A commit of refs alone thus runs one full fsync. A commit
  of new objects and refs runs three.
- A call of `Transaction::commit` with no ref and no detached edit runs at most
  two full fsyncs. The first is the full fsync at the start of publication. The
  second runs after the syncs of the fanout directories, if a fanout directory
  got a new entry. If no object is staged, the call runs no full fsync.
- A `.commitmeta` write outside a transaction ends with one full fsync, and so
  does a `.tombstone-commit` write. A prune and `fsck --add-tombstones` write
  each tombstone with no full fsync, and run one full fsync after the last
  tombstone ([Prune removal order](object-store-layout.md "Prune removal
  order")). A run of `fsck --add-tombstones` that completes with success also
  runs one full fsync after the last unlink of a commit.
- A file system that does not support `F_FULLFSYNC` gives `ENOTSUP`,
  `EOPNOTSUPP`, `ENOTTY`, or `EINVAL`. Ostrya then runs `fsync` in place of the
  full fsync.

On macOS, a write of one file outside a transaction runs `fsync` on the file,
renames it, runs `fsync` on its directory, and then runs one full fsync.
Examples are a ref, `config`, `summary`, a keyring, and a delta index file. A
crash before the full fsync can keep the new name while the data of the file is
not yet on the media.

The layout of the staging directory is transient, and the on-disk format does
not include it ([Repository lock and
staging](object-store-layout.md "Repository lock and staging") gives its place).
