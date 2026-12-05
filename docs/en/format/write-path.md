# Write path: loose-object inode modes and durability {#format-write-path}

The checksum of an object does not depend on the repository mode, except in
`bare-user-only` ("Checksum computation"). The inode of a loose object does: its
permission bits, its owner, and the syscalls that make it durable. This section
gives these rules.

Inode permission bits, by object class and repository mode:

- Metadata objects (`.dirtree`, `.dirmeta`, `.commit`, and the other metadata
  types) are 0644 in every repository mode.

- `archive`: every content object (`.filez`) is 0644. The `.filez` header holds
  the logical uid, gid, mode, and xattrs.

- `bare`: the inode of a content object carries the full logical uid, gid, mode,
  and xattrs. A symlink is a real symlink that the logical uid/gid own. The port
  applies the owner first, then the xattrs, then the mode:

  - A chown of a regular file removes `security.capability` and clears the
    setuid bit, also when the ids do not change. When group execute is set, it
    also clears the setgid bit.
  - A mode change keeps `security.capability`.
  - The kernel checks a `user.*` xattr against the write permission of the
    inode. A logical mode with no owner-write bit (0444, 0555) does not give
    that permission, so the mode goes on last.

  Observed behavior: the tool keeps the `security.capability` value of a file on
  its `bare` object, with and without `--owner-uid` and `--owner-gid`. The port
  gives the same commit checksum.

- `bare-user`: the inode mode of a regular-file content object is `(logical_perm
  & 0o775) | 0o400`. The owner bits and the group and other read and execute
  bits stay, owner read is set, and other write is removed (`0666` stores as
  `0664`, `0777` as `0775`). A symlink is a regular file whose inode is 0644.
  The writing process owns the inode. `user.ostreemeta` holds the logical uid,
  gid, mode, and xattrs. A logical mode with no owner-write bit (0444, 0555)
  gives an inode with no write permission. The kernel checks a `user.*` xattr
  against that permission, so `user.ostreemeta` goes on before the mode.

- `bare-user-shared`: `bare-user` storage, with every content inode at a fixed
  0644 ("bare-user-shared mode").

- `bare-user-private`: `bare-user` storage, with every content inode at a fixed
  0400, a symlink object included. `user.ostreemeta` goes on before the seal,
  and the mode goes on after the seal ("bare-user-private mode").

- `bare-user-only`: the inode mode of a regular-file content object is the
  canonical `logical_perm & 0o755`. Group write and other write are removed, and
  no special bit stays (`0664` stores as `0644`, `0666` as `0644`, `0775` as
  `0755`). The uid/gid are discarded and no xattrs are stored. A symlink is a
  real symlink, and its mode stays `S_IFLNK | 0o777`.

  This mode stores no header. The identity of an object covers the reduced
  header that "Checksum computation" states, and the dirmeta of a directory
  takes the same reduction. An entry already in that form keeps the identity it
  has in the other modes. Any other entry gets a different identity.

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

Archive `.filez` layout (the framing is in "File content object header"):

- A regular file is the framed archive header `(tuuuusa(ayay))` followed by the
  raw-DEFLATE payload. An empty payload compresses to the two-byte empty DEFLATE
  stream `03 00`.
- A symlink is the framed archive header alone: the target is in field 5 and the
  uncompressed size is 0. No payload byte follows, and there is no empty DEFLATE
  stream.
- The object checksum covers the uncompressed bytes, so the stored compressed
  bytes can differ between writers. For the small fixture payloads, the
  raw-DEFLATE bytes of the port (miniz_oxide) are the bytes of the tool's zlib
  at each level 1-9. `conformance/cli-surface.md`, "P2", records the stored
  lengths over a real tree.
- Golden SHA-256 vectors pin the bytes of the port's encoder
  (`crates/ostrya-core/src/deflate.rs`, `tests`). There is one vector per level
  1-9, over a payload of one and a half output chunks. The nine vectors differ,
  so a change to the map from `[archive] zlib-level` to the encoder parameters
  fails the gate. A tenth vector holds a flush in the middle of a payload. The
  flush ends the DEFLATE block, so the stored bytes change and the object
  checksum does not. The vectors also hold for a sink that `reset` started on a
  new stream. They hold for writes of one byte, of 4093 bytes, and of the whole
  payload, so the write size does not change the stored bytes. The ingest path
  streams through a 64 KiB copy buffer, and one larger buffer given to
  `write_regfile_inline` stores the same bytes.

The fanout directories `objects/<xx>/` are created with the request mode 0777,
which the umask reduces. `objects/` itself is 0775. This is the same in every
mode the tool writes. In `bare-user-shared` the port sets each directory it
creates to 02770 with an `fchmod` after the create, whatever the umask
("bare-user-shared mode"). In `bare-user-private` the port forces no directory
mode, and the umask applies as in `bare-user`.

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

`conformance/cli-behavior.md`, "The fsync vocabulary", gives the command
switches of the two keys and the sync counts.

The port makes the temp file of each object of a transaction in the staging
directory. The temp file is an `O_TMPFILE` file, which the port links at its
staging name with `linkat("/proc/self/fd/N", ..., AT_SYMLINK_FOLLOW)`. Where the
`O_TMPFILE` open gives `EOPNOTSUPP`, `EISDIR`, or `EINVAL`, the temp file is a
named file `.ostrya-tmp-<pid>-XXXXXX`, where `XXXXXX` is six random characters
from `[A-Za-z0-9]`, and the port moves it to its staging name with `renameat2`
and `RENAME_NOREPLACE`. Each other error of the open fails the write. A symlink
object of `bare` and `bare-user-only` is always a temp symlink
`.ostrya-tmp-<pid>-XXXXXX`, which the port moves to its staging name in the same
way. In `bare`, the temp symlink gets the owner and the xattrs before its move.
An entry that the transaction staged under the name stays, and the new temp file
is removed.

The port always stages and then renames, and it applies these three rules to the
syncs it issues. At ingest it does not sync an object that it hardlinks from
another repository. It also does not sync a content object that it stores as a
symlink inode (a symlink in `bare` and `bare-user-only`). The `syncfs` that
starts publication makes every staged object durable, metadata included.

A push session that receives objects runs that `syncfs` before it takes the
update lock ("The update lock"). When fsync is on, it then syncs the file of
each metadata object that it stages under the lock. Its publication runs no
second `syncfs`. Every other transaction takes the update lock after publication
("The update lock").

A pull stages each `.commitmeta` that it copies as a file in the staging
directory, with no sync of its own. At the step that writes detached metadata
and refs, it renames the file into `objects/<xx>/`. When fsync is on, the
`syncfs` that starts publication makes the staged file durable. Where
publication runs no `syncfs`, the step runs one before the rename. When the open
of `objects/<xx>` for the rename gives `ENOENT`, the step makes the directory
and renames the file one more time. After the renames, the step syncs each
fanout directory that gained a `.commitmeta` once, and `objects/` once if the
step created a fanout directory.

Every other `.commitmeta` write, and each `.tombstone-commit` write, creates a
named temp file `.ostrya-tmp-<pid>-XXXXXX` in `tmp/` and moves it over the
target in `objects/<xx>/` with one `renameat` (`conformance/cli-surface.md`,
"Global conventions"). The write needs no `/proc`. When fsync is on, the port
runs `fsync` on the temp file before the move, and on `objects/<xx>` after the
move. When the write makes `objects/<xx>`, it also runs `fsync` on `objects/`.
If `tmp/` is on a different filesystem from `objects/`, the move fails with
`EXDEV` and the write fails. The write first moves the temp file. When the open
of `objects/<xx>` for the move gives `ENOENT`, the write makes the directory,
writes a new temp file, and moves it one more time. A write outside a
transaction uses the `tmp/` that the repository handle keeps ("Repository lock
and staging"). A write at the commit of a transaction uses the `tmp/` that the
transaction opened at its start. A symlink at `tmp`, at `tmp/cache`, or at
`objects/<xx>`, and an entry there that is not a directory, fail the write. The
port stages the `.commitmeta` of a pull in the same way: a named temp file in
the staging directory, moved to its staging name with one `renameat`.

The layout of the staging directory is transient and is not part of the on-disk
format ("Repository lock and staging" gives its place).
