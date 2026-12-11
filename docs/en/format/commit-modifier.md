# Commit modifier: canonical permissions, consume, and devino {#format-commit-modifier}

The tool's `ostree commit` options shape the tree that a commit ingests. Ostrya
models them as a commit modifier. The `--canonical-permissions` option changes
the object bytes. `--consume` has no effect on the objects. The two devino
options change the objects only in the cases that [Devino
cache](commit-modifier.md "Devino cache") states.

## Canonical permissions

The tool's `--canonical-permissions` option (the `CANONICAL_PERMISSIONS` of
Ostrya) sets the owner to 0:0 and reduces each permission set to a canonical
form. Over a filesystem walk, the option records no xattrs. Over a `tar=`
source, Ostrya keeps the xattrs that the archive carries under the option. The
xattrs that the tool records under the option over a `tar=` source are not
observed. Observed behavior: the tool gives these results.

- uid and gid become 0. The tool refuses a non-zero `--owner-uid`/`--owner-gid`
  together with `--canonical-permissions`, so canonical ingest always gives the
  objects the owner 0:0.
- The permission bits of a regular file or a directory become `perm & 0o755`.
  The owner bits and the group and other read and execute bits stay. The
  reduction removes the group and other write bits, and the setuid, setgid, and
  sticky bits. For regular files, `0664`, `0666`, `01644`, and `02644` become
  `0644`. `0775`, `0777`, and `04755` become `0755`. `0640`, `0600`, `0644`,
  `0700`, and `0755` do not change. For directories, `0775`, `0777`, and `02755`
  become `0755`, and `0700` does not change.
- The reduction does not change the mode of a symlink. The walk records the
  mode `S_IFLNK | 0o777` for a symlink on each platform, whatever the mode of
  the symlink on disk. Linux gives each symlink this mode. On macOS a symlink
  has its own permission bits, and the walk does not record them. If a
  `--statoverride` entry for the symlink ran first, the symlink keeps the mode
  that the entry set. This includes the bits that the reduction removes from a
  regular file: `=448 /link` gives `l00700` and `2048 /link` gives `l04777`.
  The three mode modifiers run in this order: `--mode-ro-executables`, then
  `--statoverride`, then the reduction.
- The reduction records the file type that the walk found. `--statoverride` is
  the one modifier that can set file-type bits. When an entry changes the file
  type of a mode, the reduction restores the type that the walk found. Over a
  0644 regular file, each of `=4096`, `=16384`, `=40960`, `=49152`, and `=32768`
  beside `--canonical-permissions` gives the same commit, whose `/plain.txt` is
  `-00000`. Over a 0700 directory, each of them gives one commit whose `/dir1`
  is `d00000`, and `=33261` gives `d00755`.
- The recorded xattr set is empty. A 0644 file with `user.demo=1` has the
  checksum `a5ee0b1b...` under `--owner-uid=0 --owner-gid=0` and `fe042781...`
  under `--canonical-permissions`. `fe042781...` is the checksum of the same
  file without the xattr under `--owner-uid=0 --owner-gid=0`. The option removes
  the xattr of a directory in the same way. The dirmeta with the xattr is
  `6c9fefc6...`, and the canonical dirmeta under the option is `446a0ef1...`.

`bare-user-only` applies this ownership, permission, and xattr rule to all that
it records, with or without the option ([Write path: loose-object inode modes
and durability](write-path.md)). The commit records the canonical uid, gid,
mode, and xattrs in the file-content header and in the dirmeta. Canonical ingest
thus changes the identity of each input entry that is not already in that form.
The dirtree and commit checksums change with it. Observed behavior: the
canonical commit checksum differs from the checksum of the same tree committed
0:0 without the option.

## Consume

The tool's `--consume` option (the `CONSUME` of Ostrya) deletes the source
content after the commit ingests it. Observed behavior: under `--consume
base/src`, the commit deletes each file when it ingests it. It deletes each
directory after it deletes the entries of that directory, from the bottom up.
The parent of the walk root stays.

The tool can adopt a source inode by a rename into the object store. It does so
when the inode already has the on-disk form of the target mode and the source is
on the filesystem of the store. Ostrya copies the content and then unlinks the
source. The objects are the same with and without the adoption.

## Devino cache

The tool's `--link-checkout-speedup` option builds a map from `(device, inode)`
to checksum. This map is the devino cache. A source entry that is a hardlink to
an object of the repository then resolves by its inode, and the commit does not
read it. `--devino-canonical` (`-I`, which implies the speedup) takes a resolved
object as the whole identity of the entry. Observed behavior: the tool gives
these results.

- The commit builds the cache from the repository that `--repo` names, at commit
  time, in the process that runs the commit. A checkout from an earlier process
  resolves through it, and no checkout in the same process is necessary. The
  build reads each fanout directory under `objects/` and does a stat of each
  `.file` entry in it. Both options thus cost one pass over the loose content
  objects of the repository before the commit reads a source.
- The key is `(st_dev, st_ino)`. A `cp -al` copy of a checkout resolves. A `cp
  -a` copy of the same tree, with the same modes and content, does not.
- The cache holds that repository alone. A tree hardlinked into the objects of
  repository A and committed into repository B resolves nothing.
- An `archive` repository stores each content object compressed. No checkout
  hardlinks a `.filez`, so both options do nothing there. The decompressed
  copies of an archive checkout in `<repo>/uncompressed-objects-cache` are
  outside `objects/` and are not in the cache. Ostrya attaches no commit
  modifier for an empty cache. Under `--link-checkout-speedup` alone, Ostrya
  thus merges a `ref` source with no modifier: the merge records the committed
  checksums and reads no file object.
- A directory never resolves. A symlink resolves where the repository stores
  symlink objects as symlinks and the checkout hardlinked them, that is, in a
  `bare` repository. In a `bare` repository, `-I --owner-uid=7` keeps the stored
  ownership of the symlink and gives the directories owner 7.
- A resolved entry is taken whole: content and metadata come from the stored
  object, and the commit does not read the file on disk. A rewrite of a
  hardlinked file in place, or a change of its mode, size, or mtime, changes
  nothing for either option.

The two options differ in whether the commit modifiers reach a resolved entry.
Under `--link-checkout-speedup`, the stored object supplies the metadata. The
modifiers then apply over it: `--owner-uid`, `--owner-gid`, `--statoverride`,
`--mode-ro-executables`, `--canonical-permissions`, and `--no-xattrs`. Where the
metadata after the modifiers differs from the stored metadata, the commit writes
the object again from the stored payload. Under `-I`, the commit takes the
object as it is and skips the `--skip-list` filter and the modifiers for that
entry. A `--statoverride` or `--skip-list` entry for a resolved path stays
unmatched. `--owner-uid` reaches only the entries that resolve nothing. A
resolved regular file writes no content object under `-I`, so `-I` also masks a
failure of the content write.

Neither option changes the commit checksum in twelve of the fourteen checkout
variants of `archive`, `bare-user`, and `bare`. The two others are a `bare-user`
checkout with `-U`, with or without `-H`. That checkout hardlinks the stored
objects, which carry the `user.ostreemeta` xattr of the repository. The plain
walk is a commit without either option. It reads this xattr as a real xattr of
the source file and commits it, so each file object and each dirtree changes. In
these two variants, a commit with either option gives the checksum of the source
tree. `--no-xattrs` on the plain walk gives a third checksum: it drops the xattr
and keeps the permission bits of the inode, `(logical_perm & 0o775) | 0o400`.
The payload of the `user.ostreemeta` xattr is `(uuua(ayay))`: `uid(be32)
gid(be32) mode(be32)` and the xattr array. The payload is 12 bytes when the
array is empty.
