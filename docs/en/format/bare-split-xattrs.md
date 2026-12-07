# bare-split-xattrs mode {#format-bare-split-xattrs}

The public ostree documentation states that this mode stores the xattrs as
separate repository objects and does not reflect them to the filesystem. The
mode serves transport through lossy environments (tar streams, containers). It
carries security-sensitive xattrs (SELinux labels) out of band.

The `ostree` tool reads this mode and refuses a commit into it (`Writing content
object: Not allowed due to repo mode`). Ostrya reads this mode and does not
write it.

Observed behavior: `ostree fsck`, `ostree ls -X`, and `ostree checkout` accept
the layout that this page describes, and they reproduce the xattrs. The tool
exports a composefs image from a repository in this mode. Ostrya writes the same
image (`ostrya::read_split_xattrs::composefs_export_matches_the_tool`).

The object identity is the same as in every other mode: `SHA256(6-field header ‖
payload)`. The header `(uid, gid, mode, rdev=0, symlink-target, xattrs)` carries
the logical xattrs. The split of the xattrs changes the storage alone.

The storage uses three object file types:

- `.file`: bare inode storage. A regular file holds the raw payload. A symlink
  is a real symlink. The inode carries the uid, gid, and mode of the identity.
  The inode carries no xattrs, and there is no `user.ostreemeta`. So a write
  that keeps the identity on the inode needs the ownership that the identity
  encodes, as with [`bare`](modes.md).
- `.file-xattrs`: the GVariant `a(ayay)` xattr array in normal form. These are
  the same bytes that the identity header embeds. The name of the object is the
  `SHA256` of these bytes. The empty xattr set serializes to zero bytes. So the
  shared object of the empty set has the name
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, the
  `SHA256` of the empty input.
- `.file-xattrs-link`: a hardlink to the `.file-xattrs` object of the file. The
  name of the link is the `.file` checksum. Each `.file` has one link. This
  includes symlinks and files with no xattrs, whose links point to the shared
  empty-set object.

The link is mandatory. A repository with a missing link is corrupt, and a reader
treats a missing link as a format error. Observed behavior: in a commit that is
self-consistent except for one removed link, `ostree fsck` marks the commit
partial and fails (`Repository corruption encountered`). `ostree ls -X` fails to
open the object.

A read recovers the uid, gid, mode, and kind of the object from the inode. It
recovers the xattrs from the bytes at `<file-checksum>.file-xattrs-link`, parsed
as `a(ayay)`. This read uses the link name, so it needs no knowledge of the
hardlink topology.
