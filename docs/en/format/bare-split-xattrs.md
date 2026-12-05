# bare-split-xattrs mode {#format-bare-split-xattrs}

The public documentation states that this mode stores the xattrs as separate
repository objects and does not reflect them to the filesystem. The mode serves
transport through lossy environments (tar streams, containers). It carries
security-sensitive xattrs (SELinux labels) out of band.

The `ostree` tool reads this mode and refuses a commit into it (`Writing content
object: Not allowed due to repo mode`). The port reads this mode and does not
write it. Observed behavior: `ostree fsck`, `ostree ls -X`, and `ostree
checkout` accept the layout of this section and reproduce the xattrs. The tool
exports a composefs image from it, and the port writes the same image
(`ostrya::read_split_xattrs::composefs_export_matches_the_tool`).

The object identity is the same as in every other mode: `SHA256(6-field header ‖
payload)`. The header `(uid, gid, mode, rdev=0, symlink-target, xattrs)` carries
the logical xattrs. The split changes the storage alone.

Storage:

- `.file`: bare inode storage. A regular file holds the raw payload on an inode
  with the logical uid, gid, and mode. A symlink is a real symlink. The inode
  carries no xattrs, and there is no `user.ostreemeta`. The inode carries the
  uid, gid, and mode of the identity. So a write that keeps the identity on the
  inode needs the ownership that the identity encodes, as with `bare`.
- `.file-xattrs`: the GVariant `a(ayay)` xattr array in normal form, the same
  bytes that the identity header embeds. Its name is the `SHA256` of these
  bytes. The empty set serializes to zero bytes, so its shared object is named
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (`SHA256`
  of the empty input).
- `.file-xattrs-link`: a hardlink to the `.file-xattrs` object of the file,
  named by the `.file` checksum. Each `.file` has one, symlinks and files with
  no xattrs included, which link to the shared empty-set object. The link is
  mandatory: a missing link is a corrupt repository, and a reader treats its
  absence as a format error. Observed behavior: over an otherwise
  self-consistent commit with the link removed, `ostree fsck` marks the commit
  partial and fails (`Repository corruption encountered`). `ostree ls -X` fails
  to open the object.

A read recovers the uid, gid, mode, and kind from the inode, and the xattrs from
the bytes at `<file-checksum>.file-xattrs-link`, parsed as `a(ayay)`. A read of
the bytes at the link name needs no knowledge of the hardlink topology.
