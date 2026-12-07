# Repository modes and on-disk storage {#format-modes}

The mode strings are `bare`, `bare-user`, `bare-user-only`, `archive-z2` (alias
`archive`), and `bare-split-xattrs`. The Ostrya extensions add
`bare-user-shared` and `bare-user-private`. The mode string of the archive mode
is always written as `archive-z2`.

- `bare`: each object is a real file with the logical uid, gid, mode, and xattrs
  on the inode. A write that puts the logical uid and gid on the inode needs
  root.
- `bare-user`: the logical metadata is in the `user.ostreemeta` xattr, and a
  symlink is stored as a regular file. An unprivileged user can write to the
  repository.
- `bare-user-only`: no xattr metadata. The uid and gid are discarded and read
  back as 0. The checksum has its own variant ([Checksum
  computation](checksums.md)). The mode works on a filesystem without xattr
  support.
- `bare-split-xattrs`: bare inode storage, with the xattrs in separate objects.
  [bare-split-xattrs mode](bare-split-xattrs.md) states which implementation
  reads and writes it.
- `archive` (`archive-z2`): each content object is compressed with raw DEFLATE
  and stored as `.filez`. The uid, gid, mode, and xattrs are in the header of
  the object. An HTTP server can serve the repository. A checkout never
  hardlinks its objects.
- `bare-user-shared`: a development-only Ostrya extension. It is `bare-user`
  storage with a fixed inode mode 0644, for group-shared repositories
  ([bare-user-shared mode](extensions/bare-user-shared.md)).
- `bare-user-private`: an Ostrya extension. It is `bare-user` storage with the
  inode mode 0400 on each content object, for the host repository of a host that
  mounts its deployments with composefs ([bare-user-private
  mode](extensions/bare-user-private.md)).

[Write path: loose-object inode modes and durability](write-path.md) states the
inode mode and the owner in each mode.

Metadata objects are always stored uncompressed. The `z` suffix applies only to
a `File` content object in archive mode (`.filez`). The auxiliary objects
(`.payload-link`, `.file-xattrs`, `.file-xattrs-link`) are stored uncompressed
and never take the suffix.

Observed behavior: `commit` writes only `.filez` content objects and
uncompressed metadata into an archive repository. `pull-local` from a bare
source or from an archive source writes the same objects.
