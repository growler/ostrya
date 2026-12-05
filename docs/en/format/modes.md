# Repository modes and on-disk storage {#format-modes}

Mode strings: `bare`, `bare-user`, `bare-user-only`, `archive-z2` (alias
`archive`), `bare-split-xattrs`, and the port extensions `bare-user-shared` and
`bare-user-private`. ARCHIVE always serializes back as `archive-z2`.

- `bare`: real files with the logical uid, gid, mode, and xattrs on the inode. A
  write that puts the logical uid and gid on the inode needs root.
- `bare-user`: the logical metadata is in the `user.ostreemeta` xattr, and a
  symlink is stored as a regular file. An unprivileged user can write it.
- `bare-user-only`: no xattr metadata. The uid and gid are discarded and read
  back as 0, and the checksum has its own variant ("Checksum computation"). It
  works on a filesystem without xattr support.
- `bare-split-xattrs`: bare inode storage, with the xattrs in separate objects.
  "bare-split-xattrs mode" states which implementation reads and writes it.
- `archive` (`archive-z2`): content raw-DEFLATE-compressed as `.filez`, with
  uid, gid, mode, and xattrs in the header. An HTTP server can serve it. A
  checkout never hardlinks its objects.
- `bare-user-shared`: a development-only port extension. It is `bare-user`
  storage with a fixed inode mode 0644, for group-shared repositories
  ("bare-user-shared mode").
- `bare-user-private`: a port extension. It is `bare-user` storage with the
  inode mode 0400 on each content object, for the host repository of a host that
  mounts its deployments with composefs ("bare-user-private mode").

"Write path: loose-object inode modes and durability" states the inode mode and
the owner in each mode. `conformance/cli-behavior.md`, "Checkout", "Hardlink and
copy", states when a checkout hardlinks an object.

Metadata objects are always stored uncompressed. The `z` suffix applies only to
a `File` content object in archive mode (`.filez`). The auxiliary objects
(`.payload-link`, `.file-xattrs`, `.file-xattrs-link`) are stored uncompressed
and never take the suffix. Observed behavior: an archive repository that
`commit` fills, and that `pull-local` fills from bare and archive sources, holds
only `.filez` content objects and uncompressed metadata.
