# bare-user-private mode {#format-extensions-bare-user-private}

`bare-user-private` is a repository mode of Ostrya. The `ostree` tool has no
such mode. The mode is for the host repository of a host that mounts its
deployments with composefs and makes no hardlink checkout. A repository with an
unprivileged owner also works.

Each content object has the inode mode 0400. The mode 0400 applies to the
backing inode of a composefs mount: the `.file` inode that the overlay reads.
Each metadata object gets 0644. Delta parts in `deltas/` and files in `tmp/`
follow the rules of `bare-user`.

The repository mode does not hide the content of the repository from other
users. The metadata objects hold each file name and each tree layout. The
permissions of the repository root directory control access from other users.

Each byte that carries identity is the same as in `bare-user`:

- The content of an object is the raw payload. The `user.ostreemeta` xattr holds
  the logical uid, gid, mode, and xattrs as `(uuua(ayay))`.
- A symlink is stored as a regular file. Its content is the target and one NUL.
- The object identity is `SHA256(6-field header ‖ payload)`, as in each other
  mode. So each dirtree and commit checksum is equal to the checksum in
  `bare-user` and in `bare`.

The inode modes:

- Each content object gets the mode 0400 through an explicit `fchmod`, so the
  umask has no effect. This includes a symlink object. No setuid bit, no execute
  bit, and no read permission for other users stays on an object. The
  `/root.cfs` object of an image commit is a content object, so it also gets
  0400 ([The composefs image commit](composefs-image-commit.md)).
- Each metadata object and each `.commitmeta` gets 0644, as in each other mode.
- Directories, lock files, refs, the files in `deltas/` and `delta-indexes/`,
  and the files in `tmp/` follow the rules of `bare-user`. Each directory takes
  the umask, as in `bare-user`.

Ostrya writes a content object in this order: `user.ostreemeta`, then the
fs-verity seal on Linux, then the mode 0400. macOS has no fs-verity, so on macOS
the write makes no seal ([Write path: fs-verity](../fs-verity.md)). The kernel
checks a `user.*` xattr and `FS_IOC_ENABLE_VERITY` against the write permission
of the inode. Root passes that check.

On btrfs, these calls give `EACCES` to the owner of a 0400 file:

- `setxattr` of a `user.*` name;
- `FS_IOC_ENABLE_VERITY` on a read-only descriptor.

At 0600 both calls pass. If the effective `fsverity` is not `no` and the create
mode of the temp file has no owner read or no owner write, the temp file first
gets 0600. A symlink object takes the same steps ([Write path: loose-object
inode modes and durability](../write-path.md)).

A process that reads a content object must be the owner of the object or root.
This rule applies to these readers:

- the load of a file object, for example in `ostrya ls`, `ostrya cat`, `ostrya
  static-delta generate`, and `ostrya composefs-image`;
- a checkout, `fsck`, and a tar export with `ostrya export`;
- the archive view of `ostrya serve` and of `ostrya send`, which builds each
  `.filez` from the object;
- a local pull from the repository.

A local pull keeps a hardlink of a source object only if the source inode has
the uid and the gid that a new write gets. For a user who is not the owner, this
check fails. The kernel setting `fs.protected_hardlinks` also refuses the link
of a 0400 file to that user. The pull then reads the object to write it again.
The open of the source object gives `EACCES`.

On Linux, a composefs mount of a commit works. The mount shows the modes and the
owners of the image. The overlay reads the objects with the credentials of the
process that mounts the image, so that process must be the owner of the objects
or root. A mount by root in the process passes. A mount through the mount daemon
also passes for a client that is not root. This includes a client in a user
namespace.

A checkout never hardlinks an object of this mode. It copies or reflinks each
regular file, and it applies the logical mode from `user.ostreemeta`. `checkout
--require-hardlinks` refuses a regular file of non-zero length. It refuses no
symlink. The checkout creates the link again, as in `bare-user`.

Under `checkout --require-hardlinks --union-identical`, Ostrya refuses a regular
file of non-zero length before the comparison. So the comparison reaches only a
zero-length regular file. Such a file is identical to its object only if its
permission bits are 0400, the bits of the object inode. A checkout writes a
zero-length file with its logical mode. So `checkout -H --union-identical` over
an earlier `checkout -H` of the same commit exits 1 at the first zero-length
file whose logical permission bits are not 0400. The error is `error: checkout:
<name>: destination entry already exists`.

A local pull into a repository of this mode can hardlink these objects:

- a metadata object from a source of any mode;
- a content object from a `bare-user-private` source. The link shares the inode,
  so the object keeps the mode 0400.

A repository of this mode shares no symlink object with `bare-user` or
`bare-user-shared`. An import between this mode and another mode writes the
object again:

- Between two modes other than `archive`, the import clones a regular file into
  a new file. Where the file system cannot clone, the import copies the file.
- The import writes a symlink object again from its target.
- A regular file from an `archive` source or into an `archive` destination goes
  through the content writer.

The rules of the destination mode apply in each direction.

The mode string is `[core] mode=bare-user-private`. The separate string keeps
the tool out of the repository. `ostree` 2026.1 shows this behavior:

- `ostree init --mode=bare-user-private` exits 1 with `error: Invalid mode
  'bare-user-private' in repository configuration` and creates no directory.
- The tool writes a `bare-user` repository with one commit. Then the `config` of
  the repository gets `mode=bare-user-private`. `ostree refs`, `fsck`, `ls`,
  `commit`, and `summary -u` each exit 1 with `error: opening repo: Invalid mode
  'bare-user-private' in repository configuration`. The repository does not
  change.

The root summary states `bare-user-private` in `ostree.summary.mode`. The
summary that the archive view serves states `archive-z2` ([The archive
view](serve-endpoints.md "The archive view")). The `HelloReply` of a push
session states `bare-user-private`.

The mode is for new repositories alone. `ostrya init --mode=bare-user-private`
makes one, and a pull fills it. Ostrya does not convert a repository of another
mode to this mode.

As in `bare-user`, Ostrya computes no `ostree.sizes` in this mode ([The
`ostree.sizes` key](../metadata-objects.md "The `ostree.sizes` key")). A commit
that carries the key keeps it. Examples are a commit from a pull and the server
commit of a push with the entries of the client.

`fsck` and prune act as in `bare-user`. `fsck` checks `SHA256(header-from-xattr
‖ payload) == object name`. `fsck` does not check the inode mode.

The `.file` objects hold the raw payload at the loose paths that each image
redirect names, as in `bare-user`. So the repository serves as the lower layer
of an image exported from any mode that holds the same tree. The fs-verity
digest of each file covers the payload.
