# bare-user-shared mode {#format-extensions-bare-user-shared}

`bare-user-shared` is a repository mode of Ostrya for development. The tool has
no such mode. The mode lets several users build images in one group-shared
repository on a build machine. It also serves as a composefs backing store.

A production host repository uses `bare`, or `bare-user-private` on a host that
mounts its deployments with composefs ([bare-user-private
mode](bare-user-private.md)).

In `bare-user`, the inode permission bits of a regular-file object come from the
logical mode of the file: `(mode & (S_IFREG|0775)) | S_IRUSR`. So a file with a
restrictive logical mode, for example `/etc/shadow` with 0600, gives an object
that the other users of the repository cannot read. The next user then cannot
load the object, and the shared build fails. `bare-user-shared` keeps the
permissions of the repository separate from the logical permissions of the
files.

Each byte that carries identity is the same as in `bare-user`:

- The content of an object is the raw payload. The `user.ostreemeta` xattr holds
  the logical uid, gid, mode, and xattrs as `(uuua(ayay))`: uid, gid, and mode
  big-endian, and the xattrs sorted.
- A symlink is stored as a regular file with the mode 0644. Its content is the
  target and one NUL. Linux permits a `user.*` xattr only on a regular file and
  a directory (xattr(7)), so a real symlink cannot carry `user.ostreemeta`.
  Ostrya also reads a content with no trailing NUL as the target. It refuses a
  content with a NUL before the last byte.
- The object identity is `SHA256(6-field header ‖ payload)`, as in each other
  mode. So the dirtree and commit checksums are equal to those of `bare`. A
  commit built in this mode and pulled into a `bare` repository is the same
  commit.

Ostrya never applies the logical mode to the inode of an object. It writes each
new object with the mode 0644 through an explicit `fchmod`, so the umask has no
effect. A `.commitmeta` gets 0644 in the same way. This includes a `.commitmeta`
that a pull stages in the staging directory before the rename into `objects/`.

A local pull can hardlink an object from the source repository. It does so when
the source inode has the uid and the gid that a new write gets. The linked inode
keeps the mode and the group of the source. The pull can link these objects:

- a metadata object from a source of any mode;
- a content object from a `bare-user-shared` source;
- a symlink object from a `bare-user` source.

Ostrya forces the permission bits of each directory and each lock file that it
creates inside the repository. It runs an `fchmod` after the create, so the
file-creation mask of the process has no effect:

- A directory gets 02770. This rule applies to these directories:

  - the repository root and each layout directory at `init`;
  - the `objects/<xx>` fanout directories;
  - the parent directories under `refs/`;
  - `deltas/`, `delta-indexes/`, and each directory below them;
  - `tmp/`, and each staging directory of a transaction.

  So each member of the repository group can read, deduplicate, and write
  objects, and can publish a ref.

- The setgid bit is part of the forced mode, so each directory that a member
  creates below gets the group. The sticky bit stays off, because the reaper of
  old staging directories removes staging trees that other members own.

- A ref file, an alias symlink, a `.commitmeta`, a `.tombstone-commit`, and a
  `.commitpartial` marker of `fsck` start as a temp entry in `tmp/` or in a
  staging directory. So each one gets the group of that directory.

- `.lock`, `.update.lock`, and the lock file next to each staging directory
  get 0660. So each group member can open them `O_RDWR`, take the repository
  lock and the update lock, and remove a staging tree whose owner is dead.

- The `state/<commit>.commitpartial` marker gets 0644.

- Each `superblock`, part file, and index file that Ostrya writes under
  `deltas/` or `delta-indexes/` gets 0640. It starts as a temp file in `tmp/`,
  so it gets the group of `tmp/`. A file that Ostrya replaces gets the new mode.

Ostrya forces a mode only on an entry that it creates. An entry that exists
keeps its mode and its group. This includes the repository root: the caller sets
the group and the mode of a root that Ostrya did not create. Ostrya sets no
group owner.

If an exclusive create of a lock file fails, Ostrya opens the file a second
time. If another process removes the file between the two opens, Ostrya runs the
exclusive create one more time, and forces the mode on the new file ([Repository
lock and staging](../object-store-layout.md "Repository lock and staging")).

A pull creates a `.commitpartial` marker with one exclusive create. `fsck`
writes the marker to a temp file in `tmp/`, and moves the file to the name of
the marker. If an entry exists at the name, the entry stays as it is and keeps
its mode.

02770 gives no permission to others. The objects are 0644, which each user can
read. So the directory permissions keep other users out of the repository.

The mode string is `[core] mode=bare-user-shared`. The separate string keeps the
tool out of the repository. Observed behavior: the tool refuses a repository
with an unknown mode string. Not observed: if the mode string is `bare-user`,
the tool opens the repository. A hardlink checkout of the tool then gives each
file the inode mode 0644 of its object, in place of the logical mode.

A user with access to the repository can read each object, so the repository
does not keep the confidentiality of a file through its permissions. A checkout
restores the restrictive logical permissions. The permissions of the repository
root directory control access from outside. This is an accepted property of a
shared development repository.

As in `bare-user`, Ostrya computes no `ostree.sizes` in this mode. Only an
`archive` repository computes the key ([The `ostree.sizes`
key](../metadata-objects.md "The `ostree.sizes` key")), so the identity of a
commit across modes needs no rule for this mode. A commit that carries the key
keeps it. Examples are a commit from a pull and the server commit of a push with
the entries of the client.

A checkout never hardlinks a regular file of this mode, because the inode does
not carry the logical mode.

Under `checkout --require-hardlinks --union-identical`, Ostrya refuses a regular
file of non-zero length before the comparison. So the comparison reaches only a
zero-length regular file. Such a file is identical to its object only if its
permission bits are 0644, the bits of the object inode. A checkout writes a
zero-length file with its logical mode. So `checkout -H --union-identical` over
an earlier `checkout -H` of the same commit exits 1 at the first zero-length
file whose logical permission bits are not 0644. The error is `error: checkout:
<name>: destination entry already exists`.

`fsck` and prune act as in `bare-user`. `fsck` checks `SHA256(header-from-xattr
‖ payload) == object name`. The mode has no auxiliary objects and no extra
reachability edges. `fsck` does not check the inode mode.

This mode is a composefs backing store of Ostrya. Its `.file` objects hold the
raw payload at the loose paths that each image redirect names. So the repository
serves as the lower layer of an image exported from any mode that holds the same
tree. The fs-verity digest of each file covers the payload. The composefs uid
mapping presents the owner at mount time, so the root-owned metadata is correct
inside a rootless container too.
