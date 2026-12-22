# Removable media {#format-extensions-removable-media}

`Repo::export_media` copies the commits of collection refs onto a mounted
volume. On a host with no network, `Repo::import_media` finds the media
repository on the volume and pulls collection refs from it. The media layout is
the layout that `ostree create-usb` writes, so `ostree find-remotes --pull`
reads the media of Ostrya.

The media repository is `MOUNT/.ostree/repo`. The export does not check that
`MOUNT` is a mount point. A symlink to a directory is a valid `MOUNT`. The
export refuses a `MOUNT/.ostree/repo` that is the source repository: the same
device and inode, also through a symlink. This is a rule of Ostrya.

If `MOUNT/.ostree` does not exist, the export creates it with the mode `0777`
less the file-creation mask. The export writes no `.ostree/repos.d/` entry.

A new media repository is an `archive` repository, also when the source is in
another mode. Its `config` is:

```
[core]
repo_version=1
mode=archive-z2
indexed-deltas=true
```

An existing media repository keeps its mode, its `[core] collection-id`, and its
other keys. The export adds `indexed-deltas=true` to `[core]` when the key does
not hold `true`. It copies no key and no remote config of the source.

## The refs of the media

Each operand of the export names one collection ref of the source:

- `NAME` is the local ref `refs/heads/NAME`, and goes onto the media as the ref
  `(OWN, NAME)`, where `OWN` is the `[core] collection-id` of the source. If the
  source has no collection id, the export refuses the operand.
- `@ID:NAME` is the ref `(ID, NAME)` of the source: `refs/heads/NAME` when `ID`
  is the own id of the source, and else `refs/mirrors/ID/NAME`.
- The export refuses `REMOTE:NAME`.

The export reads the ref files alone. It does not read the `summary` of the
source, and it does not read `refs/remotes/`. An operand that occurs two times
counts one time. `NAME` and `@OWN:NAME` in one run name one ref, and the export
refuses them. One run takes the refs of more than one collection.

When a run names one ref alone, the caller can give a full commit checksum in
place of the tip of that ref. The source must hold that commit, and the ref need
not exist.

The tip commit of each ref must have an `ostree.collection-binding` that states
`ID`. When the commit has the key `ostree.ref-binding`, the list must hold
`NAME`. The export resolves each ref, checks each tip, and checks that the media
repository is not the source before it creates or changes a file. A refusal
creates no `MOUNT/.ostree` and changes no file.

A failure after these checks, for example a full volume, can leave objects on
the media. Each pull writes its refs when it completes, so a failure in the pull
of a collection keeps the refs of the collections that the export pulled before
it. The export then does not set `indexed-deltas` and writes no summary: the
media repository keeps its old summary, or has none.

The export writes each ref to `refs/mirrors/ID/NAME` of the media repository, or
to `refs/heads/NAME` when `ID` is the `[core] collection-id` of the media
repository. It does not check for a downgrade: a run can move a ref of the media
to an older commit.

## The objects of the media

The export makes one local pull for each collection, in the order of the first
operand of each collection. Each pull is at depth 0, with no signature check and
no timestamp check. It copies the `.commitmeta` of each commit, and the full set
of attachments of each commit as loose objects, with no ref ([Static deltas of
attachments](related-commits.md "Static deltas of attachments")). The full set
is the attachments that field 2 names, and the attachments of each attachment,
level by level ([Attachments in a local
pull](related-commits.md "Attachments in a local pull")). It copies no static
delta, no `delta-indexes/` entry, and no `summary.sig` of the source. On the
file system of the source, the pull can share an object by hardlink or reflink.
If the file system refuses the link, the pull copies the object.

## The summary of the media

After the pulls, the export writes the root summary of the media repository
([Summary --
`(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`")).
It removes an existing `summary.sig` and writes no new one, so the media summary
is unsigned. It writes no `ostree-metadata` anchor commit, also in a media
repository with a collection id. It writes no summary of an auth item
(`extensions/ostrya/summary/`). Field 0 holds the local refs. Each ref whose
collection is not the `[core] collection-id` of the media repository is in
`ostree.summary.collection-map`.

## The media finder

The media finder of the client finds the media repository on the mounted
volumes. On Linux, it reads the mount table of the process,
`/proc/self/mountinfo`, and refuses a table larger than 16 MiB. From each line,
it takes the mount point, field 5, and the file system type, the first field
after the `-` separator. Zero or more optional fields come before the separator.
The finder decodes the octal escapes of the kernel in both fields: `\040`
(space), `\011` (tab), `\012` (line feed), and `\134` (backslash). It skips a
line of another form. On a platform other than Linux, the finder finds no mount.

A mount hides each earlier mount at the same mount point. So for each mount
point, the finder uses the last line of the table with that mount point alone.
It applies the exclusions below and the probe to that line. The order of the
mounts is the table order of these last lines.

The finder skips these mounts before it makes a system call on their path:

- the root mount, `/`;
- the pseudo file systems `proc`, `sysfs`, `devtmpfs`, `devpts`, `cgroup`,
  `cgroup2`, `securityfs`, `debugfs`, `tracefs`, `bpf`, `pstore`, `mqueue`,
  `hugetlbfs`, `configfs`, `fusectl`, `autofs`, `binfmt_misc`, and `efivarfs`;
- the network file systems `nfs`, `nfs4`, `cifs`, `smb3`, `smbfs`, `ceph`, `9p`,
  `virtiofs`, `davfs`, `afs`, `glusterfs`, `fuse.glusterfs`, `fuse.sshfs`,
  `fuse.rclone`, `fuse.s3fs`, and `fuse.gvfsd-fuse`, so that a dead server
  cannot stop the scan.

The finder also finds media on a `tmpfs` whose directory has no bit `o+w`, on a
bind mount, and outside `/run/media/`. It opens the mount directory with
`O_PATH`, so the client needs the search permission alone on that directory. It
skips a mount whose directory it cannot open.

The finder also skips a mount whose directory any user can write: the mode of
the directory has the bit `o+w`, with or without the sticky bit. It reads the
mode with `fstat` on the `O_PATH` descriptor, before it reads `.ostree` on the
mount. A local user with no privileges can write a repository on such a mount,
for example on `/tmp` or `/dev/shm`. A `tmpfs` gets the mode `1777` when its
mount options set no `mode`, so the finder skips it. The finder records no
skipped candidate for such a mount.

On each other mount, the finder probes these candidates in this order:

1. each entry of `MOUNT/.ostree/repos.d/`, in the byte order of the names;
2. `MOUNT/.ostree/repo`;
3. `MOUNT/ostree/repo`;
4. `MOUNT/var/lib/flatpak/repo`.

The finder opens `MOUNT/.ostree/repos.d/` and each candidate relative to the
mount directory, with `openat2` and `RESOLVE_NO_XDEV`. The open follows a
symlink, but the path of the candidate must not leave the mount: a resolution
that crosses a mount point fails with `EXDEV`. A relative symlink in the volume
resolves. The finder ignores a candidate that does not exist. It also ignores a
candidate when a component of its path before the last component is not a
directory. The finder skips a candidate for these reasons:

- The path of the candidate crosses a mount point, a bind mount included. A
  btrfs subvolume is no mount point. So the finder takes a repository in a btrfs
  subvolume of the mount, although its `st_dev` is not the `st_dev` of the mount
  directory.
- The candidate has the device and the inode of the client repository.
- The finder cannot read the candidate: the open of the directory, the read or
  the parse of its `summary`, or the open of the repository fails. The finder
  reads `summary` with the same rules as each other read of a summary in Ostrya
  ([How the command writes the
  summaries](auth-summaries.md "How the command writes the summaries")): the
  open follows no symlink and does not block, and the finder refuses a file that
  is not a regular file. It opens the repository only for a candidate whose
  summary lists a collection ref. It opens it in the strict open mode
  (`Repo::open_at_strict`), so the open reads no remotes directory.
- The summary lists no collection ref, or the candidate has no `summary`.

A summary lists a collection ref when field 0 holds a ref other than
`ostree-metadata` and the summary states a collection id
(`ostree.summary.collection-id`), or when an entry of
`ostree.summary.collection-map` holds a ref. The first case includes the media
of the tool in a destination with a collection id. It also includes a repository
with a collection id and local refs, for example a system repository at
`MOUNT/ostree/repo`. The finder skips a repository whose field 0 holds only its
anchor ref `ostree-metadata` and whose collection map holds no ref, because the
import takes no ref from it.

The media repository of a mount is the first candidate that the finder does not
skip. The finder probes no later candidate of that mount. A mount with no such
candidate holds no media.

Candidates with the same device and inode are one media repository, at the path
of the first one in the order of the mount table. So a volume that is mounted at
two paths gives one media repository. A candidate with the device and the inode
of a media repository that the finder found before ends the probe of its mount,
and the finder reads no summary of it. When the finder finds one media
repository, it keeps the open repository and the summary bytes that it read.

The finder accepts exactly one media repository. When it finds none, it gives
`Error::MediaNotFound` with each candidate that it skipped, and the reason for
each. When it finds more than one, it gives `Error::AmbiguousMedia` with the
path of each, in the order of the mount table.

The caller can give a directory in place of the mount table. Then the finder
probes that directory alone, with the same candidates and checks, and reads no
mount table. The directory need not be a mount point. The finder also probes the
directory when any user can write it. The path of each candidate must not cross
a mount point, by the rule of `RESOLVE_NO_XDEV` above. The finder still skips
the client repository. A directory that the finder cannot open is an error.

## The import from the media

`Repo::import_media` finds the one media repository with the media finder, and
pulls collection refs from it into the client repository.

A ref `(ID, NAME)` is on the media when the ref files of the media repository
and its `summary` both list it. `Repo::list_collection_refs_in` of the media
repository reads the ref files. A ref entry that is a FIFO or a socket lists no
ref ([The ref listing](ref-listing.md)). For a collection that only operands
`NAME` and `@ID:NAME` select, `Repo::list_collection_refs_in` reads the ref
files of these names alone.

The summary lists the refs of `ID` in field 0 when it states the collection id
`ID` (`ostree.summary.collection-id`), and else in the first entry of `ID` in
`ostree.summary.collection-map`. The import ignores the ref `ostree-metadata` in
field 0, because it is the anchor ref of the media repository. The import
ignores an entry of the collection map for the collection id that the summary
states. The first entry of a name counts. The import ignores a name that fails
the ref-name rule.

The commit of a ref is the commit that the summary lists, so a stale summary
pins an old commit. The timestamp of a ref is the `ostree.commit.timestamp` that
the summary lists. The import parses the summary bytes that the finder read. It
reads no `summary.sig`: the media summary is unsigned.

The operands of the import:

- `NAME` is the ref `(OWN, NAME)`, where `OWN` is the `[core] collection-id` of
  the client. If the client has no collection id, the import refuses the
  operand.
- `@ID:NAME` is the ref `(ID, NAME)`.
- The prefix `@ID:` is each ref of `ID` on the media, in the byte order of the
  names.
- `NAME#ENTRY...` and `@ID:NAME#ENTRY...` are revision chains: the ref `NAME` or
  `@ID:NAME`, then one or more entries, each after a `#` ([Revision
  syntax](../object-store-layout.md "Revision syntax")). The ref is the base of
  the revision chain, and the commit of the ref on the media is the base commit.
- The import refuses `REMOTE:NAME`, also with entries.

In the library, each operand `NAME` and `@ID:NAME` is a `RevChain` of
`MediaImportOptions::refs`, and an operand with no entry is a revision chain
with no entry. The import refuses a revision chain whose base is not a ref name:

- a base that is a commit checksum;
- a parsed base of 1 to 63 lowercase hex characters, which is an abbreviated
  checksum;
- a base with `^`;
- a base that is a remote ref.

The error is `Error::InvalidRefspec` with the text of the revision chain.
`RevChain::from_ref` makes the revision chain of a ref whose name is a run of
hex characters. `ostrya media import` reads the text before the first `#` of an
operand as a ref, so each `NAME` is a ref name.

The import takes the refs of the operands `NAME` and `@ID:NAME` first, in order,
and then the refs of each prefix. The import takes each ref one time: an operand
that occurs two times, and a ref that a prefix and an operand both name. `NAME`
and `@OWN:NAME` in one run name one ref, and the import refuses them, also when
the two operands have entries. With no operand, the import takes each ref on the
media whose collection has a matched remote, in the byte order of the collection
ids and then of the names. It ignores each other collection.

The revision chains of one ref are one ref of the import, with one pull. Two
revision chains of one ref with the same entries count one time. The import
takes the commit of a ref complete when an operand with no entry names the ref,
when a prefix `@ID:` selects it, and when the import has no operand. A ref that
only revision chains with entries name is taken by its paths alone.

The matched remote of a collection `ID` is the first remote, in the byte order
of the names, whose `collection-id` is `ID`. If no remote has that
`collection-id`, it is the first remote whose `mirrored-collection-ids` holds
`ID`. The import ignores a remote whose name or `collection-id` is not valid. A
remote with no `collection-id` does not match by the collection id of its
summary: the import reads no summary of a remote.

The import makes these checks before its first pull, so a refusal writes no ref:

- Each operand is valid. The import checks the operands in order. For each
  operand, it checks the base of the revision chain, then the collection id of
  the client for an operand `NAME`, and then that no other form of an earlier
  operand names the same ref. A `RevChain` holds a valid ref name, so the import
  gives no error for the name of a ref. The import makes these checks before it
  reads the media.
- Each collection of an operand has a matched remote. The import makes this
  check before it reads the media.
- The finder finds exactly one media repository.
- The media summary parses, and each ref with a valid name of a collection that
  the import reads has an `ostree.commit.timestamp` of type `t` in the summary.
  The error is `Error::InvalidFormat`.
- Each operand `NAME` and `@ID:NAME` names a ref on the media, and each prefix
  `@ID:` names at least one ref on the media. The error of a missing ref is
  `Error::RefNotFound` with the text `@ID:NAME` or `@ID:`.
- The trust of the matched remote of each ref that the import pulls resolves.
  The import reads no trust for an unchanged ref, or for a ref whose current ref
  it cannot read.

The import checks the commits of a collection with the trust of its matched
remote: `gpg-verify`, `sign-verify`, the keyrings, and the trust group of
`trust=NAME`. It checks no summary, whatever the keys `gpg-verify-summary` and
`sign-verify-summary` hold.

When the trust checks no commit signature, the import checks the GPG signature
of each commit. It uses the keys of a pull from the remote with
`gpg-verify=true`:

- the keyring of the remote, or the keyrings of the global trusted-keyring
  directory when the remote has no keyring of its own;
- the keyrings that `gpgkeypath` names.

The `ostree` command checks the GPG signature with the keyring of the remote
alone, so a key of `gpgkeypath` also verifies a commit in Ostrya. The `ostree`
command ignores `sign-verify`, and Ostrya checks it. When the trust checks no
commit signature, a build without the feature `verify-gpg` refuses each ref that
the import pulls. The text of the refusal names the feature.

The import writes the ref `@ID:NAME` to `refs/mirrors/ID/NAME`, or to
`refs/heads/NAME` when `ID` is the `[core] collection-id` of the client. The
current ref of `@ID:NAME` is the ref of the client at that place. A directory at
that place, or a path to that place through a file, fails the read of the
current ref.

If the client has no ref at that place, and the `collection-id` of the matched
remote `R` is `ID`, the current ref is `refs/remotes/R/NAME`. A remote that
matches through `mirrored-collection-ids` alone gives no current ref. A remote
ref whose commit the client does not store gives no current ref. Under the
`[core] collection-id`, the import reads no ref under `refs/remotes/`.

A ref is unchanged when its current ref holds the commit of the media, and the
client holds each of these commits with no `.commitpartial` marker:

- For a ref that the import takes complete, the commit of the media. The import
  checks the marker alone, and does not read the commit object. So a current ref
  whose commit the client does not store is unchanged.
- For each revision chain with entries, the final commit of its path. The import
  resolves the path in the client from the commit of the media: it reads the
  commit object of each commit of the path, and field 2 of each commit before
  the final commit.

The import does not pull an unchanged ref, and writes no ref for it. When the
current ref of an unchanged ref is `refs/remotes/R/NAME`, the client has no ref
`@ID:NAME`, and the revision chain `R:NAME#ENTRY...` names each path of the ref.
If one of these commits has a marker, or if the resolution of a path fails, the
import pulls the ref, and the pull reports each error. An example is a path
whose commit the client does not hold.

For each other ref, the import makes one local pull from the media repository,
with its own transaction. The pull is at depth 0, and reads no static delta. For
a ref that the import takes complete, it copies the `.commitmeta` of the commit,
and the full set of attachments of the commit as loose objects ([Attachments in
a local pull](related-commits.md "Attachments in a local pull")). The
`ostree.collection-binding` of the commit must state `ID`, and the ref-binding
check applies. The pull refuses a commit whose timestamp is older than the
timestamp of the commit of the current ref. In this case, the `ostree` command
moves the ref back.

If the current ref is the ref at the place that the import writes, and the
client does not store its commit, the pull refuses the ref. The pull also
refuses a commit whose timestamp is not the timestamp that the summary lists for
the ref.

For each revision chain with entries, the pull takes the path as a local pull of
a revision chain operand does. The base commit gets each check above: the
signatures, the bindings, and the timestamps. The pull reads the commit object
of each commit after the base from the client, or else from the media
repository. It hashes each commit object that it reads from the media
repository. It checks no signature and no binding of these commits. The callback
`MediaImportOptions::on_step` gets each step after the base, before the
transaction of the pull opens, and can refuse the step. The pull copies the
commit object and the `.commitmeta` of each commit of the path. Then it copies
the final commit complete, with its full set of attachments. The media
repository must hold the final commit complete, unless the client holds it
complete. If the import does not take the ref complete, the base commit and each
commit between the base commit and the final commit keep their `.commitpartial`
markers, with no tree, and the pull copies no other attachment of them. A commit
that the client holds complete before the pull stays complete. The pull writes
the ref at the base commit, so the ref keeps the path, and
`Repo::resolve_rev_chain` reads the path from the ref. The import has no hold
ref.

If the read of the current ref fails, the import refuses its ref. If the pull
fails, the import also refuses the ref. Examples are a media repository that
does not hold a commit of a path, and a step that the callback refuses. The
import then continues with the next ref. The result of the import holds the
written refs, the unchanged refs, and each refused ref with its error. A ref
that the import pulls is a written ref, also when the pull writes the ref again
with the commit that the ref held. The result also holds the path of each
revision chain with entries of a written ref and of an unchanged ref: the base
commit, each step, and the final commit, with the state of each commit. The base
of each path is the collection ref `@ID:NAME`, also for the `[core]
collection-id` of the client, and also for an unchanged ref whose current ref is
`refs/remotes/R/NAME`. The import also reads a media repository on a read-only
mount. The import writes no summary of the client. `ostrya media
import` writes the summaries of the client under `[core] auto-update-summary`
after the last pull ([How the command writes the
summaries](auth-summaries.md "How the command writes the summaries")).

## The file systems of the media

A removable volume often has a vfat or an exFAT file system. These file systems
keep no POSIX modes, no owner, no hardlink, no symlink, and no xattr. The export
writes an `archive` repository, which needs none of these. The calls on such a
volume give these observed results:

- `O_TMPFILE` fails with `EOPNOTSUPP`, and the write path uses a named temporary
  file.
- `linkat` fails with `EPERM`, and the pull copies the object.
- `fchmod` returns `0`. The mount options `fmask` and `dmask` set the mode of
  each file and each directory. With a mask that removes the bits of the group
  and of the other users, for example `fmask=0177,dmask=0077`, the owner of the
  mount alone can read the media repository.
- The record locks of `fcntl`, `fsync`, `syncfs`, and `rename` over a file
  operate.

FAT32 refuses a file of 4 GiB or more, so an object of that size cannot go onto
a FAT32 volume. vfat and exFAT ignore case when they compare names. The names of
the objects are lowercase hex. Two ref names that differ in case alone name one
file.
