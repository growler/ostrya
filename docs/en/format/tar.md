# tar {#format-tar}

`ostree export` writes a plain filesystem tar of the tree of a commit. The
stream embeds no repository objects. The "ostree-in-tar" OCI format is a
separate `ostree-ext` (Rust) construct and is out of scope here.

Tar is a transport interface. Its contract is interoperability and round-trip
stability: GNU tar and the `ostree` tool read what the port writes, and the port
reads what they write. The bytes of the stream are outside the contract
(`conformance/cli-surface.md`, "P2", `export`).

Observed behavior: the stream of `ostree export` has these properties.

- The archive is old-GNU-format tar. The header magic field at offset 257 is
  `ustar\x20\x20\x00` (`ustar`, two spaces, and a NUL). The POSIX form is
  `ustar\x00` and the version `00`.
- The tree root is the member `./`. Each other member is a bare relative path
  with no `./` prefix. A directory member has a trailing slash.
- uid and gid are numeric. The octal mode field holds the permission bits alone,
  and the tar typeflag gives the type.
- Each member other than a hardlink member has the commit timestamp as its
  mtime, with a zero nanosecond part. Not observed: the mtime, the mode, and the
  owner in the header of a hardlink member.
- Identical content becomes hardlinks. The first member for a content object is
  written in full (typeflag `0`). A later member with the same content is a
  hardlink (typeflag `1`), and its link name is the first member. A symlink is
  typeflag `2`, with the target in the link name.
- The stream holds no PAX extended header and no xattr. A file that carries a
  `user.demo` xattr, committed without `--no-xattrs`, gives no `SCHILY.xattr.*`
  record in any encoding.
- On standard output the stream is padded up to a multiple of 10240 bytes, more
  than the two trailing zero blocks that POSIX requires. 8192 bytes of members
  give 10240 bytes, and 41472 bytes of members give 51200. A `-o` destination
  holds the members and the two zero blocks alone, with no record padding: the
  same two archives give 9216 and 42496 bytes. The shorter stream is the longer
  one with fewer trailing NUL bytes.
- In a directory, the non-directory entries come first in name order, then the
  subdirectories in name order. The members of each subdirectory follow it. The
  first member that the walk reaches for a content object is the one written in
  full.

`conformance/cli-behavior.md`, "The tar export options", states the four options
that shape this stream.

`Repo::export_tar` writes POSIX ustar and pax through the `smol-tar` writer. It
uses the member naming of `ostree export` (`./` root, bare relative names, a
trailing slash on a directory), numeric ownership, and the commit timestamp as
the mtime. It writes a regular file as a hardlink when an earlier member has the
same content checksum. It never writes a symlink as a hardlink. A hardlink
member header carries mtime 0, mode 0, and owner 0:0. The header blocks of one
member, its pax records included, are at most 128 KiB. A member with more header
bytes, for example from large xattr values, stops the export with an error.

The export writes each extended attribute of an entry as a `SCHILY.xattr.<name>`
PAX record with the exact value bytes. Thus an xattr-bearing tree survives an
export and an import. The record drops the terminating NUL of a stored xattr
name, and the import adds it again. The `ostree` tool imports a port export into
a byte-identical tree (the same dirtree and dirmeta objects).

`TarExportOptions` carries `subpath`, `prefix`, and `skip_xattrs`. `skip_xattrs`
drops every xattr record. The CLI adds `-o`. `conformance/cli-surface.md`, "P2",
`export`, records where the stream and the option values of the port part from
the tool.

`ostree commit --tree=tar=FILE` commits an arbitrary filesystem tar into the
repository. It resolves the hardlinks at the end of the import, and it can apply
the `/etc` -> `/usr/etc` convention.

## The tar import

The import name of a member drops one leading `./` and one leading `/`. A
directory member keeps its trailing `/`. The root member of the archive (`./`,
or `/` before the strip) gets the empty string. `--tar-pathname-filter` receives
this name, and the import places the member by it.

The import places each member under the directory that the tree already holds.
An earlier member of the same archive or an earlier source in the list can
create this directory. A member whose parent directory is absent is refused with
`error: No such file or directory: <name>`. The name is the own name of the
first absent ancestor. The tree root is not one of these ancestors. An archive
with no root member supplies no root metadata. `conformance/cli-behavior.md`,
"The tree sources", states when the commit then refuses.

Each member records the numeric ownership of its header. It also records the low
12 bits of its octal mode field, `mode & 0o7777`, under the file type that the
typeflag states. The import drops the higher bits, so a mode field that holds a
full `st_mode` records the permission part alone: `0120777` gives `0777`,
`0100644` gives `0644`, and `0040755` gives `0755`. The setuid, setgid, and
sticky bits are kept.

A symlink member follows the same rule. Its mode is the permission bits of the
header under `S_IFLNK`: header mode `0000` gives `l00000`, `0600` gives
`l00600`, `0755` gives `l00755`, `04777` gives `l04777`, and `07777` gives
`l07777`. GNU tar writes `0777` for every symlink member it packs, so an archive
from that writer carries that one value. The import reads the old-GNU, ustar,
and pax header forms alike: one archive written in the three formats commits to
one tree checksum. `--canonical-permissions` leaves the mode of a symlink as the
member set it, as the filesystem walk does, so each of these values stays
unchanged.

Observed behavior: the tool reads the member headers by these rules.

- A pathname and a link target must be valid UTF-8. The ustar name and prefix
  fields, a GNU long name, and a pax `path` or `linkpath` record follow the same
  rule. The tool refuses a member that breaks it, and writes no commit.
- The header of a symlink member holds no data. A symlink member whose size
  field is not 0 is refused: the tool reads the data block that follows as the
  next header, and reports a bad header checksum.
- A pax global header (typeflag `g`) changes no member. A `path` or a `size`
  record in it does not apply to the members that follow.
- An old-format member (no magic field) with typeflag `0` or NUL whose name ends
  in `/` is a directory.
- The user name and the group name of a header have no effect on the tree. A
  name that is not valid UTF-8 does not stop the import.
- Two `SCHILY.xattr.<name>` records of one member with the same name give two
  xattrs of that name in the file header. Both values are kept.

`conformance/cli-surface.md`, "P2", `commit`, records where the port parts from
the rule of the pax global header and from the last two rules. The port gives
the `uid`, `gid`, and `SCHILY.xattr.<name>` records of a global header to each
member that follows it. It refuses a user name or a group name that is not valid
UTF-8. It keeps the last value of two xattr records with the same name.

`Repo::import_tar_into` follows each other rule of this section. It reads into a
tree that an earlier source filled. So one archive composes with a filesystem
source and with a committed tree under one modifier.
`TarImportOptions::owner_uid` and `owner_gid` also set the owner of a parent
that the import creates and of the created root. `ostrya commit --owner-uid`
goes through the commit modifier and leaves these fields unset. The import
refuses a device node and a FIFO member, because a tree stores regular files,
symlinks, and directories alone.
