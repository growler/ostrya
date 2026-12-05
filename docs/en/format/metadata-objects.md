# Metadata object formats (GVariant type strings, verbatim) {#format-metadata-objects}

## Commit -- `(a{sv}aya(say)sstayay)`

0. `a{sv}` metadata dict.
1. `ay` parent commit checksum: 32 raw bytes, empty array for a root commit.
2. `a(say)` related objects. The port uses this field for the attachments of a
   commit. Each entry is a name and the 32 raw bytes of the checksum of a
   commit. The name is not empty. By convention, it has the form
   `<class>/<name>`, for example `container/fe` or `boot/uki`. The `ostree`
   command writes an empty array. The port writes the entries sorted by name in
   byte order, with no name two times, so one set of entries gives one commit
   checksum. The commit write of the port accepts an attachment that has
   attachments of its own. It refuses an attachment that the repository or the
   writing transaction does not hold complete. The check is shallow: it reads no
   attachment of an attachment. An attachment can have a parent.
3. `s` subject (empty string if none).
4. `s` body (empty string if none).
5. `t` timestamp, seconds since Unix epoch UTC, big-endian.
6. `ay` root dirtree checksum, 32 raw bytes.
7. `ay` root dirmeta checksum, 32 raw bytes.

The metadata dict is an array of key-value tuples. It holds the entries in the
order that its writer produced, and this order is part of the commit checksum.
The port serializes the dict in insertion order. A caller that reproduces a tool
commit gives the keys in the order of the tool (`conformance/cli-behavior.md`,
"CLI output formats", `commit`, "The commit metadata"). A reader finds a key by
name, in any slot. A name can occur twice, and a lookup by that name finds the
first entry.

These metadata keys are well known:

- `version` (`s`), the only key without the `ostree.` prefix.
- `ostree.architecture` (`s`).
- `ostree.ref-binding` (`as`) and `ostree.collection-binding` (`s`).
- `ostree.endoflife` and `ostree.endoflife-rebase` (`s`).
- `ostree.source-title` (`s`).
- `ostree.linux` (`s`) and `ostree.bootable` (`b`).
- `ostree.composefs.digest.v0` (`ay`, see "composefs").
- `ostree.sizes` (`aay`).

The commit write of the port adds neither binding key. The caller supplies them
as normal metadata entries. For example, `commit -b` writes
`ostree.ref-binding`. `commit -b @ID:NAME` writes `NAME` in `ostree.ref-binding`
and `ID` in `ostree.collection-binding`. A commit whose refs are local refs
writes the `[core] collection-id` of the repository in
`ostree.collection-binding`, if the config sets one.

`ostree.linux` and `ostree.bootable` mark a commit that holds a kernel.
`ostree.linux` holds the name of the directory under `/usr/lib/modules` that
holds the kernel, and `ostree.bootable` holds true. `commit --bootable` writes
the two together (`conformance/cli-behavior.md`, "CLI output formats",
`commit`).

### The `ostree.sizes` key

The value type is `aay`. Each entry is a packed byte buffer:

```
[32 bytes checksum][varuint64 compressed size][varuint64 unpacked size][1 byte objtype]
```

The entries are sorted by the raw 32-byte checksum, read as a byte string. The
hex form gives the same order. Each varuint64 is protobuf-style LEB128
(little-endian base-128, the high bit is the continuation flag). The encoding is
canonical: each value has one minimal form. A reader refuses a multi-byte form
whose last byte is `0x00`, which adds no value bits, so unpack-then-pack of an
entry is byte-identical. Some commits hold entries without the objtype byte. A
reader accepts such an entry.

Over a single tree source, the key holds an entry for each object that the
commit reaches. These are the content objects, the dirtree objects, and the
dirmeta objects. The trailing byte of each entry holds the type of its object
(`File`=1, `DirTree`=2, `DirMeta`=3). The commit object has no entry, because it
does not exist when the key is computed. The writer appends the key after every
other entry of the dict. `conformance/cli-behavior.md`, "CLI output formats",
`commit`, states which objects the key holds over a source list, and the order
of the keys in the dict.

Each entry holds two sizes:

- The compressed size is the size of the file of the object under `objects/`.
  For a content object, this is the `.filez` size.
- The uncompressed size (the second varuint64) is the logical `st_size`. This is
  the payload length of a regular file and the target length of a symlink.

For a metadata object, each size is its serialized length. The two sizes are
equal, because a metadata object is stored uncompressed ("Repository modes and
on-disk storage"). The compressed size of a content object can be larger than
its uncompressed size.

This is a decoded key from `commit --generate-sizes` over a tree of four
directories, one symlink, and three regular files. The last column gives the
length of each entry in bytes. The 20000-byte file of random bytes stores 20044
bytes:

```
checksum (first 8 bytes)   compressed  unpacked  type          length
0cad59c0775ee80f...        80          80        2 dirtree     35
1b6ba70951395486...        12          12        3 dirmeta     35
1c16bd4554d0fb08...        41          51        1 file        35
6e340b9c...                1           1         2 dirtree     35
6e4aa995...                145         145       2 dirtree     37
8c7b8dd4...                36          2         1 file        35
8d81d4ff...                148         148       2 dirtree     37
abadce0d...                48          12        1 file        35
fe657422...                20044       20000     1 file        39
```

The bytes of the first entry:

```
0c ad 59 c0 77 5e e8 0f 24 1e c8 58 2d 9c 1e 64
6b 4f b5 59 8c 1a 6e 7a 9e 09 7a 61 20 d4 41 b5   32 checksum bytes
50                                                compressed = 80
50                                                unpacked   = 80
02                                                dirtree
```

Only an archive-mode repository writes `ostree.sizes`. The compressed size is
the `.filez` size, so the key is the only commit-metadata field that depends on
the storage. Observed behavior: in a bare or bare-user repository, `commit
--generate-sizes` writes no key and no warning. The commit checksum is then the
same as without the option. In an archive repository the option adds the key and
changes the commit checksum. A commit thus has one checksum in all modes only
when the archive side has size generation off.

The compressed size records the output of the writer's DEFLATE encoder. Two
writers agree on the key only where their compressed payloads have equal lengths
(`conformance/cli-surface.md`, "P2", `commit`).

## Dirtree -- `(a(say)a(sayay))`

0. `a(say)` files: (filename `s`, content checksum `ay`=32 bytes), sorted by
   filename with byte-wise comparison.
1. `a(sayay)` dirs: (dirname `s`, dirtree checksum `ay`=32, dirmeta checksum
   `ay`=32), sorted by dirname with byte-wise comparison.

The sort order is mandatory for reproducible checksums. Each list is strictly
sorted, so a name occurs at most once in one list. The two lists are
independent, so the format lets one name occur in both lists. The port refuses
these dirtrees:

- A list that is not strictly sorted.
- A name that is empty, `.`, or `..`, that holds `/`, or that is not valid
  UTF-8. This is the path-traversal defense.
- A name in both lists. The write path and the owned parse refuse it. The
  borrowed read iterators read each list alone.

`conformance/cli-surface.md`, "P1", records how the tool reads a name in both
lists.

## Dirmeta -- `(uuua(ayay))`

0. `u` uid (big-endian).
1. `u` gid (big-endian).
2. `u` mode, full `st_mode` including `S_IFDIR` (big-endian).
3. `a(ayay)` xattrs, sorted by name.

A dirmeta has no rdev field and no symlink field.

## File content object header

A content object (`.file` or `.filez`) is a header GVariant and a payload.

Uncompressed stream header `(uuuusa(ayay))`, for bare-mode streams and for the
checksum: 0. `u` uid (BE), 1. `u` gid (BE), 2. `u` mode (BE), 3. `u` rdev (must
be 0), 4. `s` symlink target (empty for an object that is not a symlink), 5.
`a(ayay)` xattrs (sorted).

Compressed archive header `(tuuuusa(ayay))`, stored on disk in archive mode. Its
field 0 is `t`, the uncompressed size (BE). Fields 1 to 6 hold the six fields of
the uncompressed header, in the same order.

A parse refuses an rdev that is not 0 and a mode that is not a regular file or a
symlink.

On-disk framing of a content stream (the length-prefixed header):

```
[4 bytes BE u32: variant length][4 bytes 0x00 padding to 8-byte align][header variant bytes]
```

The 4-byte NUL pad aligns the variant to 8 bytes for a memory map.

The raw payload of a regular file comes directly after the framed header. In
archive mode the payload is raw DEFLATE. A bare-mode object stores the payload
alone, with no framing. The framing exists in a stream and in the checksum
input.

## bare-user metadata xattr -- `(uuua(ayay))`

The value of the `user.ostreemeta` xattr on a `.file` object in bare-user mode.
The layout is the dirmeta layout.

## Detached commit metadata (`.commitmeta`) -- `a{sv}`

A bare dict, with no tuple around it. It is not part of the commit checksum. It
is a separate loose file, it is mutable, and it holds the signatures. A write
with no metadata gives a zero-length file, which deletes the metadata. "Signing
details" lists the signature keys and their values. The key `ostrya.related` of
the port holds the supplements of the commit ("Related commits").
