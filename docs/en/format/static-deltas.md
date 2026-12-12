# Static delta wire format {#format-static-deltas}

Type strings (verbatim):

```
PART_PAYLOAD_FORMAT_V0  (a(uuu)aa(ayay)ayay)
    modes a(uuu), xattrs aa(ayay), raw-data-source ay, operations ay
META_ENTRY_FORMAT       (uayttay)
    version u, part-checksum ay, size t, usize t, objtype+csum array ay
FALLBACK_FORMAT         (yaytt)
    objtype y, checksum ay, compressed-size t, uncompressed-size t
SUPERBLOCK_FORMAT
    (a{sv}tayay(a{sv}aya(say)sstayay)aya(uayttay)a(yaytt))
    metadata a{sv}, timestamp t (BE), from ay, to ay, to-commit,
    recursion array ay (always empty), meta-entry array, fallback array
SIGNED_FORMAT           (taya{sv})
    magic t (0x4F535453474E4454 "OSTSGNDT"), superblock bytes ay, signatures a{sv}
```

## Part framing

A part file is `(y@ay)` before decompression: one compression byte, then the
body. The byte is 0 for no compression, or `x` for xz (lzma). A writer uses `x`
alone. A reader accepts 0 and `x` alone.

The xz block header of a part states a dictionary size. This size sets the
memory of the xz decoder. The generators of the tool and of Ostrya write parts
that state a 32 MiB dictionary. In `apply-offline`, in a pull, and in `show`,
Ostrya decompresses each xz part with a decoder memory limit of 128 MiB. It
refuses a part whose xz stream needs more.

A `PART_PAYLOAD_FORMAT_V0` payload of `n` bytes ends with three framing offsets
of `z` bytes each. `z` is the offset width of a GVariant container of `n` bytes
(1, 2, 4, or 8). Read from the end, the offsets state the end of the mode table,
of the xattr table, and of the data-source blob. The operation stream runs from
the end of the blob to `n - 3z`.

The counts and the sizes come from these offsets:

- The mode count is the end of the mode table divided by 12.
- The blob size is the end of the blob less the end of the xattr table.
- The operation size is `n - 3z` less the end of the blob.
- The xattr count is 0 for an empty table. For a table of `x` bytes, `w` is the
  offset width for `x` bytes. The last `w` bytes of the table state where the
  framing of the table starts. The count is `x` less that value, divided by `w`.

A reader that streams the payload reads it to the end to find the framing. Then
it reads again the parts of the tables and the operations that it did not keep.

## Superblock fields

The metadata dict starts with the `ostree.endianness` byte, `l` on a
little-endian host (see [Endianness](static-deltas.md "Endianness")). The inline
parts follow in part order (see [Inline
parts](static-deltas.md "Inline parts")). If the target commit has detached
metadata, a copy of it follows last, under the key
`deltas/<fanout>/<rest>/commitmeta`. The key is the relative directory of the
delta in modified base64 with `/commitmeta` appended, also on macOS, where
Ostrya stores the delta under hex names ([Static delta
directories](object-store-layout.md "Static delta directories")). The value is
the `a{sv}` of the `.commitmeta` file.

Observed behavior: a tool pull checks a commit that a delta delivers against
this copy. It does not check the commit against the `.commitmeta` that it
fetches and stores.

The tool writes the wall-clock time of the generation as the timestamp.
`SOURCE_DATE_EPOCH` does not pin this time. Ostrya writes the current time,
unless the caller gives `DeltaOptions::timestamp`.

`from` is an empty `ay` for a from-scratch delta. The version field of a
meta-entry, the delta part version, is 0. The objtype+csum stride is 33 bytes: 1
objtype byte and 32 checksum bytes.

The `SIGNED_FORMAT` magic is the eight ASCII bytes `OSTSGNDT`:
`0x54444E475354534F` read as a little-endian `t`, and `0x4F535453474E4454` read
big-endian. A superblock file that starts with the magic is a signed envelope.
The `ay` that it wraps holds the raw `SUPERBLOCK_FORMAT` bytes, the payload that
the signatures cover. The trailing `a{sv}` holds the signatures under the key of
each engine, for example `ostree.sign.ed25519 -> aay`, as in commit and summary
signing. An unsigned delta stores the raw `SUPERBLOCK_FORMAT` bytes.

## Inline parts

`static-delta generate --inline` puts each part into the metadata dict, under
the key `deltas/<fanout>/<rest>/<i>`. The key is the relative directory of the
delta in modified base64 with the part number appended. The value is a `(yay)`
variant that holds the exact bytes of the part file, the compression byte and
the body. The `size` of the meta-entry is the length of these bytes. Under
`--filename` the key also starts with the directory of the delta in modified
base64, relative to the repository root. The tool writes no part file at the
repository location, and no part file under `--filename`.

The parts are in insertion order with no string sort: `/0` to `/12` over a
13-part delta. An inline part applies also when a part file of the same number
is present.

Observed behavior: the tool applies an inline superblock beside a `0` file of
arbitrary bytes with exit status 0, and its `fsck` passes. The tool pulls an
inline delta over HTTP and requests the superblock alone.

Ostrya reads an inline part in `apply-offline`, in a pull, and in `show`. It
checks the part against the size and the checksum of its meta-entry before it
decompresses it. It refuses a value under a part key that is not a `(yay)`
variant. An inline superblock is as large as its parts. Ostrya reads and writes
a superblock of 128 MiB at most.

## Object delivery

The superblock embeds the target commit object whole, in the
`(a{sv}aya(say)sstayay)` field. No part carries it. Its serialization hashes to
the `to` checksum. A part produces each other object, except a fallback object.
The meta-entry of a part carries the ordered objtype+csum array. The operation
stream produces the objects in that order. The object type at the current
position selects how an operation decodes.

The `part-checksum` is the SHA-256 of the part file on disk, the `(y@ay)`
framing bytes. A fallback object travels outside the parts as a plain loose
object. A reader takes the fallback array as the superblock lists it, with no
threshold. An offline application requires each fallback object to be present
already.

A delta carries its target commit alone, and no field of the superblock names an
attachment. A pull of Ostrya looks for one delta for each attachment of the
commits that it moves, as for a target ([Static deltas of
attachments](extensions/related-commits.md "Static deltas of attachments")).

An offline application of Ostrya reads field 2 of the target commit before it
writes an object. It refuses the delta if an entry of the field is defective, or
if an attachment is not complete in the repository. The refusal writes no
object.

The check is shallow: it reads no attachment of an attachment. The check also
runs if the repository holds the target. The check accepts entries that are not
sorted by name, and two entries with one name. As a result, offline media carry
one delta for each attachment, and the deltas of the deepest attachments apply
first.

## Fallback selection

The generator makes an object a fallback when its compared size is at least the
threshold of `--min-fallback-size`. Otherwise, it puts the object into a part.
The unit is the decimal megabyte, 1,000,000 bytes. The default is 4, so the
default threshold is 4,000,000 bytes. An object whose size equals the threshold
is a fallback. The generator reads the value as a whole number of megabytes. The
value 0 turns fallbacks off.

Observed behavior: over a commit that holds one 5,000,000-byte object,
`--min-fallback-size=0.1` reports `Number of fallback entries: 0`, and
`--min-fallback-size=1` reports 1. `--min-fallback-size=0` packs the object:
`PartMeta0: nobjects=3 size=5000405 usize=5000055`.

The compared size is the file header variant of the object, plus seven bytes,
plus the content. The seven bytes are the same for each header shape. As a
result, the offset table of the header is part of the compared size, and the
constant does not change with the header size. The on-disk content-stream
framing is eight bytes, a big-endian `u32` length and four NUL bytes. This
framing is one byte more than the seven bytes of the compared size.

Observed behavior: at a 4,000,000-byte threshold, the tool packs 3,999,974 bytes
of content, and 3,999,975 bytes is a fallback. The overhead, the threshold less
3,999,975, is 25 bytes. This is the 18-byte header of a `uid=gid=0` regular file
with no xattr, plus 7. The same offset holds at other thresholds, for example
2,000,000. At a 1,000,000-byte threshold, the switch points are:

- 999,974/999,975 for the same 18-byte header, an overhead of 25.
- 999,953/999,954 for a file with one 8-byte xattr and a 39-byte header, an
  overhead of 46.
- 999,658/999,659 for a file with a 300-byte xattr, an overhead of 341. Its
  334-byte header crosses the GVariant offset-width boundary.

Ostrya compares the same size (`FALLBACK_FRAMING` in `deltagen.rs`). The test
`the_fallback_threshold_classifies_an_object_as_the_tool_does` compares the
fallback count of the two generators on the two sides of the boundary.

The compressed size of a fallback entry is the on-disk size of the loose object
in the source repository. The uncompressed size is the content size alone, with
no header. Observed behavior: for a 5,000,000-byte object in an archive
repository, the entry states 5,001,564 bytes (the size of the `.filez` file) and
5,000,000.

## Part meta-entry sizes

`usize` is the uncompressed payload of the part, summed over its objects. A
metadata object adds its serialized length, and a regular file adds its content
length. The generator of the tool leaves the target of a symlink and the file
header out of `usize`. The generator of Ostrya also counts the target length of
each symlink.

`size` is the on-disk byte size of the part file, compression byte included. It
is the length that the part checksum covers, and the field that bounds a part.

For a part of splices alone, the `usize` of the tool is the size of the
data-source blob less the symlink targets in it. This rule does not apply to a
rollsum or bspatch part, because the blob of such a part holds patch streams.
Observed behavior:

- A from-scratch part of a 300,000-byte file, a 6-byte file, a 1-byte symlink
  target, and two metadata objects reports `usize=300129` and `blobsize=300130`.
- A part with one 8,192-byte file and its one-entry dirtree (41 bytes, with
  dirmeta 12) reports `usize=8233`.
- A part of two 1,000,000-byte splices reports `usize=2000000`.

The `usize` of the tool is less than the size of the part payload. Observed
behavior: a from-scratch part of three files (8,192, 20,000 and 6 bytes), one
symlink, and three metadata objects reports `usize=28453`. Its payload
decompresses to 28,531 bytes. These bytes hold the data-source blob (28,462,
which holds the 9-byte symlink target), the operation stream (38), the mode
table (24), the xattr table, and the tuple framing.

## Part packing

The tool starts a new part when the next object makes the payload larger than
`--max-chunk-size`. The unit of `--max-chunk-size` is the decimal megabyte, and
the default is 32 (32,000,000 bytes). Metadata objects come before content
objects.

Observed behavior: `--max-chunk-size=2` over five 1,000,000-byte objects gives
payloads of 1,000,218 (the two metadata objects and one file), 2,000,000, and
2,000,000.

A meta-entry names the contents of its part. As a result, a delta applies with
any part boundaries, and the boundaries change only the size of the delta.

## Diff-source pairing

The tool pairs a modified content object with the object at the same path in the
source commit. The tool does not pair a file that was renamed and edited
(`modified: 0`), and the file travels whole. The tool also skips the pair when
the two sizes differ by a large ratio. The exact ratio is not measured. The
observed values below bound it. For a pair, the tool uses rollsum chunking if
chunking finds a shared chunk. If chunking finds no shared chunk, the tool uses
bsdiff.

Observed behavior: a 40,000-byte object pairs after it grows to 40,800 or 56,000
bytes. It does not pair after it grows to 59,600 or shrinks to 26,800. An
8,192-byte object whose chunking matches 1,133 bytes uses rollsum. A 1,024-byte
object with a small edit uses bsdiff.

Ostrya pairs by path alone. It has no size-ratio rule.

## Opcodes

The opcodes are ASCII bytes: `S` open-splice-and-close, `o` open, `w` write, `r`
set-read-source, `R` unset-read-source, `c` close, `B` bspatch. The operands are
LEB128 varints. An offset is an absolute byte offset into the raw-data-source
blob of the part. The exception is the offset of a `w` while a read source is
set (between `r` and `R`), which reads the read-source object. The `c` (close)
opcode takes no operand. It checks that the SHA-256 of the produced object
equals the expected checksum. The operands, as the tool writes them:

- `S` for a metadata object (dirtree/dirmeta): `(length, offset)`. It splices
  `length` bytes at `offset` in the data source as the serialized object, and
  closes it.
- `S` for a content object (file/symlink): `(mode-index, xattr-index, length,
  offset)`. The mode and xattr tables supply the metadata of the object. A
  symlink (mode `S_IFLNK`) takes the spliced bytes as its target, and a regular
  file takes them as its content.
- `o` (open) for a content object: `(mode-index, xattr-index, output-size)`.
- `r` (set-read-source): `(offset)`. The 32 bytes at `offset` in the data source
  are the checksum of a source object. The content of that object is the read
  source for the next `B` or `w` operations.
- `R` (unset-read-source): no operand.
- `B` (bspatch): `(stream-offset, stream-length)`. The bspatch stream is
  `stream-length` bytes at `stream-offset`, which is the preceding `r` offset
  plus 32. The stream applies against the read source to fill the open object.
  Then `c` closes the object.
- `w` (write, rollsum): `(length, offset)`. It appends `length` bytes to the
  open object, read at `offset` in the current source. If a preceding `r` set a
  read source, the current source is the read-source object. Otherwise, the
  current source is the data source of the part. The operation writes the output
  forward only. As a result, the destination is the implicit output cursor, and
  the operands carry only the read offset. A `w` with a read source set copies
  an unchanged content-defined chunk out of the source object. A `w` with no
  read source writes a changed run from the payload.

The tool emits `w` for from->to deltas of larger objects. The stream of a
rollsum object is `o`, then `r`/`w`.../`R` groups interleaved with payload `w`
operations, then `c`. The tool emits one `r`/`R` pair for each contiguous run
that it copies out of a source object. As a result, an object made from
scattered runs names the same source checksum once for each run. For example, a
4 MiB object with forty scattered 512-byte edits carries 41 `r` operations and
41 `R` operations against one source object.

The embedded bspatch stream is in the bsdiff patch format. Its three streams are
interleaved and stored uncompressed. xz compresses the enclosing part as a
whole. The stream is a sequence of blocks. An application reads blocks until the
output reaches the size of the opened object. Each block holds a 24-byte control
block, then `diff-length` bytes, then `extra-length` verbatim bytes.

The control block is three signed 64-bit integers in bsdiff `offtin`
sign-magnitude little-endian encoding: `diff-length`, `extra-length`, and the
source `seek`. An application adds each `diff-length` byte, with wrap, to the
source byte at the current source position. After the block, the source position
advances by `diff-length` and then by `seek`.

## Endianness

The `t` size fields of the meta-entries and the fallbacks are in host byte
order. The `ostree.endianness` byte (`l`/`B`) in the superblock metadata states
that order. If the byte is missing, the tool finds the order with a size-ratio
heuristic. The superblock timestamp and the `(uuu)` mode triple are always
big-endian, whatever the byte states.

Under `B` the tool swaps four size fields: the `size` and `usize` of a
meta-entry, and the two sizes of a fallback. Nothing else changes.

Observed behavior: a delta generated with `--set-endianness=B` over a
5,000,000-byte fallback object holds 5,001,564 and 5,000,000 as big-endian `u64`
values. `static-delta show` prints 5001564 and 5000000. The `l` and the `B`
superblock of one delta differ in the endianness byte and in the four fields,
each byte-reversed. The timestamp and part `0` of the two deltas are the same.

The generator of Ostrya writes the byte and swaps the same four fields under
`DeltaEndianness::Big`.

An application reads one of the four fields, the `size` of a meta-entry, as the
upper limit for the read of a part. `static-delta show` reads all four fields.
If the byte states `B`, Ostrya swaps each field. Otherwise, it reads each field
as little-endian. No other read depends on the byte. As a result, a big-endian
delta applies through the same path.

An application reads the parts by name and checks the SHA-256 of each part. The
modes have a fixed big-endian form. The embedded commit is normal-form
little-endian.
