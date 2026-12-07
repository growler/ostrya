# A tour of the byte formats {#format-tour}

This page is for the implementer who reads the format reference for the first
time. It gives the reading order of the chapters and the chapter of each object
and each file of a repository. It then shows the bytes of one commit, of its
root dirtree, and of its root dirmeta, with a note for each field.

## Reading order {#format-tour-reading-order}

Read the chapters in this order:

1. [Foundational constants](constants.md) and [GVariant serialization
   rule](gvariant.md): the checksum size, the size limits, and the encoding of
   each metadata object.
2. [Object types](object-types.md) and [Metadata object
   formats](metadata-objects.md): the objects and their fields.
3. [Checksum computation](checksums.md): the name of each object.
4. [Repository modes and on-disk storage](modes.md), [Object store
   layout](object-store-layout.md), and [Write path](write-path.md): how a
   repository stores its objects and its refs.
5. [Summary and summary signature](summary.md), [Static delta wire
   format](static-deltas.md), and [Signing details](signing.md): the files that
   a pull reads.
6. The other chapters, by subject: [Commit modifier](commit-modifier.md),
   [Extended attributes](xattrs.md), [fs-verity](fs-verity.md),
   [composefs](composefs.md), [tar](tar.md), and
   [bare-split-xattrs](bare-split-xattrs.md).
7. [Ostrya extensions](extensions/index.md): the formats and the protocols that
   only Ostrya writes.

## The chapter of each object {#format-tour-objects}

- `.commit`: [Commit](metadata-objects.md "Commit -- `(a{sv}aya(say)sstayay)`")
  and, for the attachments, [Related commits](extensions/related-commits.md).
- `.dirtree`: [Dirtree](metadata-objects.md "Dirtree -- `(a(say)a(sayay))`").
- `.dirmeta`: [Dirmeta](metadata-objects.md "Dirmeta -- `(uuua(ayay))`").
- `.file` and `.filez`: [File content object
  header](metadata-objects.md "File content object header"), [Repository modes
  and on-disk storage](modes.md), and [Write path](write-path.md).
- The extended attribute `user.ostreemeta` of the `bare-user` modes: [bare-user
  metadata
  xattr](metadata-objects.md "bare-user metadata xattr -- `(uuua(ayay))`").
- `.commitmeta`: [Detached commit
  metadata](metadata-objects.md "Detached commit metadata (`.commitmeta`) -- `a{sv}`")
  and [Signing details](signing.md).
- `.tombstone-commit` and `.payload-link`: [Object types](object-types.md).
- `.file-xattrs` and `.file-xattrs-link`: [bare-split-xattrs
  mode](bare-split-xattrs.md).
- The name and the path of each object: [Checksum computation](checksums.md) and
  [Object store layout](object-store-layout.md).
- The composefs image of a commit: [composefs](composefs.md) and [The composefs
  image commit](extensions/composefs-image-commit.md).

## The chapter of each file {#format-tour-files}

- `config`: [Config
  file](object-store-layout.md "Config file (`<repo>/config`, GKeyFile / INI)")
  and [Configuration keys of Ostrya](extensions/config-keys.md).
- `refs/`: [Ref files](object-store-layout.md "Ref files") and [Ref name
  validation](object-store-layout.md "Ref name validation").
- `.lock` and `tmp/`: [Repository lock and
  staging](object-store-layout.md "Repository lock and staging").
- `.update.lock`: [The update lock](object-store-layout.md "The update lock").
- `state/`: [Commit-state
  markers](object-store-layout.md "Commit-state markers").
- `summary` and `summary.sig`: [Summary and summary signature](summary.md).
- `deltas/` and `delta-indexes/`: [Static delta
  directories](object-store-layout.md "Static delta directories"), [Static delta
  index files](object-store-layout.md "Static delta index files"), and [Static
  delta wire format](static-deltas.md).
- `extensions/ostrya/summary/`: [Summaries of auth
  items](extensions/auth-summaries.md).
- `extensions/ostrya/x509-crl/`: [X.509 chains](extensions/x509-chains.md).
- `<remote>.trustedkeys.gpg`: [GPG](signing.md "GPG").
- `gpgkeys.gpg`: [GPG](signing.md "GPG") for the format of a keyring, and
  [`gpgkeys.gpg`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-gpgkeys-gpg)
  in `ostrya-repo(5)` for its use.
- A repository in an S3 bucket: [The S3 bucket
  repository](extensions/s3-bucket.md).

## A worked example {#format-tour-example}

The example reads the `archive` fixture of the golden fixtures in the source
tree. Version 2026.1 of the `ostree` command wrote the fixture. The fixture
holds one commit on the branch `test/main`. The subject of the commit is
`fixture commit`, and its timestamp is 1700000000. See [Golden
fixtures](../../../CONTRIBUTING.md "Golden fixtures").

The tree of the commit holds the files `empty.txt` and `hello.txt`, the symbolic
link `link`, and the directory `subdir`, which holds `nested.txt`. [The
repository model](../repository/model.md#repository-model-graph) shows the
objects of this commit as a graph.

Run the commands in order from the root of the source tree. The first command
changes to the directory of the fixture repository. Each later command runs in
this directory. `xxd` prints a hex listing. The first column is the offset, in
hexadecimal. Each note below gives the offsets of its bytes in hexadecimal.

### How to read the framing {#format-tour-example-framing}

A metadata object is a GVariant in normal form, which GLib documents. The
[GVariant serialization rule](gvariant.md) states the byte order of each field.
These rules of GVariant apply to the example:

- A container writes its members in order. Each member starts at the alignment
  of its type. Zero bytes fill the space before it.
- A container that holds members of variable size records where each such member
  ends. These end offsets come after the last member, as framing.
- A tuple writes the end offsets of its members in reverse order. It writes no
  offset for its last member and for a member of fixed size.
- An array of elements of variable size writes one end offset for each element,
  in order. An array of bytes, such as a checksum, writes no offset.
- Each end offset counts from the start of its container. In the example, each
  container is smaller than 256 bytes, so each end offset is one byte.
- A string ends with one NUL byte. A variant holds the value, one NUL byte, and
  the type string of the value.

### The ref {#format-tour-example-ref}

```sh
cd tests/fixtures/generated/archive/repo
cat refs/heads/test/main
```

```text
b3c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89
```

The ref file holds 65 bytes: the 64 hexadecimal characters of the commit
checksum and one newline. The checksum names the commit object.

### The commit object {#format-tour-example-commit}

The type of a commit is `(a{sv}aya(say)sstayay)`.

```sh
xxd -g 1 objects/b3/c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89.commit
```

```text
00000000: 6f 73 74 72 65 65 2e 72 65 66 2d 62 69 6e 64 69  ostree.ref-bindi
00000010: 6e 67 00 00 00 00 00 00 74 65 73 74 2f 6d 61 69  ng......test/mai
00000020: 6e 00 0a 00 61 73 13 27 66 69 78 74 75 72 65 20  n...as.'fixture 
00000030: 63 6f 6d 6d 69 74 00 00 00 00 00 00 65 53 f1 00  commit......eS..
00000040: 10 75 00 2e 68 1e b1 fe 7f f5 4a e6 b7 6b 1f 65  .u..h.....J..k.e
00000050: 28 5e 51 4b 54 d9 6d ea a0 95 23 30 b1 0c 79 83  (^QKT.m...#0..y.
00000060: 44 6a 0e f1 1b 7c c1 67 f3 b6 03 e5 85 c7 ee ee  Dj...|.g........
00000070: b6 75 fa a4 12 d5 ec 73 f6 29 88 eb 0b 6c 54 88  .u.....s.)...lT.
00000080: 60 38 37 28 28 28                                `87(((
```

Field 0, `a{sv}`, is the metadata dictionary, at 00 to 27. It holds one entry,
the key `ostree.ref-binding` with the value `['test/main']`:

- 00 to 12: the key `ostree.ref-binding` and its NUL.
- 13 to 17: five zero bytes. The value of the entry is a `v`, which has an
  alignment of 8.
- 18 to 21: `test/main` and its NUL, the one string of the array of type `as`.
- 22: `0a`, the end offset of the string in the array (10).
- 23: `00`, the NUL between the value and the type string of the variant.
- 24 to 25: `as`, the type string of the variant.
- 26: `13`, the end offset of the key in the entry (19).
- 27: `27`, the end offset of the one entry in the dictionary (39).

The other fields:

- Field 1, `ay`, is the parent commit. It has no bytes, because the commit has
  no parent.
- Field 2, `a(say)`, is the related objects. It has no bytes, because the commit
  has no attachment.
- 28 to 36: field 3, `s`, the subject `fixture commit` and its NUL.
- 37: field 4, `s`, the body. The body is empty, so the field holds only its
  NUL.
- 38 to 3f: field 5, `t`, the timestamp, big-endian: `0x6553f100` is 1700000000,
  2023-11-14 22:13:20 UTC. Offset 38 is a multiple of 8, so no zero byte comes
  before it.
- 40 to 5f: field 6, `ay`, the 32 bytes of the checksum of the root dirtree.
- 60 to 7f: field 7, `ay`, the 32 bytes of the checksum of the root dirmeta.

The framing of the tuple is at 80 to 85, in reverse order of the fields:

- 80: `60`, the end of field 6 (96).
- 81: `38`, the end of field 4 (56).
- 82: `37`, the end of field 3 (55).
- 83: `28`, the end of field 2 (40).
- 84: `28`, the end of field 1 (40).
- 85: `28`, the end of field 0 (40).

Field 5 has a fixed size, and field 7 is the last field, so they have no end
offset. The object is 134 bytes.

### The root dirtree object {#format-tour-example-dirtree}

The type of a dirtree is `(a(say)a(sayay))`. The commit names the root dirtree
at 40 to 5f.

```sh
xxd -g 1 objects/10/75002e681eb1fe7ff54ae6b76b1f65285e514b54d96deaa0952330b10c7983.dirtree
```

```text
00000000: 65 6d 70 74 79 2e 74 78 74 00 cc 70 0d 46 f4 07  empty.txt..p.F..
00000010: c6 c5 ab 2d 5d de 47 43 66 a9 28 b7 39 82 77 e6  ...-].GCf.(.9.w.
00000020: 11 62 e7 f8 ec 06 f4 69 f0 7e 0a 68 65 6c 6c 6f  .b.....i.~.hello
00000030: 2e 74 78 74 00 cf ff d5 2f 38 d1 4c 87 cf 46 e1  .txt..../8.L..F.
00000040: 8d 52 60 07 44 21 ba 59 61 f0 89 59 54 e9 92 1f  .R`.D!.Ya..YT...
00000050: 16 5f 9c 91 db 0a 6c 69 6e 6b 00 f6 6e fa 49 6a  ._....link..n.Ij
00000060: 72 37 94 13 c4 45 93 de 51 0d c3 44 be b0 45 29  r7...E..Q..D..E)
00000070: 4f 1a 54 3d a8 7b 2b 61 18 db 35 05 2b 56 7c 73  O.T=.{+a..5.+V|s
00000080: 75 62 64 69 72 00 78 15 4b 96 50 d2 a2 87 16 fd  ubdir.x.K.P.....
00000090: 4a 83 58 4a 2d 9c ba 18 33 be 48 51 71 4d 8a 0e  J.XJ-...3.HQqM..
000000a0: 89 e8 93 3c 87 5a 44 6a 0e f1 1b 7c c1 67 f3 b6  ...<.ZDj...|.g..
000000b0: 03 e5 85 c7 ee ee b6 75 fa a4 12 d5 ec 73 f6 29  .......u.....s.)
000000c0: 88 eb 0b 6c 54 88 27 07 49 7f                    ...lT.'.I.
```

Field 0, `a(say)`, is the list of files, at 00 to 7e. Each entry holds a name
and the checksum of a file object. The entries are sorted by name:

- 00 to 09: the name `empty.txt` and its NUL.
- 0a to 29: the 32 bytes of the checksum of the file object of `empty.txt`.
- 2a: `0a`, the end offset of the name in the entry (10).
- 2b to 34: the name `hello.txt` and its NUL.
- 35 to 54: the checksum of the file object of `hello.txt`.
- 55: `0a`, the end offset of the name in the entry (10).
- 56 to 5a: the name `link` and its NUL.
- 5b to 7a: the checksum of the file object of the symbolic link `link`.
- 7b: `05`, the end offset of the name in the entry (5).
- 7c to 7e: `2b 56 7c`, the end offsets of the three entries in the array (43,
  86, and 124).

Field 1, `a(sayay)`, is the list of directories, at 7f to c8. Its one entry
holds a name, the checksum of a dirtree, and the checksum of a dirmeta:

- 7f to 85: the name `subdir` and its NUL.
- 86 to a5: the checksum of the dirtree of `subdir`.
- a6 to c5: the checksum of the dirmeta of `subdir`. It is the same as the
  checksum of the root dirmeta.
- c6: `27`, the end offset of the dirtree checksum in the entry (39).
- c7: `07`, the end offset of the name in the entry (7).
- c8: `49`, the end offset of the one entry in the array (73).

The framing of the tuple is one byte:

- c9: `7f`, the end of field 0 (127).

The object is 202 bytes.

### The root dirmeta object {#format-tour-example-dirmeta}

The type of a dirmeta is `(uuua(ayay))`. The commit names the root dirmeta at 60
to 7f.

```sh
xxd -g 1 objects/44/6a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488.dirmeta
```

```text
00000000: 00 00 00 00 00 00 00 00 00 00 41 ed              ..........A.
```

- 00 to 03: field 0, `u`, the uid, big-endian: 0.
- 04 to 07: field 1, `u`, the gid, big-endian: 0.
- 08 to 0b: field 2, `u`, the mode, big-endian: `0x41ed`, which is `040755`, a
  directory with the permission bits 0755.
- Field 3, `a(ayay)`, is the extended attributes. It has no bytes, because the
  directory has no extended attribute.

The only member of variable size is the last member, so the object has no
framing. The object is 12 bytes.

### The checksums {#format-tour-example-checksums}

```sh
sha256sum objects/b3/c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89.commit objects/10/75002e681eb1fe7ff54ae6b76b1f65285e514b54d96deaa0952330b10c7983.dirtree objects/44/6a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488.dirmeta
```

```text
b3c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89  objects/b3/c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89.commit
1075002e681eb1fe7ff54ae6b76b1f65285e514b54d96deaa0952330b10c7983  objects/10/75002e681eb1fe7ff54ae6b76b1f65285e514b54d96deaa0952330b10c7983.dirtree
446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488  objects/44/6a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488.dirmeta
```

The SHA-256 of the bytes of a dirtree, a dirmeta, or a commit object is the name
of the object. The checksum of a file object covers a header and the
uncompressed content. The `.filez` file of an archive repository holds a
different header and the compressed content. As a result, `sha256sum` of a
`.filez` file does not give its name. See [Checksum computation](checksums.md).

## The labels of the format reference {#format-tour-labels}

The format reference marks the source of a statement with one of three labels:
"Observed behavior", "Not observed", or "Design target". The introduction of the
[Format reference](index.md) defines each label.

## Reference {#format-tour-reference}

- [Metadata object formats](metadata-objects.md): the fields of each metadata
  object.
- [GVariant serialization rule](gvariant.md): the byte order of each field.
- [Checksum computation](checksums.md): the checksum of each object.
- [Object store layout](object-store-layout.md): the path of each object and
  file.
- [ostrya-repo(5)](../man/ostrya-repo.5.md): the layout of a repository.
- [The repository model](../repository/model.md): the objects and the commit
  graph as concepts.
- [Golden fixtures](../../../CONTRIBUTING.md "Golden fixtures"): the fixtures
  and the script that writes them.
