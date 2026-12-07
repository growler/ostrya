# composefs {#format-composefs}

`ostree` built with composefs exports the tree of a commit to an EROFS image in
the composefs format (EROFS, format version 0). The deployed image has the file
name `.ostree.cfs`. The commit metadata stores the fs-verity digest of the image
under `ostree.composefs.digest.v0` (type `ay`, 32 bytes), and the target machine
verifies it at boot. Thus Ostrya must write the image byte-for-byte.

The EROFS and composefs projects define the EROFS and composefs formats. The
golden images come from `ostree` built with composefs 1.0.8, and they are the
byte contract ([Golden fixtures](composefs.md "Golden fixtures")). The
subsections that follow describe what these images hold.

## Export path

`ostree checkout --composefs COMMIT DESTINATION` writes the image at
DESTINATION. `--composefs-noverity` writes the same structure without the
fs-verity digests of the files. `ostree commit --generate-composefs-metadata`
stores the digest of the image in the commit ([fs-verity
digest](composefs.md "fs-verity digest")).

The image depends on the commit tree alone. The `ostree.composefs.digest.v0` key
and the repository mode change no byte of it. Each composefs switch exports from
every repository mode. The file backing is the same in every mode ([File
backing](composefs.md "File backing")). Observed behavior: one tree committed
into `archive`, `bare`, and `bare-user` gives one commit checksum, one digest,
and under each switch one image. `bare-user-only` canonicalizes the tree, so it
gives another commit and another digest. A `bare-split-xattrs` repository
exports the same image (see [bare-split-xattrs mode](bare-split-xattrs.md)).

The image file at the destination has mode 0644, whatever the process umask and
whatever mode an earlier file at the destination held.

## fs-verity digest

The digest is fs-verity with SHA-256, 4096-byte blocks, and a zero-length salt.
`composefs-info measure-file <image>` reports it. A commit records the digest of
the verity image, which `--composefs` writes. The noverity image has its own
digest, and no commit records it. For the golden fixture (the deterministic
source tree) the recorded digest is
`c91bad0285efab4453562cadf7a22f2dc3714dee81dbe002ded71318e18384d9`.

The digest is a Merkle tree over the data:

- Each 4096-byte block is hashed with SHA-256. The final block is zero-padded to
  4096 bytes.
- The block hashes are concatenated and grouped into 4096-byte parent blocks
  (128 SHA-256 hashes per block). The final parent block is zero-padded. The
  parent blocks are hashed again, until one root hash remains.
- For data of one block or less, the root is the hash of that block. For empty
  data, the root is all zero.

The digest is the SHA-256 of a 256-byte little-endian descriptor:

- version byte 1, hash-algorithm byte 1 (SHA-256), log2-block-size byte 12,
  salt-size byte 0;
- 4 reserved bytes 0;
- data size, 8 bytes, the byte length of the data;
- the 32-byte root hash, followed by 32 zero bytes (the root-hash field is 64
  bytes wide);
- 32 zero salt bytes;
- 144 reserved bytes 0.

## Injected top-level directories

The image root holds the entries of the commit and five empty directories that
the tool injects: `boot`, `etc`, `sysroot`, `usr`, and `var`. Each has mode
040755 and owner 0:0. The commit tree does not hold them (`ostree ls` does not
list them), and every exported image holds them.

## Image layout and the composefs header

The image is composefs format version 0. Bytes 0..1024 hold a 32-byte composefs
header, zero-padded to 1024:

- magic, 4 bytes, `9a 62 78 d0` (little-endian `0xD078629A`);
- version 1, 4 bytes;
- flags, 4 bytes, `0x00000001` when any inode carries a POSIX ACL xattr and 0
  otherwise;
- composefs version 0, 4 bytes;
- 16 reserved bytes 0.

The regions follow in this order:

1. the composefs header and its padding;
2. the EROFS superblock;
3. the inode table;
4. the shared-xattr area;
5. the directory and file data blocks.

The node id of an inode is its byte offset divided by 32.

## EROFS superblock

The superblock is at byte offset 1024 and is 128 bytes. Its fields:

- magic, 4 bytes, `e2 e1 f5 e0` (little-endian `0xE0F5E1E2`);
- checksum 0 (unused);
- feature_compat `0x06` (MTIME `0x02` and XATTR_FILTER `0x04`);
- blkszbits 12 (block size 4096), extra superblock slots 0;
- root_nid, the node id of the root inode;
- inos, the total inode count, the overlay whiteout stubs included;
- build_time and build-time nanoseconds, the minimum inode mtime. For an
  exported commit this is 0, because every inode mtime is 0;
- blocks, the image size in 4096-byte blocks;
- meta_blkaddr 0;
- xattr_blkaddr, the block that holds the shared-xattr area (the block that
  contains the end of the inode table);
- UUID all zero.

The zero UUID and the zero build times make the image deterministic for a fixed
input tree and composefs version.

## Inodes

The writer collects the inodes breadth-first from the root. The root comes
first, then the children of each directory in name-sorted order. The children of
one directory come before those of the next. The `i_ino` field is the collection
index (root 0). The inodes are written in that order, so the node id increases
with `i_ino`.

An inode is compact (32 bytes) when all of these conditions hold:

- its mtime equals the superblock build_time;
- its nlink and its ownership fit 16 bits;
- its size fits 32 bits.

Otherwise the inode is extended (64 bytes). An exported commit uses compact
inodes throughout, unless an id is more than 16 bits or a file is more than 4
GiB. The low bit of the format field selects compact (0) or extended (1). Bits
1..3 hold the datalayout: 0 flat-plain, 2 flat-inline, 4 chunk-based. These
values put 0, 4, or 8 into the format field. The inode mode is the EROFS
file-type bits combined with the logical permission bits.

A directory inode is flat-inline when its entries leave an inline tail
([Directory blocks and dirents](composefs.md "Directory blocks and dirents"))
after zero or more whole blocks. It is flat-plain when the entries are all in
whole blocks and leave no inline tail. An empty regular file is flat-plain with
size 0. A symlink is flat-inline with the target stored inline. A whiteout stub
is a character device, flat-plain, with `i_u` 0.

The target of a symlink shares the block of its inode with the inode header and
the xattrs of the inode. The header, the xattrs, and the target together stay
less than 4096 bytes, so the target is at most 4095 bytes minus the size of the
header and the xattrs. A header is 32 bytes for a compact inode and 64 bytes for
an extended inode. Thus a target with no xattrs holds at most 4063 bytes. At
4064 bytes the header and the target first fill a block. No image holds a
symlink target outside the block of its inode.

No export writes an image for a tree with a longer target. Observed behavior:
the tool writes the image at 4063 bytes and writes nothing at 4064 and 4095
bytes. `PATH_MAX` is 4096, so a checkout produces no tree that reaches the
bound. A tar import can produce one.

## Overlay whiteout table

The image writer adds a 256-entry overlay whiteout table to the root. It is one
character-device inode for each two-digit lowercase hex name `00` through `ff`.
Each inode has device 0:0 and mode 0644, the owner of the root, and the mtime of
the root. The writer skips a name that the root already holds. It also sets
`trusted.overlay.opaque` to `y` on the root. `composefs-info dump` hides these
entries, so `tree.dump` does not show them. They are inodes and entries of the
root directory in the image, and the superblock `inos` counts them.

## Directory blocks and dirents

The entries of a directory are `.` (the directory), `..` (the parent), and the
children. They are sorted together by name as raw bytes. Ostrya sorts a child
name that starts with a byte less than `0x2E` before `.`. Not observed: the
order that the tool gives such a name.

The entries are packed into 4096-byte blocks. Whole blocks are written as data
blocks. A tail of 2048 bytes or less is stored inline after the inode, and a
larger tail gets its own data block. The size of a directory is the byte count
of its whole blocks plus the inline tail. Its nlink is the count of entries of
directory type, which is 2 plus the number of child subdirectories.

In a block, the fixed-size dirent headers come first, then the names with no
separators. Each dirent header is 12 bytes:

- node id, 8 bytes;
- name offset in the block, 2 bytes;
- file type, 1 byte (1 regular, 2 directory, 3 character device, 7 symlink);
- 1 reserved byte.

The name offset of the first dirent divided by 12 gives the entry count.

A child name is at most 255 bytes. The bound holds for a regular file, a
directory, a symlink, and an entry in a subdirectory. Each composefs switch and
`commit --generate-composefs-metadata` refuse a longer name and write no image,
no commit, and no ref. At 255 bytes the image of Ostrya is byte-identical to the
tool image. The object store holds a longer name: `fsck`, `ls`, and a plain
`commit` accept such a tree. A Linux filesystem stores no name of more than 255
bytes, so a checkout produces no tree that reaches the bound. A tar import can
produce one, from a pax `path` record.

`composefs-info ls` refuses an image that holds a name of 256 bytes or more with
`File name too long`. `composefs-info ls` and `composefs-info dump` refuse an
image that holds an empty child name: each exits 1 on `Failed to load '<image>':
Invalid argument`.

## Inode extended attributes and the name filter

The xattr area of an inode follows the inode header. It is present only when the
inode has at least one xattr:

- a 12-byte header: a 4-byte name filter, a shared-count byte, 7 reserved bytes;
- shared-xattr references, 4 bytes each;
- inline entries, sorted by full name, then by value length, then by value
  bytes.

`i_xattr_icount` encodes the area size: 0 when the area is absent, otherwise
`1 + (size - 12) / 4`. Each inline entry is a 4-byte header (name-length byte,
name-index byte, 2-byte value size), then the name suffix, then the value,
padded to a 4-byte boundary. The value size is 2 bytes, so an entry holds at
most 65535 bytes of value. The name length is 1 byte, so an entry holds at most
255 bytes of name suffix.

When more than one inode holds an xattr with the same name and value, the xattr
moves to the shared-xattr area after the inode table. The inode holds a
reference in place of the inline entry. An inode holds at most 128 shared-xattr
references. The writer takes the repeated xattrs of the inode in ascending order
of full name. It stops when the inode holds 128 of them, and the rest stay
inline. The full name decides the order, and the repeat count does not. The
shared-xattr area holds every repeated entry, including an entry that no inode
references.

In a `--composefs-noverity` export, the empty `trusted.overlay.metacopy` value
repeats across the backed inodes. It sorts before `user.`, so it takes one of
the 128 references. The `tree-rich` pair shows this case ([Golden
fixtures](composefs.md "Golden fixtures")).

Observed behavior: the tool image follows these rules for two files that carry
the same 10, 100, 127, 128, 129, 200, or 256 xattrs. It also follows them for
three trees that set key order against repeat count. Ostrya writes the image
bytes of the tool for `tree-rich.cfs` and `tree-rich-noverity.cfs` ([Golden
fixtures](composefs.md "Golden fixtures")).

The tool limits the xattrs of an inode to a budget that is smaller than the
limit of the value field. Each xattr spends its full name, its value, and 7
bytes from a budget of 32755 bytes for the inode. The budget counts the full
name, prefix included: `system.posix_acl_access` spends 22 bytes of name. A
regular file has the same budget as a directory. The `trusted.overlay.redirect`
and `trusted.overlay.metacopy` xattrs that the export adds to a backed inode are
outside the budget. If the xattrs exceed the budget, an export writes no image
and a commit records no digest. At the budget, the tool and Ostrya write the
same image. Observed behavior: the tool applies this budget in each of these
cases:

- one xattr with a name of 6, 8, 37, or 200 bytes;
- 2, 3, 8, and 100 xattrs;
- a directory and a regular file.

The budget does not bind the name-length field: 255 bytes of name fit in 32755
bytes. Ostrya limits the full name, prefix included, to 255 bytes and refuses a
longer name. So the name-length field always holds the full length of the
suffix. Not observed: the tool with an xattr name of more than 255 bytes. The
kernel caps an xattr name at 255 bytes. A Linux filesystem thus stores no xattr
name of more than 255 bytes.

A name is stored as a prefix index and the remaining suffix. The prefix indexes
are:

- 0, empty (the suffix holds the full name);
- 1, `user.`;
- 2, `system.posix_acl_access`;
- 3, `system.posix_acl_default`;
- 4, `trusted.`;
- 6, `security.`.

The version-0 prefix table has no index 5 (`lustre.`), so a `lustre.` name uses
prefix 0. The writer uses the longest matching prefix. The writer escapes a name
that begins with `trusted.overlay.` to `trusted.overlay.overlay.` before it
selects the prefix.

The name filter is a 32-bit Bloom filter over the xattr names of the inode. Each
name sets the bit `xxh32(suffix, seed) % 32`, where `suffix` is the name after
its prefix and `seed` is `0x25BBE08F` plus the prefix index. The stored word is
the bitwise complement of the filter, so a cleared bit means that the name is
present.

## File backing

A regular file with content is backed by a bare loose object, through overlay
xattrs (name index 4, the `trusted.` prefix). The inode is chunk-based. The
datalayout is 4 (format-field value 8), the size is the logical file size, and
`i_u` holds the chunk format derived from the size. The inline data is one
4-byte chunk index of `0xffffffff` per chunk. The chunk size is the file size
rounded up to a power of two, at least 4096 bytes and at most 2^43 bytes. Thus a
file of up to 8 TiB has one chunk. The xattrs are:

- `trusted.overlay.redirect`, the loose path of the backing object with a
  leading slash, `/<xx>/<rest>.file`, in every repository mode (for example
  `/cf/ffd52f38d14c87cf46e18d5260074421ba5961f0895954e9921f165f9c91db.file`);
- `trusted.overlay.metacopy`. In the verity image it is a 36-byte record. The
  record holds version byte 0, length byte 36, flags byte 0, and
  digest-algorithm byte 1 (SHA-256). Then it holds the 32-byte fs-verity digest
  of the content payload of the backing object, in every repository mode,
  `archive` included. The digest parameters are those of [fs-verity
  digest](composefs.md "fs-verity digest"). `composefs-info measure-file
  <object>.file` reports the same 32 bytes. In the noverity image it is a
  zero-length value on every backed file.

The sharing rule of [Inode extended attributes and the name
filter](composefs.md "Inode extended attributes and the name filter") applies to
the metacopy value. Files with identical content share one verity record. The
record of a file with unique content stays local. Thus the verity image of a
tree of distinct file contents carries one record per backed inode. The one
empty value is common to every backed file, so a tree with two or more backed
files shares it. The sharing changes the offsets of the inodes and of the xattr
areas. `composefs-info dump` prints the digest column as `-` for a file in the
noverity image.

An empty regular file carries no overlay xattrs and has no backing object. A
symlink stores its target inline (mode 0120777) and has no redirect.
`composefs-info objects <image>` lists exactly the backing `.file` paths, one
per distinct redirected content object.

## Golden fixtures

`tests/fixtures/generated/composefs/` holds four images, each with its
`composefs-info dump` text:

- `tree.cfs` and `tree.dump`: the verity image of the deterministic source tree.
  The MANIFEST records `composefs_commit` (the commit made with
  `--generate-composefs-metadata`) and `composefs_digest` (the digest of the
  image that the commit records, [fs-verity
  digest](composefs.md "fs-verity digest")).
- `tree-noverity.cfs` and `tree-noverity.dump`: the same commit exported with
  `checkout --composefs-noverity`. The MANIFEST records
  `composefs_noverity_digest`, the fs-verity digest of this image.
- `tree-rich.cfs` and `tree-rich.dump`: a second verity image, of a source tree
  that carries user xattrs. The dump shows the xattrs as trailing `name=value`
  tokens. Its commit is made without `--no-xattrs`, so it is generated on a host
  that applies no SELinux labels. The MANIFEST records `composefs_rich_commit`
  and `composefs_rich_digest`.
- `tree-rich-noverity.cfs` and `tree-rich-noverity.dump`: the noverity export of
  that tree. The MANIFEST records `composefs_rich_noverity_digest`.

The rich tree holds:

- shared-xattr promotion (`user.shared` on six inodes) and inline xattrs;
- an inode past the 128-reference cap (`user.m000` through `user.m149` on both
  files under `manyshared/`);
- a multi-block directory with an inline dirent tail;
- xattr values of varied length;
- a 4063-byte inline symlink, the longest target of an inode with no xattrs.

The two pairs hold the two cases of the metacopy sharing rule:

- The mixed case. `tree-rich.cfs` carries 314 backed inodes over eleven distinct
  verity records. Two records are shared, by 300 inodes and by 5, and nine are
  local to one inode each. All 314 inodes reference the one empty value in
  `tree-rich-noverity.cfs`. Thus the nine local records move into the
  shared-xattr area, and the shared-xattr area holds one metacopy entry in place
  of two.
- The plain case. `tree.cfs` has two local records and no shared metacopy entry.
  `tree-noverity.cfs` has one shared entry and no local one.
