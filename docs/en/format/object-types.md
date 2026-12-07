# Object types {#format-object-types}

The numeric value of an object type is part of the byte format. One byte holds
the type in these places:

- an `ostree.sizes` entry;
- each object entry of a static-delta superblock meta-entry;
- a superblock fallback entry.

Each item below gives the numeric value, the name, the file suffix, and the
content of the type:

- 1 `FILE` -- `.file` / `.filez` -- content: a header and a payload.
- 2 `DIR_TREE` -- `.dirtree` -- sorted lists of child files and subdirectories.
- 3 `DIR_META` -- `.dirmeta` -- directory uid/gid/mode/xattrs.
- 4 `COMMIT` -- `.commit` -- metadata and references to the root tree and the
  root meta.
- 5 `TOMBSTONE_COMMIT` -- `.tombstone-commit` -- marks a deleted commit.
- 6 `COMMIT_META` -- `.commitmeta` -- detached, mutable commit metadata.
- 7 `PAYLOAD_LINK` -- `.payload-link` -- a symlink to a `.file`, keyed by the
  checksum of the payload alone (reflink dedup).
- 8 `FILE_XATTRS` -- `.file-xattrs` -- a detached xattrs blob
  (bare-split-xattrs).
- 9 `FILE_XATTRS_LINK` -- `.file-xattrs-link` -- a hardlink to a `.file-xattrs`,
  keyed by the `.file` checksum.

The is-meta predicate is true for a type `t` in 2..=6. The checksum rules use
this predicate ([Checksum computation](checksums.md)). Types 7, 8, and 9 are
auxiliary types outside the metadata set.

The string form of an object name is `<hexchecksum>.<typestr>`. [Repository
modes and on-disk storage](modes.md) states which objects take the `z` suffix.

A `.tombstone-commit` object is a marker for a commit that a prune removed. It
holds an `a{sv}` with one entry. The key is `commit`. The value is a variant of
type `ay`. The variant holds the commit checksum in 64 lowercase hex characters
and one NUL. The object size is 78 bytes for every commit. Its permission bits
are `0644`, as for every metadata object.

The dump below shows the marker for commit
`5a7db91c4984baa542cb29238cd86a54497303c82cbed2f0af3c44606c0d482f`:

```
00000000: 636f 6d6d 6974 0000 3561 3764 6239 3163  commit..5a7db91c
00000010: 3439 3834 6261 6135 3432 6362 3239 3233  4984baa542cb2923
00000020: 3863 6438 3661 3534 3439 3733 3033 6338  8cd86a54497303c8
00000030: 3263 6265 6432 6630 6166 3363 3434 3630  2cbed2f0af3c4460
00000040: 3663 3064 3438 3266 0000 6179 074d       6c0d482f..ay.M
```

The separator NUL of the variant is at offset 73. The type string `ay` is at
offset 74. The `0x07` offset byte at offset 76 states that the key of the dict
entry ends at offset 7. The `0x4d` offset byte at offset 77 states that the one
element of the array ends at offset 77.

A prune writes the marker for every commit that it removes in two cases: the
command line has `--delete-commit`, or the config sets `[core]
tombstone-commits`. A prune never removes a marker. `fsck --add-tombstones`
writes the same bytes.

Observed behavior:

- `fsck` reports no error for a repository that holds markers.
- `log` does not read markers.
