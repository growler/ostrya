# Checksum computation {#format-checksums}

The object checksum is the SHA-256 digest of the bytes that the list below
names. Its text form is a 64-character lowercase hex string.

- Metadata objects (dirtree, dirmeta, commit): the hash of the GVariant
  serialization bytes in [canonical normal form](gvariant.md#format-gvariant),
  with no other bytes. A `.tombstone-commit` and a `.commitmeta` take the
  checksum of their commit.
- File content objects: SHA-256( uncompressed-file-header bytes || raw-payload
  bytes ). The header bytes include the 4-byte BE length prefix and the 4-byte
  NUL padding of the
  [framing](metadata-objects.md "File content object header"). The payload is
  the uncompressed content. In archive mode, the `.filez` file is compressed.
  Thus its stored bytes do not hash to the object name.
- Symlinks: the header holds the target in the `s` field. A symlink has no
  payload, so the hash covers the framed header bytes.

The `bare-user-only` mode records a reduced header. The reduced header has uid
0, gid 0, and no xattrs. It reduces the permission bits of a regular file or
directory to `perm & 0o755`. A symlink keeps its mode. The object checksum
covers that reduced header. The other modes hash the header unchanged.

The commit content checksum is SHA-256( root-dirtree-csum-binary ||
root-dirmeta-csum-binary ). It is a content identity. It does not depend on the
commit metadata or the timestamp.

A checksum has four representations:

- hex: 64 characters.
- binary: 32 bytes.
- GVariant `ay`: 32 elements.
- modified base64: 43 characters.

Modified base64 is standard base64 with `_` in place of `/` and with no trailing
`=`. Only the static-delta directory names use modified base64.

Ostrya decodes a base64 checksum strictly, with the rules of its alphabet. As a
result, each digest has exactly one accepted spelling:

- The length is exact. The standard form has 44 characters and ends in one `=`.
  The modified form has 43 characters.
- The standard alphabet has the `/` glyph at index 63. The modified alphabet has
  the `_` glyph at index 63. Each of the two glyphs is valid only in its own
  alphabet.
- The two unused low bits of the last significant sextet must be zero.
