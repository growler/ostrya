# Checksum computation {#format-checksums}

The object checksum is the SHA-256 of specific bytes, as a 64-character
lowercase hex string.

- Metadata objects (dirtree, dirmeta, commit): the hash of the canonical
  normal-form GVariant serialization bytes and nothing else. A
  `.tombstone-commit` and a `.commitmeta` take the checksum of their commit.
- File content objects: SHA-256( uncompressed-file-header bytes || raw-payload
  bytes ). The header bytes include the 4-byte BE length prefix and the 4-byte
  NUL padding of the framing. The payload is the uncompressed content. In
  archive mode the `.filez` file is compressed, so its stored bytes do not hash
  to the object name.
- Symlinks: the header holds the target in the `s` field, and there is no
  payload. The hash covers the framed header bytes.

The `bare-user-only` mode records a reduced header. The reduced header has uid
0, gid 0, and no xattrs. It reduces the permission bits of a regular file or
directory to `perm & 0o755`. A symlink keeps its mode. The object checksum
covers that reduced header. Each other mode hashes the header unchanged.

The commit content checksum is SHA-256( root-dirtree-csum-binary ||
root-dirmeta-csum-binary ). It is a content identity that does not depend on the
commit metadata or the timestamp.

A checksum has four representations: hex (64 characters), binary (32 bytes),
GVariant `ay` (32 elements), and modified base64. Modified base64 is standard
base64 with `_` in place of `/` and without the trailing `=`, 43 characters.
Only the static-delta directory names use modified base64.

The port decodes a base64 checksum strictly and per alphabet, so each digest has
exactly one accepted spelling:

- The length is exact: 44 characters that end in one `=` for the standard form,
  43 for the modified form.
- The `/` glyph and the `_` glyph at index 63 are valid only in their own
  alphabet.
- The two unused low bits of the last significant sextet must be zero.
