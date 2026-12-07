# GVariant serialization rule {#format-gvariant}

The writer stores each metadata object as normal-form GVariant. It converts each
big-endian field at the value level. As a result, the stored bytes have no
whole-variant byte swap. The raw text reports (`summary --raw`, `show` without
`-B`, `log --raw`) byte-swap the whole loaded variant for display.

These rules give the byte order of the stored bytes:

- Container framing (element offsets and framing bytes) is little-endian. Each
  scalar that the next item does not name is also little-endian. This is the
  GVariant normal form on a little-endian host. Ostrya writes this form on every
  host.
- These scalar integer fields are big-endian: uid, gid, mode, rdev, the
  timestamps, and the uncompressed size `t` of the archive header. The writer
  converts each one to big-endian before it puts the value in the variant. The
  reader converts it back.
- Other size fields have their own rules. The per-ref commit size in the summary
  is little-endian. The `ostree.sizes` values are LEB128 varints. The size
  fields of a static-delta superblock follow its `ostree.endianness` byte
  ([Static delta wire format](static-deltas.md)).

The object structs of Ostrya hold host-order values. Each serialize site and
each parse site converts the big-endian fields. Then the encoder writes
normal-form GVariant. The checksum covers these bytes, so the output must be
byte-identical normal form.
