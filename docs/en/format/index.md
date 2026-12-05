# OSTree On-Disk Format Reference {#format}

This document specifies the on-disk repository format that the Rust port
reproduces byte for byte. Each field width, byte order, and sort order is a
compatibility requirement, because the object checksum covers the serialized
bytes. The part "Port extensions" specifies the formats and the protocols that
only the port writes.

The facts come from the public ostree documentation
(https://ostreedev.github.io/ostree/) and from the objects and output of the
`ostree` tool. No fact derives from the LGPL source (see CLAUDE.md, "Licensing
and clean-room discipline"). The GVariant serialization is the format that GLib
documents. `conformance/cli-behavior.md` records the CLI behavior of the tool.
`conformance/cli-surface.md` records each difference between the tool and the
port.

Three labels give the source of a statement:

- Observed behavior: `ostree` 2026.1, run as a black box. A run of the tool and
  a check of the bytes that it writes can verify the fact.
- Not observed: no run of the tool records the fact. The text states the port
  alone.
- Design target: the fact comes from the documentation and the standards. No run
  of the tool confirms it.

:::include
## [Foundational constants](constants.md)
## [GVariant serialization rule (applies to every metadata object)](gvariant.md)
## [Object types](object-types.md)
## [Metadata object formats (GVariant type strings, verbatim)](metadata-objects.md)
## [Summary and summary signature](summary.md)
## [Checksum computation](checksums.md)
## [Repository modes and on-disk storage](modes.md)
## [Object store layout](object-store-layout.md)
## [Write path: loose-object inode modes and durability](write-path.md)
## [Write path: fs-verity (ex-integrity)](fs-verity.md)
## [Commit modifier: canonical permissions, consume, and devino](commit-modifier.md)
## [Extended attributes](xattrs.md)
## [Static delta wire format](static-deltas.md)
## [Signing details](signing.md)
## [composefs](composefs.md)
## [tar](tar.md)
## [bare-split-xattrs mode](bare-split-xattrs.md)
## [Port extensions](port/index.md)
:::
