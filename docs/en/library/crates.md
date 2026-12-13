# The crates {#library-crates}

The library is a set of published crates. In the list, each crate comes after
the crates that it uses:

- [`ostrya-gvariant`](../../../crates/ostrya-gvariant/README.md): a byte-exact
  GVariant codec for the ostree on-disk format.
- [`ostrya-core`](../../../crates/ostrya-core/README.md): the object model, the
  on-disk format primitives, and the typed config of ostree.
- [`ostrya-sys`](../../../crates/ostrya-sys/README.md): wrappers for the Linux
  fs-verity ioctls, a read-only memory map, the loop device, a sealed memory
  file, namespace descriptors, ID-mapped mounts, socket credentials, and the
  stored name of a directory entry on macOS.
- [`ostrya-rt`](../../../crates/ostrya-rt/README.md): the async runtime layer of
  ostrya, over a `smol` or a `tokio` backend.
- [`ostrya-composefs`](../../../crates/ostrya-composefs/README.md): a byte-exact
  writer of composefs EROFS images, with an fs-verity hasher.
- [`ostrya-sign`](../../../crates/ostrya-sign/README.md): the engines that sign
  and verify ostree commits and summaries.
- [`ostrya-fetch`](../../../crates/ostrya-fetch/README.md): an async HTTP/1.1
  and HTTP/2 client over rustls, for the mirrors of a remote.
- [`ostrya-remote`](../../../crates/ostrya-remote/README.md): the wire codec and
  the client sessions of the ostrya push and pull.
- [`ostrya`](../../../crates/ostrya/README.md): an async, pure-Rust library that
  reads and writes ostree repositories.
- [`ostrya-server`](../../../crates/ostrya-server/README.md): the HTTP server of
  ostrya, for the pull and the push of one repository.
- [`ostrya-mount`](../../../crates/ostrya-mount/README.md): a crate that mounts
  an ostrya commit as a composefs tree on Linux.

:::include
## [ostrya-gvariant](../../../crates/ostrya-gvariant/README.md)
## [ostrya-core](../../../crates/ostrya-core/README.md)
## [ostrya-sys](../../../crates/ostrya-sys/README.md)
## [ostrya-rt](../../../crates/ostrya-rt/README.md)
## [ostrya-composefs](../../../crates/ostrya-composefs/README.md)
## [ostrya-sign](../../../crates/ostrya-sign/README.md)
## [ostrya-fetch](../../../crates/ostrya-fetch/README.md)
## [ostrya-remote](../../../crates/ostrya-remote/README.md)
## [ostrya](../../../crates/ostrya/README.md)
## [ostrya-server](../../../crates/ostrya-server/README.md)
## [ostrya-mount](../../../crates/ostrya-mount/README.md)
:::
