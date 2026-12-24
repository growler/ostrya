# ostrya-sys

Ostrya \[_n._ a botanical genus within the family Betulaceae, commonly
known as _ironwood tree_\] is a complete system for ostree repositories,
written in Rust: an async library, a command, an HTTP server, and a
mount daemon.

Wrappers for the Linux fs-verity ioctls, a read-only memory map, the
loop device, a sealed memory file, namespace descriptors, ID-mapped
mounts, socket credentials, and the stored name of a directory entry on
macOS.

A caller seals a file with fs-verity and reads the digest and the
parameters that the kernel holds for the sealed file. The seal has the
parameters that ostree uses: SHA-256, 4096-byte blocks, and no salt. The
fs-verity ioctls are Linux-only. On other targets, the fs-verity functions
give `ENOTSUP` and make no call. A caller can also map a file read-only. On
Linux, a caller attaches a file to a loop device, and writes bytes to a
memory file that it then seals.
It reads the type and the owner of a namespace, gives a thread its own
file system attributes or its own mount namespace, sets an ID mapping on
a detached mount, reads the groups of the peer of a Unix socket, and
takes the socket that systemd passes. On macOS, a caller reads the name
that the volume stores for a directory entry. The crate depends on
`rustix`. On Linux and on macOS it also depends on `libc`, for the calls
that `rustix` does not give: `mount_setattr` and `SO_PEERGROUPS` on
Linux, and `getattrlistat` on macOS.

API documentation: <https://docs.rs/ostrya-sys>

## Entry points

- `enable_verity` seals a file with fs-verity. On other targets, it
  gives `ENOTSUP`.
- `measure_verity` returns the fs-verity digest of a sealed file. On
  other targets, it gives `ENOTSUP`.
- `read_verity_descriptor` returns the parameters of a sealed file. On
  other targets, it gives `ENOTSUP`.
- `Mmap` is a read-only memory map of a file.
- `LoopDevice::attach` attaches a file to a free loop device with a
  `LoopConfig`. Linux only.
- `sealable_memfd` creates a memory file that accepts seals, and
  `seal_contents` seals its bytes and its size. Linux only.
- `ns_type` returns the type of a namespace, and `ns_owner_userns`
  returns the user namespace that owns it. Linux only.
- `unshare_fs` gives the calling thread its own root directory,
  working directory, and umask, so that the thread can enter a mount
  namespace. Linux only.
- `unshare_mount_ns` gives the calling thread its own mount namespace, a
  copy of the one that it is in. Linux only.
- `mount_setattr_idmap` sets an ID mapping on a detached mount. Linux
  only.
- `peer_groups` returns the supplementary groups of the peer of a Unix
  socket. Linux only.
- `systemd_listen_fd` takes the one socket that systemd passes. Linux
  only.
- `stored_name` returns the name that the volume stores for an entry of
  a directory, and does not open the entry. It writes the reply of the
  kernel to a `NameBuf` of the caller, and makes no allocation. macOS
  only.

## Examples

The example seals a file and reads its parameters and its digest. The file
system of the file must support fs-verity.

```rust
use std::fs::File;

use ostrya_sys::{enable_verity, measure_verity, read_verity_descriptor};

// A read-only descriptor, and no writable descriptor to the file.
let file = File::open("object.file")?;
enable_verity(&file)?;
let desc = read_verity_descriptor(&file)?;
// SHA-256, 4096-byte blocks (2 to the power 12), and no salt.
assert_eq!((desc.hash_algorithm, desc.log_blocksize, desc.salt_size), (1, 12, 0));
let digest: [u8; 32] = measure_verity(&file)?;
```

This crate holds all `unsafe` code of the ostrya library crates. A
`SAFETY` comment on each `unsafe` block gives its reasoning.
