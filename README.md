# Ostrya

Ostrya (n. a botanical genus within the family Betulaceae, commonly known as
ironwood tree) is a pure-Rust, async implementation of the ostree repository
system, written from scratch. It has two parts:

- `ostrya`, a library that reads and writes ostree repositories;
- `ostrya`, a command that does the work of the `ostree` command.

The library and the command are complete for the management of repositories
and commits. Each one writes the same bytes on disk that the `ostree` command
writes. The command carries each command of `ostree` except six commands and
the three cookie commands of `ostree remote`, which
[Relation to ostree](docs/en/intro/ostree.md) lists. The largest of these is
`ostree admin`, the sysroot and deployment functions.

## Capabilities

Ostrya does these operations on an ostree repository:

- Repositories: create a repository in each mode, and read and write the
  `config` file. The modes are `archive`, `bare`, `bare-user`, and
  `bare-user-only`. Ostrya also reads the `bare-split-xattrs` mode.
- Remotes: add, delete, and list remotes, and manage the trusted GPG keys of
  each remote.
- Commits: commit a directory or a tar stream, with metadata, a parent, and a
  collection binding.
- Reading: resolve revisions, list refs, show commits and objects, print the
  log of a ref, list the files of a commit, and print file content.
- Checkout and export: check out a commit into a directory, and write the tree
  of a commit as a tar stream.
- composefs: store the composefs digest of a tree in the commit metadata, and
  write the composefs EROFS image of a commit.
- Pull: pull from a remote over HTTP or HTTPS, and from a local repository.
  A pull can use static deltas and a local cache, and it can make a mirror.
  A pull verifies signatures. A collection pull takes each ref of a
  collection from the configured remote that has the newest commit.
- Signing: sign and verify commits and summaries with the ed25519, spki, and
  GPG engines.
- Maintenance: prune unreachable objects, verify the objects of each commit,
  compare two revisions, generate and sign the summary, and generate, apply,
  and index static deltas.
- Integrity: seal objects with fs-verity.

## Port extensions

Ostrya adds these functions, which the `ostree` command does not have:

- concurrent transactions in one process;
- push over ssh and HTTP, and a commit that the server makes;
- pull over ssh, and the one-way stream;
- S3 bucket repositories;
- the HTTP server `ostrya serve`, and client groups;
- related commits;
- the modes `bare-user-shared` and `bare-user-private`;
- the composefs image commit, and composefs mounts;
- removable media;
- X.509 chains.

[Overview](docs/en/intro/index.md) describes each function, and
[Port extensions](docs/en/format/port/index.md) specifies their formats and
protocols.

## Relation to ostree

Ostrya and the `ostree` command use the same repository format. Each one reads
the repositories that the other writes, except in the two modes that only
Ostrya writes. The `ostrya` command is functionally compatible with the
`ostree` command. A command takes the same options, does the same work, and
writes the same bytes into the repository. Six `ostree` commands have no
counterpart: `admin`, `reset`, `checksum`, `create-usb`, `find-remotes`, and
`gpg-sign`. The three cookie commands of `ostree remote` have no counterpart
too. [Relation to ostree](docs/en/intro/ostree.md) gives the details.

## The ostrya command

The `ostrya` command has a subcommand for each operation on a repository, and
each subcommand has a man page. [Quick start](docs/en/intro/quick-start.md)
makes a commit, serves the repository, and pulls from it.
[Manual pages](docs/en/man/index.md) lists the pages.

## The library

The crate `ostrya` reads and writes ostree repositories from async Rust code.
The [Library guide](docs/en/library/index.md) and the
[README of the crate](crates/ostrya/README.md) describe it, with its features
and its design principles. The API documentation is on
[docs.rs](https://docs.rs/ostrya).

## Design

- Pure Rust. Two C libraries are the exceptions. The library links `liblzma`
  for xz in static deltas. The `ostrya` command links PCRE2 for the
  `commit --tar-pathname-filter` expression. The `lzma-static` feature builds
  `liblzma` from source and links it statically. The `ostrya` command turns on
  this feature by default, so it needs no `liblzma` at run time.
- Async. The runtime is `smol` by default, or `tokio` with the `tokio`
  feature. Only the internal `ostrya-rt` crate knows the runtime.
- Concurrent transactions. A `Transaction` owns its staging directory and its
  counters. A `Repo` holds only shared state, and a clone of it is cheap.
  `Repo`, `Transaction`, `FileObject`, and the content readers and writers are
  `Send + Sync`.
- Byte-exact format. Field layouts, byte orders, sort orders, and checksum
  algorithms are the same as those of ostree. Golden fixtures that the
  `ostree` command writes verify this. The conformance harness verifies it in
  both directions: each implementation operates a repository that the other
  wrote.
- Streaming. File content moves in chunks of bounded size. Hashing,
  compression, storage, checkout, and transfer never hold a full file in
  memory. Only a metadata object is held whole, because the format limits its
  size.
- No unsafe code. Each crate has `#![forbid(unsafe_code)]`, except two audited
  sites: the `ostrya-sys` crate and the allocation-counting test harness.

## Crates

The project is a Cargo workspace of these crates:

- `ostrya-gvariant`: the byte-exact GVariant codec for the types that ostree
  uses.
- `ostrya-core`: the object model, checksums, the serialization of the
  format, and the typed config API.
- `ostrya-rt`: the internal async runtime layer, for `smol` or `tokio`.
- `ostrya-sys`: wrappers for the Linux fs-verity ioctls, a read-only memory
  map, the loop device, a sealed memory file, namespace descriptors, ID-mapped
  mounts, and socket credentials.
- `ostrya-sign`: the signing engines: dummy, ed25519, spki, and GPG.
- `ostrya-fetch`: the async HTTP/1.1 and HTTP/2 client, with TLS over
  `rustls`.
- `ostrya-remote`: the wire protocol and the client sessions of the push and
  of the pull.
- `ostrya-composefs`: the composefs EROFS image writer and the fs-verity
  digest.
- `ostrya-server`: the HTTP server of one repository, for pull and push.
- `ostrya`: the library.
- `ostrya-mount`: the composefs mount of a commit on Linux, the client of
  the mount daemon, the protocol of the daemon, and the mount steps that the
  daemon uses. It links no repository code and no async runtime.
- `ostrya-mountd`: the mount daemon `ostrya-mountd`, with its connection
  handler and its worker, and the mount helper `mount.ostrya`. It is not
  published to crates.io.
- `ostrya-cli`: the `ostrya` command. It is not published to crates.io.
- `ostrya-conformance`: the conformance harness that compares Ostrya with the
  `ostree` command. It is not published to crates.io.

## Building and installing

To build and install the `ostrya` command with Cargo, run this in the root of
the source tree:

```sh
cargo install --locked --path crates/ostrya-cli
```

[Install](docs/en/intro/install.md) gives the conditions, the features of the
command, the Nix packages and the NixOS modules, the Debian packages, and the
man pages.

`CONTRIBUTING.md` gives the procedures for development: the tests, the golden
fixtures, and the man pages.

## Clean-room provenance and licensing

Ostrya is a clean-room implementation. Its design comes only from the public
ostree documentation and from the observed behavior of the `ostree` command.
[Relation to ostree](docs/en/intro/ostree.md) states the provenance. Ostrya is
under the MIT license, and the file [LICENSE](LICENSE) gives its text.

## Documentation

The design documents in `docs/` are the source of truth:

- `docs/en/format/index.md`: the byte-exact on-disk format, and the formats
  and protocols of the port extensions.
- `docs/roadmap.md`: the work that is not done.

`CONTRIBUTING.md` describes the golden fixtures and the test gates.

## License

MIT. The `LICENSE` file gives the text of the license.
