# Library guide {#library}

This guide is for the developer who reads and writes ostree repositories from
Rust code with the crate `ostrya` and the crates that it uses. This page gives
the dependency line, the features, and a first program. Each page after it gives
one group of tasks with examples. The API reference of each crate is on docs.rs.

## Add the dependency {#library-dependency}

Add the crate `ostrya` to the manifest of your package:

```sh
cargo add ostrya
```

This command takes the default feature set, which selects the `smol` backend. To
select the `tokio` backend, give the feature `tokio` and no default features:

```sh
cargo add ostrya --no-default-features --features tokio
```

The library needs Rust 1.97.1 or later. It builds on Linux and on macOS 15.4 or
later. On macOS, the tests run on Apple silicon. On macOS, the library has no
fs-verity and no overlayfs whiteouts. A media import reads no mount table. The
library refuses a new name that differs from an existing entry only in letter
case or in Unicode normalization. The section
[Platforms](../../../crates/ostrya/README.md "Platforms") of the page of
`ostrya` lists each difference. [Opens, renames, removals, and syncs on
macOS](../format/object-store-layout.md "Opens, renames, removals, and syncs on macOS")
and [Durability and staging](../format/write-path.md "Durability and staging")
give the system calls on macOS. See [Runtime, cancellation, and
errors](runtime.md) for the two backends.

## Features {#library-features}

The features of `ostrya` select the runtime backend and the optional parts of
the library:

- `smol`, the default: the `smol` backend.
- `tokio`: the `tokio` backend.
- `sign-spki`: the spki signing engine with each of its key types.
- `verify-gpg`: the GPG verifier and the keyring functions.
- `sign-gpg`: the GPG signer, which runs the `gpg` command. It turns on
  `verify-gpg`.
- `sign-x509`: the X.509 certificate chains and CRLs of the spki engine.
- `receive`: the server side of a push.
- `push`: the client side of a push.
- `s3`: the bucket repositories in S3.
- `oci`: the parser of an OCI image configuration, and the writer and the reader
  of the commit that holds one.
- `lzma-static`: xz built from source and linked statically.

The section [Features](../../../crates/ostrya/README.md "Features") of the page
of `ostrya` gives the items that each feature adds.

## A first program {#library-first-program}

This program opens the repository `repo` in the working directory and resolves
the ref `exampleos/stable`. The program runs its future with `smol::block_on`,
so the package also needs the crate `smol`.

```rust no_run
use std::path::Path;

use ostrya::Repo;

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        match repo.resolve_rev("exampleos/stable", true).await? {
            Some(commit) => println!("exampleos/stable is at {commit}"),
            None => println!("the repository has no ref exampleos/stable"),
        }
        Ok(())
    })
}
```

The second argument of `resolve_rev` is `true`, so a ref that does not exist
gives `None`. If the argument is `false`, such a ref gives an error.

## The pages of the guide {#library-pages}

- [Read a repository](read.md): open a repository, resolve and list refs, read a
  commit, walk its tree, and read the content of a file.
- [Write a repository](write.md): create a repository, write commits in
  transactions, and write refs with the update guard.
- [Check out and export](checkout.md): check a commit out, import and export
  tar, export a composefs image, and compare two trees.
- [Pull, push, and serve](transfer.md): pull, push, receive a push, serve a
  repository over HTTP, and use removable media.
- [Sign and verify](signing.md): sign a commit and verify it with a set of
  trusted keys.
- [Runtime, cancellation, and errors](runtime.md): select a backend, share a
  repository between tasks, cancel an operation, and match an error.
- [The crates](crates.md): one page for each published crate.

## API reference {#library-api}

The API reference of each published crate is on docs.rs:

- [`ostrya`](https://docs.rs/ostrya)
- [`ostrya-gvariant`](https://docs.rs/ostrya-gvariant)
- [`ostrya-core`](https://docs.rs/ostrya-core)
- [`ostrya-sys`](https://docs.rs/ostrya-sys)
- [`ostrya-rt`](https://docs.rs/ostrya-rt)
- [`ostrya-composefs`](https://docs.rs/ostrya-composefs)
- [`ostrya-sign`](https://docs.rs/ostrya-sign)
- [`ostrya-fetch`](https://docs.rs/ostrya-fetch)
- [`ostrya-remote`](https://docs.rs/ostrya-remote)
- [`ostrya-server`](https://docs.rs/ostrya-server)
- [`ostrya-mount`](https://docs.rs/ostrya-mount)

:::include
## [Read a repository](read.md)
## [Write a repository](write.md)
## [Check out and export](checkout.md)
## [Pull, push, and serve](transfer.md)
## [Sign and verify](signing.md)
## [Runtime, cancellation, and errors](runtime.md)
## [The crates](crates.md)
:::
