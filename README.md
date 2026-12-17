# Ostrya

<p align="center">
  <img src="ostrya.svg" alt="Ostrya" width="160">
</p>

> Ostrya, n. A genus of the birch family, commonly known as ironwood. 

[![crates.io](https://img.shields.io/crates/v/ostrya.svg)](https://crates.io/crates/ostrya)
[![docs.rs](https://docs.rs/ostrya/badge.svg)](https://docs.rs/ostrya)
[![license](https://img.shields.io/crates/l/ostrya.svg)](LICENSE)

Ostrya is a complete system for ostree repositories, written in Rust: an async
library, a command, an HTTP server, and a mount daemon. It makes commits, signs
them, pushes and pulls them, serves them, and mounts them. It links no part of
libostree.

Ostrya began as a clean-room implementation of ostree and did not know when to
stop. The repository format is still the format of ostree, byte for byte, and
each of the two reads what the other writes. On that format, Ostrya has these
functions, which ostree does not have:

- Concurrent transactions. Many transactions write to one repository at the
  same time, in one process. This is the reason the project exists.
- Async and streaming. The library runs on `smol` or on `tokio`. File content
  moves in chunks of bounded size, so a large file never becomes a large
  buffer.
- Push. A client sends commits over ssh or HTTP. The server can also make the
  commit itself, from a tree that the client sends.
- A server. `ostrya serve` serves a repository for pull and receives pushes
  over HTTP. Client groups give each client its access to each ref.
- Bucket repositories. A repository in an S3 bucket takes pushes and pulls
  with no server program, which is the easiest kind of server to operate.
- Transfer with no network. A one-way stream, and removable media, for the
  hosts that a cable does not reach.
- Attachments. ostree defines field 2 of the commit object and writes an empty
  array into it. Ostrya found a use for it: a commit names other commits as
  its attachments, the commit checksum and each signature cover them, and a
  push or a pull carries them with the commit.
- composefs mounts. On Linux, `mount -t ostrya` mounts a commit as a
  read-only tree. The kernel reads each file in place from the object store,
  and nothing is copied. The daemon `ostrya-mountd` does the mount for a
  caller that is not root.
- Signatures. Ed25519, GPG, and X.509 certificate chains with ECDSA, RSA, and
  the post-quantum ML-DSA and SLH-DSA keys.
- Two repository modes of its own: `bare-user-shared`, for a group of users
  that share one repository, and `bare-user-private`, for the host repository
  of a host that mounts with composefs.

The usual work of ostree is there too: commit, checkout, pull with static
deltas, mirrors, the summary, prune, and fsck. [Overview] describes each
function.

## In your code

The `ostrya` command is one caller of the library, and your code is the next.

```sh
cargo add ostrya smol
```

This program commits two directories to two refs, in two transactions that
run at the same time. It needs a repository `repo` and the directories
`rootfs` and `sdkfs` in the working directory:

```rust
use std::os::fd::AsFd;
use std::path::Path;

use ostrya::{Checksum, CommitOptions, MutableTree, Ref, Repo};

async fn commit_dir(repo: &Repo, dir: &str, branch: &str) -> ostrya::Result<Checksum> {
    let txn = repo.transaction().await?;
    let cwd = std::fs::File::open(".")?;
    let mut mtree = MutableTree::new();
    txn.write_dfd_to_mtree(cwd.as_fd(), Path::new(dir), &mut mtree, None)
        .await?;
    let root = txn.write_mtree(&mut mtree).await?;
    let commit = txn.write_commit(CommitOptions::default(), &root).await?;
    txn.set_ref(&Ref::local(branch), Some(&commit));
    txn.commit().await?;
    Ok(commit)
}

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let (runtime, sdk) = smol::future::try_zip(
            commit_dir(&repo, "rootfs", "exampleos/runtime"),
            commit_dir(&repo, "sdkfs", "exampleos/sdk"),
        )
        .await?;
        println!("runtime {runtime}, sdk {sdk}");
        Ok(())
    })
}
```

`Repo`, `Transaction`, and the content readers and writers are `Send + Sync`.
The library builds on Linux and on macOS 15.4 or later, and needs Rust 1.97.1
or later. On macOS, the tests run on Apple silicon. Each crate forbids
`unsafe` code, except one small crate of audited system calls and one test
harness. The library links one C library, liblzma, for the xz of static deltas.

- [Library guide]: task pages with complete programs, for read, write,
  checkout, transfer, and signatures.
- [The crates]: the eleven published crates. Among them are the GVariant
  codec, the signing engines, the HTTP client, the server, and the mount
  client, and each one works alone.
- [docs.rs/ostrya](https://docs.rs/ostrya): the API reference.

## On the command line

Make a commit, serve it, and pull it into a second repository:

```sh
ostrya init --repo=repo --mode=archive
ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
ostrya serve --repo=repo --listen=127.0.0.1:8000 &

ostrya init --repo=client --mode=bare-user
ostrya remote add --repo=client --no-gpg-verify origin http://127.0.0.1:8000/
ostrya pull --repo=client origin exampleos/stable
```

To install the command from the source tree:

```sh
cargo install --locked --path crates/ostrya-cli
```

[Install] gives the Homebrew formula for macOS, the files of each GitHub
release, the Nix packages, the NixOS modules, and the Debian packages.
[Quick start] is the procedure above with its output, and [Manual pages] has a
page for each subcommand.

## Ostrya and ostree

- One format. Ostrya and the `ostree` command read the repositories of each
  other. Golden fixtures and a conformance harness hold this in both
  directions. The exceptions are the two modes of Ostrya, which the `ostree`
  command refuses to open, and the mode `bare-split-xattrs`, which Ostrya
  refuses.
- One command line. A subcommand that `ostrya` carries takes the option names
  of `ostree`, does the same work, and writes the same bytes into the
  repository. The text on the terminal can be different.
- No deployments. Ostrya manages and moves repositories. It has no counterpart
  of `ostree admin`, and of a small number of other commands.
- No shared code. The design comes from the public ostree documentation and
  from the observed behavior of the `ostree` command. The developers did not
  read the source of libostree.

[Relation to ostree] gives the details.

## Documentation

The documentation site is <https://growler.github.io/ostrya/>. Each release
publishes it. It has these parts:

- [User guide]: the repository, the configuration, the command, and push and
  pull.
- [Library guide]: the library from Rust code.
- [Manual pages]: each command, each config key, and the layout of a repository.
- [Format reference]: the byte format of ostree, and the formats and protocols
  that Ostrya adds.
- [Roadmap], [Changelog], and [Contributing].

docbake builds the site from Markdown files in this tree. The parent document is
`docs/en/index.md`. Each page is one file:

- The user guide is `docs/en/user-guide.md` and the pages in `docs/en/intro/`,
  `docs/en/repository/`, `docs/en/config/`, `docs/en/guide/`, and
  `docs/en/transfer/`.
- The library guide is in `docs/en/library/`.
- The manual pages are in `docs/en/man/`. The man page tests write them.
- The format reference is in `docs/en/format/`.
- The project pages are `docs/en/project.md`, `docs/roadmap.md`, `CHANGELOG.md`,
  and `CONTRIBUTING.md`.

To check the site and build it in `target/site`, run from the repository root:

```sh
docbake check -f html -i docs/en/index.md -b .
docbake build -f site -i docs/en/index.md -o target/site -b .
```

## License

MIT. See [LICENSE](LICENSE).

[Overview]: https://growler.github.io/ostrya/intro/index.html

[Install]: https://growler.github.io/ostrya/intro/install.html

[Quick start]: https://growler.github.io/ostrya/intro/quick-start.html

[Relation to ostree]: https://growler.github.io/ostrya/intro/ostree.html

[User guide]: https://growler.github.io/ostrya/user-guide.html

[Library guide]: https://growler.github.io/ostrya/library/index.html

[The crates]: https://growler.github.io/ostrya/library/crates.html

[Manual pages]: https://growler.github.io/ostrya/man/index.html

[Format reference]: https://growler.github.io/ostrya/format/index.html

[Roadmap]: https://growler.github.io/ostrya/docs/roadmap.html

[Changelog]: https://growler.github.io/ostrya/CHANGELOG.html

[Contributing]: https://growler.github.io/ostrya/CONTRIBUTING.html
