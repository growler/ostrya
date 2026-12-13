# Check out and export {#library-checkout}

This page is for the developer who uses Rust code to write the tree of a commit
out of an ostree repository. It is also for the developer who reads a tree into
a repository. The examples check a commit out into a directory, and export and
import a tar stream. Then they write the composefs image of a commit and compare
two trees.

## Conditions {#library-checkout-conditions}

- The package depends on `ostrya` with the default features, and on `smol`. See
  [Library guide](index.md).
- The working directory holds the repository `repo` in the mode `bare-user`,
  with a commit at the ref `exampleos/stable`.

Each example is a complete program. It runs its future with `smol::block_on`.
The checkout example opens the working directory with `std::fs::File::open`,
because the API takes the descriptor of a directory. A short blocking call of
this type is acceptable in an async program.

## Check a commit out {#library-checkout-checkout}

`Repo::checkout_at` writes the tree of a commit into a directory. The
destination is a path relative to an open directory. `CheckoutOptions` selects
the checkout mode, the policy for entries that exist, and a subpath of the tree.

- `CheckoutMode::None` applies the owner, the mode, and the extended attributes
  of each file. It needs the rights to set them. On macOS, it does not apply the
  extended attribute `com.apple.provenance`, and each file keeps the value of
  the kernel. On macOS, it applies each other recorded extended attribute,
  `security.*` and `trusted.*` included, as a plain name with no meaning for the
  kernel. On macOS, each symlink that it creates gets the recorded permission
  bits. In a `bare` repository, each symlink gets the mode of the stored object.
  A `bare-user-only` repository always gets `CheckoutMode::User`, so its
  symlinks get no recorded mode.
- `CheckoutMode::User` applies the mode alone. A process with no special rights
  uses this mode.

Where the repository mode allows it, the checkout makes each file a hard link to
its object. Do not change such a file in place, because the change also changes
the object. To copy each file, set `force_copy`. Outside an `archive`
repository, the copy first tries a clone of the object. On macOS the clone is an
`fclonefileat` clone, which shares the blocks of the object on the volume of the
repository. For a destination on another volume, for an `archive` repository,
and for an immutable or append-only object, the copy writes the bytes.

```rust no_run
use std::os::fd::AsFd;
use std::path::Path;

use ostrya::checkout::{CheckoutMode, CheckoutOptions};
use ostrya::{Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let mut opts = CheckoutOptions::new(CheckoutMode::User);
        opts.force_copy = true;
        let cwd = std::fs::File::open(".")?;
        repo.checkout_at(&mut opts, cwd.as_fd(), Path::new("checkout"), &commit)
            .await?;
        Ok(())
    })
}
```

The checkout refuses a partial commit. The page
[ostrya-checkout(1)](../man/ostrya-checkout.1.md) describes the same options as
command-line options.

## Export and import tar {#library-checkout-tar}

`Repo::export_tar` writes the tree of a commit to a stream as a tar archive. The
archive holds the files of the tree, with numeric owners and the time of the
commit. `Repo::import_tar` reads a tar stream into a `MutableTree` in a
transaction. `Repo::export_tar` takes a stream that implements `AsyncWrite` of
`futures-io`. `Repo::import_tar` takes a stream that implements `AsyncRead` of
`futures-io`.

This program exports the commit of `exampleos/stable` to `stable.tar`. Then it
imports the archive and commits the result to the ref `exampleos/from-tar`.

```rust no_run
use std::path::Path;

use ostrya::tar::{TarExportOptions, TarImportOptions};
use ostrya::{CommitOptions, Error, Ref, Repo};
use smol::io::AsyncWriteExt;

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let mut out = smol::fs::File::create("stable.tar").await?;
        repo.export_tar(&commit, TarExportOptions::default(), &mut out)
            .await?;
        out.flush().await?;

        let txn = repo.transaction().await?;
        let input = smol::fs::File::open("stable.tar").await?;
        let mut mtree = repo
            .import_tar(&txn, TarImportOptions::default(), input)
            .await?;
        let root = txn.write_mtree(&mut mtree).await?;
        let opts = CommitOptions {
            subject: Some("From tar".into()),
            ..CommitOptions::default()
        };
        let imported = txn.write_commit(opts, &root).await?;
        txn.set_ref(&Ref::local("exampleos/from-tar"), Some(&imported));
        txn.commit().await?;
        println!("{imported}");
        Ok(())
    })
}
```

The archive of an export holds a root member, so the import gives the root
directory its metadata. If an archive has no root member, set
`autocreate_parents` in `TarImportOptions`. The chapter [tar](../format/tar.md)
gives the rules for the export and the import.

## Export a composefs image {#library-checkout-composefs}

`Repo::export_composefs_to` writes the composefs image of a commit to a file
descriptor, and gives the fs-verity digest of the image. With
`ComposefsOptions::RECORDED`, the digest is the value that a commit records for
its tree. `Repo::export_composefs` builds the image in memory.

```rust no_run
use std::os::fd::AsFd;
use std::path::Path;

use ostrya::composefs::ComposefsOptions;
use ostrya::{Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let image = smol::fs::File::create("stable.cfs").await?;
        let digest = repo
            .export_composefs_to(&commit, &ComposefsOptions::RECORDED, None, image.as_fd())
            .await?;
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("fs-verity digest of the image: {hex}");
        Ok(())
    })
}
```

The image names each file by the path of its object. A mount of the image needs
a store that holds the objects. The page [composefs images and
mounts](../guide/composefs.md) describes the mount.

## Compare two trees {#library-checkout-diff}

`Repo::diff` compares two trees. Each side is a commit or a local directory. The
result lists each path that one side adds, removes, or changes. For a commit
side, `Repo::diff` reads only the checksums of the tree, and no content.

```rust no_run
use std::path::Path;

use ostrya::diff::{DiffChange, DiffOptions, DiffSide};
use ostrya::{Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        // Compare the commit with the directory `rootfs`.
        let changes = repo
            .diff(
                DiffSide::Commit(&commit),
                DiffSide::Directory(Path::new("rootfs")),
                &DiffOptions::default(),
            )
            .await?;
        for entry in changes {
            let mark = match entry.change {
                DiffChange::Added => 'A',
                DiffChange::Removed => 'D',
                DiffChange::Modified => 'M',
            };
            println!("{mark} {}", entry.path);
        }
        Ok(())
    })
}
```

## Result {#library-checkout-result}

The working directory holds the checkout `checkout`, the archive `stable.tar`,
and the image `stable.cfs`. The repository holds the commit of the import at the
ref `exampleos/from-tar`.

## Reference {#library-checkout-reference}

- The modules
  [`checkout`](https://docs.rs/ostrya/latest/ostrya/checkout/index.html),
  [`tar`](https://docs.rs/ostrya/latest/ostrya/tar/index.html),
  [`composefs`](https://docs.rs/ostrya/latest/ostrya/composefs/index.html), and
  [`diff`](https://docs.rs/ostrya/latest/ostrya/diff/index.html) of `ostrya` on
  docs.rs.
- [ostrya-checkout(1)](../man/ostrya-checkout.1.md),
  [ostrya-export(1)](../man/ostrya-export.1.md), and
  [ostrya-diff(1)](../man/ostrya-diff.1.md): the same tasks with the `ostrya`
  command. The option
  [`--composefs`](../man/ostrya-checkout.1.md#ostrya-checkout-1-opt-composefs)
  of `ostrya checkout` writes a composefs image.
- [tar](../format/tar.md) and [composefs](../format/composefs.md): the formats
  of the archive and of the image.
