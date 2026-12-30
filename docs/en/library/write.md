# Write a repository {#library-write}

This page is for the developer who writes commits into an ostree repository from
Rust code. The examples create a repository and commit a directory in a
transaction. Then they build a tree by path, attach an OCI config, run two
transactions at the same time, and write a ref with the update guard.

## Conditions {#library-write-conditions}

- The package depends on `ostrya` with the default features, and on `smol`. See
  [Library guide](index.md).
- The working directory holds the directory `rootfs`, the tree of the first
  commit. It also holds the directory `sdkfs`, for the second transaction of
  [Run more than one transaction](#library-write-concurrent). The file system
  accepts user extended attributes, because the repository has the mode
  `bare-user`.
- The repository `repo` has a collection id in the key
  [`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-collection-id).
  The program of [Create a repository](#library-write-create) sets it. The page
  [Make a repository with a collection
  id](../guide/refs.md#guide-refs-repository) shows the same step with the
  `ostrya` command.
- For the section [Attach an OCI config](#library-write-oci), the package takes
  the feature `oci` of `ostrya`.

Each example is a complete program. It runs its future with `smol::block_on`.
Two examples open the working directory with `std::fs::File::open`, because the
API takes the descriptor of a directory. A short blocking call of this kind is
acceptable in an async program.

## Create a repository {#library-write-create}

`Repo::create` makes a new repository and gives its handle. `CreateOptions` sets
the mode, the collection id, and the other keys that `Repo::create` writes into
the config file. `CreateOptions::set` sets one key. `Repo::create` refuses a
path that holds a repository. It gives `Error::Unsupported` on a file system
that does not support an operation that the write of the config file needs. An
example is exFAT on macOS, which has no exclusive rename and no hard link.

```rust no_run
use std::path::Path;

use ostrya::{CreateOptions, Repo, RepoMode};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let opts = CreateOptions::new(RepoMode::BareUser).collection_id("com.example.Os");
        let repo = Repo::create(Path::new("repo"), opts).await?;
        println!("created a {} repository", repo.mode().as_mode_str());
        Ok(())
    })
}
```

The page [The repository model](../repository/model.md) explains the modes.

## Commit a directory {#library-write-commit}

A `Transaction` stages new objects in its own directory. `Transaction::commit`
publishes the objects and then writes the refs that the transaction queued. A
transaction that drops before its commit removes its staged objects and writes
no ref.

The procedure:

1. Begin a transaction with `Repo::transaction`.
2. Read the directory into a `MutableTree` with
   `Transaction::write_dfd_to_mtree`. The walk records the mode
   `S_IFLNK | 0o777` for each symlink on each platform. On macOS the walk does
   not record the extended attribute `com.apple.provenance`, which the kernel
   adds to each new file. A `CommitModifier` changes the metadata of each entry
   and selects the entries.
3. Write the tree with `Transaction::write_mtree`. The result is the root of the
   tree.
4. Write the commit object with `Transaction::write_commit`. The metadata of the
   commit binds it to its ref and to the collection of the repository.
5. Queue the ref with `Transaction::set_ref`.
6. Commit the transaction with `Transaction::commit`.

```rust no_run
use std::os::fd::AsFd;
use std::path::Path;

use ostrya::{
    CommitModifier, CommitModifierFlags, CommitOptions, DictBuilder, Error, FilterResult,
    MutableTree, Ref, Repo,
};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let collection = repo
            .config()
            .collection_id()
            .ok_or_else(|| Error::InvalidInput("the repository has no collection id".into()))?;
        let branch = Ref::local("exampleos/stable");
        let parent = repo.resolve_rev("exampleos/stable", true).await?;

        let txn = repo.transaction().await?;

        // Each entry gets the owner 0:0 and the permission bits that the
        // canonical form gives. The walk skips /var/cache and its content.
        let mut modifier = CommitModifier::new(CommitModifierFlags::CANONICAL_PERMISSIONS);
        modifier.filter = Some(Box::new(|path, _meta| {
            if path == Path::new("/var/cache") {
                FilterResult::Skip
            } else {
                FilterResult::Allow
            }
        }));

        let cwd = std::fs::File::open(".")?;
        let mut mtree = MutableTree::new();
        txn.write_dfd_to_mtree(
            cwd.as_fd(),
            Path::new("rootfs"),
            &mut mtree,
            Some(&mut modifier),
        )
        .await?;
        let root = txn.write_mtree(&mut mtree).await?;

        let mut metadata = DictBuilder::new();
        metadata
            .insert_strv("ostree.ref-binding", &["exampleos/stable".to_owned()])
            .insert_str("ostree.collection-binding", collection);
        let opts = CommitOptions {
            parent,
            subject: Some("Build 2".into()),
            metadata: Some(metadata.build()),
            ..CommitOptions::default()
        };
        let commit = txn.write_commit(opts, &root).await?;
        txn.set_ref(&branch, Some(&commit));
        let stats = txn.commit().await?;

        println!("{branch} is at {commit}");
        println!("{} new content objects", stats.content_written);
        Ok(())
    })
}
```

`Transaction::write_commit` adds no binding key of its own. The caller adds the
keys [`ostree.ref-binding` and
`ostree.collection-binding`](../format/metadata-objects.md), as the `ostrya
commit` command does. The program takes the collection id from the config of the
repository. A copy to removable media refuses a commit with no collection
binding. A pull of collection refs refuses it too, unless its options allow it.

With `timestamp: None`, the commit takes the time from the variable
`SOURCE_DATE_EPOCH`. If the variable is not set, the commit takes the time from
the system clock. If the variable is not a count of seconds, the commit gives
`Error::InvalidFormat` and does not read the clock.

The page [Commit modifier: canonical permissions, consume, and
devino](../format/commit-modifier.md) gives the rules of each modifier flag.

## Build a tree by path {#library-write-staging}

A `StagingTree` builds a tree by path in a transaction. It starts empty or from
the tree of a commit. Each call writes one entry: a file, a symlink, or a
directory. `StagingTree::close` gives the `MutableTree` that
`Transaction::write_mtree` writes.

This program starts from the tree of `exampleos/stable`. It adds a file and a
symlink, removes a file, and commits the result as the next commit of the ref.
The new commit has the same binding keys as the commit of [Commit a
directory](#library-write-commit).

```rust no_run
use std::path::Path;

use ostrya::{CommitOptions, DictBuilder, DirMeta, Error, FileMeta, Ref, Repo, Xattrs};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let collection = repo
            .config()
            .collection_id()
            .ok_or_else(|| Error::InvalidInput("the repository has no collection id".into()))?;
        let parent = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;
        let (source, _) = repo.load_commit(&parent).await?;

        let txn = repo.transaction().await?;
        // A write creates each missing parent directory with this metadata.
        let dir_meta = DirMeta {
            uid: 0,
            gid: 0,
            mode: 0o40755,
            xattrs: Xattrs::empty(),
        };
        let tree = txn
            .staging_tree(Some(&source))
            .await?
            .with_implied_dirmeta(dir_meta);

        let file_meta = FileMeta::regular(0, 0, 0o644);
        tree.write_file_content(Path::new("etc/motd"), &file_meta, b"Welcome\n")
            .await?;
        // A symlink takes the owner and the xattrs of the metadata alone.
        tree.symlink(Path::new("etc/issue"), Path::new("motd"), &file_meta)
            .await?;
        tree.remove(Path::new("etc/hostname"), true).await?;

        let mut mtree = tree.close()?;
        let root = txn.write_mtree(&mut mtree).await?;
        let mut metadata = DictBuilder::new();
        metadata
            .insert_strv("ostree.ref-binding", &["exampleos/stable".to_owned()])
            .insert_str("ostree.collection-binding", collection);
        let opts = CommitOptions {
            parent: Some(parent),
            subject: Some("Add the motd".into()),
            metadata: Some(metadata.build()),
            ..CommitOptions::default()
        };
        let commit = txn.write_commit(opts, &root).await?;
        txn.set_ref(&Ref::local("exampleos/stable"), Some(&commit));
        txn.commit().await?;
        println!("{commit}");
        Ok(())
    })
}
```

`StagingTree::write_file` gives a writer that streams the content of a large
file into the tree. `StagedFileWriter::finish` of that writer adds the file.

## Attach an OCI config {#library-write-oci}

An OCI image configuration gives the command, the environment, and the user of a
container that runs the tree of a commit. `Transaction::write_oci_config_commit`
checks the JSON text of a configuration and stages a commit that holds it. The
commit of the tree names that commit as the attachment `oci/config`. The calls
need the feature `oci`:

```sh
cargo add ostrya --features oci
```

This program writes the next commit of `exampleos/stable` with a configuration:

```rust no_run
use std::path::Path;

use ostrya::{CommitOptions, DictBuilder, Error, OCI_CONFIG_RELATION, Ref, Repo};

const CONFIG: &[u8] = br#"{
  "architecture": "amd64",
  "os": "linux",
  "rootfs": {"type": "layers", "diff_ids": []},
  "config": {"Entrypoint": ["/usr/bin/busybox"], "Cmd": ["echo", "ready"]}
}"#;

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let collection = repo
            .config()
            .collection_id()
            .ok_or_else(|| Error::InvalidInput("the repository has no collection id".into()))?;
        let (root, parent) = repo.read_commit("exampleos/stable").await?;

        let txn = repo.transaction().await?;
        let config = txn.write_oci_config_commit(CONFIG).await?;
        let mut metadata = DictBuilder::new();
        metadata
            .insert_strv("ostree.ref-binding", &["exampleos/stable".to_owned()])
            .insert_str("ostree.collection-binding", collection);
        let opts = CommitOptions {
            parent: Some(parent),
            subject: Some("Add the OCI config".into()),
            metadata: Some(metadata.build()),
            attachments: vec![(OCI_CONFIG_RELATION.to_owned(), config)],
            ..CommitOptions::default()
        };
        let commit = txn.write_commit(opts, &root).await?;
        txn.set_ref(&Ref::local("exampleos/stable"), Some(&commit));
        txn.commit().await?;
        println!("{commit} names the OCI config {config}");
        Ok(())
    })
}
```

The new commit has the tree of its parent. `CommitOptions::attachments` holds
the full set of attachments, so the new commit does not take an attachment of
the parent. The same text gives the same OCI config commit. In a `bare`
repository, the write needs root. The section [Read the OCI config of a
commit](read.md#library-read-oci) reads the configuration.

## Run more than one transaction {#library-write-concurrent}

One process can run many transactions at the same time on one repository. Each
transaction has its own staging directory. It holds the repository lock in
shared mode, so the transactions run together. A prune takes the lock in
exclusive mode, so it waits for the transactions. A pull that failed takes the
lock in exclusive mode for a short time to remove its commit-state markers. It
does not wait: if another transaction is open, the markers stay for the next
prune.

`&Transaction` is `Send + Sync`, so the tasks of one transaction can stage
objects through one shared reference.

This program commits two directories to two refs in two transactions at the same
time:

```rust no_run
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

The commit of a transaction checks each queued ref before it writes the first
ref. If a ref path names an alias or a directory, the commit fails and writes no
ref. `Transaction::set_ref_expecting` writes a ref only if the ref is at an
expected commit at the time of the commit. If another writer moved the ref, the
commit fails with `Error::RefMismatch` and writes no ref.

## Write refs with the update guard {#library-write-update}

`Repo::begin_update` gives an `UpdateGuard`, an exclusive hold on the writes of
refs and of the config file of one repository. The hold applies in the process
and across processes. While a task holds the guard, the commit of a transaction
that writes a ref waits for the guard. In this time, transactions still stage
and publish their objects.

While you hold the guard, write each ref and each config change through the
guard. If the task that holds the guard waits for a writer that waits for the
guard, the two tasks wait for each other. Then, after the time of the key
[`lock-timeout-secs`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-lock-timeout-secs),
the writer fails with `Error::LockTimeout`.

`UpdateGuard::finish` syncs the changed directories and releases the guard.

```rust no_run
use std::path::Path;

use ostrya::{Ref, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let stable = Ref::local("exampleos/stable");
        let testing = Ref::local("exampleos/testing");

        let guard = repo.begin_update().await?;
        // Move the testing ref to the commit of the stable ref.
        if let Some(commit) = guard.read_ref(&stable).await? {
            guard.set_ref(&testing, Some(&commit)).await?;
        }
        guard.finish().await?;
        Ok(())
    })
}
```

## Result {#library-write-result}

The repository `repo` holds the new commits, and the refs point to them.

## Reference {#library-write-reference}

- The modules [`repo`](https://docs.rs/ostrya/latest/ostrya/repo/index.html),
  [`transaction`](https://docs.rs/ostrya/latest/ostrya/transaction/index.html),
  [`mtree`](https://docs.rs/ostrya/latest/ostrya/mtree/index.html),
  [`staging_tree`](https://docs.rs/ostrya/latest/ostrya/staging_tree/index.html),
  [`modifier`](https://docs.rs/ostrya/latest/ostrya/modifier/index.html), and
  [`update`](https://docs.rs/ostrya/latest/ostrya/update/index.html) of `ostrya`
  on docs.rs.
- [Commit and check out](../guide/commit.md): the same tasks with the `ostrya`
  command.
- [Commit modifier: canonical permissions, consume, and
  devino](../format/commit-modifier.md): the rules of the modifiers.
- [Write path: loose-object inode modes and
  durability](../format/write-path.md): the inode modes and the syncs of a
  write.
- [ostrya-config(1)](../man/ostrya-config.1.md): the keys `collection-id`,
  `fsync`, and `lock-timeout-secs`.
