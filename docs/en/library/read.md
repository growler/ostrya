# Read a repository {#library-read}

This page is for the developer who reads an ostree repository from Rust code.
The examples open a repository, resolve and list refs, resolve a revision chain,
and read a commit. Then they walk the tree of the commit, read the content of a
file as a stream, and read the OCI config of the commit.

## Conditions {#library-read-conditions}

- The package depends on `ostrya` with the default features, and on `smol`. See
  [Library guide](index.md).
- The working directory holds the repository `repo`, with a commit at the ref
  `exampleos/stable`. The page [Commit and check out](../guide/commit.md) makes
  such a repository with the `ostrya` command.
- For the section [Resolve a revision chain](#library-read-chain), the commit at
  `exampleos/stable` has the attachment `docs/manual`. The option
  [`--related=NAME=CHECKSUM`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-related)
  of `ostrya commit` writes an attachment. The page [Attachments and
  supplements](../transfer/related.md) makes such a commit.
- For the section [Read the OCI config of a commit](#library-read-oci), the
  package takes the feature `oci` of `ostrya`, and the commit at
  `exampleos/stable` has the attachment `oci/config`. In a repository with a
  collection id, the program of [Attach an OCI
  config](write.md#library-write-oci) makes such a commit. That commit has no
  other attachment, so run the example of the revision chain first.

Each example is a complete program. It runs its future with `smol::block_on`.

## Open a repository {#library-read-open}

`Repo::open` opens a repository with the default options. `OpenOptions` gives
the options of an open:

- `remotes_dir` sets the directory of the remote config files, for example
  `/etc/ostree/remotes.d`. The library reads such a directory only when the
  caller or the key
  [`remotes-config-dir`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-remotes-config-dir)
  names it.
- `force` sets a value of a config key on the handle, whatever the file holds.
- `fallback` sets a value of a config key that applies when the file does not
  set the key.

An open reads the config file once. Each clone of the handle shares the
descriptors and the config of the open.

```rust no_run
use std::path::Path;

use ostrya::config::repo;
use ostrya::{OpenOptions, RemotesDir, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let plain = Repo::open(Path::new("repo")).await?;
        println!("mode: {}", plain.mode().as_mode_str());

        // The second handle reads the remotes of a directory, and does not
        // sync the files that it writes.
        let tuned = OpenOptions::new()
            .remotes_dir(RemotesDir::path("/etc/ostree/remotes.d"))
            .force::<repo::Fsync>(false)
            .open(Path::new("repo"))
            .await?;
        println!("fsync: {}", tuned.config().get::<repo::Fsync>()?);
        Ok(())
    })
}
```

A key of the config file is a type, so `config().get` gives a value of the type
of the key. The page [ostrya-config(1)](../man/ostrya-config.1.md) lists each
key.

## Resolve and list refs {#library-read-refs}

`Repo::resolve_rev` gives the commit of a revision. A revision is a ref, a
collection ref, a full checksum, or the start of a checksum. A `^` after a
revision steps back to the parent commit. A revision can also be a revision
chain, as [Resolve a revision chain](#library-read-chain) states.
`Repo::list_refs` lists the local refs, and `Repo::list_collection_refs` lists
the collection refs.

```rust no_run
use std::path::Path;

use ostrya::Repo;

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;

        for (name, commit) in repo.list_refs(None).await? {
            println!("{name} {commit}");
        }
        for entry in repo.list_collection_refs().await? {
            println!("({}, {}) {}", entry.collection, entry.name, entry.commit);
        }

        // The parent of the commit at the ref, or `None` if the ref is absent.
        if let Some(parent) = repo.resolve_rev("exampleos/stable^", true).await? {
            println!("parent: {parent}");
        }
        Ok(())
    })
}
```

A revision that steps back from a commit with no parent gives the error
`Error::NoParentCommit`. The page [Refs and collections](../guide/refs.md)
explains the ref syntax.

## Resolve a revision chain {#library-read-chain}

A revision chain is a revision, then the names of attachments to follow. A `#`
comes before each name. For example, `exampleos/stable#docs/manual` selects the
commit of the attachment `docs/manual` of the commit at `exampleos/stable`. The
path of the revision chain is the base commit and the commit of each name.

`RevChain` holds a parsed revision chain. The parse reads the whole text before
it reads the repository. It refuses an empty name, a `^` after a name, and a
name that the ref-name rule refuses. Two methods resolve a revision chain:

- `Repo::resolve_rev_chain` needs each commit object of the path. A commit of
  the path can be partial.
- `Repo::resolve_rev_chain_strict` also refuses a partial commit of the path
  with `Error::PartialCommit`.

The result is a `ResolvedRevChain`. It holds the base commit, one step for each
name, and the final commit. Each step holds the name, the commit, and the state
of the commit. `RevChain::from_ref` makes a revision chain whose base is a ref
of the ref store. The resolution of such a base reads no checksum, no start of a
checksum, and no `^`.

```rust no_run
use std::path::Path;

use ostrya::rev_chain::RevChain;
use ostrya::{Ref, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;

        let chain: RevChain = "exampleos/stable#docs/manual".parse()?;
        let resolved = repo.resolve_rev_chain(&chain).await?;
        println!("base: {} {:?}", resolved.base_commit, resolved.base_state);
        for step in &resolved.steps {
            println!("{}: {} {:?}", step.entry, step.commit, step.state);
        }
        println!("final: {}", resolved.commit);

        // The same revision chain from the ref, with each commit of the path
        // complete.
        let exact = RevChain::from_ref(Ref::local("exampleos/stable"))?
            .with_entry("docs/manual")?;
        let complete = repo.resolve_rev_chain_strict(&exact).await?;
        println!("complete: {}", complete.commit);

        // The final commit alone, or `None` if the base ref is absent.
        if let Some(commit) = repo
            .resolve_rev("exampleos/stable#docs/manual", true)
            .await?
        {
            println!("final: {commit}");
        }
        Ok(())
    })
}
```

The resolution reads field 2 of each commit object alone, so a supplement is not
an attachment of the revision chain. A commit of the path with no attachment of
the name gives `Error::RevChainEntryNotFound`. The error holds the step, the
commit, the name, and the names of the attachments of the commit. A commit with
two or more attachments of the name gives `Error::RevChainDuplicateEntry`. The
resolution takes no lock, writes no file, and changes no partial marker.

`Repo::resolve_rev` reads a revision chain with the rules of
`Repo::resolve_rev_chain`, and gives the final commit alone. Its parameter
`allow_noent` applies to the base ref alone. An absent base ref gives `None`. A
missing name, a name that occurs two times, and an absent commit of the path
give an error. `Repo::read_commit`, `MutableTree::from_commit`, and the field
`rev` of `PushOntoOptions` read a revision with `Repo::resolve_rev`, so each
takes a revision chain.

## Read a commit {#library-read-commit}

`Repo::load_commit` reads a commit object. The result holds the parsed commit
and its state. A pull marks a commit as partial until it holds all objects of
the commit. Objects of a partial commit can be missing.

```rust no_run
use std::path::Path;

use ostrya::read::CommitState;
use ostrya::{Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let checksum = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let (commit, state) = repo.load_commit(&checksum).await?;
        println!("subject: {}", commit.subject);
        println!("seconds since the epoch: {}", commit.timestamp);
        if let Some(parent) = commit.parent {
            println!("parent: {parent}");
        }
        if state == CommitState::Partial {
            println!("the repository does not hold the full tree");
        }
        Ok(())
    })
}
```

With `false` as the second argument, `resolve_rev` gives an error for a ref that
does not exist, and it never gives `None`. The `ok_or_else` call changes the
`Option` to a value for the type checker.

## Walk the tree of a commit {#library-read-tree}

`Repo::read_commit` resolves a revision and gives the root of its tree as a
`RepoTree`. `RepoTree::read_dir` lists one directory: the files first, then the
subdirectories, each group in name order. `RepoTree::lookup` finds the entry at
a path. The tree loads each directory only when a call reads it.

```rust no_run
use std::path::{Path, PathBuf};

use ostrya::{Repo, TreeEntry};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let (root, commit) = repo.read_commit("exampleos/stable").await?;
        println!("commit {commit}");

        // A walk with a stack of directories to visit.
        let mut pending = vec![(PathBuf::from("/"), root)];
        while let Some((path, tree)) = pending.pop() {
            for entry in tree.read_dir().await? {
                match entry {
                    TreeEntry::File { name, checksum } => {
                        println!("{} {checksum}", path.join(name).display());
                    }
                    TreeEntry::Dir { name, tree } => {
                        pending.push((path.join(name), tree));
                    }
                }
            }
        }
        Ok(())
    })
}
```

## Read the content of a file {#library-read-content}

A `TreeEntry::File` names a file object by its checksum. `Repo::load_file` reads
the header of the object: the owner, the mode, the extended attributes, and the
kind. `FileObject::reader` opens the content as a stream. The stream implements
`AsyncRead` of `futures-io`, and it reads the content in chunks of a bounded
size. As a result, the size of the file does not change the memory that the read
uses.

```rust no_run
use std::path::Path;

use ostrya::{FileKind, Repo, TreeEntry};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let (root, _) = repo.read_commit("exampleos/stable").await?;

        let Some(TreeEntry::File { checksum, .. }) =
            root.lookup(Path::new("/etc/hostname")).await?
        else {
            println!("/etc/hostname is not a file of the commit");
            return Ok(());
        };
        let file = repo.load_file(&checksum).await?;
        println!("owner {}:{}, mode {:o}", file.uid, file.gid, file.mode);

        if let FileKind::Regular { size } = file.kind {
            println!("{size} bytes:");
            let reader = file.reader().await?;
            let mut stdout = smol::Unblock::new(std::io::stdout());
            smol::io::copy(reader, &mut stdout).await?;
            smol::io::AsyncWriteExt::flush(&mut stdout).await?;
        }
        Ok(())
    })
}
```

`FileObject::write_to` is a short form of the same copy. A symlink has no
content: its `FileKind::Symlink` holds the target.

## Read the OCI config of a commit {#library-read-oci}

A commit can name an OCI image configuration as the attachment `oci/config`. The
configuration gives the command, the environment, and the user of a container.
`Repo::read_oci_config` finds the attachment, reads the configuration, and
checks it. The call needs the feature `oci`:

```sh
cargo add ostrya --features oci
```

```rust no_run
use std::path::Path;

use ostrya::{Error, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        match repo.read_oci_config(&commit).await? {
            Some(config) => {
                println!("platform: {}/{}", config.os, config.architecture);
                println!("command: {:?} {:?}", config.entrypoint, config.cmd);
            }
            None => println!("the commit names no OCI config"),
        }
        Ok(())
    })
}
```

A commit with no such attachment gives `None`. A supplement of this name has no
effect. If the configuration or the commit that holds it has a defect, the call
gives `Error::InvalidOciConfigCommit`, which holds the two commits and the
defect. [The OCI config commit](../format/extensions/oci-config-commit.md) gives
the rules.

## List the objects of a commit {#library-read-traverse}

`Repo::traverse_commit` gives the name of each object that a commit reaches: the
commit, and each dirtree, dirmeta, and file object of its tree. The second
argument is the number of parent commits that the walk follows. `0` is the
commit alone, and `-1` is the full history.

```rust no_run
use std::path::Path;

use ostrya::{Error, ObjectType, Repo};

fn main() -> ostrya::Result<()> {
    smol::block_on(async {
        let repo = Repo::open(Path::new("repo")).await?;
        let commit = repo
            .resolve_rev("exampleos/stable", false)
            .await?
            .ok_or_else(|| Error::RefNotFound("exampleos/stable".into()))?;

        let objects = repo.traverse_commit(&commit, 0).await?;
        let files = objects.iter().filter(|o| o.ty == ObjectType::File).count();
        println!("{} objects, {files} file objects", objects.len());
        Ok(())
    })
}
```

## Result {#library-read-result}

The programs print the refs of the repository, the fields of a commit, the files
of its tree, the content of one file, and the fields of the OCI config. They do
not change the repository.

## Reference {#library-read-reference}

- The modules [`repo`](https://docs.rs/ostrya/latest/ostrya/repo/index.html),
  [`refs`](https://docs.rs/ostrya/latest/ostrya/refs/index.html),
  [`read`](https://docs.rs/ostrya/latest/ostrya/read/index.html),
  [`commit`](https://docs.rs/ostrya/latest/ostrya/commit/index.html),
  [`tree`](https://docs.rs/ostrya/latest/ostrya/tree/index.html),
  [`file`](https://docs.rs/ostrya/latest/ostrya/file/index.html), and
  [`traverse`](https://docs.rs/ostrya/latest/ostrya/traverse/index.html) of
  `ostrya` on docs.rs.
- [The repository model](../repository/model.md): objects, commits, refs, and
  modes.
- [Object types](../format/object-types.md) and [Metadata object
  formats](../format/metadata-objects.md): the content of each object.
- [ostrya-config(1)](../man/ostrya-config.1.md): the keys of the config file.
