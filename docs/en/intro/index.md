# Overview {#intro}

This part is for the operator who starts to use Ostrya. It describes the parts
of a repository, the groups of commands of `ostrya`, the library, and the
functions that Ostrya adds to ostree.

## The repository {#intro-repository}

A repository is a directory. It holds objects, refs, and the file `config`.
`ostrya init` makes a repository.

An object is a file below `objects/`. The name of an object is a SHA-256
checksum, and the suffix of the name gives the object type. The checksum of a
file object covers the owner, the mode, the extended attributes, and the content
of the file. The checksum of a dirtree, a dirmeta, or a commit object covers its
serialized bytes. As a result, two files with the same content and the same
metadata give one object. See [Content
addressing](../repository/model.md#repository-model-addressing).

A commit object records one tree of files. It holds the checksums of the root
dirtree and dirmeta objects and the checksum of the parent commit. It also holds
the subject, the body, the time, and a metadata dictionary. A dirtree object
lists the files and the subdirectories of one directory. A dirmeta object holds
the owner, the mode, and the extended attributes of a directory. As a result,
the checksum of a commit covers the content and the metadata of each file in its
tree. See [The commit graph](../repository/model.md#repository-model-graph).

A ref is a name that points to a commit, for example `exampleos/stable`. A ref
is a file below `refs/` that holds the checksum of the commit. The local refs
are in `refs/heads/`, the refs that a pull wrote are in `refs/remotes/`, and the
collection refs are in `refs/mirrors/`. See
[Refs](../repository/model.md#repository-model-refs).

The mode of a repository sets how the repository stores a file object. The mode
`archive` compresses the content of each regular file. An HTTP server can serve
an `archive` repository as static files. On macOS, a static HTTP server serves
no static delta of the repository, and `ostrya serve` serves them. The modes
`bare`, `bare-user`, and `bare-user-only` store each file object uncompressed. A
checkout from such a repository can make a hard link to a file object. Ostrya
adds the modes `bare-user-shared` and `bare-user-private`. See
[Modes](../repository/model.md#repository-model-modes).

## The ostrya command {#intro-command}

The `ostrya` command has a subcommand for each operation. Each subcommand has a
manual page. The subcommands are in these groups:

- Make and read commits: [init](../man/ostrya-init.1.md),
  [config](../man/ostrya-config.1.md), [commit](../man/ostrya-commit.1.md),
  [checkout](../man/ostrya-checkout.1.md), [export](../man/ostrya-export.1.md),
  [log](../man/ostrya-log.1.md), [ls](../man/ostrya-ls.1.md),
  [cat](../man/ostrya-cat.1.md), [show](../man/ostrya-show.1.md),
  [diff](../man/ostrya-diff.1.md), and
  [rev-parse](../man/ostrya-rev-parse.1.md). See [Commit and check
  out](../guide/commit.md).
- Refs: [refs](../man/ostrya-refs.1.md). See [Refs and
  collections](../guide/refs.md).
- Remotes and transfer: [remote](../man/ostrya-remote.1.md),
  [pull](../man/ostrya-pull.1.md), [pull-local](../man/ostrya-pull-local.1.md),
  [push](../man/ostrya-push.1.md), [push-tree](../man/ostrya-push-tree.1.md),
  [send](../man/ostrya-send.1.md), [receive](../man/ostrya-receive.1.md),
  [serve](../man/ostrya-serve.1.md), and [media](../man/ostrya-media.1.md). See
  [Push and pull](../transfer/index.md).
- Signatures: [sign](../man/ostrya-sign.1.md). See [Sign and
  verify](../guide/signing.md).
- Maintenance: [summary](../man/ostrya-summary.1.md),
  [static-delta](../man/ostrya-static-delta.1.md),
  [prune](../man/ostrya-prune.1.md), and [fsck](../man/ostrya-fsck.1.md). See
  [Maintain a repository](../guide/maintain.md).
- composefs: [composefs-image](../man/ostrya-composefs-image.1.md). The mount
  helper [mount.ostrya(8)](../man/mount.ostrya.8.md) and the mount daemon
  [ostrya-mountd(8)](../man/ostrya-mountd.8.md) mount a commit. See [composefs
  images and mounts](../guide/composefs.md).

## The library {#intro-library}

The library is the crate `ostrya`. It reads and writes repositories from Rust
code, through an async API. It uses other published crates of Ostrya, for
example the GVariant codec, the signing engines, and the HTTP client. Ostrya
publishes eleven crates in all. See the [Library guide](../library/index.md) and
[The crates](../library/crates.md).

## Ostrya extensions {#intro-extensions}

Ostrya adds these functions, which the `ostree` command does not have:

- Concurrent transactions: in one process, many transactions can write to one
  repository at the same time. See [Run more than one
  transaction](../library/write.md#library-write-concurrent).
- Push: `ostrya push` sends commits to a remote over ssh or HTTP, or to a bucket
  repository. `ostrya receive` is the server side over ssh. See
  [Push](../transfer/push.md).
- A commit on the server: `ostrya push --onto` and `ostrya push-tree` send a
  tree, and the server makes the commit. See [Let the server make the
  commit](../transfer/push.md#transfer-push-onto).
- Pull over ssh: `ostrya pull` reads from an ssh address. `ostrya send` is the
  server side. See [Pull over ssh](../transfer/pull.md#transfer-pull-ssh).
- One-way stream: `ostrya send --one-way` writes commits as one stream. Then
  `ostrya receive --one-way` reads the stream and sends no reply. See [Send a
  one-way stream](../transfer/offline.md#transfer-offline-stream).
- Bucket repositories: a repository in an S3 bucket, with no server program. See
  [Bucket repositories](../transfer/bucket.md).
- HTTP server: `ostrya serve` serves a repository for pull and receives pushes.
  See [Serve a repository](../transfer/serve.md).
- Client access: client groups in the `config` file give each client its access
  to each ref. See [Give each client its
  refs](../transfer/serve.md#transfer-serve-groups).
- Related commits: a commit names its attachments and supplements. A transfer of
  a commit carries its attachments. A pull with `--commit-metadata-only` or
  `--subpath` does not carry them. No transfer carries a supplement. See
  [Attachments and supplements](../transfer/related.md).
- The modes `bare-user-shared` and `bare-user-private`: `bare-user-shared` is
  for a repository that one group shares. `bare-user-private` is for the host
  repository of a host that mounts with composefs. See [Share a repository in a
  group](../guide/maintain.md#guide-maintain-shared) and [Make a host
  repository](../guide/composefs.md#guide-composefs-host).
- The composefs image commit: a second commit holds the composefs image of a
  commit. See [Write a commit with its image
  commit](../guide/composefs.md#guide-composefs-image-commit).
- composefs mounts: `mount.ostrya` and the daemon `ostrya-mountd` mount a commit
  as a read-only tree. See [Mount a
  commit](../guide/composefs.md#guide-composefs-mount).
- Containers: `ostrya-container` runs the tree of a commit with Podman or with
  systemd-nspawn, and reads the defaults of the container from the attachment
  `oci/config`. See [Run a commit as a container](../guide/containers.md).
- Removable media: `ostrya media export` copies commits onto a volume for a host
  with no network. `ostrya media import` pulls the commits from the volume. See
  [Copy commits to removable
  media](../transfer/offline.md#transfer-offline-media).
- X.509 chains: an spki signature carries CRLs and the certificate chain of its
  key. See [Sign with an X.509 certificate
  chain](../guide/signing.md#guide-signing-x509).
- Library functions: a staging tree with a tree merge, and the import of an
  overlay changeset. See
  [`StagingTree::merge`](https://docs.rs/ostrya/latest/ostrya/staging_tree/struct.StagingTree.html#method.merge)
  and
  [`Transaction::merge_overlay_dfd_to_mtree`](https://docs.rs/ostrya/latest/ostrya/transaction/struct.Transaction.html#method.merge_overlay_dfd_to_mtree).

## Functions of ostree that Ostrya does not have {#intro-not-carried}

Ostrya has no counterpart of six `ostree` commands: `admin`, `reset`,
`checksum`, `create-usb`, `find-remotes`, and `gpg-sign`. `admin` holds the
sysroot and deployment functions. The three cookie commands of `ostree remote`
also have no counterpart. See [Commands with no
counterpart](ostree.md#intro-ostree-no-counterpart).

## Reference {#intro-reference}

- [ostrya(1)](../man/ostrya.1.md): the global options and the list of
  subcommands.
- [The repository](../repository/index.md): the model of a repository and the
  order of the pages that describe it.
- [ostrya-repo(5)](../man/ostrya-repo.5.md): the layout of a repository.
- [Configuration](../config/index.md): the file `config`, its groups, and the
  command `ostrya config`.
- [Use the command](../guide/index.md): the task pages of the command.
- [Push and pull](../transfer/index.md): the transports and the task pages of a
  transfer.
- [ostrya-config(1)](../man/ostrya-config.1.md): the keys of the `config` file.
- [Format reference](../format/index.md): the byte format of each object.
- [Ostrya extensions](../format/extensions/index.md): the formats and the
  protocols that only Ostrya writes.

:::include
## [Relation to ostree](ostree.md)
## [Install](install.md)
## [Quick start](quick-start.md)
:::
