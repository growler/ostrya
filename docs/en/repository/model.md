# The repository model {#repository-model}

This page is for the operator who wants to know what a repository holds. It
describes the objects, the commit graph, the refs, the summary, the static
deltas, the modes, and the transactions that write into a repository.

## Objects {#repository-model-objects}

A repository stores its data as objects. An object is a file below `objects/`.
The name of an object is a checksum. The suffix of the name gives the object
type. These are the object types:

- `.commit`: a commit. It records one tree of files, the parent commit, a
  subject, a body, a time, and a metadata dictionary.
- `.dirtree`: the names of the files and of the subdirectories of one directory.
  It holds the checksum of each file object, and the dirtree and dirmeta
  checksums of each subdirectory.
- `.dirmeta`: the owner, the group, the mode, and the extended attributes of one
  directory.
- `.file` and `.filez`: one file, with its owner, its group, its mode, its
  extended attributes, and its content. A symbolic link is a file object that
  holds the target. `.filez` is the file object of an archive repository, with
  its content compressed.
- `.commitmeta`: the detached metadata of a commit, for example its signatures.
- `.tombstone-commit`: a marker of a commit that a prune deleted.
- `.payload-link`: a symbolic link to a `.file` object, named by the checksum of
  the content alone. Ostrya does not write it.

A file object holds no name and no modification time. The dirtree of its
directory holds the name, and the content model holds no time for a file. See
[Foundational constants](../format/constants.md).

A commit can name other commits: the commit object holds its attachments, and
the detached metadata holds its supplements (see [Related
commits](../format/extensions/related-commits.md)).

See [Objects](../man/ostrya-repo.5.md#ostrya-repo-5-objects) in `ostrya-repo(5)`
and the chapter [Object types](../format/object-types.md).

## Content addressing {#repository-model-addressing}

The name of a file, dirtree, dirmeta, or commit object is a SHA-256 checksum. A
`.commitmeta` and a `.tombstone-commit` take the checksum of their commit. The
checksum of a file object covers the owner, the group, the mode, the extended
attributes, and the content of the file. The checksum of a dirtree, a dirmeta,
or a commit covers its serialized bytes.

Two files with the same content and the same metadata thus give one object. The
repository stores this object one time, even when many commits hold the file.

A dirtree holds the checksums of its files and of its subdirectories. A commit
holds the checksums of its root dirtree and of its root dirmeta. The checksum of
a commit thus covers each file of its tree. A change of one byte in one file
gives a new file object, a new dirtree for each directory above it, and a new
commit.

The checksum of a commit does not cover its detached metadata. Thus a signature
can go into the detached metadata after the commit exists.

An object has the same checksum in each mode, except in the mode
`bare-user-only`. That mode records a reduced form of the metadata of a file,
and the checksum covers the reduced form. See [Checksum
computation](../format/checksums.md).

## The commit graph {#repository-model-graph}

The objects of a commit make a graph. The commit points to its root dirtree and
to its root dirmeta. Each dirtree points to the object of each file, and to the
dirtree and the dirmeta of each subdirectory. A commit can also point to its
parent commit. Each pointer is a checksum, so the checksum of a commit covers
the content and the metadata of each file in its tree. See [Checksum
computation](../format/checksums.md).

The diagram shows the objects of the commit of the `archive` fixture. This
fixture is one of the golden fixtures in the source tree. Each node gives the
first 8 hexadecimal characters of a checksum. [A tour of the byte
formats](../format/tour.md) shows the bytes of this commit.

```mermaid
flowchart TD
    ref["ref test/main"] --> commit["commit b3c8e852"]
    commit -.->|parent| parent["parent commit"]
    meta[".commitmeta"] -.->|same checksum| commit
    commit -->|root dirtree| root["dirtree 1075002e"]
    commit -->|root dirmeta| dirmeta["dirmeta 446a0ef1"]
    root -->|empty.txt| file1["file cc700d46"]
    root -->|hello.txt| file2["file cfffd52f"]
    root -->|link| file3["file f66efa49"]
    root -->|"subdir (dirtree)"| sub["dirtree 78154b96"]
    root -->|"subdir (dirmeta)"| dirmeta
    sub -->|nested.txt| file4["file a4d80a62"]
```

The directory `subdir` has the same owner, group, and mode as the root
directory. Thus the commit and the root dirtree point to one dirmeta object. The
commit of the fixture has no parent and no detached metadata. The dashed lines
show where these objects are in the graph of a different commit.

## Refs {#repository-model-refs}

A ref is a name that points to a commit, for example `exampleos/stable`. A ref
is a file below `refs/` that holds the checksum of the commit. A `/` in the name
of a ref makes a subdirectory. The commit of a ref, its parent, and the parents
before it make the history of the ref.

A collection id names a set of refs that many repositories can hold. The key
[`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-collection-id)
sets the collection id of a repository. The refs of the collection id of a
repository are its local refs in `refs/heads/`.

The refs are in three namespaces:

- `refs/heads/`: the local refs, for example the refs that `ostrya commit`
  writes.
- `refs/remotes/<remote>/`: the refs that a pull from the remote `<remote>`
  wrote. The refspec `<remote>:<ref>` names such a ref.
- `refs/mirrors/<collection-id>/`: the collection refs of other collections.

An alias is a ref that is a relative symbolic link to another ref. A read of the
alias gives the commit of the other ref. See [Ref
files](../format/object-store-layout.md "Ref files") and [Ref name
validation](../format/object-store-layout.md "Ref name validation") for the file
format and the valid names.

See [Layout](../man/ostrya-repo.5.md#ostrya-repo-5-layout) in `ostrya-repo(5)`.

## The summary {#repository-model-summary}

The file `summary` at the root of a repository lists each local ref and each
collection ref, with its commit. It also lists the static deltas and the
metadata of the repository. A client can read the summary to find the commit of
each ref with one request. The file `summary.sig` holds the signatures of the
summary, so a client can verify the list of refs.

`ostrya summary -u` writes the summary. With the key
[`auto-update-summary`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-auto-update-summary),
some commands that change a local ref or a collection ref also write it.

`ostrya serve` and `ostrya send` do not serve the root summary. Each
authentication item of a client group with `summary=true` has a summary of its
own, which holds the refs that the item can read. Ostrya keeps these summaries
below `extensions/ostrya/summary/`. See [Summaries of auth
items](../format/extensions/auth-summaries.md).

See [`summary`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-summary) in
`ostrya-repo(5)` and the chapter [Summary and summary
signature](../format/summary.md).

## Static deltas {#repository-model-static-deltas}

A static delta holds the objects that change between two commits, or all the
objects of one commit. A pull can fetch a delta in place of the separate
objects, and then makes fewer requests. `ostrya static-delta generate` writes a
delta below `deltas/`. A delta has a superblock, which describes the delta, and
parts, which hold the objects. The summary lists the static deltas. `ostrya
prune` removes a delta when its target commit is not in the repository.

See [Static deltas](../man/ostrya-repo.5.md#ostrya-repo-5-static-deltas) in
`ostrya-repo(5)` and the chapter [Static delta wire
format](../format/static-deltas.md).

## Modes {#repository-model-modes}

The mode of a repository sets how the repository stores each file object.
`ostrya init --mode` sets the mode, and the key
[`mode`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-mode) records it.
Each mode has one use:

- `bare`: the inode of each file object has the owner, the group, the mode, and
  the extended attributes of the committed file. A checkout can thus make a hard
  link with the correct metadata. A write of the correct owner needs root. On
  macOS, the kernel sets the extended attribute `com.apple.provenance` on each
  file with its own value. A `bare` repository on macOS thus refuses a file
  object that records this attribute, and writes no object for it.
- `bare-user`: for a user with no root privilege. The extended attribute
  `user.ostreemeta` holds the metadata of the committed file, and the writing
  user owns each object. With the option
  [`-U`](../man/ostrya-checkout.1.md#ostrya-checkout-1-opt-user-mode), a
  checkout can make a hard link to a regular file.
- `bare-user-only`: for a file system with no extended attributes. The mode
  records no owner, no group, and no extended attributes. A checkout always uses
  the checkout mode of the option `-U`, and can make a hard link to a regular
  file.
- `archive`: for a repository that an HTTP server serves as static files. The
  content of each regular file is compressed, and a checkout never makes a hard
  link to a file object. On macOS, the names of the static delta directories and
  of the delta index files are in hex, and a client requests them by their
  base64 names. A static HTTP server then serves no static delta. Use [`ostrya
  serve`](../transfer/serve.md#transfer-serve-concept), which serves each delta
  by its base64 name. An Ostrya pull that does not require static deltas fetches
  the objects when the server does not have the delta.
- `bare-user-shared`: an Ostrya extension for a development host where a group
  of users share one repository.
- `bare-user-private`: an Ostrya extension for the host repository of a host
  that mounts its deployments with composefs. Only the owner of a file object
  and root can read it. On macOS, the mode works with no fs-verity seal and no
  composefs mount.

The `ostree` command refuses to open a repository in the mode `bare-user-shared`
or `bare-user-private`. See [Modes](../man/ostrya-repo.5.md#ostrya-repo-5-modes)
in `ostrya-repo(5)` and the chapter [Repository modes and on-disk
storage](../format/modes.md).

## Transactions and locks {#repository-model-transactions}

Ostrya writes new file, dirtree, dirmeta, and commit objects through a
transaction. A transaction writes each new object into a staging directory of
its own below `tmp/`. When the transaction commits, it moves its objects into
`objects/`. Then it writes its detached metadata and its refs. When a
transaction aborts, Ostrya removes its staging directory, and `objects/` and the
refs do not change.

Many transactions can write to one repository at the same time, in one process
or in many processes. Two transactions that write one object write the same
object: the same checksum and the same content. Thus the commit of a transaction
keeps an object that a different transaction put into `objects/` first.

Two locks control the writes:

- The repository lock, the file `.lock`. Each transaction holds it shared, so
  transactions do not stop each other. A prune holds it exclusive, so no
  transaction runs during a prune. A pull that failed also holds it exclusive
  for a short time, if no transaction is open, to remove its commit-state
  markers. The keys
  [`locking`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-locking) and
  [`lock-timeout-secs`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-lock-timeout-secs)
  control it.
- The update lock, the file `.update.lock`, an Ostrya extension. Ostrya holds it
  exclusive for each write of refs, `config`, the summary, and detached
  metadata. Thus these writes occur one at a time.

A pull writes a commit-state marker before it fetches the objects of a commit,
and removes the marker when the commit is complete. A commit with a marker is a
partial commit: the repository does not hold all its objects. A pull that takes
a part of a commit, for example of a revision chain or with
`--commit-metadata-only`, keeps the marker, and `ostrya fsck` does not report
such a commit as an error. See
[`state/<checksum>.commitpartial`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-state-checksum-commitpartial)
in `ostrya-repo(5)`.

See [`.lock`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-lock) and
[`.update.lock`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-update-lock)
in `ostrya-repo(5)`, and the chapters [Repository lock and
staging](../format/object-store-layout.md "Repository lock and staging") and
[The update lock](../format/object-store-layout.md "The update lock").

## Reference {#repository-model-reference}

- [ostrya-repo(5)](../man/ostrya-repo.5.md): the layout, the modes, the objects,
  and the permissions of a repository.
- [ostrya-init(1)](../man/ostrya-init.1.md): the command that makes a
  repository.
- [ostrya-config(1)](../man/ostrya-config.1.md): the keys of the `config` file.
- [A tour of the byte formats](../format/tour.md): the reading order of the
  format reference and the bytes of one commit.
- [Format reference](../format/index.md): the byte format of each object.
