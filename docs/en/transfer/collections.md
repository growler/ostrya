# Collection refs and mirrors {#transfer-collections}

This page is for the operator of a host that gets the refs of one collection
from more than one server. The procedure on this page pulls a collection ref
with `ostrya pull --collection`, which selects the server with the newest
commit. Then it mirrors a repository that has a collection id. [Refs and
collections](../guide/refs.md#guide-refs-collections) explains the collection id
and the collection refs.

## Conditions {#transfer-collections-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in it.
- The file system of the working directory accepts user extended attributes,
  because the client repository has the mode `bare-user`.
- No other program listens on the TCP ports 8000 and 8001 of the address
  `127.0.0.1`.

The checksums, the dates, and the paths in your output are different from the
output on this page.

## Make two servers of one collection {#transfer-collections-servers}

1. Make the repository `a` with the collection id `com.example.Os`. Then commit
   a directory. The commit records the collection id as its collection binding.
   The option
   [`--timestamp`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-timestamp)
   gives the commit a fixed time:

   ```sh
   ostrya init --repo=a --mode=archive --collection-id=com.example.Os
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=a --branch=exampleos/stable --subject='Build 1' --timestamp=2026-12-01T10:00:00Z rootfs
   ```

   ```text
   b1fd49bb1d83558ef8b78043078d4135043153384518b6e47b8d54c14af903e3
   ```

2. Make the repository `b` with the same collection id. Copy the commit into it.
   Then commit a second build with a later time:

   ```sh
   ostrya init --repo=b --mode=archive --collection-id=com.example.Os
   ostrya pull-local --repo=b a exampleos/stable
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=b --branch=exampleos/stable --subject='Build 2' --timestamp=2026-12-02T10:00:00Z rootfs
   ```

   ```text
   4 metadata, 1 content objects imported; 0 bytes content written
   1bcff31949b2d7ca3bb9184096c760b3764f84c5b7930b1f00ee198525d10c67
   ```

3. Serve each repository in the background:

   ```sh
   ostrya serve --repo=a --listen=127.0.0.1:8000 &
   ostrya serve --repo=b --listen=127.0.0.1:8001 &
   ```

   ```text
   http://127.0.0.1:8000/
   http://127.0.0.1:8001/
   ```

## Pull a collection ref {#transfer-collections-pull}

A pull with
[`--collection`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-collection) names no
remote. Its candidates are these remotes:

- each remote whose key
  [`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-collection-id)
  is the collection id
- each remote whose key
  [`mirrored-collection-ids`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-mirrored-collection-ids)
  holds the collection id

For each ref, the pull asks each candidate for the commit of the ref. Then the
pull selects the candidate with the newest commit. If two commits have the same
time, the pull selects the first of the two candidates in the config.

1. Make a client repository. Then add the two servers as remotes of the
   collection:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ostrya remote add --repo=client --no-gpg-verify --collection-id=com.example.Os a http://127.0.0.1:8000/
   ostrya remote add --repo=client --no-gpg-verify --collection-id=com.example.Os b http://127.0.0.1:8001/
   ```

2. Pull the ref of the collection:

   ```sh
   ostrya pull --repo=client --collection=com.example.Os exampleos/stable
   ```

   ```text
   5 metadata, 2 content objects fetched; 472 B transferred in 0 seconds; 11 bytes content written
   ```

3. List the collection refs of the client:

   ```sh
   ostrya refs --repo=client --collections
   ```

   ```text
   (com.example.Os, exampleos/stable)
   ```

4. Show the log of the ref. The pull took the commit of `b`, which is newer:

   ```sh
   ostrya log --repo=client @com.example.Os:exampleos/stable
   ```

   ```text
   commit 1bcff31949b2d7ca3bb9184096c760b3764f84c5b7930b1f00ee198525d10c67
   Parent:  b1fd49bb1d83558ef8b78043078d4135043153384518b6e47b8d54c14af903e3
   ContentChecksum:  8cf8674da22b4431860d5d0f8259bb681a5065c0e28d601c57d507632162bd23
   Date:  2026-12-02 10:00:00 +0000

       Build 2

   << History beyond this commit not fetched >>
   ```

These rules apply to the pull:

- Each commit of the pull must be bound to the collection.
- If a candidate does not answer, the pull skips it and writes a warning.
- The pull checks the signatures with the keys of the selected candidate.

A candidate can also be a local repository with a `file://` address, or a bucket
repository with an `s3://` address.

## Pull a revision chain of a collection {#transfer-collections-chain}

A revision chain operand is a ref, then one or more entries, each after a `#`.
[Pull the commits of a revision chain](pull.md#transfer-pull-chain) explains the
operand. With `--collection`, the pull selects the candidate for the ref of the
operand, as for a ref with no entry. Then it takes each commit of the path, the
last commit of the path, and the attachments of the last commit from that
candidate alone, and from each `--localcache-repo`.

1. In the repository `b`, commit the directory `manual` with no ref. Then commit
   a third build of `exampleos/stable` with the manual as its attachment
   `docs/manual`:

   ```sh
   mkdir -p manual && echo 'Read me first.' > manual/README
   manual=$(ostrya commit --repo=b --orphan --subject='Manual 1' --timestamp=2026-12-03T10:00:00Z manual)
   ostrya commit --repo=b --branch=exampleos/stable --subject='Build 3' --timestamp=2026-12-03T10:00:00Z --related=docs/manual=$manual rootfs
   ```

   ```text
   12fd0b34780f2393d154803043dd694838f8a617313cb21b82d19d48b715b56d
   ```

2. Pull the commit objects of the revision chain:

   ```sh
   ostrya pull --repo=client --collection=com.example.Os --commit-metadata-only 'exampleos/stable#docs/manual'
   ```

   ```text
   2 metadata, 0 content objects fetched; 450 B transferred in 0 seconds; 0 bytes content written
   ```

3. Print the path of the revision chain: the commit of the collection ref, and
   the commit of the attachment:

   ```sh
   ostrya rev-parse --repo=client @com.example.Os:exampleos/stable '@com.example.Os:exampleos/stable#docs/manual'
   ```

   ```text
   12fd0b34780f2393d154803043dd694838f8a617313cb21b82d19d48b715b56d
   f5fe2be080bb5d7fb040ec2938d258130e0448ef423d019aec2b4c2f5607b602
   ```

4. Pull the tree of the manual:

   ```sh
   ostrya pull --repo=client --collection=com.example.Os 'exampleos/stable#docs/manual'
   ```

   ```text
   1 metadata, 1 content objects fetched; 93 B transferred in 0 seconds; 15 bytes content written
   ```

These rules apply to the pull of a revision chain:

- The pull selects the candidate by the commit of the ref alone. The commit of
  the ref gets the checks of a collection ref. The other commits of the path get
  no binding check.
- If the selected candidate does not hold a commit of the path, the pull fails.
  The pull asks no other candidate for that commit.
- The pull from each candidate has its own transaction. If the pull from a later
  candidate fails, the objects and the refs of the earlier candidates stay in
  the repository.
- To take the path from a candidate with an older commit of the ref, give that
  commit by its checksum, for example
  `@com.example.Os:exampleos/stable@CHECKSUM#docs/manual`. The pull selects the
  first candidate that serves that commit.

## The refs under refs/mirrors {#transfer-collections-mirrors}

A collection ref `@ID:NAME` is in `refs/mirrors/ID/NAME`. If the collection id
of the repository is `ID`, the ref is the local ref `NAME` in `refs/heads/`. A
mirror pull from a remote whose summary states a collection id writes the refs
of that collection below `refs/mirrors/`. If the collection id of the mirror
repository is that id, the mirror pull writes them in `refs/heads/`.

1. Write the summary of the repository `a`. In a repository with a collection
   id, the command also writes the commit of the ref `ostree-metadata`:

   ```sh
   ostrya summary --repo=a -u
   ```

2. Make a mirror repository. Then pull each ref of `a`:

   ```sh
   ostrya init --repo=mirror --mode=archive
   ostrya remote add --repo=mirror --no-gpg-verify origin http://127.0.0.1:8000/
   ostrya pull --repo=mirror --mirror origin
   ```

   ```text
   9 metadata, 1 content objects fetched; 565 B transferred in 0 seconds; 8 bytes content written
   ```

3. List the refs of the collection in the mirror. Then list the files of the
   refs:

   ```sh
   ostrya refs --repo=mirror @com.example.Os:
   ls mirror/refs/mirrors/com.example.Os/exampleos
   ```

   ```text
   @com.example.Os:exampleos/stable
   @com.example.Os:ostree-metadata
   stable
   ```

4. Stop the two servers:

   ```sh
   kill %1 %2
   ```

`ostrya serve` serves each collection ref of a mirror to a client whose client
group can read that ref. If the server has no client group, each client reads
each collection ref. A client pulls from the mirror through a remote whose key
`mirrored-collection-ids` holds the collection id. That remote is a candidate
for the collection, as [Pull a collection ref](#transfer-collections-pull)
states.

## Result {#transfer-collections-result}

The repository `client` holds the commit of `b` at the collection ref
`@com.example.Os:exampleos/stable`, and the manual of `b` complete at the end of
the revision chain `@com.example.Os:exampleos/stable#docs/manual`. The
repository `mirror` holds the refs of the collection `com.example.Os` below
`refs/mirrors/`.

## Reference {#transfer-collections-reference}

- [`--collection`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-collection) and
  [`--mirror`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-mirror) in
  `ostrya-pull(1)`: the candidates, the selection of a candidate, and the refs
  that a pull writes.
- [`REFS`](../man/ostrya-pull.1.md#ostrya-pull-1-arg-refs) in `ostrya-pull(1)`:
  the revision chain operands and their refusals.
- [`--collection-id`](../man/ostrya-remote.1.md#ostrya-remote-1-add-opt-collection-id)
  and
  [`--mirrored-collection-id`](../man/ostrya-remote.1.md#ostrya-remote-1-add-opt-mirrored-collection-id)
  in `ostrya-remote(1)`: the keys of a candidate remote.
- [Push and pull
  extensions](../man/ostrya-config.1.md#ostrya-config-1-push-and-pull-extensions):
  the key `mirrored-collection-ids`.
- [The pull of collection refs](../format/extensions/collection-pull.md): the
  requests of the pull and the rules of the selection.
