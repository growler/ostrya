# Refs and collections {#guide-refs}

This page is for the operator who names commits with refs. It shows how to list,
create, and delete refs, make an alias, and write collection refs. It also gives
the syntax of a ref and of a ref pattern. See
[Refs](../repository/model.md#repository-model-refs) for the concepts.

## Conditions {#guide-refs-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in this directory.

The checksums in your output are different from the checksums on this page.

## Make a repository with a collection id {#guide-refs-repository}

1. Make a repository in the mode `archive`, with the collection id
   `com.example.Os`:

   ```sh
   ostrya init --repo=repo --mode=archive --collection-id=com.example.Os
   ```

2. Commit a directory to the ref `exampleos/stable`:

   ```sh
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   e60c2b92d51d953c2e6865cd391c1665bfe3e771f3e0916802f9a83ecd27c255
   ```

## Create, list, and delete refs {#guide-refs-create}

1. Create the ref `exampleos/testing` at the commit of `exampleos/stable`:

   ```sh
   ostrya refs --repo=repo --create=exampleos/testing exampleos/stable
   ```

2. Create the alias `exampleos/latest` of the ref `exampleos/stable`:

   ```sh
   ostrya refs --repo=repo -A --create=exampleos/latest exampleos/stable
   ```

3. List the refs:

   ```sh
   ostrya refs --repo=repo
   ```

   ```text
   exampleos/latest
   exampleos/stable
   exampleos/testing
   ```

4. List the refs below the prefix `exampleos`. The command prints each name
   without the prefix:

   ```sh
   ostrya refs --repo=repo exampleos
   ```

   ```text
   latest
   stable
   testing
   ```

5. List the aliases. The target of an alias is relative to the directory of the
   alias:

   ```sh
   ostrya refs --repo=repo -A
   ```

   ```text
   exampleos/latest -> stable
   ```

6. Resolve the alias. A read of an alias gives the commit of its target:

   ```sh
   ostrya rev-parse --repo=repo exampleos/latest
   ```

   ```text
   e60c2b92d51d953c2e6865cd391c1665bfe3e771f3e0916802f9a83ecd27c255
   ```

7. Delete the ref `exampleos/testing`, and list the refs again:

   ```sh
   ostrya refs --repo=repo --delete exampleos/testing
   ostrya refs --repo=repo
   ```

   ```text
   exampleos/latest
   exampleos/stable
   ```

The option `--delete` removes only the ref. The commit stays in the repository
until `ostrya prune` removes it. See [Maintain a repository](maintain.md).

## Write collection refs {#guide-refs-collections}

A collection id names a set of refs. Each repository that holds a copy of these
refs uses the same id for them. The key
[`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-collection-id)
of `[core]` is the collection id of the repository. The refs of this id are the
local refs in `refs/heads/`. The refs of each other collection are in
`refs/mirrors/<collection-id>/`.

1. Read the collection id of the repository:

   ```sh
   ostrya config --repo=repo get core.collection-id
   ```

   ```text
   com.example.Os
   ```

2. Commit to the ref `apps/editor` of the collection `com.example.Apps`:

   ```sh
   ostrya commit --repo=repo --branch=@com.example.Apps:apps/editor --subject='Editor 1' rootfs
   ```

   ```text
   1830f45ffdc324aaab333be46466d1b588eca8faf787a527b4f1432bc25790df
   ```

3. List the collection refs. Each row gives the collection id and the ref name:

   ```sh
   ostrya refs --repo=repo -c
   ```

   ```text
   (com.example.Apps, apps/editor)
   (com.example.Os, exampleos/latest)
   (com.example.Os, exampleos/stable)
   ```

4. List the refs of one collection:

   ```sh
   ostrya refs --repo=repo @com.example.Apps:
   ```

   ```text
   @com.example.Apps:apps/editor
   ```

5. Resolve a collection ref, and a local ref by the collection id of the
   repository:

   ```sh
   ostrya rev-parse --repo=repo @com.example.Apps:apps/editor
   ostrya rev-parse --repo=repo @com.example.Os:exampleos/stable
   ```

   ```text
   1830f45ffdc324aaab333be46466d1b588eca8faf787a527b4f1432bc25790df
   e60c2b92d51d953c2e6865cd391c1665bfe3e771f3e0916802f9a83ecd27c255
   ```

6. Show the ref files:

   ```sh
   ls repo/refs/heads/exampleos repo/refs/mirrors/com.example.Apps/apps
   ```

   ```text
   repo/refs/heads/exampleos:
   latest
   stable

   repo/refs/mirrors/com.example.Apps/apps:
   editor
   ```

The ref `@com.example.Os:exampleos/stable` is the local ref `exampleos/stable`,
because `com.example.Os` is the collection id of the repository. Ostrya writes
no ref below `refs/mirrors/` for this id.

## The syntax of a ref {#guide-refs-syntax}

A command reads a ref in one of three forms:

- `NAME`: the local ref `refs/heads/NAME`.
- `REMOTE:NAME`: the ref `refs/remotes/REMOTE/NAME`, which a pull from the
  remote `REMOTE` wrote.
- `@ID:NAME`: the collection ref `refs/mirrors/ID/NAME`. If `ID` is the
  collection id of the repository, the form names the local ref `NAME`.

A revision is a ref or a commit checksum. Each `^` after a revision names the
parent of its commit. A revision can also be a revision chain, which selects a
commit through the attachments of other commits. See [Revision
chains](#guide-refs-chains).

The name of a ref is a series of parts with `/` between them. See [Ref name
validation](../format/object-store-layout.md "Ref name
validation") for the valid names.

A file system that does not tell apart names that differ only in letter case or
in Unicode normalization, such as APFS by default on macOS, keeps
`exampleos/stable` and `ExampleOS/stable` in one file. Ostrya refuses a write of
a ref if the path of the ref holds a directory or a file with such a different
name. For example, after the commits above, a commit to `ExampleOS/stable`
fails:

```sh
ostrya commit --repo=repo --branch=ExampleOS/stable --subject='Build 2' rootfs
```

```text
error: ref not writable: ExampleOS/stable: collides with the existing entry refs/heads/exampleos: the file system does not tell apart names that differ only in letter case or in Unicode normalization
```

The command writes no ref. The new commit stays in the repository with no ref,
until `ostrya prune` removes it. Use one spelling for each part of a name.

A read of a ref makes no such check. On such a file system, a read by a name
that differs from the name of a ref only in letter case or in Unicode
normalization reads that ref. For example, `ostrya rev-parse --repo=repo
ExampleOS/stable` prints the commit of `exampleos/stable`. `ostrya refs
--delete` selects the refs whose names start with its operand byte for byte, so
`ostrya refs --repo=repo --delete ExampleOS` removes no ref.

A file system that stores each name in one Unicode normalization, such as HFS+,
stores a composed character, such as U+AC00, in the decomposed form, such as
U+1100 U+1161. On such a file system Ostrya refuses a ref whose name the file
system stores in another form. The error starts with `ref not writable: <ref>:
is stored as <path>`, and the command writes no ref. A ref name in the
decomposed form keeps its bytes on such a file system.

## Revision chains {#guide-refs-chains}

A revision chain is a revision, then one or more entries, with `#` before each
entry. Each entry is the name of an attachment of the commit before it, and
selects the commit of that attachment. [Attachments and
supplements](../transfer/related.md) describes attachments. Examples:

- `exampleos/stable#docs/manual` names the commit of the attachment
  `docs/manual` of the commit of `exampleos/stable`.
- `exampleos/stable^#docs/manual` names the attachment `docs/manual` of the
  parent of that commit.
- `origin:exampleos/stable#release/appliance#role/mp` follows two entries from
  a remote ref.

These rules apply:

- The name of the attachment must be equal to the entry, byte for byte. An
  entry does not select a supplement.
- An entry must be a valid ref name. Ostrya refuses an empty entry and an
  entry with `^` after it. A stored name that is not a valid ref name, for
  example `a=b`, cannot be an entry. For such an attachment, use the checksum
  that `ostrya show --print-related` prints.
- If a commit has two attachments with the name of the entry, the command
  fails.
- A commit before the final commit can be partial, for example after a pull
  with `--commit-metadata-only`. Each command applies its own rules to the
  final commit.
- A shell can read `#` as the start of a comment. Put a revision chain in
  quotes.

The commands that read a revision take a revision chain, and so does
`mount.ostrya`. The last paragraph of this section gives the exceptions. To
print each commit of a path, give the base and the revision chain up to each
entry to `ostrya rev-parse`, which prints one commit for each operand:

```sh
ostrya rev-parse --repo=repo exampleos/stable 'exampleos/stable#docs/manual'
```

A ref name cannot hold `#`. `ostrya commit --branch` and `ostrya refs --create`
refuse such a name. The SRC of a refspec of `ostrya push` and `ostrya send`
takes no revision chain. The REF of
[`ostrya push --onto`](../man/ostrya-push.1.md#ostrya-push-1-opt-onto) takes a
revision chain.

## Ref patterns {#guide-refs-patterns}

Some keys of `config` select refs with ref patterns. The list after the examples
gives these keys. The `/` characters of a pattern split it into parts:

- A literal part matches a part of a name that is equal to it.
- `*` matches exactly one part of a name.
- `**` matches one or more parts of a name.

For example, `apps/*` matches `apps/web` and does not match `apps/web/db`.
`apps/**` matches `apps/web` and `apps/web/db`. Neither pattern matches `apps`.

These keys take ref patterns:

- [`gc-weak-references`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-gc-weak-references)
  selects the weak refs of a prune. See [Remove objects with a
  prune](maintain.md#guide-maintain-prune).
- [`push-branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-branches)
  and
  [`pull-branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-branches)
  select the refs of a push and of a pull with no ref on the command line.
- The
  [`allow`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-allow)
  and
  [`deny`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-deny)
  items of a client group select the refs that a client can read and write. See
  [Access modes and
  patterns](../man/ostrya-config.1.md#ostrya-config-1-access-modes-and-patterns).

In `gc-weak-references`, `push-branches`, and `pull-branches`, a pattern that
starts with `!` is an exclusion. These keys select a ref when a pattern without
`!` matches it and no exclusion matches it. Other rules apply to a list in which
each pattern starts with `!`:

- `push-branches` and `pull-branches` then select each ref that no exclusion
  matches. Thus an empty value selects each ref.
- `gc-weak-references` refuses such a list and an empty value. The list must
  hold a pattern without `!`.

See [Ref patterns](../format/extensions/ref-patterns.md) for the full grammar.

## Result {#guide-refs-result}

The repository `repo` has the collection id `com.example.Os`. It holds the local
ref `exampleos/stable`, its alias `exampleos/latest`, and the collection ref
`@com.example.Apps:apps/editor`.

## Reference {#guide-refs-reference}

- [ostrya-refs(1)](../man/ostrya-refs.1.md): the command that lists, creates,
  and deletes refs, aliases, and collection refs.
- [ostrya-rev-parse(1)](../man/ostrya-rev-parse.1.md): the command that prints
  the commit checksum of a revision.
- [`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-collection-id):
  the collection id of a repository.
- [Ref patterns](../format/extensions/ref-patterns.md): the grammar of a pattern
  and of a ref selector.
- [Ref files](../format/object-store-layout.md "Ref files"): the format of a ref
  file and of an alias.
