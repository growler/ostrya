# Maintain a repository {#guide-maintain}

This page is for the operator of a repository. On this page, you check the
objects with `fsck`, generate static deltas, write the summary, and remove old
commits with `prune`. You also make a repository that a group of users shares.

## Conditions {#guide-maintain-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in this directory.
- For the shared repository, a group of the users who share it, with your user
  as a member. The example uses the group `ostree`.

The checksums, the dates, the owners, and the paths in your output are different
from the output on this page.

## Make a repository with three commits {#guide-maintain-repository}

1. Make a repository in the mode `archive`:

   ```sh
   ostrya init --repo=repo --mode=archive
   ```

2. Commit two builds to `exampleos/stable` and one build to `exampleos/testing`:

   ```sh
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   echo test > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/testing --subject='Test 1' rootfs
   ```

   ```text
   6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b
   682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   9ee36c0d5bbc8c7bc7f3a11a5865514f442403f5a4bf6328ea41e527dfe46acc
   ```

## Check the repository {#guide-maintain-fsck}

`ostrya fsck` reads each object that the refs and the commits reach. It checks
that each object is present and that its checksum is its name.

1. Check the repository:

   ```sh
   ostrya fsck --repo=repo
   ```

   ```text
   Validating refs...
   Validating refs in collections...
   Enumerating commits...
   Verifying content integrity of 3 commit objects...
   object fsck of 3 commits completed successfully - no errors found.
   ```

If the command finds an error, or skips a commit that an earlier `fsck` marked
as damaged, it exits 1. If it skips only commits that a pull keeps partial, it
prints their number and exits 0. See [ostrya-fsck(1)](../man/ostrya-fsck.1.md)
for the options that delete a corrupt object and mark a commit as partial.

## Generate static deltas {#guide-maintain-deltas}

A static delta holds the objects that change between two commits. A pull can
fetch one delta in place of the separate objects. See [Static
deltas](../repository/model.md#repository-model-static-deltas).

1. Generate the delta from the parent of `exampleos/stable` to its commit:

   ```sh
   ostrya static-delta --repo=repo generate exampleos/stable
   ```

   ```text
   Generating static delta:
     From: 6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b
     To:   682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   ```

2. List the deltas. The name of a delta is the checksum of its source commit and
   the checksum of its target commit:

   ```sh
   ostrya static-delta --repo=repo list
   ```

   ```text
   6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b-682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   ```

3. Show the content of the delta:

   ```sh
   ostrya static-delta --repo=repo show $(ostrya static-delta --repo=repo list)
   ```

   ```text
   Delta: 6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b-682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   Signed: no
   From: 6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b
   To: 682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   Endianness: little
   Timestamp: 1796597730
   Number of parents: 0
   Number of fallback entries: 0
   Total Fallback Size: 0 (0 bytes)
   Total Fallback Uncompressed Size: 0 (0 bytes)
   Number of parts: 1
   PartMeta0: nobjects=3 size=249 usize=158
   PartPayload0: nmodes=1 nxattrs=1 blobsize=158 opsize=12
   PartPayloadOps0: openspliceclose=3 open=0 write=0 setread=0 unsetread=0 close=0 bspatch=0
   Total Part Size: 249 (249 bytes)
   Total Part Uncompressed Size: 158 (158 bytes)
   Total Size: 249 (249 bytes)
   Total Uncompressed Size: 158 (158 bytes)
   ```

A client that pulls a revision chain takes no delta for the first commit of the
path and for each commit between. The last commit takes a delta from the last
commit of the same path that the client pulled before, or from another commit
that the client holds complete. So to serve such clients, generate deltas
between the successive last commits, for example between two commits of one
attachment, with `--from` and `--to`. See [Pull through a static
delta](../transfer/pull.md#transfer-pull-deltas).

To sign a delta, see [Sign a static delta](signing.md#guide-signing-delta).

## Write the summary {#guide-maintain-summary}

The summary lists each local ref and each collection ref with its commit, and
the static deltas. A client reads it to find the commits of the refs. See [The
summary](../repository/model.md#repository-model-summary).

1. Write the summary:

   ```sh
   ostrya summary --repo=repo -u
   ```

2. Show the summary:

   ```sh
   ostrya summary --repo=repo -v
   ```

   ```text
   * exampleos/stable
       Latest Commit (166 bytes):
         682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
       Timestamp (ostree.commit.timestamp): 2026-12-06T22:55:30+00

   * exampleos/testing
       Latest Commit (134 bytes):
         9ee36c0d5bbc8c7bc7f3a11a5865514f442403f5a4bf6328ea41e527dfe46acc
       Timestamp (ostree.commit.timestamp): 2026-12-06T22:55:30+00

   Repository Mode (ostree.summary.mode): archive-z2
   Last-Modified (ostree.summary.last-modified): 2026-12-06T22:55:30+00
   Has Tombstone Commits (ostree.summary.tombstone-commits): No
   Static Deltas (ostree.static-deltas): {'6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b-682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb': <[byte 0x62, 0x82, 0x16, 0x6d, 0xd6, 0xce, 0x90, 0xf8, 0x1a, 0x3b, 0x37, 0x82, 0xb8, 0x92, 0x20, 0xaf, 0xa6, 0x0c, 0x0a, 0x9b, 0x73, 0x1c, 0x96, 0x21, 0x81, 0xd1, 0x7c, 0x47, 0x75, 0x16, 0x82, 0xf4]>}
   ostree.summary.indexed-deltas: true
   ```

The summary does not change when a ref changes. To update it, run `ostrya
summary -u` again, or set the key
[`auto-update-summary`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-auto-update-summary)
to true. To sign the summary, see [Sign the
summary](signing.md#guide-signing-summary).

`ostrya summary -u` signs the summary only with the keys of its command line. It
replaces the old `summary.sig`. The key
[`sign-summary`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-sign-summary)
has no effect on it. If the summary of the repository has signatures, give the
keys to each run of `ostrya summary -u`. Without the keys, the new summary has
no signature.

## Remove objects with a prune {#guide-maintain-prune}

`ostrya prune` deletes each object that no ref and no kept commit reaches. These
options and this key change the result of a prune:

- The option
  [`--refs-only`](../man/ostrya-prune.1.md#ostrya-prune-1-opt-refs-only) keeps
  only the commits that the refs reach.
- The option [`--depth`](../man/ostrya-prune.1.md#ostrya-prune-1-opt-depth) sets
  the number of parents of each ref that the prune keeps.
- The key
  [`gc-weak-references`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-gc-weak-references)
  marks refs as weak. Its value is a list of ref patterns. See [Ref
  patterns](refs.md#guide-refs-patterns).

A prune deletes a weak ref when no other ref keeps its commit. The prune applies
the key `gc-weak-references` only when its walk starts from the refs alone, for
example with `--refs-only`.

1. Mark the ref `exampleos/testing` as weak:

   ```sh
   ostrya config --repo=repo set ex-ostrya.gc-weak-references 'exampleos/testing'
   ```

2. Prune the repository. The walk starts from the refs alone and keeps no
   parent:

   ```sh
   ostrya prune --repo=repo --refs-only --depth=0
   ```

   ```text
   Total objects: 13
   Deleted 7 objects, 580 bytes freed
   ```

3. List the refs. The prune deleted the weak ref and its commit. It also deleted
   the first commit of `exampleos/stable`, because `--depth=0` keeps no parent:

   ```sh
   ostrya refs --repo=repo
   ```

   ```text
   exampleos/stable
   ```

4. List the static deltas. The delta stays, because its target commit stays:

   ```sh
   ostrya static-delta --repo=repo list
   ```

   ```text
   6dbbfb202f29ee483c75d686aabb035852c494db6ca5e33961589255e7eb1c2b-682186ff3c5d6feb0ba050788d58c66da91f53dabe2dd5968ecad253a44cafeb
   ```

5. Delete the delta, and list the deltas again:

   ```sh
   ostrya static-delta --repo=repo delete $(ostrya static-delta --repo=repo list)
   ostrya static-delta --repo=repo list
   ```

   ```text
   (No static deltas)
   ```

6. Check the repository again:

   ```sh
   ostrya fsck --repo=repo
   ```

   ```text
   Validating refs...
   Validating refs in collections...
   Enumerating commits...
   Verifying content integrity of 1 commit objects...
   object fsck of 1 commits completed successfully - no errors found.
   ```

A prune also deletes each static delta whose target commit it deleted. See
[ostrya-prune(1)](../man/ostrya-prune.1.md) for the other options.

## Share a repository in a group {#guide-maintain-shared}

The mode `bare-user-shared` is for a development host where a group of users
writes to one repository. Ostrya sets the file mode of each directory and lock
file, so each member of the group can write. The umask has no effect on these
modes. The `ostree` command cannot open a repository in this mode.

1. Make the repository directory, give it to the group, and set the setgid bit:

   ```sh
   mkdir shared && chgrp ostree shared && chmod 02770 shared
   ```

2. Make the repository, and commit a directory:

   ```sh
   ostrya init --repo=shared --mode=bare-user-shared
   ostrya commit --repo=shared --branch=dev/main --subject='Dev 1' rootfs
   ```

   ```text
   17077469c540b9bc114fe770ffc45493dae36bd9f8189d9d843a07917cfb482b
   ```

3. Show the file modes of the repository root and of the directories `objects`,
   `refs/heads`, and `tmp`. Each one has the file mode 02770 and the group of
   the repository:

   ```sh
   ls -ld shared shared/objects shared/refs/heads shared/tmp
   ```

   ```text
   drwxrws--- 1 growler ostree 104 Dec  6 23:55 shared
   drwxrws--- 1 growler ostree  24 Dec  6 23:55 shared/objects
   drwxrws--- 1 growler ostree   6 Dec  6 23:55 shared/refs/heads
   drwxrws--- 1 growler ostree  10 Dec  6 23:55 shared/tmp
   ```

4. Show the file modes of the lock files. Each member of the group can take the
   locks:

   ```sh
   ls -l shared/.lock shared/.update.lock
   ```

   ```text
   -rw-rw---- 1 growler ostree 0 Dec  6 23:55 shared/.lock
   -rw-rw---- 1 growler ostree 0 Dec  6 23:55 shared/.update.lock
   ```

See [Permissions](../man/ostrya-repo.5.md#ostrya-repo-5-permissions) for the
file mode of each file and directory. Also see [bare-user-shared
mode](../format/extensions/bare-user-shared.md).

## Result {#guide-maintain-result}

The repository `repo` holds one commit at `exampleos/stable` and no static
delta, and the check finds no error. The repository `shared` has the file modes
that let each member of the group write to it.

## Reference {#guide-maintain-reference}

- [ostrya-fsck(1)](../man/ostrya-fsck.1.md) and
  [ostrya-prune(1)](../man/ostrya-prune.1.md): the commands that check and prune
  a repository.
- [ostrya-summary(1)](../man/ostrya-summary.1.md): the summary and its
  signatures.
- [ostrya-static-delta(1)](../man/ostrya-static-delta.1.md): the command that
  generates, lists, shows, and deletes a static delta.
- [Permissions](../man/ostrya-repo.5.md#ostrya-repo-5-permissions) and [Static
  deltas](../man/ostrya-repo.5.md#ostrya-repo-5-static-deltas) in
  `ostrya-repo(5)`: the file modes and the files of a repository.
- [Extension keys](../man/ostrya-config.1.md#ostrya-config-1-extension-keys):
  the key `gc-weak-references`.
