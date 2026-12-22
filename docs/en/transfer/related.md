# Attachments and supplements {#transfer-related}

This page is for an operator who keeps commits that belong together. Examples
are a build and its manual, and a build and its composefs image. The page
explains the two kinds of related commits and how each transfer, the prune, and
the fsck treat them. A short procedure attaches a commit and pulls it.

## Related commits {#transfer-related-concept}

A commit names its related commits by a name and a checksum. The name has the
form `<class>/<name>` by convention, for example `docs/manual` or `boot/uki`.

An attachment is a related commit in field 2 of the commit object. The checksum
of the commit and each signature of the commit cover the attachments. Thus an
attachment cannot change after the commit. The option
[`--related=NAME=CHECKSUM`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-related)
of `ostrya commit` writes an attachment.

An attachment can have attachments of its own. The full set of attachments of a
commit holds its attachments and the attachments of each attachment, at each
depth.

A revision chain selects an attachment by its name. The revision
`exampleos/stable#docs/manual` names the commit of the attachment `docs/manual`
of the commit of `exampleos/stable`. Each command that reads a revision takes a
revision chain. See [Revision chains](../guide/refs.md#guide-refs-chains).

A supplement is a related commit in the key `ostrya.related` of the detached
metadata. The checksum of the commit does not cover it, so a command can add a
supplement after the commit. The option
[`--add`](../man/ostrya-composefs-image.1.md#ostrya-composefs-image-1-opt-add)
of `ostrya composefs-image` writes the composefs image of a commit as its
supplement `composefs`. See [Add an image commit to a
commit](../guide/composefs.md#guide-composefs-supplement).

## Attach a commit and pull it {#transfer-related-procedure}

The checksums, the dates, and the owners in your output are different from the
output of this procedure.

1. Make a repository. Then commit the directory `docs` with no ref. The shell
   variable `manual` keeps the checksum of the commit:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p docs rootfs/etc && echo manual > docs/manual.txt && echo example > rootfs/etc/hostname
   manual=$(ostrya commit --repo=repo --orphan --subject='Manual 1' docs)
   ```

2. Commit the directory `rootfs`, with the manual as its attachment
   `docs/manual`:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' --related=docs/manual=$manual rootfs
   ```

   ```text
   95316a747af99bc327422496332bb550e0c12ffd5d6570f4de3b7322053ad634
   ```

3. Show the attachments of the commit:

   ```sh
   ostrya show --repo=repo --print-related exampleos/stable
   ```

   ```text
   docs/manual b0c708c86ecde3f0c53d11afe6a2a48d0daca1fe04525adbcc49b967a8379874
   ```

4. Pull the ref into a second repository. The pull imports the two commits:

   ```sh
   ostrya init --repo=host --mode=bare-user
   ostrya pull-local --repo=host repo exampleos/stable
   ```

   ```text
   6 metadata, 2 content objects imported; 15 bytes content written
   ```

5. Prune the second repository. The prune keeps only the objects that the refs
   reach, and no parent commit. It keeps the attachment, which no ref names:

   ```sh
   ostrya prune --repo=host --refs-only --depth=0
   ```

   ```text
   Total objects: 8
   No unreachable objects
   ```

6. Select the attachment by its name with a revision chain, and list its tree.
   Then check the repository:

   ```sh
   ostrya rev-parse --repo=host 'exampleos/stable#docs/manual'
   ostrya ls --repo=host 'exampleos/stable#docs/manual' /
   ostrya fsck --repo=host
   ```

   ```text
   b0c708c86ecde3f0c53d11afe6a2a48d0daca1fe04525adbcc49b967a8379874
   d00755 1000 100      0 /
   -00644 1000 100      7 /manual.txt
   Validating refs...
   Validating refs in collections...
   Enumerating commits...
   Verifying content integrity of 2 commit objects...
   object fsck of 2 commits completed successfully - no errors found.
   ```

## How each operation treats them {#transfer-related-operations}

- A pull from a remote and a pull from a local repository fetch the full set of
  attachments of each pulled commit. The pull fetches each attachment with no
  parent and no ref. A pull with
  [`--commit-metadata-only`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-commit-metadata-only)
  fetches no attachment. With a revision chain operand, such a pull from a
  remote or from a local repository fetches the commit objects of the path of
  the revision chain alone. Without the option, the pull also fetches the final
  commit of the path and its full set of attachments, and no other attachment.
  See [Pull the commits of a revision chain](pull.md#transfer-pull-chain). A
  pull from a remote with
  [`--subpath`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-subpath) also fetches
  no attachment. A pull checks no signature of an attachment, unless the
  attachment is also a commit that the pull checks.
- A push and the one-way stream send the full set of attachments of each commit.
  A receive gives an attachment no signature check of its own, because the
  signature of the commit covers it. A push with
  [`--onto`](../man/ostrya-push.1.md#ostrya-push-1-opt-onto) gives the new
  commit the attachments of the local commit.
- `ostrya media export` copies the full set of attachments of each ref.
- `ostrya media import` pulls the full set of attachments of each ref. With a
  revision chain operand, it pulls the commit objects of the path of the
  revision chain, and the final commit of the path with its full set of
  attachments, and no other attachment. See [Copy commits to removable
  media](offline.md#transfer-offline-media).
- No transfer copies a supplement. A pull copies the detached metadata of a
  commit, with the key `ostrya.related`. It copies no commit that the key names.
  If
  [`keep-detached-related`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-keep-detached-related)
  is false in the receiving repository, a pull and a receive remove the key.
- `ostrya prune` keeps the attachments and the supplements of each commit that
  it keeps, under the bound of
  [`--depth`](../man/ostrya-prune.1.md#ostrya-prune-1-opt-depth) or
  [`--keep-younger-than`](../man/ostrya-prune.1.md#ostrya-prune-1-opt-keep-younger-than).
  `ostrya remote prune` reads no detached metadata, so it deletes a supplement
  that no root reaches.
- `ostrya fsck` and `ostrya remote fsck` check the attachments of each commit.
  An attachment that is absent, partial, or defective is an error. `ostrya fsck`
  marks a commit with an absent or a partial attachment as partial.

## Reference {#transfer-related-reference}

- [`--related`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-related) in
  `ostrya-commit(1)`: the write of an attachment.
- [`--print-related`](../man/ostrya-show.1.md#ostrya-show-1-opt-print-related)
  in `ostrya-show(1)`: the list of the attachments of a commit.
- [REV](../man/ostrya-rev-parse.1.md#ostrya-rev-parse-1-arg-rev) in
  `ostrya-rev-parse(1)`: the syntax of a revision chain.
- [ostrya-prune(1)](../man/ostrya-prune.1.md) and
  [ostrya-fsck(1)](../man/ostrya-fsck.1.md): the related commits in a prune and
  in a check.
- [Extension keys](../man/ostrya-config.1.md#ostrya-config-1-extension-keys):
  the key `keep-detached-related`.
- [Related commits](../format/extensions/related-commits.md): the two fields,
  and the rules of each operation.
