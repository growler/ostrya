# composefs images and mounts {#guide-composefs}

This page is for the operator of a host that mounts its commits with composefs.
The procedure makes a host repository, seals its objects with fs-verity, and
writes the composefs image of a commit. The page then describes the two ways to
mount a commit.

## composefs {#guide-composefs-concept}

A composefs mount of a commit has two layers. An EROFS image holds the
directories, the metadata, and the symlinks of the tree. The image also names
the object of each regular file with content. The objects of the repository hold
the file content. overlayfs combines the two layers, so the mount reads each
object in place and copies no file.

Ostrya keeps the image of a commit in a second commit, the image commit. The
tree of the image commit holds one file, `/root.cfs`. A commit names its image
commit in one of two ways:

- As the attachment `composefs`, in field 2 of the commit object. The attachment
  changes the checksum of the commit. A transfer that carries attachments
  carries the image commit. See [Related
  commits](../format/extensions/related-commits.md) for the transfers that fetch
  no attachment.
- As the supplement `composefs`, in the detached metadata of the commit. The
  supplement does not change the checksum of the commit, and no transfer copies
  the image commit.

See [The composefs image
commit](../format/extensions/composefs-image-commit.md).

## Conditions {#guide-composefs-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in this directory.
- A Linux host, for the seals and for the mounts. On macOS, Ostrya writes no
  seal. With the key `fsverity` at `yes`, the store of each new object that the
  repository stores as a regular file fails before the write. The store of an
  object that the repository holds succeeds. With `maybe`, Ostrya writes the
  objects with no seal. `commit
  --generate-composefs` and `checkout --composefs` write the images on macOS
  too. `mount.ostrya` and `ostrya-mountd` exit with the status 1 on macOS.
- The file system of the working directory accepts user extended attributes and
  fs-verity, for example btrfs. Without fs-verity, Ostrya writes the objects
  with no seal.
- The command `fsverity` is installed, for the check of the seals.

The checksums, the dates, the owners, the digests, and the paths in your output
are different from the output on this page.

## Make a host repository {#guide-composefs-host}

The mode `bare-user-private` is for the host repository of a host that mounts
with composefs. Each file object has the mode 0400, so only its owner and root
can read it. The checksums are the same as in the mode `bare-user`. See
[bare-user-private mode](../format/extensions/bare-user-private.md).

1. Make a repository in the mode `bare-user-private`:

   ```sh
   ostrya init --repo=repo --mode=bare-user-private
   ```

2. Set the key
   [`composefs`](../man/ostrya-config.1.md#ostrya-config-1-integrity-keys-composefs)
   of `[ex-integrity]`. The default of the key
   [`fsverity`](../man/ostrya-config.1.md#ostrya-config-1-integrity-keys-fsverity)
   then changes to `maybe`:

   ```sh
   ostrya config --repo=repo set ex-integrity.composefs yes
   ostrya config --repo=repo get --effective ex-integrity.fsverity
   ```

   ```text
   maybe
   ```

With `fsverity=maybe`, Ostrya seals each new object with fs-verity if the file
system can seal it. With `fsverity=yes`, a write fails if the file system cannot
seal the object. See [Integrity
keys](../man/ostrya-config.1.md#ostrya-config-1-integrity-keys).

## Write a commit with its image commit {#guide-composefs-image-commit}

1. Commit a directory with the option
   [`--generate-composefs`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-generate-composefs):

   ```sh
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=os/stable --subject='Build 1' --generate-composefs rootfs
   ```

   ```text
   be84df438e3a537d100be11598929e9ce0776a5e118d7704a6316d0b89d30da8
   ```

2. Show the attachment of the commit. The output line gives the name and the
   checksum of the image commit:

   ```sh
   ostrya show --repo=repo --print-related os/stable
   ```

   ```text
   composefs fbb6453d1a408370b732c5c0ea1861bb8a0379349171284d47ec5c1d12ad8634
   ```

3. List the files of the image commit:

   ```sh
   ostrya ls --repo=repo -R $(ostrya show --repo=repo --print-related os/stable | cut -d' ' -f2)
   ```

   ```text
   d00755 0 0      0 /
   -00400 0 0  16384 /root.cfs
   ```

The commit also records the fs-verity digest of the image in its metadata key
`ostree.composefs.digest.v0`. See
[`--generate-composefs`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-generate-composefs).

With
[`--skip-if-unchanged`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-skip-if-unchanged),
if the tree is equal to the tree of the parent, the command builds the image and
compares the image commit with the attachment `composefs` of the parent. The
build reads the content of each file that has no fs-verity seal, and in an
`archive` repository the content of each file. A parent with no such attachment
gives a new commit. See [Skip an unchanged
build](../transfer/related.md#transfer-related-skip).

### Inherit the attachments of a commit with an image {#guide-composefs-inherit}

The option
[`--inherit-relateds=REV`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-inherit-relateds)
of `ostrya commit` copies the attachments of the commit REV. The attachment
`composefs` of REV is the image of the tree of REV, and a mount does not compare
an attachment with the tree of the commit. If REV has this attachment, give one
of these options:

- `--generate-composefs`: the image commit of the new tree replaces the
  inherited attachment.
- `--drop-related=composefs`: the new commit has no attachment `composefs`.
- `--replace-related=composefs=CHECKSUM`: the new commit names the image commit
  CHECKSUM. The command does not compare the image with the new tree.

Without one of these options, the command refuses the commit. See [Copy the
attachments of a commit](../transfer/related.md#transfer-related-inherit).

## Check the fs-verity seals {#guide-composefs-verity}

1. List the file objects. Each one has the mode 0400:

   ```sh
   ls -l repo/objects/*/*.file
   ```

   ```text
   -r-------- 1 growler users 16384 Dec  6 23:57 repo/objects/13/31bcc54f6d04881aa54c17b1d7d2500fee8e380f21aa7a90457d87c2090f0a.file
   -r-------- 1 growler users     8 Dec  6 23:57 repo/objects/84/ce805f38bdae71ead9315dce150f76ee1772065696581bcdbf8bd0eb10b6d3.file
   ```

2. Show the fs-verity digest of each object. The kernel gives a digest only for
   a sealed file:

   ```sh
   fsverity measure repo/objects/*/*.file
   ```

   ```text
   sha256:f98382568499de9f9cce664c7696b6c5ea7ec6698163721db30f105b7ffa7f4f repo/objects/13/31bcc54f6d04881aa54c17b1d7d2500fee8e380f21aa7a90457d87c2090f0a.file
   sha256:3d5fe051c966b022d229c0c896c8f3974c93a62947ff4739b62677dd6bd88c5d repo/objects/84/ce805f38bdae71ead9315dce150f76ee1772065696581bcdbf8bd0eb10b6d3.file
   ```

The image names the fs-verity digest of each regular file with content, so a
mount can make the kernel check each object. See [Write path:
fs-verity](../format/fs-verity.md).

## Add an image commit to a commit {#guide-composefs-supplement}

A commit that has no attachment can get its image commit later, as a supplement.
The commit must carry the key `ostree.composefs.digest.v0`.

1. Commit a second build. The commit records the digest of its image and has no
   image commit:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=os/next --subject='Build 2' --generate-composefs-metadata rootfs
   ```

   ```text
   3a896bd0b38bd58ddd405eb91add346ba7901e66480609b28349a71207480234
   ```

2. Write the image commit, and name it as the supplement of the commit:

   ```sh
   ostrya composefs-image --repo=repo --add os/next
   ```

3. Show the supplement. The detached metadata key `ostrya.related` holds the
   name and the checksum of the image commit:

   ```sh
   ostrya show --repo=repo --print-detached-metadata-key=ostrya.related os/next
   ```

   ```text
   [('composefs', [byte 0x6b, 0x38, 0x92, 0x56, 0x51, 0x84, 0xee, 0x86, 0x0a, 0x6e, 0xc3, 0xae, 0x1c, 0x46, 0x04, 0x3c, 0xdc, 0xb9, 0xb6, 0x8b, 0x0e, 0x8f, 0x88, 0x3a, 0xdd, 0x7d, 0xfb, 0x69, 0x35, 0xcb, 0x00, 0x57])]
   ```

See [ostrya-composefs-image(1)](../man/ostrya-composefs-image.1.md).

## Write an image file {#guide-composefs-image-file}

`ostrya checkout --composefs` writes the image of a commit to a file, and writes
no tree.

1. Write the image of `os/stable` to the file `stable.cfs`:

   ```sh
   ostrya checkout --repo=repo --composefs os/stable stable.cfs
   ls -l stable.cfs
   ```

   ```text
   -rw-r--r-- 1 growler users 16384 Dec  6 23:57 stable.cfs
   ```

2. Check the repository. The check reads the image commits too:

   ```sh
   ostrya fsck --repo=repo
   ```

   ```text
   Validating refs...
   Validating refs in collections...
   Enumerating commits...
   Verifying content integrity of 4 commit objects...
   object fsck of 4 commits completed successfully - no errors found.
   ```

See [`--composefs`](../man/ostrya-checkout.1.md#ostrya-checkout-1-opt-composefs)
and the chapter [composefs](../format/composefs.md) for the format of the image.

## Mount a commit {#guide-composefs-mount}

The mount helper `mount.ostrya` mounts a commit as a read-only tree. mount(8)
runs it for `mount -t ostrya -o ro REPO:REV DIR`. The helper selects the image
in this order:

1. The image commit of the attachment `composefs`.
2. The image commit of the supplement `composefs`.
3. An image that the helper builds in memory.

REV can be a revision chain, for example `os/stable#role/mp`. The helper then
mounts the final commit of the revision chain, and selects the image of that
commit. Put such a spec in quotes, because a shell can read `#` as the start of
a comment. See [Revision chains](refs.md#guide-refs-chains).

The commit of the mount must be complete. The helper refuses an absent commit
and a partial commit before it selects the image, also with the option
[`-f`](../man/mount.ostrya.8.md#mount-ostrya-8-opt-f). For example, a pull with
`--subpath` or with `--commit-metadata-only` leaves a commit partial.
`ostrya fsck` also marks a commit as partial if an attachment of the commit is
absent or partial. Pull the complete commit, and then mount it. A commit before
the final commit of a revision chain can be partial.

The helper refuses an `archive` repository. With `fsverity=yes`, the mount makes
the kernel check the fs-verity digest of each object. The kernel must have
EROFS, overlayfs, and loop devices. See
[ostrya-mount](../../../crates/ostrya-mount/README.md "Requirements") for the
kernel versions.

The helper has two paths:

- Mount as root. A caller that is root in the initial user namespace mounts in
  the process of the helper.
- Mount through the daemon. Each other caller asks the mount daemon
  `ostrya-mountd` for the mount. The caller runs in a user namespace of its own,
  for example under `podman unshare`, or gives the option
  [`-N`](../man/mount.ostrya.8.md#mount-ostrya-8-opt-N) to the helper. The
  daemon runs as root. With the packaged socket unit, the daemon listens at
  `/run/ostrya/mountd.sock`. Each member of the group `ostrya-mount` can then
  use the socket.

This page gives no mount procedure. See
[Examples](../man/mount.ostrya.8.md#mount-ostrya-8-examples) in
`mount.ostrya(8)` for the commands of each path. See [The mount
daemon](../intro/install.md#intro-install-nixos-mountd) for the daemon on NixOS,
and [Debian packages](../intro/install.md#intro-install-debian) for its units.

## Result {#guide-composefs-result}

The repository `repo` holds two commits with their image commits: `os/stable`
with an attachment, and `os/next` with a supplement. Each file object has the
mode 0400 and an fs-verity seal. The file `stable.cfs` holds the image of
`os/stable`.

## Reference {#guide-composefs-reference}

- [ostrya-commit(1)](../man/ostrya-commit.1.md),
  [ostrya-composefs-image(1)](../man/ostrya-composefs-image.1.md), and
  [ostrya-checkout(1)](../man/ostrya-checkout.1.md): the commands that write an
  image commit and an image file.
- [mount.ostrya(8)](../man/mount.ostrya.8.md) and
  [ostrya-mountd(8)](../man/ostrya-mountd.8.md): the mount helper and the mount
  daemon.
- [Integrity keys](../man/ostrya-config.1.md#ostrya-config-1-integrity-keys):
  the keys `fsverity` and `composefs`.
- [ostrya-mount](../../../crates/ostrya-mount/README.md): the library of the
  mount and its requirements.
- [composefs](../format/composefs.md), [The composefs image
  commit](../format/extensions/composefs-image-commit.md), and
  [bare-user-private mode](../format/extensions/bare-user-private.md): the
  format of the image, of the image commit, and of the host repository mode.
