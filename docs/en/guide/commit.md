# Commit and check out {#guide-commit}

This page is for the operator who makes commits from a build tree. The
procedures on this page commit a directory and a tar archive, and change the
metadata of the committed files. Then they read a commit, check it out, export
it as a tar stream, and attach an OCI config to a commit.

## Conditions {#guide-commit-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in this directory.
- The file system of the working directory accepts user extended attributes. The
  repository has the mode `bare-user`, which keeps the metadata of each file in
  an extended attribute.

The checksums, the dates, the owners, and the paths in your output are different
from the output on this page.

## Commit a directory {#guide-commit-directory}

1. Make a repository in the mode `bare-user`:

   ```sh
   ostrya init --repo=repo --mode=bare-user
   ```

2. Make a directory with three files:

   ```sh
   mkdir -p rootfs/etc rootfs/usr/bin rootfs/var/cache
   echo example > rootfs/etc/hostname
   printf '#!/bin/sh\necho hello\n' > rootfs/usr/bin/hello
   chmod 755 rootfs/usr/bin/hello
   echo stale > rootfs/var/cache/data
   ```

3. Commit the directory to the ref `exampleos/stable`. The command writes the
   checksum of the new commit:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   d1223b56fd9b2f3b533d79619c6076f82d4fb3b1462a0d5b5128d19d32624e18
   ```

The commit records the owner, the mode, and the extended attributes of each
file. A symbolic link records the mode 0777 on each platform. On macOS the
commit does not record the extended attribute `com.apple.provenance`, which the
kernel adds to each new file. See [ostrya-commit(1)](../man/ostrya-commit.1.md).

## Commit a tar archive {#guide-commit-tar}

A tar archive is a tree source too. The option
[`--tree`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-tree) takes a
directory, a tar archive, or a committed tree. With more than one `--tree`, the
command puts each source on top of the sources before it.

1. Make a tar archive of the directory:

   ```sh
   tar -C rootfs -cf rootfs.tar .
   ```

2. Commit the archive to the ref `exampleos/from-tar`:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/from-tar --subject='Build 1 from tar' --tree=tar=rootfs.tar
   ```

   ```text
   7b5e7e3aea39b6fce74b5de68fed83177f342641514e625cb479abc11f36f5d5
   ```

The command reads the owner and the mode of each file from the archive. See
[tar](../format/tar.md) for the rules of the import.

On macOS, the `tar` command of the system (`bsdtar`) writes the extended
attribute `com.apple.provenance` of each file into the archive. It also adds a
member `._NAME` for each file that has extended attributes. The commit records
the attribute and these members. The commit of such an archive into a `bare`
repository fails. To leave them out, make the archive with these options:

```sh
COPYFILE_DISABLE=1 tar --no-xattrs -C rootfs -cf rootfs.tar .
```

`COPYFILE_DISABLE=1` leaves out the `._NAME` members. `--no-xattrs` leaves out
each extended attribute of the files.

## Change the metadata of the committed files {#guide-commit-modifiers}

The commit modifier options change what the commit records for each file. For
example:

- [`--owner-uid`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-owner-uid) and
  [`--owner-gid`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-owner-gid) set
  the owner of each file.
- [`--canonical-permissions`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-canonical-permissions)
  records the owner 0:0, reduced modes, and no extended attributes.
- [`--skip-list`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-skip-list)
  leaves out the paths that a file lists.
- [`--statoverride`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-statoverride)
  changes the modes of the paths that a file lists. On macOS, in a `bare` or
  `bare-user-only` repository, a user who is not root cannot commit a symbolic
  link whose mode has no owner read bit. The commit of a symbolic link with the
  setgid bit fails if the user is not in the group of the link.

With a fixed owner, the tree does not change with the user who runs the build.
The option
[`--timestamp`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-timestamp) sets
the time of the commit. See [Commit modifier: canonical permissions, consume,
and devino](../format/commit-modifier.md).

1. Write a skip list that leaves out the directory `/var/cache`:

   ```sh
   echo /var/cache > skip.txt
   ```

2. Commit the directory again to `exampleos/stable`, with the owner 0:0 and a
   fixed time:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' --owner-uid=0 --owner-gid=0 --timestamp=2026-12-01T00:00:00Z --skip-list=skip.txt rootfs
   ```

   ```text
   ed01efa412ccd90b4e81f210c2f850f700c9d0f403cfdf6359e3cb59b3729606
   ```

The new commit has the first commit as its parent, because the ref pointed to
it.

## Read a commit {#guide-commit-read}

1. Show the history of the ref:

   ```sh
   ostrya log --repo=repo exampleos/stable
   ```

   ```text
   commit ed01efa412ccd90b4e81f210c2f850f700c9d0f403cfdf6359e3cb59b3729606
   Parent:  d1223b56fd9b2f3b533d79619c6076f82d4fb3b1462a0d5b5128d19d32624e18
   ContentChecksum:  7640a97e6e4d0b9b88507631c66c7b520f9a7dc2341d8e46680cb6fe3951329b
   Date:  2026-12-01 00:00:00 +0000

       Build 2

   commit d1223b56fd9b2f3b533d79619c6076f82d4fb3b1462a0d5b5128d19d32624e18
   ContentChecksum:  24f979f17bf7eb2df8b8f6752de0525fdd24c073ca321e7416c8f32db8a71d64
   Date:  2026-12-06 22:55:10 +0000

       Build 1

   ```

2. List the files of the commit. Each line gives the type and the mode, the
   owner and the group, the size, and the path:

   ```sh
   ostrya ls --repo=repo -R exampleos/stable
   ```

   ```text
   d00755 0 0      0 /
   d00755 0 0      0 /etc
   -00644 0 0      8 /etc/hostname
   d00755 0 0      0 /usr
   d00755 0 0      0 /usr/bin
   -00755 0 0     21 /usr/bin/hello
   d00755 0 0      0 /var
   ```

3. Show the content of one file:

   ```sh
   ostrya cat --repo=repo exampleos/stable /etc/hostname
   ```

   ```text
   example
   ```

4. Show the commit object:

   ```sh
   ostrya show --repo=repo exampleos/stable
   ```

   ```text
   commit ed01efa412ccd90b4e81f210c2f850f700c9d0f403cfdf6359e3cb59b3729606
   Parent:  d1223b56fd9b2f3b533d79619c6076f82d4fb3b1462a0d5b5128d19d32624e18
   ContentChecksum:  7640a97e6e4d0b9b88507631c66c7b520f9a7dc2341d8e46680cb6fe3951329b
   Date:  2026-12-01 00:00:00 +0000

       Build 2

   ```

5. Compare the commit with its parent. `exampleos/stable^` names the parent of
   the commit of the ref:

   ```sh
   ostrya diff --repo=repo exampleos/stable^ exampleos/stable
   ```

   ```text
   M    /etc
   M    /etc/hostname
   M    /usr
   M    /usr/bin
   M    /usr/bin/hello
   M    /var
   D    /var/cache
   ```

   The command marks `/var/cache` with `D`, because the skip list left it out.
   It marks each other path below the root with `M`, because the owner of each
   path changed to 0:0. The output has no line for the root directory `/`.

6. Print the checksum of the parent commit:

   ```sh
   ostrya rev-parse --repo=repo exampleos/stable^
   ```

   ```text
   d1223b56fd9b2f3b533d79619c6076f82d4fb3b1462a0d5b5128d19d32624e18
   ```

## Check a commit out {#guide-commit-checkout}

1. Check the commit out into the directory `checkout`. The option
   [`-U`](../man/ostrya-checkout.1.md#ostrya-checkout-1-opt-user-mode) applies
   no owner and no extended attributes. As a result, a user who is not root can
   make the checkout:

   ```sh
   ostrya checkout --repo=repo -U exampleos/stable checkout
   ```

2. List a directory of the checkout:

   ```sh
   ls -l checkout/etc
   ```

   ```text
   total 4
   -rw-r--r-- 2 growler users 8 Dec  6 23:55 hostname
   ```

   The link count 2 shows that the file is a hard link to its object in the
   repository. See
   [`-U`](../man/ostrya-checkout.1.md#ostrya-checkout-1-opt-user-mode) for the
   modes that permit a hard link.

## Export a commit as a tar stream {#guide-commit-export}

1. Write the tree of the commit to a tar archive:

   ```sh
   ostrya export --repo=repo --output=stable.tar exampleos/stable
   ```

2. List the archive:

   ```sh
   tar -tvf stable.tar
   ```

   ```text
   drwxr-xr-x 0/0               0 2026-12-01 01:00 ./
   drwxr-xr-x 0/0               0 2026-12-01 01:00 etc/
   -rw-r--r-- 0/0               8 2026-12-01 01:00 etc/hostname
   drwxr-xr-x 0/0               0 2026-12-01 01:00 usr/
   drwxr-xr-x 0/0               0 2026-12-01 01:00 usr/bin/
   -rwxr-xr-x 0/0              21 2026-12-01 01:00 usr/bin/hello
   drwxr-xr-x 0/0               0 2026-12-01 01:00 var/
   ```

   Each member has the owner of the commit and the time of the commit. `tar`
   shows the time in the local time zone.

## Attach an OCI config {#guide-commit-oci}

An OCI image configuration gives the command, the environment, and the user of a
container that runs the tree of a commit. The option
[`--oci-config`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-oci-config)
stores a configuration in a second commit, the OCI config commit. The new commit
names it as the attachment `oci/config`. See [Attachments and
supplements](../transfer/related.md).

1. Write a configuration whose command is the file `/usr/bin/hello`:

   ```sh
   cat > oci.json <<'EOF'
   {
     "architecture": "amd64",
     "os": "linux",
     "rootfs": {"type": "layers", "diff_ids": []},
     "config": {"Entrypoint": ["/usr/bin/hello"]}
   }
   EOF
   ```

2. Commit the directory with the configuration to the ref `exampleos/container`:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/container --subject='Container 1' --oci-config=oci.json rootfs
   ```

   ```text
   189709dd0df1b66a636b7df9fe2846531a921f66fd86f0f16a0d7cd633c30d0e
   ```

3. Show the attachment of the commit:

   ```sh
   ostrya show --repo=repo --print-related exampleos/container
   ```

   ```text
   oci/config f7b6b66771461d0500f2566b76734a48b407d4e2df1ce6f9a6e9792b3217b7ab
   ```

4. Show the configuration. The revision chain `exampleos/container#oci/config`
   names the OCI config commit, whose tree holds the file `/oci.json`:

   ```sh
   ostrya cat --repo=repo 'exampleos/container#oci/config' /oci.json
   ```

   ```text
   {
     "architecture": "amd64",
     "os": "linux",
     "rootfs": {"type": "layers", "diff_ids": []},
     "config": {"Entrypoint": ["/usr/bin/hello"]}
   }
   ```

The command refuses a file that is not a valid configuration, and then writes no
object and no ref. The same file gives the same OCI config commit. See [The OCI
config commit](../format/extensions/oci-config-commit.md). To run the tree with
Podman, see [Run a commit as a container](containers.md).

## Result {#guide-commit-result}

The repository `repo` holds two commits at the ref `exampleos/stable`, one
commit at `exampleos/from-tar`, and one commit at `exampleos/container` with the
attachment `oci/config`. The directory `checkout` holds the tree of the second
commit, and `stable.tar` holds the same tree as a tar archive.

## Reference {#guide-commit-reference}

- [ostrya-commit(1)](../man/ostrya-commit.1.md): the tree sources, the commit
  modifier options, and the signing options of a commit.
- [ostrya-log(1)](../man/ostrya-log.1.md),
  [ostrya-ls(1)](../man/ostrya-ls.1.md),
  [ostrya-cat(1)](../man/ostrya-cat.1.md),
  [ostrya-show(1)](../man/ostrya-show.1.md),
  [ostrya-diff(1)](../man/ostrya-diff.1.md), and
  [ostrya-rev-parse(1)](../man/ostrya-rev-parse.1.md): the commands that read a
  commit.
- [ostrya-checkout(1)](../man/ostrya-checkout.1.md) and
  [ostrya-export(1)](../man/ostrya-export.1.md): the commands that write the
  tree of a commit.
- [Commit modifier: canonical permissions, consume, and
  devino](../format/commit-modifier.md) and [tar](../format/tar.md): the rules
  of the modifiers and of the tar import and export.
- [The repository model](../repository/model.md): commits, refs, and modes.
