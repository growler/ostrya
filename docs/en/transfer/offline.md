# Transfer with no network {#transfer-offline}

This page is for the operator of a host that has no network connection to the
server. The procedures on this page move commits in three ways:

- as a one-way stream in a file or a pipe
- as a repository on removable media
- as a static delta in a directory

## Conditions {#transfer-offline-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The commands `openssl` and `base64` are installed.
- You have an empty working directory. Run each command in this directory.
- The file system of the working directory accepts user extended attributes,
  because the receiving repositories have the mode `bare-user`.

The checksums, the dates, the keys, and the paths in your output are different
from the output on this page. The page shows no output of `openssl`.

## Make the source repository {#transfer-offline-source}

1. Make a repository with the collection id `com.example.Os`, and commit a
   directory:

   ```sh
   ostrya init --repo=repo --mode=archive --collection-id=com.example.Os
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
   ```

## Send a one-way stream {#transfer-offline-stream}

`ostrya send` [`--one-way`](../man/ostrya-send.1.md#ostrya-send-1-opt-one-way)
writes commits as one stream to its standard output. `ostrya receive`
[`--one-way`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-one-way) reads the
stream into a repository that exists, and sends no reply. The stream can go
through a file, a pipe, or a channel such as a virtio-serial port.

1. Write the stream of the ref to a file:

   ```sh
   ostrya send --repo=repo --one-way exampleos/stable > stream
   ```

2. Make a receiving repository, and read the file into it:

   ```sh
   ostrya init --repo=guest --mode=bare-user
   ostrya receive --repo=guest --one-way --input=stream
   ostrya refs --repo=guest
   ```

   ```text
   exampleos/stable
   ```

3. Send the stream through a pipe into a second repository:

   ```sh
   ostrya init --repo=guest2 --mode=bare-user
   ostrya send --repo=repo --one-way exampleos/stable | ostrya receive --repo=guest2 --one-way
   ostrya refs --repo=guest2
   ```

   ```text
   exampleos/stable
   ```

The stream carries each commit with its tree, its detached metadata, and its
attachments. The stream does not carry a parent commit. `ostrya receive` accepts
a fast-forward update of a plain ref. It writes all the refs of the stream in
one transaction, or it changes nothing. These options of `ostrya receive` change
its rules:

- [`--trust`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-trust) verifies
  each new commit with the keys of a trust group.
- [`--allow-remote`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-allow-remote)
  and
  [`--allow-collection`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-allow-collection)
  accept remote refs and the refs of other collections.
- [`--stop-at-commit`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-stop-at-commit)
  commits at the `Commit` frame, which ends the stream. The receive does not
  wait for the end of input. Use it on a channel that gives no end of input.

## Copy commits to removable media {#transfer-offline-media}

`ostrya media export` writes a repository in the directory `.ostree/repo` of a
volume. `ostrya media import` pulls the collection refs from that repository.
The tip commit of each ref must be bound to the collection of the ref.

The import checks the commits of a collection with the remote of that
collection. It uses the config keys
[`gpg-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-gpg-verify)
and
[`sign-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify)
of the remote, and their trusted keys. If `gpg-verify` is false and
`sign-verify` is false, the import still checks the GPG signature of each
commit. It uses the trusted keys of `gpg-verify` for this check.

In this procedure, the directory `usb` is the volume. On a host, give the mount
point of the volume in place of `usb`.

1. Make an Ed25519 key with `openssl`. Write the key in the form of the
   `ed25519` engine:

   ```sh
   openssl genpkey -algorithm ed25519 -out ed25519.pem
   openssl pkey -in ed25519.pem -outform DER | tail -c 32 > seed.bin
   openssl pkey -in ed25519.pem -pubout -outform DER | tail -c 32 > public.bin
   cat seed.bin public.bin | base64 -w0 > ed25519.secret
   base64 -w0 public.bin > ed25519.pub
   ```

2. Sign the commit:

   ```sh
   ostrya sign --repo=repo exampleos/stable --keys-file=ed25519.secret
   ```

3. Export the ref to the volume. The command writes the path of the media
   repository and the exported ref:

   ```sh
   mkdir usb
   ostrya media export --repo=repo usb exampleos/stable
   ```

   ```text
   /home/user/offline/usb/.ostree/repo
   @com.example.Os:exampleos/stable 8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
   ```

4. Make the repository of the host. Its remote `origin` serves the collection
   and trusts the Ed25519 public key. The import does not connect to the URL of
   the remote:

   ```sh
   ostrya init --repo=host --mode=bare-user
   ostrya remote add --repo=host --no-gpg-verify --sign-verify=ed25519=inline:$(cat ed25519.pub) --collection-id=com.example.Os origin https://ostree.example.com/repo
   ```

5. Import the refs from the volume, and list the collection refs:

   ```sh
   ostrya media import --repo=host --mount=usb
   ostrya refs --repo=host --collections
   ```

   ```text
   @com.example.Os:exampleos/stable 8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
   (com.example.Os, exampleos/stable)
   ```

Without [`--mount`](../man/ostrya-media.1.md#ostrya-media-1-import-opt-mount),
the import reads the mount table of the process, and probes each mount for a
media repository. It skips a mount whose directory each user can write, such as
`/tmp`. On macOS the import reads no mount table, so give `--mount`. Without
`--mount`, the import on macOS fails with `error: no media repository found`.

An operand of `ostrya media import` can be a revision chain: a ref, then one or
more entries, each after a `#`. [Pull the commits of a revision
chain](pull.md#transfer-pull-chain) explains the operand. The import pulls the
commit objects of the path from the media, and writes the ref at the first
commit of the path. Then it pulls the tree of the last commit of the path, and
each of its attachments, with their attachments. The first commit stays partial,
so the host repository is then not a full source for the commit of the ref. The
import does not pull the ref again while the ref names the commit of the media
and the host repository holds the last commit of the path complete. An import of
the ref with no entry pulls the commit of the ref complete. For a commit of
`exampleos/stable` that has an attachment `docs/manual`, this command imports
the manual:

```sh
ostrya media import --repo=host --mount=usb '@com.example.Os:exampleos/stable#docs/manual'
```

The `ostree` command also reads the media that `ostrya media export` writes. See
[Removable media](../format/extensions/removable-media.md).

## Apply a static delta offline {#transfer-offline-delta}

A static delta in a directory carries the objects from one commit to the next
commit. `ostrya static-delta apply-offline` writes these objects into a
repository that holds the first commit.

1. Commit a second build, and write the static delta from the first build into
   the directory `update`:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   ostrya static-delta --repo=repo generate --output-dir=update exampleos/stable
   ls update
   ```

   ```text
   d1a5ff25ad419e3eba9a2ec206307399c73298d01729296c17bd83f214d15a75
   Generating static delta:
     From: 8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
     To:   d1a5ff25ad419e3eba9a2ec206307399c73298d01729296c17bd83f214d15a75
   0
   superblock
   ```

2. Apply the delta to the repository `guest`, which holds the first build. The
   command prints nothing and writes no ref:

   ```sh
   ostrya static-delta --repo=guest apply-offline update
   ```

3. Move the ref to the new commit, which is the `To:` commit of the delta. Then
   show the log:

   ```sh
   ostrya refs --repo=guest --force --create=exampleos/stable $(ostrya rev-parse --repo=repo exampleos/stable)
   ostrya log --repo=guest exampleos/stable
   ```

   ```text
   commit d1a5ff25ad419e3eba9a2ec206307399c73298d01729296c17bd83f214d15a75
   Parent:  8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
   ContentChecksum:  8cf8674da22b4431860d5d0f8259bb681a5065c0e28d601c57d507632162bd23
   Date:  2026-12-07 08:15:20 +0000

       Build 2

   commit 8f6295dec06ec8aacc486ab85c93d043c86db78b80b76de72552c6f0c09d017c
   ContentChecksum:  fb2b61c80410355ba0a94b2c96b97cb7bace3415e5db0ba11fb549d5d87d388f
   Date:  2026-12-07 08:15:20 +0000

       Build 1

   ```

If you give
[`apply-offline`](../man/ostrya-static-delta.1.md#ostrya-static-delta-1-apply-offline)
a key, it verifies the signature of a signed delta before it writes an object.
See [Sign a static delta](../guide/signing.md#guide-signing-delta).

## Result {#transfer-offline-result}

The repositories `guest` and `guest2` hold the first build from the one-way
stream, and `guest` also holds the second build from the static delta. The
repository `host` holds the collection ref from the media.

## Reference {#transfer-offline-reference}

- [ostrya-send(1)](../man/ostrya-send.1.md) and
  [ostrya-receive(1)](../man/ostrya-receive.1.md): the options of the one-way
  stream.
- [ostrya-media(1)](../man/ostrya-media.1.md): the export to and the import from
  removable media.
- [ostrya-static-delta(1)](../man/ostrya-static-delta.1.md): `generate` and
  `apply-offline`.
- [The one-way stream](../format/extensions/one-way-stream.md) and [Removable
  media](../format/extensions/removable-media.md): the format of the stream and
  of the media.
