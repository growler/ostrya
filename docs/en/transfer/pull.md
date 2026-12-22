# Pull {#transfer-pull}

This page is for the operator of a host that gets commits from a remote
repository. On this page, you add a remote and pull over HTTP, over ssh, and
from a local repository. You also pull a commit by its checksum, mirror a
repository, pull the commits of a revision chain, and pull through a static
delta.

## Conditions {#transfer-pull-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty, and each command runs in it.
- The file system of the working directory accepts user extended attributes,
  because the clients have the mode `bare-user`.
- No other program listens on the TCP port 8000 of the address `127.0.0.1`.
- For the pull over ssh: the ssh client logs in to `localhost` with a key and
  with no prompt, and the host key of `localhost` is known. The command `ostrya`
  is in the `PATH` of the ssh session.

The checksums, the dates, and the paths in your output are different from the
output on this page.

## Make the source repository {#transfer-pull-source}

1. Make a repository in the mode `archive`, and commit a directory:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ```

   ```text
   9f429cf54ec16b47153650988abc1dd0f18e728549ff52cd0d6504428b1b193f
   ```

2. Start the HTTP server of the repository in the background:

   ```sh
   ostrya serve --repo=repo --listen=127.0.0.1:8000 &
   ```

   ```text
   http://127.0.0.1:8000/
   ```

An HTTP server that serves the files of an archive repository also works for a
pull over HTTP. See [Serve a repository](serve.md).

## Pull over HTTP {#transfer-pull-http}

1. Make a client repository, and add the server as the remote `origin`. Because
   the commit has no signature, the remote does not verify GPG signatures:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ostrya remote add --repo=client --no-gpg-verify origin http://127.0.0.1:8000/
   ```

2. Pull the ref:

   ```sh
   ostrya pull --repo=client origin exampleos/stable
   ```

   ```text
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

3. List the refs of the client:

   ```sh
   ostrya refs --repo=client
   ```

   ```text
   origin:exampleos/stable
   ```

The pull writes the remote ref `origin:exampleos/stable`, below
`refs/remotes/origin/`. A pull with no ref takes the refs of the key
[`branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-branches) and
of the key
[`pull-branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-branches)
of the remote.

## Pull over ssh {#transfer-pull-ssh}

A pull over ssh runs the ssh client. On the server, the ssh session runs `ostrya
send`, which answers the requests of the pull. The server needs no HTTP server.

1. Make a client repository, and add the source repository as a remote with an
   ssh address:

   ```sh
   ostrya init --repo=client-ssh --mode=bare-user
   ostrya remote add --repo=client-ssh --no-gpg-verify origin ssh://localhost$PWD/repo
   ```

2. Pull the ref:

   ```sh
   ostrya pull --repo=client-ssh origin exampleos/stable
   ```

   ```text
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

`ostrya remote add` writes an ssh address to the keys
[`pull-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-url) and
[`push-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-url),
and writes no key `url`. The key
[`ssh-command`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-ssh-command)
or the variable
[`OSTRYA_SSH_COMMAND`](../man/ostrya-config.1.md#ostrya-config-1-environment-ostrya-ssh-command)
gives the ssh command and its options. The key
[`send-command`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-send-command)
gives the command that the server runs. A server can limit an ssh key to a pull
from one repository. See [Give ssh access](serve.md#transfer-serve-ssh).

## Pull from a local repository {#transfer-pull-file}

A remote with a `file://` address names a local repository. The pull reads this
repository through the file system. The file permissions control the access.

1. Make a client repository, and add the source repository with its absolute
   path:

   ```sh
   ostrya init --repo=client-file --mode=bare-user
   ostrya remote add --repo=client-file --no-gpg-verify origin file://$PWD/repo
   ```

2. Pull the ref:

   ```sh
   ostrya pull --repo=client-file origin exampleos/stable
   ```

   ```text
   4 metadata, 1 content objects imported; 8 bytes content written
   ```

`ostrya pull-local` reads a local repository with no remote. The command writes
local refs:

1. Pull the ref into a new repository:

   ```sh
   ostrya init --repo=host --mode=bare-user
   ostrya pull-local --repo=host repo exampleos/stable
   ```

   ```text
   4 metadata, 1 content objects imported; 8 bytes content written
   ```

2. List the refs:

   ```sh
   ostrya refs --repo=host
   ```

   ```text
   exampleos/stable
   ```

See [ostrya-pull-local(1)](../man/ostrya-pull-local.1.md). Both pulls also take
a revision chain operand. See [Pull the commits of a revision
chain](#transfer-pull-chain).

## Pull a commit by its checksum {#transfer-pull-checksum}

An operand of 64 lowercase hex characters names a commit. The pull fetches the
commit and its tree, and writes no ref. It reads no summary for such an operand.

1. Get the checksum of the commit:

   ```sh
   ostrya rev-parse --repo=repo exampleos/stable
   ```

   ```text
   9f429cf54ec16b47153650988abc1dd0f18e728549ff52cd0d6504428b1b193f
   ```

2. Make a client repository, and pull the commit:

   ```sh
   ostrya init --repo=pinned --mode=bare-user
   ostrya remote add --repo=pinned --no-gpg-verify origin http://127.0.0.1:8000/
   ostrya pull --repo=pinned origin $(ostrya rev-parse --repo=repo exampleos/stable)
   ```

   ```text
   4 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

3. Show the log of the commit. The command `ostrya refs --repo=pinned` prints
   nothing, because the pull wrote no ref:

   ```sh
   ostrya log --repo=pinned $(ostrya rev-parse --repo=repo exampleos/stable)
   ```

   ```text
   commit 9f429cf54ec16b47153650988abc1dd0f18e728549ff52cd0d6504428b1b193f
   ContentChecksum:  fb2b61c80410355ba0a94b2c96b97cb7bace3415e5db0ba11fb549d5d87d388f
   Date:  2026-12-21 12:54:44 +0000

       Build 1

   ```

The operand `REF@CHECKSUM` pulls the commit and writes the ref that `REF`
writes, here `origin:REF`. See
[`REFS`](../man/ostrya-pull.1.md#ostrya-pull-1-arg-refs).

## Pull the commits of a revision chain {#transfer-pull-chain}

A revision chain operand is a ref, then one or more entries, each after a `#`.
Each entry is the name of an attachment of the commit before it. See
[Attachments and supplements](related.md). The pull fetches the commit objects
of the path of the revision chain, and writes the ref at the first commit of the
path. Then it fetches the tree of the last commit of the path, and each of its
attachments, with their attachments. It fetches no tree of the other commits of
the path, and no other attachment. A commit that the client holds complete
before the pull stays complete. A commit that another operand of the pull
fetches complete gets its tree. With `--commit-metadata-only`, the pull fetches
the commit objects of the path alone. `ostrya pull-local`, and a pull from a
remote with a `file://` address, take the same operand. `ostrya pull
--collection` also takes it. See [Pull a revision chain of a
collection](collections.md#transfer-collections-chain).

1. In the source repository, commit the directory `docs` with no ref. Then
   commit the directory `rootfs` with the manual as its attachment
   `docs/manual`:

   ```sh
   mkdir -p docs && echo manual > docs/manual.txt
   manual=$(ostrya commit --repo=repo --orphan --subject='Manual 1' docs)
   ostrya commit --repo=repo --branch=exampleos/release --subject='Release 1' --related=docs/manual=$manual rootfs
   ```

   ```text
   664389e59d8298c4e20454c155f3b3f7a877270ab2eb7276ec49eb902875beb5
   ```

2. Make a client repository, and pull the commit objects of the revision chain:

   ```sh
   ostrya init --repo=selective --mode=bare-user
   ostrya remote add --repo=selective --no-gpg-verify origin http://127.0.0.1:8000/
   ostrya pull --repo=selective --commit-metadata-only origin 'exampleos/release#docs/manual'
   ```

   ```text
   2 metadata, 0 content objects fetched; 308 B transferred in 0 seconds; 0 bytes content written
   ```

3. Print the path of the revision chain: the commit of the ref, and the commit
   of the attachment:

   ```sh
   ostrya rev-parse --repo=selective origin:exampleos/release 'origin:exampleos/release#docs/manual'
   ```

   ```text
   664389e59d8298c4e20454c155f3b3f7a877270ab2eb7276ec49eb902875beb5
   7466eb7f2c429b28d5682cd8354e57c5f5c662f8c6d5316efd7b3570458392ac
   ```

4. Pull the tree of the manual. The operand `REF@CHECKSUM#ENTRY` starts the path
   at the commit that the client got in step 2, so the pull reads no ref of the
   remote:

   ```sh
   ostrya pull --repo=selective origin "exampleos/release@$(ostrya rev-parse --repo=selective origin:exampleos/release)#docs/manual"
   ```

   ```text
   2 metadata, 1 content objects fetched; 101 B transferred in 0 seconds; 7 bytes content written
   ```

5. List the tree of the manual:

   ```sh
   ostrya ls --repo=selective 'origin:exampleos/release#docs/manual'
   ```

   ```text
   d00755 1000 100      0 /
   -00644 1000 100      7 /manual.txt
   ```

6. Copy the path of the revision chain from the client repository into a new
   repository. The repository `selective` holds the commit of the ref partial
   and the manual complete, so it serves the path:

   ```sh
   ostrya init --repo=copy --mode=bare-user
   ostrya pull-local --repo=copy selective "exampleos/release@$(ostrya rev-parse --repo=selective origin:exampleos/release)#docs/manual"
   ```

   ```text
   4 metadata, 1 content objects imported; 0 bytes content written
   ```

   The pull writes the local ref `exampleos/release` of the repository `copy` at
   the commit of the ref. The command
   `ostrya rev-parse --repo=copy 'exampleos/release#docs/manual'` prints the
   commit of the manual.

The pull checks the signatures and the bindings of the commit of the ref alone.
The commit of the ref stays partial, with no tree, and the manual is complete.
The ref `origin:exampleos/release` names the base commit of the path, so
`ostrya prune --refs-only` keeps each commit of the path and the tree of the
manual. An operand with no `@CHECKSUM` part, for example
`exampleos/release#docs/manual`, reads the ref of the remote again, and fetches
the commit objects and the tree of the manual in one pull. See
[`REFS`](../man/ostrya-pull.1.md#ostrya-pull-1-arg-refs) for the refusals of a
revision chain operand.

`ostrya fsck` skips the partial commit of the ref, prints the line `1 partial
commits not verified`, and exits 0.

A repository that holds a partial commit is not a full source for that commit.
`ostrya push`, `ostrya media export`, and a full pull from the repository
`selective` fail for the commit of `exampleos/release`. A pull of a revision
chain from `selective` is the exception, as in step 6: the source can hold the
commits of the path before the last commit partial, and must hold the last
commit complete, unless the target repository holds it complete. A pull of the
ref with no entry completes the commit:

```sh
ostrya pull --repo=selective origin exampleos/release
```

```text
3 metadata, 1 content objects fetched; 160 B transferred in 0 seconds; 8 bytes content written
```

The last commit of the path can come through a static delta. See [Pull through a
static delta](#transfer-pull-deltas).

## Mirror a repository {#transfer-pull-mirror}

A mirror pull writes each ref with its name on the remote, in `refs/heads/`,
with no remote prefix. With no ref, it takes each ref that the summary of the
remote lists, and it also copies the summary.

1. Write the summary of the source repository:

   ```sh
   ostrya summary --repo=repo -u
   ```

2. Make a mirror repository, and pull each ref of the remote:

   ```sh
   ostrya init --repo=mirror --mode=archive
   ostrya remote add --repo=mirror --no-gpg-verify origin http://127.0.0.1:8000/
   ostrya pull --repo=mirror --mirror origin
   ```

   ```text
   10 metadata, 2 content objects fetched; 703 B transferred in 0 seconds; 15 bytes content written
   ```

3. List the refs of the mirror:

   ```sh
   ostrya refs --repo=mirror
   ```

   ```text
   exampleos/release
   exampleos/stable
   ```

If the summary of the remote states a collection id, the mirror pull writes the
refs of the collection below `refs/mirrors/`. If the collection id of the mirror
repository is that id, the mirror pull writes them in `refs/heads/`. See
[`--mirror`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-mirror) and [Collection
refs and mirrors](collections.md).

## Pull through a static delta {#transfer-pull-deltas}

A static delta holds the changes from one commit to another commit in a small
number of files. If the summary of the remote names a delta from the commit that
the client holds, the pull fetches the parts of the delta. It fetches each
object that the delta does not carry as a loose object.

1. Commit a second build, and generate a static delta from the parent commit:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   ostrya static-delta --repo=repo generate exampleos/stable
   ```

   ```text
   e15eb0cc82d4015288455c71410051db9ff7772f75b0f00afb664f5e5bc5b1f0
   Generating static delta:
     From: 9f429cf54ec16b47153650988abc1dd0f18e728549ff52cd0d6504428b1b193f
     To:   e15eb0cc82d4015288455c71410051db9ff7772f75b0f00afb664f5e5bc5b1f0
   ```

2. Write the summary again, so that it names the delta:

   ```sh
   ostrya summary --repo=repo -u
   ```

3. Pull the ref into the first client, which holds the parent commit:

   ```sh
   ostrya pull --repo=client origin exampleos/stable
   ```

   ```text
   1 delta parts, 2 loose fetched; 693 B transferred in 0 seconds; 0 bytes content written
   ```

A pull of a revision chain looks for a static delta of the last commit of the
path alone. The first commit of the path and each commit between come as commit
objects with no delta. The `from` of the delta is the old last commit: the last
commit of the same entries below the commit that the ref names in the client
before the pull. The client must hold the old last commit complete. If it does
not, the pull takes a delta from another commit that the client holds complete,
and never takes the delta from scratch. The attachments of the last commit pair
with the attachments of the old last commit. With `--require-static-deltas`, the
pull fails if the last commit or one of its attachments has no delta. For the
last commit, a delta from scratch counts only if the client holds the old last
commit complete. The pull then fetches the last commit as loose objects.
`ostrya pull-local --require-static-deltas` applies the same rule to a revision
chain, from a source repository in the mode `archive`.

4. Commit a second manual with no ref, and a second release with the second
   manual as its attachment `docs/manual`. Generate a static delta from the
   first manual to the second manual, and write the summary again:

   ```sh
   echo 'manual 2' > docs/manual.txt
   manual2=$(ostrya commit --repo=repo --orphan --subject='Manual 2' docs)
   ostrya commit --repo=repo --branch=exampleos/release --subject='Release 2' --related=docs/manual=$manual2 rootfs
   ostrya static-delta --repo=repo generate --from=$manual --to=$manual2
   ostrya summary --repo=repo -u
   ```

   ```text
   f2490795203ea7f6f5605dd50f51561833413b3cccdaa8993d97b7387602bbb5
   Generating static delta:
     From: 7466eb7f2c429b28d5682cd8354e57c5f5c662f8c6d5316efd7b3570458392ac
     To:   4fae3a3caf4c380cad8aa674bffec5df105139d164a2b2649e161ce1a14f5696
   ```

5. Pull the revision chain into the client `selective`, which holds the first
   manual complete. The pull fetches the commit object of the second release,
   and the second manual through the delta:

   ```sh
   ostrya pull --repo=selective --require-static-deltas origin 'exampleos/release#docs/manual'
   ```

   ```text
   1 delta parts, 4 loose fetched; 841 B transferred in 0 seconds; 0 bytes content written
   ```

With the option
[`--disable-static-deltas`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-disable-static-deltas),
the pull fetches each object as a loose object. With the option
[`--require-static-deltas`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-require-static-deltas),
the command refuses a pull with no delta. See [Maintain a
repository](../guide/maintain.md#guide-maintain-deltas) for the static deltas of
a repository.

## The signature check of a pull {#transfer-pull-verify}

The keys of a remote set the signatures that a pull from the remote requires.
The key
[`gpg-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-gpg-verify)
has the default `true`. Thus a remote with no other key requires a GPG signature
on each commit that [What a pull
verifies](../guide/signing.md#guide-signing-pull) lists.

1. Add the server again as the remote `checked`, with the default keys:

   ```sh
   ostrya remote add --repo=client checked http://127.0.0.1:8000/
   ```

2. Pull the ref. The commit has no signature, so the pull refuses it and writes
   no ref:

   ```sh
   ostrya pull --repo=client checked exampleos/stable
   ```

   ```text
   error: signature: commit e15eb0cc82d4015288455c71410051db9ff7772f75b0f00afb664f5e5bc5b1f0: GPG verification is enabled, but it carries no signature
   ```

3. Stop the server:

   ```sh
   kill %1
   ```

The options
[`--gpg-verify`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-gpg-verify) and
[`--sign-verify`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-sign-verify) of
`ostrya pull` replace the keys `gpg-verify` and
[`sign-verify`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-sign-verify)
of the remote for one pull. The trusted keys of the remote stay the same. If the
remote has the key
[`trust`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-trust), the
command refuses `--gpg-verify` and `--sign-verify`. The command accepts their
forms with `=false`.

The option
[`--trust`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-trust) of
`ostrya pull-local` checks one pull with the keys of a trust group. [Sign and
verify](../guide/signing.md) tells how to set the trusted keys of a remote and
of a trust group.

## TLS and proxy keys {#transfer-pull-tls}

These keys of a remote apply to a pull over HTTPS:

- [`tls-ca-path`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-tls-ca-path):
  the CA certificates that verify the server, in place of the trust store of the
  host.
- [`tls-client-cert-path` and
  `tls-client-key-path`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-tls-client-cert-path):
  the client certificate and its key, for a server that identifies a client by
  its certificate.
- [`tls-permissive`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-tls-permissive):
  the pull accepts each certificate chain.

With the key
[`proxy`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-proxy), the pull
sends each request to the remote through an HTTP or a SOCKS5 proxy. [Serve over
HTTPS](serve.md#transfer-serve-tls) shows a pull with a client certificate.

## Result {#transfer-pull-result}

The repositories `client`, `client-ssh`, `client-file`, and `host` hold the
commit of `exampleos/stable`. The repository `client` also holds the second
commit, from the static delta. The repository `pinned` holds the commit with no
ref. The repository `selective` holds the first commit of `exampleos/release`
and its attachment. It also holds the second commit of `exampleos/release`
partial, and the second manual from the static delta. The repository `mirror`
holds the refs `exampleos/release` and `exampleos/stable`, and the summary of
the source.

## Reference {#transfer-pull-reference}

- [ostrya-pull(1)](../man/ostrya-pull.1.md): the operands, the address of a
  pull, and the options of a pull.
- [ostrya-pull-local(1)](../man/ostrya-pull-local.1.md): the pull from a local
  repository with no remote.
- [ostrya-remote(1)](../man/ostrya-remote.1.md): the commands that add, list,
  and delete a remote.
- [ostrya-send(1)](../man/ostrya-send.1.md): the server side of a pull over ssh.
- [Address](../man/ostrya-config.1.md#ostrya-config-1-address),
  [Verification](../man/ostrya-config.1.md#ostrya-config-1-verification), and
  [TLS and proxy](../man/ostrya-config.1.md#ostrya-config-1-tls-and-proxy): the
  keys of a remote.
- [The pull session over a stream](../format/extensions/pull-session.md) and
  [The ref listing](../format/extensions/ref-listing.md): the protocol of a pull
  over ssh and the ref listing of `ostrya serve`.
