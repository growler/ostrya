# Push and pull {#transfer}

This part is for the operator who moves commits between repositories. This page
describes these subjects:

- what a transfer moves
- the transports
- how the command selects a transport
- the summary and static deltas
- where a transfer checks signatures
- the protocol versions

Each other page of the part gives the procedures for one subject.

## What a transfer moves {#transfer-moves}

A transfer copies commits from a source repository to a destination repository.
For each commit, it copies these items:

- The commit object, and each dirtree, dirmeta, and file object of its tree that
  the destination does not hold.
- The detached metadata of the commit, which holds its signatures.
- The full set of the attachments of the commit. See [Attachments and
  supplements](related.md).
- The parent commits that the depth of the transfer selects.

Then the transfer writes the refs at the new commits. Some options change this
list:

- A pull with
  [`--commit-metadata-only`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-commit-metadata-only)
  copies the commit objects alone. A pull with
  [`--subpath`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-subpath) copies a part
  of the tree. Neither pull copies an attachment.
- A push with [`--onto`](../man/ostrya-push.1.md#ostrya-push-1-opt-onto) sends
  the tree and the attachments of a local commit. It does not send the commit
  object or its detached metadata. The server makes a new commit.
- A pull of a commit by its checksum writes no ref.

## The transports {#transfer-transports}

- Pull over HTTP and HTTPS: `ostrya pull` on the client reads an archive
  repository from an HTTP server or from `ostrya serve`. See [Pull over
  HTTP](pull.md#transfer-pull-http) and [Serve a repository](serve.md).
- Pull over ssh: `ostrya pull` on the client runs `ostrya send` on the server
  through ssh. See [Pull over ssh](pull.md#transfer-pull-ssh).
- Pull from a local repository: `ostrya pull` with a `file://` address, or
  `ostrya pull-local`, reads a repository through the file system. See [Pull
  from a local repository](pull.md#transfer-pull-file).
- Push over ssh: `ostrya push` on the client runs `ostrya receive` on the server
  through ssh. See [Push over ssh](push.md#transfer-push-ssh).
- Push over HTTP: `ostrya push` on the client sends the commits to the receive
  endpoint of `ostrya serve`. See [Push over HTTP with a
  token](push.md#transfer-push-http).
- Bucket repository: `ostrya push` and `ostrya pull` write and read a repository
  in an S3 bucket. No program of Ostrya runs on the server. See [Bucket
  repositories](bucket.md).
- One-way stream: `ostrya send`
  [`--one-way`](../man/ostrya-send.1.md#ostrya-send-1-opt-one-way) writes
  commits as one stream, and `ostrya receive --one-way` reads the stream with no
  reply. See [Send a one-way stream](offline.md#transfer-offline-stream).
- Removable media: `ostrya media export` writes commits to a volume, and `ostrya
  media import` reads them on a host with no network. See [Copy commits to
  removable media](offline.md#transfer-offline-media).

In the first six transports, the client starts the transfer: the host that
pulls, or the host that pushes. A pull over ssh, a push over ssh, and a push
over HTTP need a program of Ostrya on the server. A pull over HTTP, a pull from
a local repository, and a bucket repository need no program of Ostrya on the
other side. The one-way stream and the removable media have no client and no
server: the sender writes, and the receiver reads at a later time.

## How the command selects a transport {#transfer-address}

A pull reads its address from the option
[`--url`](../man/ostrya-pull.1.md#ostrya-pull-1-opt-url), else from the key
[`pull-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-url) of
the remote, else from the key
[`url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-url). A push reads
the key
[`push-url`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-url),
else a key `url` with an `http://` or an `https://` address. A push can also
take an address in place of a remote name. The form of the address selects the
transport:

- `file://PATH`: a local repository at the absolute path `PATH`. Only a pull
  takes it.
- `ssh://[USER@]HOST[:PORT]/PATH`, or `[USER@]HOST:PATH` with no `://`: ssh.
- `s3://BUCKET[/PREFIX]`: a bucket repository.
- `http://` and `https://`: HTTP.

`ostrya remote add` writes an ssh address and an `s3://` address to the keys
`pull-url` and `push-url`, and writes each other address to the key `url`. See
[Address](../man/ostrya-config.1.md#ostrya-config-1-address).

## The summary and static deltas {#transfer-summary}

The summary of a repository lists its refs with their commits, and its static
deltas. A pull reads the summary to find the commit of each ref. If the summary
does not list a ref and no check of the summary signature is on, the pull reads
the ref file. A pull with no ref takes the refs of the key
[`branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-branches) and
the refs of the summary that the key
[`pull-branches`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-pull-branches)
selects. A mirror pull with no ref takes each ref of the summary. A pull of a
commit by its checksum reads no summary.

A static delta holds the changes from one commit to the next commit in a small
number of files. If the summary names a delta from a commit that the client
holds, the pull fetches the parts of the delta. It fetches each object that the
delta does not carry as a loose object.

If the key
[`auto-update-summary`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-auto-update-summary)
is false, the summary does not change when a ref changes. To write the summary
again, run `ostrya summary -u`. For a bucket repository, run `ostrya remote
summary -u`. As an alternative, set the key to true. See [Maintain a
repository](../guide/maintain.md#guide-maintain-summary).

## Where a transfer checks signatures {#transfer-signatures}

- A pull from a remote checks the signatures of the commits that [What a pull
  verifies](../guide/signing.md#guide-signing-pull) lists. The keys of the
  remote turn on these checks. A pull checks no attachment, unless the
  attachment is also a commit of that list.
- `ostrya pull-local` checks the same commits with the keys of the remote that
  [`--remote`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-remote)
  names, with the keys of the trust group that
  [`--trust`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-trust)
  names, or with a switch that turns a check on, for example
  [`--sign-verify`](../man/ostrya-pull-local.1.md#ostrya-pull-local-1-opt-sign-verify).
- On a push to a server, the client group of the push sets the check of each new
  commit with its key
  [`verify`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-verify).
- `ostrya receive --one-way` with
  [`--trust`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-trust) checks each
  new commit of the stream.
- `ostrya media import` checks each commit with the keys of the remote of the
  collection.

[Sign and verify](../guide/signing.md) sets the keys of a remote and of a trust
group.

## The protocol versions {#transfer-protocol}

A pull over HTTP reads the files of the repository. It needs no program of
Ostrya on the server. A push to a server and a pull over ssh send messages of
the protocol of Ostrya. A push to a server, over ssh or HTTP, and a pull over
ssh use protocol version 1. Run the same release of Ostrya on the client and on
the server.

## Reference {#transfer-reference}

- [ostrya-pull(1)](../man/ostrya-pull.1.md),
  [ostrya-push(1)](../man/ostrya-push.1.md), and
  [ostrya-remote(1)](../man/ostrya-remote.1.md): the commands of a transfer.
- [Remote keys](../man/ostrya-config.1.md#ostrya-config-1-remote-keys): the keys
  of a remote.
- [Ostrya extensions](../format/extensions/index.md): the protocols of the push,
  the pull over ssh, the one-way stream, the removable media, and the bucket
  repository.

:::include
## [Pull](pull.md)
## [Serve a repository](serve.md)
## [Collection refs and mirrors](collections.md)
## [Push](push.md)
## [Bucket repositories](bucket.md)
## [Transfer with no network](offline.md)
## [Attachments and supplements](related.md)
:::
