# ostrya-send(1) {#ostrya-send-1}

## Name {#ostrya-send-1-name}

ostrya-send -- Serve one pull session over standard input and standard output

## Synopsis {#ostrya-send-1-synopsis}

```text
ostrya send [OPTIONS] [REFSPECS]...
```

## Description {#ostrya-send-1-description}

Serve one pull session over standard input and standard output.

Without --one-way, an ssh pull runs this command on the remote side. The command answers each `Get` path as the archive view of `ostrya serve` answers a `GET` of that path. It takes no lock and writes no file in the repository.

The client name is --client, else the value of `LOGNAME`, which sshd sets from the password entry of the user. With neither, and with a name that the item `ssh:NAME` refuses, the command writes an error line and exits 1 before it opens the repository. At start, the command reads and checks the client groups and the server group of the repository config. It reads no key group. A bad group ends it with status 1.

The session serves the refs that the client group of the item `ssh:NAME` reads, as `ostrya serve` serves them to that item. When the repository has client groups and none carries the item, the command writes an error line and exits 1 before it reads standard input. The session uses no `anonymous` and no `net:` item. In a repository with no client group, the session takes the item `anonymous`, so it serves each local ref and each mirror ref. `summary` and `summary.sig` give the summary of the item, as `ostrya serve` gives it.

Standard output carries the frames of the session alone. On failure, the command writes `error: MESSAGE` to standard error. When a ref listing finds a directory under `refs/mirrors/` whose name is not a collection id, the command writes one `warning:` line that names it to standard error, one time in each session. When the summary of the item does not match the client groups, the session answers `summary` and `summary.sig` as absent paths, and the command writes one `error:` line to standard error, one time in each session. It exits 0 when standard input ends at a frame boundary, and 1 after an `Error` frame or a failed write.

An `authorized_keys` entry with `command="ostrya send --repo=PATH"` limits an ssh key to a pull from one repository.

With --one-way, the command serves no session. It writes the commits of the refspecs to standard output as one one-way stream, and it does not read standard input. It reads no client group and no `LOGNAME`. It holds the repository lock as shared while it writes the stream. Standard output carries the stream alone. When the command refuses the options, it writes the usage error of `send` to standard error and exits 1. A failure after the command reads the options writes one `error: MESSAGE` line to standard error and exits 1. On success, the command exits 0 and writes nothing to standard error, also under --verbose. A build without the feature `push` has no --one-way.

## Arguments {#ostrya-send-1-arguments}

[`REFSPECS...`]{#ostrya-send-1-arg-refspecs}
:   The refspecs of --one-way, each `SRC[:DST]`. At least one refspec is required.

    SRC is a revision of this repository, and DST is the ref that the receiver sets to its commit: a local ref NAME, or @ID:NAME, the ref NAME of the collection ID. The command splits each refspec with the rule of `push`: DST is the last ref of the refspec, so `main:@X:a` sends `main` to `@X:a`. If SRC is a ref, DST defaults to the text of SRC. A SRC that is a checksum, or that has a `^` suffix, needs a DST. A one-way stream deletes no ref, so the command refuses `:DST`. SRC takes no revision chain: the command refuses a SRC with `#`.

    The command refuses a DST that is not NAME or @ID:NAME under the ref-name rule, which includes a DST with `^`. It also refuses a plain DST of 64 lowercase hex characters. Without --remote, the reason is that a revision reads such a name as a commit checksum. With --remote, the command refuses it by the refspec rule of `push`, and it refuses a DST @ID:NAME, because a remote ref has no collection.

    If the commit of a SRC has a ref binding, the binding must hold the name part of DST, unless --disable-verify-bindings is given. For a DST @ID:NAME, the commit must be bound to the collection ID, also with --disable-verify-bindings. Otherwise the command writes `error: binding-mismatch: MESSAGE` before it writes a byte, and exits 1. `ostrya commit -b BRANCH` binds the commit to BRANCH. The refspecs need --one-way.

## Options {#ostrya-send-1-options}

[`--client NAME`]{#ostrya-send-1-opt-client}
:   The client name of the session, in place of `LOGNAME`.

    The session serves the refs of the client group that carries the item `ssh:NAME`. NAME is not empty, holds no control character, and does not start or end with white space. The option is safe only under a forced `command=` in `authorized_keys`, because a user with a shell can give any name.

[`--one-way`]{#ostrya-send-1-opt-one-way}
:   Write the commits of the refspecs to standard output as one one-way stream.

    The stream carries each commit, the objects of its tree, and its detached metadata. It also carries the full set of attachments of each commit, with no ref update: each attachment that field 2 of the commit names, and each attachment of such an attachment, at each depth. It ends with a `Commit` frame that holds one ref update for each refspec. The stream carries no parent commit. The command does no negotiation, so it sends each object.

    Each update expects any state of the ref, so the receiver applies its own rules. A failure before the first byte writes nothing to standard output. A failure after the first byte ends the stream with `Abort`, and a receiver changes nothing. The option conflicts with --client.

[`--remote REMOTE`]{#ostrya-send-1-opt-remote}
:   Prefix each DST with REMOTE, so the receiver writes the remote ref REMOTE:DST.

    REMOTE is a remote name: one or more alphanumeric characters, `-`, `_`, and `.`, that starts with an alphanumeric character or `_`. The option needs --one-way.

[`--compress[=LEVEL]`]{#ostrya-send-1-opt-compress}
:   Send the content objects deflated at LEVEL, 1 to 9.

    The value needs the `=` form, and --compress alone gives level 6. Without this option, the stream carries the content objects raw. With it, if this repository is an archive repository, the stream carries each stored content object as it is, whatever LEVEL is. The object keeps the zlib level that the repository wrote it with. The option needs --one-way.

[`--disable-verify-bindings`]{#ostrya-send-1-opt-disable-verify-bindings}
:   Do not check the `ostree.ref-binding` list of the commit of each DST.

    A receiver whose rules check the list refuses such a stream with `binding-mismatch`, so the receiver also needs --disable-verify-bindings. The switch skips no check of `ostree.collection-binding`. The option needs --one-way.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-send-1-see-also}

[ostrya(1)](ostrya.1.md)
