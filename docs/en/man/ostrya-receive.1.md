# ostrya-receive(1) {#ostrya-receive-1}

## Name {#ostrya-receive-1-name}

ostrya-receive -- Receive one push session, or one one-way stream with --one-way

## Synopsis {#ostrya-receive-1-synopsis}

```text
ostrya receive [OPTIONS]
```

## Description {#ostrya-receive-1-description}

Receive one push session, or one one-way stream with --one-way.

Without --one-way, `ostrya push` runs this command on the server over ssh. The client name is --client, else the value of `LOGNAME`, which sshd sets from the password entry of the user. With neither, the command writes an error line and exits 1 before it opens the repository. At start, the command reads and checks the client groups, the server group, the trust groups, and the key groups of the repository config, and a bad group ends it with status 1. Each ref of `Hello` names its own namespace: `NAME` is a local ref, and `@ID:NAME` is a ref of the collection ID, under `refs/mirrors/ID/`. `@ID:NAME` of the collection id of the repository is the local ref NAME. The session takes the policy of the client group that carries the item `ssh:NAME`, with the allow items and the deny items of the namespace of each ref. With no such group, `Hello` gets `ref-denied`. The session uses no `anonymous` and no `net:` item. With `[core] auto-update-summary=true`, a session that changes a ref writes each summary again, as `ostrya summary -u` does, signed with the key groups of `sign-summary`. Standard output carries the frames of the session alone. For each warning of the session, the command writes one `warning: STEP: MESSAGE` line to standard error. It writes nothing else, also under --verbose. The exit status is 0 after a committed session, also with warnings, and 1 otherwise.

With --one-way, the command runs no session. It reads one one-way stream from standard input, or from the file of --input, and writes the objects and the refs of the stream in one transaction. `ostrya send --one-way` writes the stream. The repository must exist, so run `ostrya init` first. A `bare` repository refuses the stream with `mode-refused` unless the process runs as root, and a `bare-split-xattrs` repository refuses it with `mode-refused`. The command reads no client group, no server group, no key group, and no `LOGNAME`. It reads the trust group of --trust alone. Unless the config sets `[core] locking=false`, it holds the repository lock as shared from `Hello` to the end. It adds no server signature. It does not read `[core] auto-update-summary` and writes no summary, also when the key is true.

A plain ref takes a fast-forward update. A remote ref needs --allow-remote, and a ref of a collection other than the collection id of the repository needs --allow-collection. Each gets `ref-denied` without its option. The stream deletes no ref. A stream of the commit that a ref holds changes nothing. The stream carries no parent commit, so the history check of an update stops at the first commit that neither the stream nor the repository holds. For example, the repository holds commit A on a ref, and the stream sets the ref to commit C, a child of commit B, a child of A. The update gets `non-fast-forward`, because the repository does not hold B, and the ref does not change.

The input must end after the stream, or --stop-at-commit must be given. Without --stop-at-commit, the command commits only at the end of the input, and a byte after the `Commit` frame gets `protocol`. The command has no time limit. On a channel that gives no end of input, it waits for the writer and keeps the repository lock, if it holds the lock. Where a time limit is necessary, run the command under timeout(1). On a virtio-serial port, a receive that starts before the host side of the port connects can get an end of input at once. The command then writes `error: i/o error: unexpected end of file`, exits 1, and changes nothing.

Standard output stays empty. For each warning of the report, the command writes one `warning: STEP: MESSAGE` line to standard error. When the command refuses the options, it writes the usage error of `receive` to standard error and exits 1. If no source gives a repository, the command writes its usage text and the line `error: Command requires a --repo argument` to standard error, and it exits 1. Each other failure writes one `error: MESSAGE` line to standard error and exits 1. A failure before the transaction commit changes nothing. The exit status is 0 after a committed stream, also with warnings. The command writes nothing else, also under --verbose.

## Options {#ostrya-receive-1-options}

[`--client NAME`]{#ostrya-receive-1-opt-client}
:   The client name of the session, in place of `LOGNAME`.

    The session selects the client group that carries the item `ssh:NAME`. NAME is not empty, holds no control character, and does not start or end with white space. The option is safe only under a forced `command=` in `authorized_keys`, because a user with a shell can give any name.

[`--one-way`]{#ostrya-receive-1-opt-one-way}
:   Read one one-way stream from standard input, or from the file of --input, into the repository.

    `ostrya send --one-way` writes the stream. The option conflicts with --client.

[`--allow-remote REMOTE`]{#ostrya-receive-1-opt-allow-remote}
:   Accept the remote refs of REMOTE, each `REMOTE:NAME`. The option is repeatable, and `*` accepts the remote refs of each remote.

    REMOTE is `*`, or a remote name: one or more alphanumeric characters, `-`, `_`, and `.`, that starts with an alphanumeric character or `_`. A remote ref takes the rules of a plain ref: a fast-forward update, and the keys of --trust. Without a value that covers its remote, an update of a remote ref gets `ref-denied`. The option needs --one-way.

[`--allow-collection ID`]{#ostrya-receive-1-opt-allow-collection}
:   Accept the refs of the collection ID, each `@ID:NAME`. The option is repeatable.

    ID is one literal collection id. A ref of the collection takes the rules of a plain ref: a fast-forward update, and the keys of --trust. The receiver writes it under `refs/mirrors/ID/`. Without a value that names its collection, an update of a collection ref gets `ref-denied`. @ID:NAME of the collection id of this repository is the local ref NAME, and needs no value. The option needs --one-way.

[`--trust NAME`]{#ostrya-receive-1-opt-trust}
:   Verify each new commit with the keys of the trust group `[ex-ostrya trust "NAME"]` (see [ostrya-config(1)](ostrya-config.1.md)).

    The keys apply to each plain ref, to each remote ref of --allow-remote, and to each collection ref of --allow-collection. A commit that is the new value of a ref must pass the verification, and a commit with no signature gets `signature-required`. An attachment of a commit gets no verification of its own. Field 2 of the signed commit holds the checksum of each attachment, so the signature of the commit covers each attachment. A NAME that the config has no group for, and a bad group, end the command with one `error:` line and exit 1 before it reads its input. The option needs --one-way.

[`--allow-privileged`]{#ostrya-receive-1-opt-allow-privileged}
:   Accept privileged content in a `bare` repository.

    Privileged content is a setuid or setgid mode bit, or the `security.capability` or `security.selinux` extended attribute. Without this option, a `bare` repository refuses it with `mode-refused`. In the other modes, the option changes nothing. The option needs --one-way.

[`--disable-verify-bindings`]{#ostrya-receive-1-opt-disable-verify-bindings}
:   Do not check the `ostree.ref-binding` list of each new commit.

    Without this switch, the list of the new commit of each update must hold the name part of its ref, or the stream gets `binding-mismatch`. A commit with no `ostree.ref-binding` key passes. The switch skips no check of `ostree.collection-binding`: a commit bound to a collection other than the namespace of its ref, and a commit with no collection binding on a ref of another collection, still get `binding-mismatch`. In a repository with no collection id, the receive does not check the collection binding of a plain ref and of a remote ref. The option needs --one-way. Without --one-way, the key `disable-verify-bindings` of the client group applies.

[`--stop-at-commit`]{#ostrya-receive-1-opt-stop-at-commit}
:   Commit at the `Commit` frame of the stream.

    The command runs the commit checks when it has read the `Commit` frame, and it checks no byte after the frame. It can read bytes after the frame, and a later reader of the channel does not get them. Use this option on a channel that gives no end of input, for example a virtio-serial port. The option needs --one-way.

[`--input FILE`]{#ostrya-receive-1-opt-input}
:   Read the stream from FILE in place of standard input.

    FILE is a regular file, a character device, for example `/dev/virtio-ports/NAME`, or a FIFO. The open of a FIFO waits until a writer opens it. A FILE that does not open ends the command with `error: FILE: REASON` and exit 1, before the command opens a transaction. The option needs --one-way.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-receive-1-see-also}

[ostrya(1)](ostrya.1.md)
