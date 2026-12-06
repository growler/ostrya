# ostrya-push-tree(1) {#ostrya-push-tree-1}

## Name {#ostrya-push-tree-1-name}

ostrya-push-tree -- Push a directory as a new commit to a server or a bucket repository

## Synopsis {#ostrya-push-tree-1-synopsis}

```text
ostrya push-tree [OPTIONS] [REMOTE] [DIR]
```

## Description {#ostrya-push-tree-1-description}

Push a directory as a new commit to a server or a bucket repository.

The command walks DIR and sends the objects of its tree that the server does not have. The server then makes one commit over the tree, moves the branch of --onto to it, and creates each --tag at it, in one transaction. The parent of the commit is the commit of the branch on the server. The server writes the bindings of its namespace and signs the commit with the keys of the client group. The tree holds no extended attributes. The option names and the value forms are those of `commit`.

The client group needs `c` on the branch, and `t` or `w` on each --tag, each in its namespace. A server whose receive hooks take no server commit answers ref-denied. The push sends the server commit in one frame, which an ostrya server limits to 1 MiB. The reply names the branch and each --tag, and must also fit in one frame. In a commit, an --add-metadata value can hold two levels of containers fewer than a variant. The push checks the two frames and the depth of each value before it sends an object.

The command makes its checks before the ssh client starts or the first HTTP request goes. It resolves REMOTE before it reads --body-file. A refusal of the remote thus reads no body file. For an `s3://` push address, the command makes the commit itself and writes the bucket repository.

With --consume, the command removes DIR after it prints the commit.

On success, standard output carries the commit checksum alone. Under --verbose, one statistics line goes to standard error. On a terminal, standard error shows the progress bar of `push` while the push runs. On failure, the command writes `error: MESSAGE` to standard error and nothing to standard output, and exits 1. If the removal of --consume fails, standard output carries the commit checksum, and the command exits 1.

## Arguments {#ostrya-push-tree-1-arguments}

[`REMOTE`]{#ostrya-push-tree-1-arg-remote}
:   The remote: a remote name, or an ssh, HTTP, or `s3://` address. Required.

    A value with a `:` or a `/` is an address: an ssh, `http://`, `https://`, or `s3://BUCKET[/PREFIX]` address. An address opens no repository, and the command ignores --repo for it. Each other value names a `[remote "<name>"]` section with a push address. The section is in the config of the repository that --repo, the current directory, `OSTREE_REPO`, or `/ostree/repo` names.

    To an `s3://` address, the push writes the bucket repository at that address, which `remote init` created. A build without the feature `s3` refuses an `s3://` address.

[`DIR`]{#ostrya-push-tree-1-arg-dir}
:   The directory to commit. Required.

## Options {#ostrya-push-tree-1-options}

[`--onto BRANCH`]{#ostrya-push-tree-1-opt-onto}
:   The branch of the server that the server commit moves. Required.

    The server makes the commit over the tree of DIR. Its parent is the commit of BRANCH on the server, or none if BRANCH is absent. The server moves BRANCH to the commit. The client group needs `c` on BRANCH. A server whose receive hooks take no server commit answers ref-denied.

    BRANCH is a local ref NAME of the server, or @ID:NAME, the ref NAME of the collection ID. The command refuses a remote ref, a name that the ref-name rule refuses, which includes a name with `^`, and a plain name of 64 lowercase hex characters, because a revision reads such a name as a commit checksum. It refuses a name @OWN:NAME of that form too, where OWN is the collection id of the server or of the bucket, before it sends an object.

    To a bucket repository, the push makes the commit itself, as the server makes it. The parent is the commit of BRANCH in the bucket, which the push reads under the writer lock, or none if BRANCH is absent. The push then writes the ref file of BRANCH. In a bucket repository with a collection id, the push refuses the BRANCH `ostree-metadata` in `refs/heads/`. The push signs no commit.

[`--tag NAME`]{#ostrya-push-tree-1-opt-tag}
:   Create the ref NAME on the server at the new commit.

    NAME is a local ref NAME of the server, or @ID:NAME, the ref NAME of the collection ID. The option can occur more than once. The `ostree.ref-binding` of the commit holds the name part of NAME. A tag that exists on the server gets ref-mismatch before the push sends an object. NAME passes the rules of BRANCH, is not BRANCH, and occurs once. BRANCH and each tag are in one namespace, after the server maps the refs of its own collection id to its local refs. The push refuses refs of two namespaces before it sends an object. The client group needs `t` or `w` on the tag in its namespace. A push to a bucket repository refuses this option.

[`--bind-ref NAME`]{#ostrya-push-tree-1-opt-bind-ref}
:   Bind the commit to NAME, and create no ref.

    The option can occur more than once. The `ostree.ref-binding` of the commit holds the name parts of BRANCH and of each --tag, and each NAME, sorted. NAME is a plain name: it passes the ref-name rule and has no `:`.

[`--orphan`]{#ostrya-push-tree-1-opt-orphan}
:   Make a commit with no parent.

    If BRANCH exists on the server, the client group needs `c` and `d` on it, else the server answers non-fast-forward. In a bucket repository, the new commit replaces the commit of BRANCH with no check.

[`--collection ID`]{#ostrya-push-tree-1-opt-collection}
:   Write a plain BRANCH and each plain --tag to the refs of the collection ID on the server.

    A plain BRANCH or tag NAME becomes @ID:NAME. An @ID:NAME operand stays, and the command refuses an @Y:NAME operand with Y other than ID. The option does not change --bind-ref. So `--onto a --tag b --bind-ref c --collection X` is `--onto @X:a --tag @X:b --bind-ref c`.

    The server writes the refs of its own collection id under `refs/heads/`, and the refs of each other collection under `refs/mirrors/ID/`. `ostree.collection-binding` of the commit holds the id of the namespace of BRANCH: ID for @ID:NAME, and the collection id of the server, if it has one, for a local ref. The command refuses an ID that fails the collection-id rule or is longer than 255 bytes before it starts the transport.

    To a bucket repository, the `config` of the bucket takes the role of the server: a plain BRANCH, or @ID:NAME of the collection id of the bucket, writes `refs/heads/NAME`, and @ID:NAME of each other ID writes `refs/mirrors/ID/NAME`, also in a bucket with no collection id.

[`-s, --subject SUBJECT`]{#ostrya-push-tree-1-opt-subject}
:   The commit subject.

[`-m, --body BODY`]{#ostrya-push-tree-1-opt-body}
:   The commit body.

    If the option occurs more than once, the last value wins.

[`-F, --body-file FILE`]{#ostrya-push-tree-1-opt-body-file}
:   Read the commit body from this file. This option wins over --body.

    The whole file becomes the body, byte for byte. The command refuses a file that is larger than 128 MiB, is not UTF-8, or holds a NUL byte.

[`--add-metadata-string KEY=VALUE`]{#ostrya-push-tree-1-opt-add-metadata-string}
:   Add a string-valued key to the commit metadata.

    The command splits KEY=VALUE at the first `=`, and refuses an empty key. Each occurrence adds one key. The command refuses the keys `ostree.ref-binding` and `ostree.collection-binding`, which the server writes.

[`--add-metadata KEY=VALUE`]{#ostrya-push-tree-1-opt-add-metadata}
:   Add a key to the commit metadata, with a value in GVariant text form.

    Each occurrence adds one key. The metadata holds each --add-metadata-string entry first, then each --add-metadata entry, and then the ref bindings that the server writes. The command refuses the keys `ostree.ref-binding` and `ostree.collection-binding`.

[`--timestamp TIMESTAMP`]{#ostrya-push-tree-1-opt-timestamp}
:   Set the timestamp of the commit.

    The value is `@SECONDS` since the Unix epoch, or a date and time with a UTC offset (`2020-01-02T03:04:05Z`). Without this option, the push sends the `SOURCE_DATE_EPOCH` environment variable. If that variable is not set, the push sends no timestamp, and the server takes its own clock. A push to a bucket repository then takes the clock of this host. The command refuses a `SOURCE_DATE_EPOCH` that is not a count of seconds.

[`--owner-uid UID`]{#ostrya-push-tree-1-opt-owner-uid}
:   Set the user id of the owner of the committed files.

    The value applies to the root directory too. A negative value keeps the user id of each file.

[`--owner-gid GID`]{#ostrya-push-tree-1-opt-owner-gid}
:   Set the group id of the owner of the committed files.

    The value applies to the root directory too. A negative value keeps the group id of each file.

[`--canonical-permissions`]{#ostrya-push-tree-1-opt-canonical-permissions}
:   Force owner 0:0, canonicalize modes to `perm & 0755`, and drop xattrs.

    The commit then does not depend on the owner or on the host. A symlink keeps its mode. The command refuses this switch with a non-zero --owner-uid or --owner-gid.

[`--consume`]{#ostrya-push-tree-1-opt-consume}
:   Remove DIR after the push.

    The command first pushes the tree. The server writes the commit and the refs, or the push writes the ref file of the bucket repository. The command prints the commit. Then it removes DIR, with all files in it. If the last component of DIR is `.`, for example `.`, `./`, or `a/.`, the command removes the contents and keeps the directory. If the push fails, the command keeps DIR. If the push fails at or after the write of the refs, the command also writes a warning line that states that DIR is kept. If the removal fails, the command prints the path and the error, and exits 1. The commit and the refs stay. If DIR names a symbolic link, the command keeps it, writes the error, and exits 1 after the push.

[`--compress[=LEVEL]`]{#ostrya-push-tree-1-opt-compress}
:   Send the content objects deflated at LEVEL, 1 to 9.

    The value needs the `=` form, and --compress alone gives level 6. Without this option, the push sends the content objects raw.

    A push to a bucket repository uploads each file as a `.filez`. It builds the `.filez` at LEVEL, else at the `[archive] zlib-level` of the `config` of the bucket, else at level 6.

[`--ssh-command CMD`]{#ostrya-push-tree-1-opt-ssh-command}
:   The ssh command, split at ASCII whitespace.

    It wins over the `OSTRYA_SSH_COMMAND` environment variable and over the `ssh-command` key of the remote. Without each of the three, the push runs `ssh`. The split has no quoting rule. The command refuses an empty value, and refuses this option for an HTTP address.

[`--receive-command CMD`]{#ostrya-push-tree-1-opt-receive-command}
:   The command that the remote side runs over ssh.

    The remote shell parses the command. The push adds `--repo=` and the path of the address in single quotes. This option wins over the `receive-command` key of the remote. The default is `ostrya receive`. The command refuses an empty value, and refuses this option for an HTTP address.

[`--push-token-file FILE`]{#ostrya-push-tree-1-opt-push-token-file}
:   The file whose first line is the token of an HTTP push.

    It wins over the `push-token-file` key of the remote. Without --push-user, the push sends the token as a bearer token. The command refuses a first line that is empty or longer than 1 MiB. It refuses a token file for an `http://` address without --allow-cleartext-credentials, and for an ssh address.

[`--push-user NAME`]{#ostrya-push-tree-1-opt-push-user}
:   Send the token as the password of a Basic credential with this name.

    Without this option, the token is a bearer token. The option needs a token file, from --push-token-file or from the `push-token-file` key of the remote. It wins over the `push-user` key of the remote. The command refuses an empty name and a name that holds `:`.

[`--tls-client-cert-path FILE`]{#ostrya-push-tree-1-opt-tls-client-cert-path}
:   The PEM file of the client certificate of an HTTPS push.

    It needs a key file: --tls-client-key-path or the `tls-client-key-path` key of the remote. It wins over the `tls-client-cert-path` key of the remote. A push to an `http://` address reads no TLS file, and the command refuses this option for an ssh address.

[`--tls-client-key-path FILE`]{#ostrya-push-tree-1-opt-tls-client-key-path}
:   The PEM file of the private key of the client certificate.

    The key must need no passphrase. It needs a certificate file: --tls-client-cert-path or the `tls-client-cert-path` key of the remote. It wins over the `tls-client-key-path` key of the remote. The command refuses this option for an ssh address.

[`--tls-ca-path FILE`]{#ostrya-push-tree-1-opt-tls-ca-path}
:   The PEM file of the CA certificates that verify the server.

    With it, the push does not use the trust store of the host. It wins over the `tls-ca-path` key of the remote. A push to an `http://` address reads no TLS file, and the command refuses this option for an ssh address.

[`--allow-cleartext-credentials`]{#ostrya-push-tree-1-opt-allow-cleartext-credentials}
:   Send the token to an `http://` address.

    Without this switch, the command refuses a token to such an address before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an ssh address. For a `push` or a `push-tree` to an `s3://` address, the switch permits an `http://` S3 server, to which the signature of each request goes in cleartext.

[`--s3-region REGION`]{#ostrya-push-tree-1-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-push-tree-1-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-push-tree-1-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-push-tree-1-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--break-lock`]{#ostrya-push-tree-1-opt-break-lock}
:   Remove the writer lock of another writer of a bucket repository.

    The push reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after a push that succeeds. Use it only when the holder is gone, for example after a crash: a writer whose lock is removed stops at its next check. The command refuses this option for an address that is not `s3://`.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-push-tree-1-see-also}

[ostrya(1)](ostrya.1.md)
