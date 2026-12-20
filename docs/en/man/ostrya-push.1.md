# ostrya-push(1) {#ostrya-push-1}

## Name {#ostrya-push-1-name}

ostrya-push -- Push commits to a remote over ssh or HTTP, or to a bucket repository

## Synopsis {#ostrya-push-1-synopsis}

```text
ostrya push [OPTIONS] [REMOTE] [REFSPECS]...
```

## Description {#ostrya-push-1-description}

Push commits to a remote over ssh or HTTP, or to a bucket repository.

The command resolves REMOTE and sends the objects that the server does not have. The server then updates all the refs of the refspecs in one transaction. Over ssh, the push runs the ssh client with the receive command on the remote side. Over HTTP, the push sends its requests to the receive endpoint of `ostrya serve`. To an `s3://` address, the push reads `[ex-ostrya] keep-detached-related` from the `config` of the bucket, and with `false` drops `ostrya.related`.

Each DST and each tag names its namespace on the server: a plain NAME is a local ref, and `@ID:NAME` is a ref of the collection ID. The server writes the refs of its own collection id under `refs/heads/`, and the refs of each other collection under `refs/mirrors/ID/`. One push can write local refs and the refs of more than one collection. The bindings of the source commits select no namespace.

To an `s3://` address, the push writes a bucket repository in an S3 bucket with signed requests, and needs no server program. The bucket repository needs a `config`, which `remote init` writes. The push holds the writer lock of the bucket repository, uploads each object that the bucket does not hold, in archive form, and then writes the ref files. A commit object goes up after each object of its tree. The bucket gets the `.filez` bytes at the `[archive] zlib-level` of this repository. The `config` of the bucket takes the role of the server: a plain DST, and `@ID:NAME` of its collection id, give `refs/heads/`, and each other collection gives `refs/mirrors/ID/`. The push writes no summary, and a summary of the bucket stays as it is. A pull of a ref that the summary lists takes the commit of the summary, so after the push moves that ref, the pull takes the old commit until `ostrya remote summary -u` writes the summary again. The push refuses --onto, --tag, --compress, a delete refspec, and the token and ssh options.

With --onto, the push sends the tree of one local commit, and the server makes a new commit over it on the branch BRANCH. The server picks the parent, writes the bindings, and signs the commit.

The push also sends the full set of attachments of each pushed commit: each attachment that field 2 of the commit names, and each attachment of such an attachment, at each depth. It sends each with no parent and no ref. With --onto, the new commit names the attachments of the local commit, and the push sends their full set.

With no refspec, the command reads the key `push-branches` of the section of REMOTE, a list of ref patterns. It lists each local ref and each ref under `refs/mirrors/ID/`, and for each ref that the list selects, it sends the commit that the listing read to the ref of the same name: the local refs by name, then the collection refs by id and name. The listing reads only the ref files that the list selects. A remote ref is never sent. With --collection=ID, the command keeps only the selected local refs and the selected refs of `refs/mirrors/ID/`, and drops each other selected ref with no message. If no ref matches, the command checks the options, the keys of the remote, and the environment as a push of a refspec checks them, up to the first file read, then writes a message to standard error and exits 0. A refused value fails at exit 1 with the error of a push of a refspec. The command does not read the token file, the TLS files, or the shared AWS files, and does not connect. The command refuses --tag before it lists the refs. Without the key, with an address, or with --onto, a refspec is required. [ostrya-config(1)](ostrya-config.1.md) states the key.

On success, standard output carries one line for each ref, in the order of the refspecs and then of the tags. A line holds the DST name, the old state, and the new state. The old state is a full commit checksum, `(new)`, or `(absent)`. The new state is a full commit checksum, `(unchanged)`, or `(deleted)`. With --onto, standard output carries the checksum of the new commit alone.

Under --verbose, one statistics line goes to standard error. If standard error is a terminal and `TERM` is set and is not `dumb`, standard error shows a progress bar while the push runs. A push to a bucket repository shows no bar while it lists the bucket and walks the commits. With --break-lock, a push that removed the writer lock of another writer writes one `warning: removed the writer lock of HOLDER` line to standard error. On failure, the command writes `error: MESSAGE` to standard error and nothing to standard output, and exits 1.

## Arguments {#ostrya-push-1-arguments}

[`REMOTE`]{#ostrya-push-1-arg-remote}
:   The remote: a remote name, or an ssh, HTTP, or `s3://` address. Required.

    A value with a `:` or a `/` is an address: `ssh://[USER@]HOST[:PORT]/PATH`, `[USER@]HOST:PATH`, `http://`, `https://`, or `s3://BUCKET[/PREFIX]`. Each other value names a `[remote "<name>"]` section in the config of this repository. The push address of the section is its `push-url` key. If `push-url` is absent, a `url` key with an `http://` or `https://` address is the push address. The `url` key holds no `s3://` address.

    To an ssh address, the push runs the ssh client with the receive command on the remote side. To an HTTP address, the push sends its requests to the receive endpoint of `ostrya serve`. To an `s3://` address, the push writes the bucket repository at that address. A build without the feature `s3` refuses an `s3://` address.

[`REFSPECS...`]{#ostrya-push-1-arg-refspecs}
:   The refspecs, each `SRC[:DST]`. At least one refspec is required, unless the section of REMOTE has the key `push-branches`.

    SRC is a revision of this repository, and DST is the ref of the server that takes its commit: a local ref NAME, or @ID:NAME, the ref NAME of the collection ID. If SRC is a ref, DST defaults to the text of SRC. A SRC that is a checksum, or that has a `^` suffix, needs a DST. `:DST` deletes the ref DST of the server. SRC takes no revision chain: the command refuses a SRC with `#`.

    DST is the last ref of the refspec. If the field before the last `:` starts with `@`, DST is @ID:NAME, else DST is the text after the last `:`. So `R:main:dst` sends the remote ref `R:main` to `dst`, `main:@X:a` sends `main` to `@X:a`, `@X:a:b` sends `@X:a` to `b`, and `:@X:a` deletes `@X:a`. A refspec with no `@` splits at its last `:`.

    The command refuses a DST that is not NAME or @ID:NAME under the ref-name rule, which includes a DST with `^`. It also refuses a plain DST of 64 lowercase hex characters after a SRC, because a revision reads such a name as a commit checksum. It refuses a DST @OWN:NAME of that form after a SRC too, where OWN is the collection id of the server or of the bucket, before it sends an object. A delete of such a DST passes.

    With --onto, the operand is one REF, a revision of this repository. REF can be a revision chain.

## Options {#ostrya-push-1-options}

[`--depth N`]{#ostrya-push-1-opt-depth}
:   The number of parents of each source commit to send.

    0 sends the commit alone, and -1 sends the whole chain that this repository holds. The command refuses a value less than -1.

    Without this option, the push sends the chain back to the commit of the ref on the server. If the server does not have the ref, or the local chain does not have that commit, the push sends the source commit alone.

[`--force`]{#ostrya-push-1-opt-force}
:   Update each ref whatever its state on the server.

    The push also asks the server to allow an update that is not a fast-forward. The server still refuses such an update unless the client group of the push has `w` and `d` on the ref.

[`--collection ID`]{#ostrya-push-1-opt-collection}
:   Write each plain DST and each plain tag to the refs of the collection ID on the server.

    A plain DST or tag NAME becomes @ID:NAME. A DST or tag @ID:NAME stays. The command refuses a DST or tag @Y:NAME with Y other than ID, also a DST that defaults to a SRC @Y:NAME. It refuses an ID that fails the collection-id rule or is longer than 255 bytes. Each refusal comes before the command starts the transport.

    The server writes the refs of its own collection id under `refs/heads/`, and the refs of each other collection under `refs/mirrors/ID/`. The bindings of the source commits select no namespace.

    With --onto, the option applies to BRANCH and to each --tag, and does not change --bind-ref.

    With no refspec, the option keeps the local refs and the refs of `refs/mirrors/ID/` that `push-branches` selects, and drops each other selected ref.

    To a bucket repository, the `config` of the bucket takes the role of the server: @ID:NAME of the collection id of the bucket writes `refs/heads/NAME`, and each other ID writes `refs/mirrors/ID/NAME`, also in a bucket with no collection id.

[`--tag NAME`]{#ostrya-push-1-opt-tag}
:   Create the ref NAME on the server at the source commit.

    NAME is a local ref NAME of the server, or @ID:NAME, the ref NAME of the collection ID. The option can occur more than once. A tag is a ref update that expects no ref, also with --force. So a tag that exists gets ref-mismatch after the server reports its refs, and before the push sends an object. The refspecs that are not deletes must give one commit, and the `ostree.ref-binding` of that commit must hold the name part of each tag: `v1` for @ID:v1. NAME passes the ref-name rule, is not a remote ref, is not 64 lowercase hex characters if it is plain, and is not a DST. The name part of a tag @OWN:NAME is not 64 lowercase hex characters either, where OWN is the collection id of the server. The client group of the push needs `t` or `w` on the tag in its namespace. With no refspec on the command line, the command refuses the option.

    With --onto, the server creates the tag at the new commit, and the `ostree.ref-binding` of that commit holds its name part. The tag is not BRANCH. A tag that exists also gets ref-mismatch before the push sends an object.

[`--disable-verify-bindings`]{#ostrya-push-1-opt-disable-verify-bindings}
:   Do not check the `ostree.ref-binding` list of the commit of each DST and each tag.

    Without this switch, the list must hold the name part of each DST and of each tag, or the push fails before it starts the transport. A commit with no `ostree.ref-binding` key passes for a DST. A server then applies the key `disable-verify-bindings` of the client group of the push, and without the key it refuses such a commit. A bucket repository has no server check, so the switch alone skips the check. The switch skips no check of `ostree.collection-binding`. A ref that the push writes with the switch fails a pull without --disable-verify-bindings. The switch does not change a push with --onto.

[`--onto BRANCH`]{#ostrya-push-1-opt-onto}
:   Ask the server to commit the tree of REF onto the branch BRANCH.

    The push sends the objects of the tree of the local commit that the server does not have. The server then makes a new commit over the tree, moves BRANCH to it, and creates each --tag at it, in one transaction. The parent of the new commit is the commit of BRANCH on the server. The new commit takes the subject, the body, the metadata, the attachments (field 2), and the timestamp of the local commit. The push leaves out the local `ostree.ref-binding` and `ostree.collection-binding`, and the server writes the bindings of the namespace of BRANCH: the name parts of BRANCH and of each --tag, and each --bind-ref. The push does not check the bindings of the local commit.

    The push sends no parent, and no commit object and no detached metadata of the local commit, so no signature of the local commit reaches the server. The server signs the new commit with the keys of its own client group.

    The push sends each attachment of the full set that the server does not have: the commit object, the objects of its tree, and its detached metadata. It sends no supplement of the local commit.

    The client group needs `c` on BRANCH, and `t` or `w` on each --tag, each in its namespace. A server whose receive hooks take no server commit answers ref-denied. The push sends the server commit in one frame, which an ostrya server limits to 1 MiB. The reply names BRANCH and each --tag, and must also fit in one frame. The push checks the two frames against the limit of the server before it sends an object.

    BRANCH is a local ref NAME of the server, or @ID:NAME, the ref NAME of the collection ID. It passes the ref-name rule, is not a remote ref, and is not 64 lowercase hex characters if it is plain. The NAME of a BRANCH @OWN:NAME is not 64 lowercase hex characters either, where OWN is the collection id of the server. BRANCH and each --tag are in one namespace, after the server maps the refs of its own collection id to its local refs. The push refuses refs of two namespaces before it sends an object. With --onto, the command takes exactly one REF, a revision of this repository, and does not split it at `:`. REF can be a revision chain, as the REV of `ostrya rev-parse` states. The local commit must not be partial. --onto conflicts with --depth and --force.

[`--bind-ref NAME`]{#ostrya-push-1-opt-bind-ref}
:   Bind the commit of --onto to NAME, and create no ref.

    The option can occur more than once. The `ostree.ref-binding` of the new commit holds each NAME. NAME passes the ref-name rule and has no `:`. The option needs --onto.

[`--orphan`]{#ostrya-push-1-opt-orphan}
:   Make the commit of --onto with no parent.

    If BRANCH exists on the server, the client group needs `c` and `d` on it, else the server answers non-fast-forward. The option needs --onto.

[`--timestamp TIMESTAMP`]{#ostrya-push-1-opt-timestamp}
:   Override the timestamp of the commit of --onto.

    The value is `@SECONDS` since the Unix epoch, or a date and time with a UTC offset (`2020-01-02T03:04:05Z`). Without this option, the new commit takes the timestamp of the local commit. The option needs --onto.

[`--compress[=LEVEL]`]{#ostrya-push-1-opt-compress}
:   Send the content objects deflated at LEVEL, 1 to 9.

    The value needs the `=` form, and --compress alone gives level 6. Without this option, the push sends the content objects raw. With it, if this repository is an archive repository, the push sends each stored content object as it is, whatever LEVEL is. The object keeps the zlib level that the repository wrote it with.

[`--ssh-command CMD`]{#ostrya-push-1-opt-ssh-command}
:   The ssh command, split at ASCII whitespace.

    It wins over the `OSTRYA_SSH_COMMAND` environment variable and over the `ssh-command` key of the remote. Without each of the three, the push runs `ssh`. The split has no quoting rule. The command refuses an empty value, and refuses this option for an HTTP address.

[`--receive-command CMD`]{#ostrya-push-1-opt-receive-command}
:   The command that the remote side runs over ssh.

    The remote shell parses the command. The push adds `--repo=` and the path of the address in single quotes. This option wins over the `receive-command` key of the remote. The default is `ostrya receive`. The command refuses an empty value, and refuses this option for an HTTP address.

[`--push-token-file FILE`]{#ostrya-push-1-opt-push-token-file}
:   The file whose first line is the token of an HTTP push.

    It wins over the `push-token-file` key of the remote. Without --push-user, the push sends the token as a bearer token. The command refuses a first line that is empty or longer than 1 MiB. It refuses a token file for an `http://` address without --allow-cleartext-credentials, and for an ssh address.

[`--push-user NAME`]{#ostrya-push-1-opt-push-user}
:   Send the token as the password of a Basic credential with this name.

    Without this option, the token is a bearer token. The option needs a token file, from --push-token-file or from the `push-token-file` key of the remote. It wins over the `push-user` key of the remote. The command refuses an empty name and a name that holds `:`.

[`--tls-client-cert-path FILE`]{#ostrya-push-1-opt-tls-client-cert-path}
:   The PEM file of the client certificate of an HTTPS push.

    It needs a key file: --tls-client-key-path or the `tls-client-key-path` key of the remote. It wins over the `tls-client-cert-path` key of the remote. A push to an `http://` address reads no TLS file, and the command refuses this option for an ssh address.

[`--tls-client-key-path FILE`]{#ostrya-push-1-opt-tls-client-key-path}
:   The PEM file of the private key of the client certificate.

    The key must need no passphrase. It needs a certificate file: --tls-client-cert-path or the `tls-client-cert-path` key of the remote. It wins over the `tls-client-key-path` key of the remote. The command refuses this option for an ssh address.

[`--tls-ca-path FILE`]{#ostrya-push-1-opt-tls-ca-path}
:   The PEM file of the CA certificates that verify the server.

    With it, the push does not use the trust store of the host. It wins over the `tls-ca-path` key of the remote. A push to an `http://` address reads no TLS file, and the command refuses this option for an ssh address.

[`--allow-cleartext-credentials`]{#ostrya-push-1-opt-allow-cleartext-credentials}
:   Send the token to an `http://` address.

    Without this switch, the command refuses a token to such an address before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an ssh address. For a `push` or a `push-tree` to an `s3://` address, the switch permits an `http://` S3 server, to which the signature of each request goes in cleartext.

[`--s3-region REGION`]{#ostrya-push-1-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-push-1-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-push-1-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-push-1-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--break-lock`]{#ostrya-push-1-opt-break-lock}
:   Remove the writer lock of another writer of a bucket repository.

    The push reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after a push that succeeds. Use it only when the holder is gone, for example after a crash: a writer whose lock is removed stops at its next check. The command refuses this option for an address that is not `s3://`, and with --onto.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-push-1-see-also}

[ostrya(1)](ostrya.1.md)
