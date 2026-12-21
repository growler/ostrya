# ostrya-pull(1) {#ostrya-pull-1}

## Name {#ostrya-pull-1-name}

ostrya-pull -- Fetch refs and their objects from a remote over HTTP, over ssh, or from a local repository

## Synopsis {#ostrya-pull-1-synopsis}

```text
ostrya pull [OPTIONS] [REMOTE] [REFS]...
```

## Description {#ostrya-pull-1-description}

Fetch refs and their objects from a remote over HTTP, over ssh, or from a local repository.

The address is --url, else the `pull-url` key of the remote, else its `url` key. An address that starts with `file:`, in ASCII letters of either case, is the address of a local repository. Else an address that starts with `ssh://`, or that holds no `://`, is an ssh address, and the pull runs the ssh client. The remote command is `ostrya send`, or the `send-command` key of the remote. Each other address goes to the HTTP fetcher, which takes `http` and `https` alone. The `url` key cannot hold an ssh address.

An address `file://PATH` names a local repository. PATH is an absolute path, as written. The pull reads the repository at PATH through the file system, as `pull-local` reads SRC\_REPO, and the file permissions are the access. The names, the refs that the pull writes, --mirror, the keys of the remote, and the checks are those of a pull over HTTP. The pull reads the commit of a ref from the summary of the repository, and else, with no summary check, from its ref file. If the keys of the remote or the verify options check the signatures of the commits or of the summary, the pull runs as with --untrusted. The pull refuses --http-header, --network-retries above 0, the low-speed options, the `--s3-*` options, and --allow-cleartext-credentials. It prints the statistics line of `pull-local`, or the line of a fetch with --require-static-deltas, and shows no progress line.

The pull stores the objects in one transaction, and then writes each ref under `refs/remotes/<remote>/`, or under `refs/heads/` with --mirror. It verifies the signatures that the config of the remote or the verify options ask for. With `[ex-ostrya] keep-detached-related=false`, the pull drops `ostrya.related`.

With no REF, the pull reads the keys `branches` and `pull-branches` of the section of REMOTE. It takes each ref of `branches`, and each ref of the summary of the remote that the list of ref patterns of `pull-branches` selects: a ref of the ref list of the summary as REF, and a ref of its collection map as @ID:REF. It writes each one as a pull of that ref does, and a ref that both keys give one time. A malformed value of either key stops the pull before it connects. --mirror and --collection read neither key. [ostrya-config(1)](ostrya-config.1.md) states the keys.

The pull also fetches the full set of attachments of each pulled commit, unless it takes --commit-metadata-only or --subpath: the attachments that field 2 names, and the attachments of each attachment, level by level. It fetches each one with no parent and no ref. For an attachment that this repository holds complete, it reads field 2 from the commit object of this repository, and fetches the attachments below it that this repository does not hold complete.

On success, the command prints one statistics line to standard output. A pull with --collection can print two lines, as --collection states. If standard output is a terminal, a progress line shows while the pull runs, and the first statistics line is drawn over it.

After a pull that creates or moves a ref that is not a remote ref, the command reads `[core] auto-update-summary`. If the key is true, the command writes the root summary and each summary of an item again, after the statistics lines. The key groups of `sign-summary` of `[ex-ostrya server]` sign them. The command writes no new `ostree-metadata` commit. A pull that creates or moves no such ref, and a --mirror pull with no REF, do not read the key. After a pull that creates or moves such a ref, a value that is not a boolean, or a failed write, makes the command exit 1. The objects and the refs stay.

## Arguments {#ostrya-pull-1-arguments}

[`REMOTE`]{#ostrya-pull-1-arg-remote}
:   The remote to pull from, a `[remote "<name>"]` section of the config.

    The remote name is also the prefix of the written refs, `refs/remotes/<name>/`. Without --collection, the operand is required, and the command refuses a pull with no remote. With --collection, this operand is the first ref of the collection.

[`REFS...`]{#ostrya-pull-1-arg-refs}
:   The refs to pull.

    With none, the pull takes every ref that the summary of the remote lists with --mirror. Else it takes the configured `branches` of the remote and the refs of the summary that the `pull-branches` key of the remote selects. The pull looks up each ref in the summary of the remote. If the summary does not list the ref, the pull reads `refs/heads/<ref>` of the remote, with no summary check. Under gpg-verify-summary or sign-verify-summary, the pull reads no ref file, and a ref that the summary does not list fails the pull. With --collection, these are the other refs of the collection.

    A ref is REF or @ID:REF, the ref REF of the collection ID. One pull takes both forms, and the refs of more than one collection. The command refuses REMOTE:REF and a `^` suffix before the first request. The pull looks up @ID:REF in the summary: in the ref list if the summary states the collection id ID, else in its collection map. If the summary does not list the ref, and the pull makes no summary check, the pull reads `refs/heads/REF` of the remote if the `[core] collection-id` of the `config` file that the remote serves is ID, else `refs/mirrors/ID/REF`. If the remote serves no `config` file, or the file has no `collection-id`, the pull uses the collection id of the summary in its place. The pull writes `refs/mirrors/ID/REF`, or `refs/heads/REF` if the `collection-id` of this repository is ID. The commit must be bound to ID, also with --disable-verify-bindings. The ref-binding check reads REF.

    An operand can also name a commit by its checksum, 64 lowercase hex characters. Such a commit operand is CHECKSUM, REF@CHECKSUM, or @ID:REF@CHECKSUM. The pull fetches the commit, and reads no summary entry and no ref file of the remote for it. CHECKSUM writes no ref and gets no ref-binding check. Without --collection, if the `[remote "REMOTE"]` section has the key `collection-id`, the commit of CHECKSUM must be bound to that collection id, also with --disable-verify-bindings. Without --mirror, REF@CHECKSUM writes the ref that REF writes. Under --mirror, REF@CHECKSUM writes `refs/heads/REF`. @ID:REF@CHECKSUM writes the ref that @ID:REF writes. The ref-binding check reads REF. Without --collection, the commit of REF@CHECKSUM must be bound to the `collection-id` of this repository, also with --disable-verify-bindings. If this repository has no `collection-id`, the commit must have no collection binding. If each operand is a commit operand, the pull reads no summary. The command refuses an operand with an `@` after its first character that does not end in `@` and 64 lowercase hex characters, before the first request.

    An operand named two times counts one time. With --collection, REF and @ID:REF count as one operand, and REF@CHECKSUM and @ID:REF@CHECKSUM with one checksum count as one operand. The command refuses two different operands that write one ref, also REF beside REF@CHECKSUM, before it reads a ref file or an object.

    An operand can also be a revision chain: REF, @ID:REF, or a commit operand, then one or more entries, each after a `#`. An example is `REF#release/appliance#role/mp`. Each entry is the name of an attachment in field 2 of the commit before it. The pull fetches the commit object and the detached metadata of each commit of the path. The base commit gets the checks of a ref, and the pull writes the ref of the head at the base commit. Then the pull fetches the tree of the final commit, and each of its attachments, with their attachments, as a pull of a ref does. The final commit takes the static delta from the final commit of the same entries below the commit that the local ref of the head names before the pull, and its attachments pair below that commit. The base commit and the commits between stay partial with no tree and no static delta, and the pull fetches no other attachment. A commit that this repository holds complete before the pull stays complete. A commit that another operand fetches complete becomes complete, with the rules of that operand. With --commit-metadata-only, the pull fetches the commit objects of the path alone, and each commit of the path that this repository does not hold complete stays partial. After the pull, `rev-parse REMOTE:REF#ENTRY...` prints the final commit of the path. Operands with the same text before the first `#` count as one ref, and REF beside REF#ENTRY fetches the commit of REF complete. REF@CHECKSUM#ENTRY... and CHECKSUM#ENTRY... take the path from that commit, with no read of the ref of the remote. The command refuses a revision chain with a --depth other than 0, and with --subpath, before the first request.

    With --collection, the pull selects the candidate for the head of a revision chain as for a ref, and takes each commit of the path, the final commit, and its attachments from that candidate alone, and from each --localcache-repo. If that candidate does not hold a commit of the path, the pull fails, and asks no other candidate. @ID:REF@CHECKSUM#ENTRY... takes the path from the first candidate that serves the commit. After the pull, `rev-parse @ID:REF#ENTRY...` prints the final commit of the path.

## Options {#ostrya-pull-1-options}

[`--url URL`]{#ostrya-pull-1-opt-url}
:   Fetch from this address, an HTTP URL, an ssh address, an `s3://` address, or the `file://` address of a local repository.

    The address replaces the configured `pull-url` or `url` of the remote. An address that starts with `ssh://`, or that holds no `://` and does not start with `file:` in ASCII letters of either case, is an ssh address. `file://PATH` is the address of the local repository at the absolute path PATH. `s3://BUCKET[/PREFIX]` is the address of a bucket repository in an S3 bucket, which the pull reads with signed requests. A build without the feature `s3` refuses it. With this option, a pull can use a remote that the config does not describe. The config gives no keys for such a remote, and `gpg-verify` keeps its default of true. So the pull requires a GPG signature on the commits, as --gpg-verify states, unless the command line states its own signature policy, for example --gpg-verify=false.

[`--collection ID`]{#ostrya-pull-1-opt-collection}
:   Pull refs of the collection ID from each remote that serves it.

    The candidates are the remotes whose `collection-id` key is ID or whose `mirrored-collection-ids` key holds ID, in the order of the config. If no remote has ID in either key, the command fails. The command reads both keys of each remote. A `collection-id` value with a malformed escape sequence in any remote fails the command, and a value that breaks the collection-id rule does not. A `mirrored-collection-ids` value that breaks a rule of that key in any remote fails the command. With this option, each operand is a ref of the collection, REF or @ID:REF, and the command takes no REMOTE. An operand can also be a commit operand of the collection: CHECKSUM, REF@CHECKSUM, or @ID:REF@CHECKSUM. An operand @C:REF of another collection C is refused before the first request. With no ref, the pull takes each ref of the collection that a candidate lists, and fails if no candidate lists a ref. The pull asks each candidate for the commit of each ref, through the ref listing of the server or else through its summary. Under `gpg-verify-summary` or `sign-verify-summary`, it reads the refs from the verified summary alone. A candidate at an `s3://` address is a bucket repository: the pull reads its refs from its summary alone. In a pull with no operand or with an operand that is not a commit operand, the pull skips a bucket repository with no summary. A build without the feature `s3` refuses an `s3://` candidate, and the pull fails before its first request. The S3 settings of each candidate come from the config, and the command refuses the `--s3-*` options. It refuses --allow-cleartext-credentials if the pull address of a candidate is an HTTP, an ssh, or a valid `file://` address. A candidate whose `pull-url`, or else `url`, is `file://PATH` is a local repository: the pull reads the repository at PATH through the file system, as `pull-local` does, and the file permissions are the access. PATH is an absolute path, as written. A host part, an empty path, a `file:` address with no `//`, `%`, `?`, and `#` are errors, and the pull fails before its first request. The pull also refuses --http-header, --network-retries above 0, and the low-speed options with a local candidate. For each ref, it selects the candidate with the newest commit, and a tie goes to the first candidate in the config. For a commit operand, the pull asks the candidates in the order of the config for the commit, and takes the first candidate that serves it. If each operand is a commit operand, the pull reads no ref listing and no summary of a candidate. A candidate that fails to answer is skipped with a warning. A listed ref whose name fails the ref-name rule is skipped with a warning. The pull from each selected candidate is a pull of its own, so a failure of a later candidate keeps the refs of the earlier ones. The keys of the selected candidate apply. If the keys of a `file://` candidate check the signatures of the commits or of the summary, the pull runs as with --untrusted: it hashes each commit that it reads for the checks and the walk of the chain, each dirtree that the walk of the tree reads from the candidate, and each object that it imports, and compares the result with the name of the object. A signature covers the commit or the summary alone. The commit names its tree, so each imported object is an object of the tree of the verified commit. Each commit must be bound to ID. If a commit has a ref binding, the binding must hold the ref. The pull writes `refs/mirrors/ID/REF`. If the `collection-id` of this repository is ID, the pull writes `refs/heads/REF`. The timestamp check reads the same ref. If the pull fetched nothing and imported objects, the statistics line has the form of `pull-local`. If the pull fetched objects, and the local candidates imported objects and fetched nothing, the command prints two lines. The first line has the form of a fetch. The second line has the form of `pull-local` and gives the counts of the local candidates. The content written of the two lines adds up to the content written of the pull. Each other pull prints one line in the form of a fetch.

[`--mirror`]{#ostrya-pull-1-opt-mirror}
:   Write the pulled refs in the collections of the remote, not under `refs/remotes/`.

    A ref REF is the ref @ID:REF if the summary of the remote states the collection id ID. The pull writes it to `refs/mirrors/ID/REF`, or to `refs/heads/REF` if the `collection-id` of this repository is ID, and the commit must be bound to ID. If the remote serves no summary, or its summary states no collection id, the pull writes `refs/heads/REF`. A ref @ID:REF keeps its collection. A commit operand REF@CHECKSUM writes `refs/heads/REF`, and @ID:REF@CHECKSUM keeps its collection.

    If no ref is named, the pull takes every ref that the summary of the remote lists, in its ref list and in its collection map, and fails if the remote serves no summary. This pull also copies the `summary` and `summary.sig` of the remote to this repository. If the remote has no `summary.sig`, the `summary.sig` of this repository stays as it is. A pull of named refs copies no summary. Under `auto-update-summary`, the pull keeps this copy and does not write the summary again.

[`--depth DEPTH`]{#ostrya-pull-1-opt-depth}
:   The number of parents of each pulled commit to follow.

    0 takes the commit alone, and -1 takes the whole ancestry on the remote. The pull follows the chain of each ref separately. The command refuses a value less than -1. Default: 0.

[`--commit-metadata-only`]{#ostrya-pull-1-opt-commit-metadata-only}
:   Fetch only the commit objects, and mark each commit partial.

    The pull walks no tree and takes no static delta. With a revision chain operand, the pull fetches the commit objects of the path alone.

[`--subpath PATH`]{#ostrya-pull-1-opt-subpath}
:   Fetch only the part of the tree of each commit under this path.

    PATH is an absolute path, and the command refuses a value that does not start with `/`. The option can occur more than once, and the pull takes the union. The pull marks each commit partial, and a later pull without this option completes the commit. Into an `archive` repository, the pull takes no static delta, unless --require-static-deltas is given. From a remote or a candidate at a `file://` address, the pull takes a static delta only with --require-static-deltas, as `pull-local` does.

[`--untrusted`]{#ostrya-pull-1-opt-untrusted}
:   Verify the checksum of every object.

    A pull over HTTP, over ssh, or from an `s3://` address hashes each object that it stores, and compares the result with the name of the object, with or without this switch. For a remote at a `file://` address, with or without --collection, this switch makes the pull hash each object that it imports. Without this switch, and if the keys of the remote and the verify options check no signature, the pull links, clones, or copies an object with no hash. An object that the pull writes again in another form always gets a hash.

[`--http-trusted`]{#ostrya-pull-1-opt-http-trusted}
:   A switch of the `ostree` command that this pull accepts and ignores.

    The pull still verifies the checksum of every fetched object, so a corrupt object fails the pull.

[`--bareuseronly-files`]{#ostrya-pull-1-opt-bareuseronly-files}
:   Refuse regular files with mode bits outside 0775.

    A world-writable, setuid, setgid, or sticky file fails the pull. A symlink passes. The check applies to the loose objects and to the objects that a static delta gives.

[`--disable-verify-bindings`]{#ostrya-pull-1-opt-disable-verify-bindings}
:   Do not check the ostree.ref-binding list of each pulled commit.

    Without this switch, the list must name the ref that the commit is pulled under, or the pull fails. A commit with no ostree.ref-binding key passes. The switch does not skip the collection-binding check of a ref @ID:REF or of a commit operand. A CHECKSUM operand gets no ref-binding check.

[`--force-copy`]{#ostrya-pull-1-opt-force-copy}
:   Copy each object from a localcache repository, and make no hardlink.

    The pull copies an object from a repository on another file system also without this switch.

[`-L, --localcache-repo LOCALCACHE_REPO`]{#ostrya-pull-1-opt-localcache-repo}
:   Look in this repository for an object before the network.

    The option can occur more than once, and the pull reads the repositories in the order given. It verifies the checksum of each object that it takes from them. Each path must be a repository, or the command fails before the pull sends a request.

[`--disable-fsync`]{#ostrya-pull-1-opt-disable-fsync}
:   Do not sync anything that this pull writes.

    This switch changes no byte that the pull writes. It wins over --per-object-fsync.

[`--per-object-fsync`]{#ostrya-pull-1-opt-per-object-fsync}
:   Sync the file of each content object when the pull stages it.

    The switch applies whatever `[core] per-object-fsync` says. The pull does not sync metadata objects one by one. --disable-fsync and `[core] fsync=false` win over this switch.

    On macOS the switch has no effect, because with fsync on the pull syncs each regular file that it writes for an object, a metadata object included. [ostrya-config(1)](ostrya-config.1.md) states the key.

[`--http-header NAME=VALUE`]{#ostrya-pull-1-opt-http-header}
:   Send NAME=VALUE as an HTTP header with every request.

    The option can occur more than once. The value splits at its first `=`, and the command refuses an empty NAME. A pull over ssh refuses this option.

[`--max-outstanding-fetcher-requests N`]{#ostrya-pull-1-opt-max-outstanding-fetcher-requests}
:   The number of fetches to keep in flight (default: 8).

[`--network-retries N`]{#ostrya-pull-1-opt-network-retries}
:   The number of repeats after a retryable failure (default: 5).

    Each repeat goes through the round of mirrors again, from the first mirror. A 404 gets no repeat. If a body fails in transit, the pull fetches it again from the start, and each refetch uses one repeat. The pull waits 250 milliseconds before the first repeat, and doubles the wait up to 2 seconds. A pull over ssh refuses a value above 0.

[`--disable-retry-on-network-errors`]{#ostrya-pull-1-opt-disable-retry-on-network-errors}
:   Retry nothing, whatever the value of --network-retries.

    The switch wins in either order of the two options. A pull over ssh accepts it, because a pull over ssh never sends a request again.

[`--low-speed-limit-bytes N`]{#ostrya-pull-1-opt-low-speed-limit-bytes}
:   The lowest rate in bytes per second of a transfer (default: 1000).

    If the rate of a transfer stays at N bytes per second or less for --low-speed-time-seconds, the transfer fails as a retryable failure. The pull samples the rate once a second over the last five seconds. 0 turns the check off, and a negative value keeps the default. The value is read as a C `int`, and a value that this reader refuses ends the command before the repository opens. A pull over ssh refuses a value of 0 or more.

[`--low-speed-time-seconds N`]{#ostrya-pull-1-opt-low-speed-time-seconds}
:   The seconds that a transfer can stay at the lowest rate (default: 30).

    \--low-speed-limit-bytes sets the lowest rate. 0 turns the check off, and a negative value keeps the default. The value is read as a C `int`, as the value of --low-speed-limit-bytes is. A pull over ssh refuses a value of 0 or more.

[`--update-frequency FREQUENCY`]{#ostrya-pull-1-opt-update-frequency}
:   The time between two redraws of the progress line (default: 1000 ms).

    FREQUENCY is in milliseconds. 0 and a negative value keep the default. The value is read as a C `int`, as the value of --low-speed-limit-bytes is. The progress line goes to standard output. If the output is not a terminal, the pull prints no progress line.

[`-T, --timestamp-check`]{#ostrya-pull-1-opt-timestamp-check}
:   Refuse a fetched tip that is older than the current commit of its ref.

    The current commit is the commit that the ref names in this repository. A tip with an equal timestamp passes. A ref that this repository does not hold passes. For REF@CHECKSUM, the ref is the ref that the pull writes. The command refuses a CHECKSUM operand with this option, before the first request.

[`--timestamp-check-from-rev REV`]{#ostrya-pull-1-opt-timestamp-check-from-rev}
:   Refuse a fetched tip that is older than the commit that REV names.

    The command resolves REV in this repository, so this repository must have the commit. REV can be a revision chain, as the REV of `ostrya rev-parse` states. A tip with an equal timestamp passes. The option conflicts with --timestamp-check.

[`--disable-static-deltas`]{#ostrya-pull-1-opt-disable-static-deltas}
:   Fetch every object loose, and ignore all static deltas of the remote.

[`--require-static-deltas`]{#ostrya-pull-1-opt-require-static-deltas}
:   Refuse the pull if a missing commit has no static delta on the remote.

    A missing commit is a commit that this repository does not hold complete, an attachment of a pulled commit included. The pull also fails if the remote serves no summary, unless each operand is a commit operand. Such a pull requests the delta of a REF@CHECKSUM operand through the delta index of the commit if the `config` of the remote states `[core] indexed-deltas=true`, else by name. A CHECKSUM operand takes no delta, so the command refuses it before the first request, unless this repository holds the commit complete or --commit-metadata-only is given. For a revision chain, also with a CHECKSUM head, the option applies to the final commit of the path and to its attachments alone. The final commit takes the delta from the old final commit, the final commit of the same entries below the commit that the local ref of the head names before the pull, or from another commit that this repository holds complete. It takes no delta from scratch. Such a delta counts only if this repository holds the old final commit complete, and the pull then fetches the final commit loose. The option conflicts with --disable-static-deltas.

[`--gpg-verify[=BOOL]`]{#ostrya-pull-1-opt-gpg-verify}
:   Require a GPG signature on the commits that the pull carries.

    Without this option, the `gpg-verify` key of the remote applies, and its default is true. `--gpg-verify` requires a signature, and `--gpg-verify=false` requires none. The pull checks no signature of an attachment, unless the attachment is also a target, a parent that --depth takes, or a commit of a chain of static deltas. The trusted keys are `<remote>.trustedkeys.gpg` of the repository, or, when that file is absent, of the remotes directory of the repository, and the keyrings that the `gpgkeypath` key of the remote names. When neither `<remote>.trustedkeys.gpg` exists, the global trusted keyrings take part too. If the remote has the key `trust`, the keys of the commits come from its trust group (see [ostrya-config(1)](ostrya-config.1.md)). The command then refuses `--gpg-verify`, and `--gpg-verify=false` turns off the GPG check of the group. Possible values: true, false.

[`--gpg-verify-summary[=BOOL]`]{#ostrya-pull-1-opt-gpg-verify-summary}
:   Require a GPG signature on the summary of the remote.

    Without this option, the `gpg-verify-summary` key of the remote applies, and its default is false. `--gpg-verify-summary` requires a signature, and `--gpg-verify-summary=false` requires none. If a signature is required and the remote has no `summary` or no `summary.sig`, the pull fails. A pull whose operands are all commit operands reads no summary, so the option has no effect on it. Possible values: true, false.

[`--sign-verify[=BOOL]`]{#ostrya-pull-1-opt-sign-verify}
:   Require an ed25519 or spki signature on the pulled commits.

    Without this option, the `sign-verify` key of the remote applies, and its default is off. `--sign-verify` requires a signature and selects every engine of this build. `--sign-verify=false` requires none. A valid signature of one engine is sufficient. The pull checks no signature of an attachment, unless the attachment is also a target, a parent that --depth takes, or a commit of a chain of static deltas. The trusted keys come from the `verification-<engine>-key` and `verification-<engine>-file` keys of the remote, and from the system key store. If the remote has the key `trust`, the keys of the commits come from its trust group (see [ostrya-config(1)](ostrya-config.1.md)). The command then refuses `--sign-verify`, and `--sign-verify=false` turns off the sign-api check of the group. Possible values: true, false.

[`--sign-verify-summary[=BOOL]`]{#ostrya-pull-1-opt-sign-verify-summary}
:   Require an ed25519 or spki signature on the summary of the remote.

    Without this option, the `sign-verify-summary` key of the remote applies, and its default is off. `--sign-verify-summary` requires a signature and selects every engine of this build. `--sign-verify-summary=false` requires none. A pull whose operands are all commit operands reads no summary, so the option has no effect on it. Possible values: true, false.

[`--s3-region REGION`]{#ostrya-pull-1-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-pull-1-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-pull-1-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-pull-1-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-pull-1-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-pull-1-see-also}

[ostrya(1)](ostrya.1.md)
