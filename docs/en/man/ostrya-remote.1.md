# ostrya-remote(1) {#ostrya-remote-1}

## Name {#ostrya-remote-1-name}

ostrya-remote -- Manage the configured remotes and their trusted GPG keys

## Synopsis {#ostrya-remote-1-synopsis}

```text
ostrya remote [OPTIONS] [COMMAND]
```

## Description {#ostrya-remote-1-description}

Manage the configured remotes and their trusted GPG keys.

Each remote is a `[remote "NAME"]` section in the `config` file of the repository. The trusted GPG keyring of a remote is the file `NAME.trustedkeys.gpg` at the root of the repository. A nested subcommand is necessary. Without one, the command fails before it opens the repository.

## Options {#ostrya-remote-1-options}

The global options are listed in [ostrya(1)](ostrya.1.md).

## Commands {#ostrya-remote-1-commands}

### remote add {#ostrya-remote-1-add}

Add a remote repository.

The command writes the `[remote "NAME"]` section, and prints nothing. If the repository has a remotes directory and `[core] add-remotes-config-dir` is true, the command writes the section into the new file `NAME.conf` of that directory. Else it writes the section into the `config` file of the repository. The default of the key is false. When `config` does not set the key, the system repository with no --remotes-config-dir takes true. The command refuses a name that is not a valid remote name. If the remote exists, the command fails, unless --if-not-exists or --force is given. An add into the remotes directory fails if no source holds the remote and the directory holds an entry `NAME.conf`, also with --if-not-exists or --force.

```text
ostrya remote add [OPTIONS] [NAME] [URL] [BRANCHES]...
```

Arguments:

[`NAME`]{#ostrya-remote-1-add-arg-name}
:   The remote name. Required, with the URL.

    A name has one or more characters. Each character is a letter, a digit, `-`, `_`, or `.`. The first character is a letter, a digit, or `_`.

[`URL`]{#ostrya-remote-1-add-arg-url}
:   The base URL of the remote, or `metalink=URL` for a metalink remote.

    The command writes a base URL to the `url` key. For `metalink=URL`, it writes URL to the `metalink` key and writes no `url` key. The pull of ostrya does not read the `metalink` key.

    The command writes an ssh address and an `s3://BUCKET[/PREFIX]` address to the `pull-url` and `push-url` keys, after the branches, and writes no `url` key. An ssh address starts with `ssh://`, or holds no `://` and does not start with `file:`, in ASCII letters of either case. The command writes each other address to the `url` key. It does not check the address. A pull or a push refuses a bad address when it uses the remote. --set writes the S3 keys `s3-region`, `s3-endpoint`, `s3-addressing`, and `s3-profile`. `show-url` and `list -u` refuse a remote with no `url` key.

[`BRANCHES...`]{#ostrya-remote-1-add-arg-branches}
:   The refs that a pull of this remote takes if the pull names no ref.

    The command writes them to the `branches` key.

Options:

[`--set KEY=VALUE`]{#ostrya-remote-1-add-opt-set}
:   Set this configuration key in the section of the remote.

    The option can occur more than once. The command writes the pairs in the order of the command line. They come after the URL, the branches, --contenturl, and --custom-backend, and before the keys of --no-gpg-verify, --no-sign-verify, --sign-verify, --collection-id, and --mirrored-collection-id. A later write of a key replaces the earlier value. The command refuses a value with no `=`.

[`--no-gpg-verify`]{#ostrya-remote-1-add-opt-no-gpg-verify}
:   Do not require a GPG signature on the commits pulled from this remote.

    The command writes `gpg-verify=false`. Without this option, a pull from the remote verifies the GPG signatures of its commits (see the key `gpg-verify` in [ostrya-config(1)](ostrya-config.1.md)).

[`--no-sign-verify`]{#ostrya-remote-1-add-opt-no-sign-verify}
:   Do not require an ed25519, spki, or GPG signature on pulled commits.

    The command writes `gpg-verify=false` and `sign-verify=false`. This option conflicts with --sign-verify.

[`--sign-verify KEYTYPE=[inline|file]:PUBKEY`]{#ostrya-remote-1-add-opt-sign-verify}
:   Trust this public key for the ed25519 or the spki engine.

    The value is KEYTYPE=inline:PUBKEY or KEYTYPE=file:PATH. KEYTYPE is `ed25519`, or `spki` in a build with the `spki` feature. The command writes the key `verification-KEYTYPE-key` for an inline key, or `verification-KEYTYPE-file` for a file. It then writes `sign-verify` with the engine of each --sign-verify, separated by commas. The option can occur more than once, and it conflicts with --no-sign-verify. An spki PUBKEY is the base64 of a SubjectPublicKeyInfo DER.

    A pull refuses the value that two or more --sign-verify options write, because a `;` alone separates the engine names of `sign-verify` (see [ostrya-config(1)](ostrya-config.1.md)). The `ostree` command writes the same value, and a pull of that command also refuses it. To select two engines, set the names joined by `;` with `ostrya config set`, for example `ed25519;spki`.

[`--if-not-exists`]{#ostrya-remote-1-add-opt-if-not-exists}
:   If the remote exists, do nothing.

    The command then also imports no keys for --gpg-import, and it exits 0. This option conflicts with --force.

[`--force`]{#ostrya-remote-1-add-opt-force}
:   If the remote exists, replace its section.

    The command removes the full section and writes a new one at the end of the file that holds the remote: `config` or a `.conf` file of the remotes directory. The other sections of the file stay. This option conflicts with --if-not-exists.

[`--gpg-import FILE`]{#ostrya-remote-1-add-opt-gpg-import}
:   Import the keys of this keyring file into the trusted keyring.

    The import is the same as `remote gpg-import` with --keyring. The file is at most 4 MiB. The command imports the keys only after it writes the section of the remote, and then prints the number of imported keys.

[`--custom-backend NAME`]{#ostrya-remote-1-add-opt-custom-backend}
:   Name a program other than ostrya that fetches this remote.

    The command writes NAME to the `custom-backend` key. ostrya does not read this key.

[`--contenturl URL`]{#ostrya-remote-1-add-opt-contenturl}
:   Write this URL to the `contenturl` key of the remote.

    The key names a different URL for the content objects. The pull of ostrya does not read this key. It fetches all objects from the `pull-url` or the `url` of the remote.

[`--collection-id COLLECTION-ID`]{#ostrya-remote-1-add-opt-collection-id}
:   A globally unique id for the remote as a collection of refs.

    The command writes the value to the `collection-id` key of the remote.

[`--mirrored-collection-id COLLECTION-ID`]{#ostrya-remote-1-add-opt-mirrored-collection-id}
:   A collection that the remote serves from `refs/mirrors/COLLECTION-ID/`.

    The option can occur more than once. The command writes the ids to the `mirrored-collection-ids` key, in the order of the command line. It writes an id given two times one time. `pull --collection=COLLECTION-ID` then takes the remote as a candidate. The command refuses an empty value, an id that fails the collection-id rule or is longer than 255 bytes, and the `collection-id` of the remote. It applies the same rules to a `mirrored-collection-ids` value of --set.

### remote init {#ostrya-remote-1-init}

Create a bucket repository in an S3 bucket.

The command writes the `config` of a new bucket repository at the `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`. The `config` holds the group `[core]` with `repo_version=1` and `mode=archive-z2`, and `collection-id=ID` with --collection-id. A bucket repository with a collection id is the primary server of that collection, and a push of the refs of another collection writes them under `refs/mirrors/ID/`. With --zlib-level, the group `[archive]` with `zlib-level=LEVEL` follows. The command writes no ref and no summary, and prints nothing on success.

The command takes the writer lock of the bucket repository, writes the `config` only if the bucket repository holds none, and removes the lock. It refuses a bucket repository that holds a `config`, so the collection id of a bucket repository never changes. A push needs the `config`. The command needs the S3 permissions `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`.

With an address, the command needs no repository and opens none. With a remote name, it reads the remote from the config of the repository. With --break-lock, an init that removed the writer lock of another writer writes one `warning: removed the writer lock of HOLDER` line to standard error.

```text
ostrya remote init [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-init-arg-name}
:   The remote name or the address `s3://BUCKET[/PREFIX]`. Required.

    The address of a remote is its `push-url` key if that key holds an `s3://` address, else its `pull-url` key if that key holds an `s3://` address. The command refuses a remote with neither, and never reads the `url` key.

Options:

[`--collection-id ID`]{#ostrya-remote-1-init-opt-collection-id}
:   Write `collection-id=ID` into the `config` of the bucket repository.

    The command refuses an ID that fails the collection-id rule or is longer than 255 bytes, before any request.

[`--zlib-level LEVEL`]{#ostrya-remote-1-init-opt-zlib-level}
:   Write `[archive] zlib-level=LEVEL`, 1 to 9, into the `config` of the bucket repository.

    A push builds each `.filez` that it uploads at this level. Without this option, the `config` has no `[archive]` group, and a push takes the level 6. The command refuses a value outside 1 to 9 before any request.

[`--break-lock`]{#ostrya-remote-1-init-opt-break-lock}
:   Remove the writer lock of another writer of the bucket repository.

    The command reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after an init that succeeds. Use it only when the holder is gone, for example after a crash.

[`--s3-region REGION`]{#ostrya-remote-1-init-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-remote-1-init-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-remote-1-init-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-remote-1-init-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-remote-1-init-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

### remote fsck {#ostrya-remote-1-fsck}

Check a bucket repository in an S3 bucket.

The command reads the bucket repository at the `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`, and checks the `config`, the ref files, the summary, the keys under `objects/`, each commit, and each object of the tree of each commit. It reads each object that a commit reaches, so its cost is the download of these objects.

Unless -q is given, the command first prints the counts: `Listed N objects`, `Checked C commits and O objects, B bytes`, and `N objects not reached by a commit`, then `N partial commits` when the count is not zero. It writes one line for each finding to standard error, sorted by key: `KIND KEY: DETAIL`, and `; in commits C1, C2` when the finding names commits. A note starts with `note: `. A report with an error ends with `error: Bucket repository corruption encountered` on standard error, and the command exits 1. Else the command prints `fsck of the bucket repository ADDRESS: no errors found`, and exits 0. A stale summary, an absent summary, a marker of a commit whose tree is whole, an incomplete multipart upload, and a writer lock are notes. A ref under `refs/mirrors/ID/` of the collection id of the bucket is a `ref` note: the summary and a push ignore it, and a prune keeps its commit. The command does not read such a ref file. A failed write to standard output gives an error line and exit 1.

With a remote name, the command verifies the signature of the summary with the summary keys of the remote, as a pull with `gpg-verify-summary` or `sign-verify-summary` does. With an address, it verifies no signature.

A run without --delete takes no lock, so a writer can change the bucket during the run. Before the command reports an object that the listing does not hold, it reads the object again: an object that is in the bucket now gives a note, and an object whose commits are all gone now gives no line.

The command checks the attachments in field 2 of each commit. An attachment that is absent, partial, or defective gives an `attachment` error on the key of the commit that names it. An attachment is also partial if one of its own attachments is absent or partial, at each depth. With --delete, the command checks the attachments against the bucket after the repair, and writes and deletes no key for such an error.

With --delete, the command takes the writer lock, writes the marker `state/<checksum>.commitpartial` for each commit that reaches a bad or a missing object of a tree, deletes the marker of each commit whose tree is whole, and deletes each bad object. It prints `Marking commit as partial: COMMIT` with the refs of the commit, `Deleted the partial-commit marker of commit COMMIT`, `Deleted KEY` for each deleted object, and `Deleted the commit object of a ref: COMMIT` with the refs of each deleted commit that a ref names. A push of a ref whose commit has a marker uploads the missing objects of its tree, and removes the marker. The command refuses --delete for a bucket repository with no valid `config`, and then changes nothing.

If the repair fails after its first change, the command prints the report with the changes that completed, then an error line that states that the repair is incomplete, and exits 1. Run the command with --delete again before a push: until then, a marker can be in the bucket while the bad objects of its commit stay, and a push of the commit then uploads no object for them and removes the marker.

The command needs the S3 permissions `s3:GetObject`, `s3:ListBucket`, and `s3:ListBucketMultipartUploads`. With --delete, it also needs `s3:PutObject` and `s3:DeleteObject`.

With an address, the command needs no repository and opens none. With a remote name, it reads the remote from the config of the repository.

```text
ostrya remote fsck [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-fsck-arg-name}
:   The remote name or the address `s3://BUCKET[/PREFIX]`. Required.

    The address of a remote is its `push-url` key if that key holds an `s3://` address, else its `pull-url` key if that key holds an `s3://` address. The command refuses a remote with neither, and never reads the `url` key.

Options:

[`--delete`]{#ostrya-remote-1-fsck-opt-delete}
:   Repair the bucket repository.

    The command takes the writer lock, writes a partial-commit marker for each commit that reaches a bad or a missing object of a tree, deletes the marker of each commit whose tree is whole, and then deletes each object whose bytes do not match its name or do not parse. It deletes no commit because of a bad object of its tree.

[`--break-lock`]{#ostrya-remote-1-fsck-opt-break-lock}
:   Remove the writer lock of another writer of the bucket repository.

    The command reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after the report of the run. Use it only when the holder is gone, for example after a crash.

[`-q, --quiet`]{#ostrya-remote-1-fsck-opt-quiet}
:   Do not print the counts.

    The command still prints the findings, the actions of --delete, and the final result line.

[`--s3-region REGION`]{#ostrya-remote-1-fsck-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-remote-1-fsck-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-remote-1-fsck-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-remote-1-fsck-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-remote-1-fsck-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

### remote prune {#ostrya-remote-1-prune}

Delete the unreachable objects of a bucket repository in an S3 bucket.

The command prunes the bucket repository at the `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`, as `ostrya prune` prunes a local repository with the same options. The commit of each ref is a root, also the commit of a ref under `refs/mirrors/ID/` of the collection id of the bucket, which the summary and a push ignore. Without --refs-only and --keep-younger-than, each commit of the bucket is a root too. The commits that the summary names are roots, and the command keeps them with no parent. A kept commit keeps its detached metadata.

The attachments in field 2 of each commit that the walk reaches are also roots, as in `ostrya prune`. With --refs-only or --keep-younger-than, an attachment gets the bound of --depth or --keep-younger-than, also an attachment of a commit that the summary names. Without them, each commit of the bucket is a root that keeps no parent, and an attachment keeps no parent too. The command reads field 2 from the commit object, with no other request. An entry that names a commit that is not in the bucket gives no error, and the command keeps the detached metadata of that commit if it is in the bucket. For each defective field 2 entry, the command writes one `warning: related commits in field 2 of commit CHECKSUM: REASON` line to standard error before the lines on standard output, and the defective entry roots nothing.

The command reads no detached metadata, so it reads no supplement in the detached metadata key `ostrya.related`. It deletes a supplement that no root reaches, which `ostrya prune` keeps. Without --refs-only and --keep-younger-than, the command also deletes the detached metadata of a parent commit that the bucket does not hold, which `ostrya prune` can keep.

The command deletes each object that no root reaches, then each static delta and each `state/<commit>.commitpartial` marker whose commit is not in the bucket after the run, and aborts each incomplete multipart upload. It deletes the commit objects first, so a run that stops leaves a bucket repository that a reader can use, and the next run deletes the rest. It deletes no ref, no `.tombstone-commit`, and no key under `delta-indexes/`.

The command reads each commit and dirtree that the walk reaches with one GET, and checks its checksum. It reads the commits one at a time, and at most 8 dirtrees of the tree of one commit at a time. A commit or a dirtree whose bytes do not match its name stops the command before its first delete. Run `ostrya remote fsck --delete` to repair such an object.

The command writes no summary, and keeps each commit that the summary names. A summary that names a deleted static delta stays as it is until `ostrya remote summary -u` writes the summary again.

The command prints the lines of `ostrya prune`: `Total objects: N`, then `Deleted N objects, SIZE freed`, or with --no-prune `Would delete: N objects, freeing SIZE`, or `No unreachable objects`. The counts leave out the detached metadata and the static deltas. Then, for each count that is not zero, it prints `Deleted N static deltas`, `Deleted N partial-commit markers`, and `Aborted N incomplete multipart uploads`, or with --no-prune `Would delete N static deltas`, `Would delete N partial-commit markers`, and `Would abort N incomplete multipart uploads`.

The command takes the writer lock of the bucket repository, also with --no-prune, and removes it at the end. It needs the S3 permissions of a push, `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, `s3:DeleteObject`, and `s3:AbortMultipartUpload`, and also `s3:ListBucketMultipartUploads`. It refuses a bucket repository whose `config` sets `[core] tombstone-commits` to true.

With an address, the command needs no repository and opens none. With a remote name, it reads the remote from the config of the repository. With --break-lock, a prune that removed the writer lock of another writer writes one `warning: removed the writer lock of HOLDER` line to standard error, after the other lines.

```text
ostrya remote prune [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-prune-arg-name}
:   The remote name or the address `s3://BUCKET[/PREFIX]`. Required.

    The address of a remote is its `push-url` key if that key holds an `s3://` address, else its `pull-url` key if that key holds an `s3://` address. The command refuses a remote with neither, and never reads the `url` key.

Options:

[`--refs-only`]{#ostrya-remote-1-prune-opt-refs-only}
:   Delete each commit and object that no ref reaches.

    Without this option, each commit of the bucket is a root of the walk. A commit that no ref names then stays, with the objects that it reaches.

[`--depth DEPTH`]{#ostrya-remote-1-prune-opt-depth}
:   The number of parents of each ref to keep.

    The value -1 keeps all history. The value 0 keeps only the commit that the ref names, and so does each negative value other than -1. The bound deletes commits only if the walk starts from the refs alone: with --refs-only or --keep-younger-than. Default: -1.

[`--keep-younger-than DATE`]{#ostrya-remote-1-prune-opt-keep-younger-than}
:   Delete the history of each ref that is older than DATE.

    DATE is `@SECONDS` since the Unix epoch, or a date and time with a UTC offset, for example `2024-05-01T12:00:00Z` or `2024-05-01 12:00+02:00`. The command refuses each other form before any request. The commit that a ref names stays at all ages. The walk starts from the refs alone, as with --refs-only. This bound replaces --depth.

[`--no-prune`]{#ostrya-remote-1-prune-opt-no-prune}
:   Compute and print the statistics, and delete nothing.

    The command still takes and removes the writer lock, so it needs the permissions of a writer. This option conflicts with --break-lock.

[`--break-lock`]{#ostrya-remote-1-prune-opt-break-lock}
:   Remove the writer lock of another writer of the bucket repository.

    The command reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after a prune that succeeds. Use it only when the holder is gone, for example after a crash. This option conflicts with --no-prune.

[`--s3-region REGION`]{#ostrya-remote-1-prune-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-remote-1-prune-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-remote-1-prune-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-remote-1-prune-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-remote-1-prune-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

### remote delete {#ostrya-remote-1-delete}

Delete a remote repository and its trusted GPG keyring.

The command removes the keyring `NAME.trustedkeys.gpg` at the root of the repository, and then the `[remote "NAME"]` section from the file that holds it: `config` or a `.conf` file of the remotes directory. If a `.conf` file then holds no remote section, the command removes the file. It prints nothing. If the remote does not exist, the command fails, unless --if-exists is given.

If the file system does not tell apart names that differ only in letter case or in Unicode normalization, a keyring stored under another name stays.

```text
ostrya remote delete [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-delete-arg-name}
:   The remote to delete. Required.

    The command refuses a name that `remote add` refuses.

Options:

[`--if-exists`]{#ostrya-remote-1-delete-opt-if-exists}
:   If the remote does not exist, do nothing.

### remote list {#ostrya-remote-1-list}

List the configured remote names, sorted.

The command prints one name on each line. With -u, the URL of each remote follows its name.

```text
ostrya remote list [OPTIONS]
```

Options:

[`-u, --show-urls`]{#ostrya-remote-1-list-opt-show-urls}
:   Print the URL of each remote after its name.

    The command pads each name with spaces to the length of the longest name plus two, so the URLs align. A remote with no `url` key stops the listing with an error. The names before it stay printed.

### remote show-url {#ostrya-remote-1-show-url}

Print the URL of a remote.

The command prints the value of the `url` key of the remote. It fails if the remote does not exist, or if the remote has no `url` key. A remote that a metalink describes has no `url` key.

```text
ostrya remote show-url [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-show-url-arg-name}
:   The remote to report. Required.

### remote refs {#ostrya-remote-1-refs}

List the refs that a remote publishes in its summary.

The command fetches the summary of the remote over HTTP or ssh, as a pull does. From an `s3://` address in `pull-url`, it reads the summary of the bucket repository with signed requests. From a `file://` address, it reads the summary of the local repository at the path through the file system. It prints one `NAME:REF` line for each ref, in the order of the summary. It does not verify the signature of the summary. If the remote has no summary file, the command fails. A push to a bucket repository writes no summary, and `ostrya remote summary -u` writes it.

```text
ostrya remote refs [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-refs-arg-name}
:   The remote to list. Required.

Options:

[`-r, --revision`]{#ostrya-remote-1-refs-opt-revision}
:   Print the commit checksum of each ref after a tab.

[`--s3-region REGION`]{#ostrya-remote-1-refs-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-remote-1-refs-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-remote-1-refs-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-remote-1-refs-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-remote-1-refs-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

### remote summary {#ostrya-remote-1-summary}

Report the summary of a remote, or write the summary of a bucket repository.

The command fetches the summary of the remote over HTTP or ssh, as a pull does. From an `s3://` address in `pull-url`, it reads the summary of the bucket repository with signed requests. From a `file://` address, it reads the summary of the local repository at the path through the file system. It does not verify the signature of the summary. If the remote has no summary file, the command fails. A push to a bucket repository writes no summary, and -u writes it.

The default report gives each ref with its commit size, its commit checksum, and its metadata. The global metadata of the summary follows the refs. The report shows each timestamp in UTC.

With -u, the command writes the summary of the bucket repository at the `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`, and prints nothing. This is an ostrya extension, and a build without the feature `s3` does not have it. The summary lists each ref of `refs/heads/`, and the refs of each `refs/mirrors/ID/` in its collection map. It names each static delta with a superblock. Its bytes are the bytes of the root summary that `ostrya summary -u` writes for a local repository with the same refs, commits, deltas, and config, when that command writes no `ostree-metadata` anchor commit. The command skips each key under `refs/mirrors/ID/` of the collection id of the bucket, and reads no such ref file. It reads the commit of each other ref from the bucket, and checks its checksum. It refuses a ref whose commit the bucket does not hold, a key under `refs/` outside `refs/heads/` and `refs/mirrors/ID/`, and a ref name that is a directory of another ref name, as `a` is of `a/b`.

Each --gpg-sign key, each --sign key, and each --keys-file key signs the summary, in this order. The command writes `summary`, and then `summary.sig` when it has a key. Between the two writes, a pull that verifies the summary refuses it. If the write of `summary.sig` fails after the write of `summary`, the command fails with an error that states that the two keys can fail to match, and a run again with the same keys writes a matching pair. The command never deletes `summary.sig`, so a bucket repository that holds one refuses an update with no signing key.

The command takes the writer lock of the bucket repository, and removes it at the end. It needs the S3 permissions `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`. With an address, it needs no repository and opens none. With a remote name, it reads the remote from the config of the repository. With --break-lock, an update that removed the writer lock of another writer writes one `warning: removed the writer lock of HOLDER` line to standard error.

```text
ostrya remote summary [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-summary-arg-name}
:   The remote to report. Required.

    With -u, the remote name or the address `s3://BUCKET[/PREFIX]`. The address of a remote is then its `push-url` key if that key holds an `s3://` address, else its `pull-url` key if that key holds an `s3://` address. The command refuses a remote with neither, and never reads the `url` key.

Options:

[`--list-metadata-keys`]{#ostrya-remote-1-summary-opt-list-metadata-keys}
:   List the available metadata keys.

    The command prints the keys of the global metadata of the summary, sorted, one key on each line. --raw takes precedence over this option.

[`--print-metadata-key KEY`]{#ostrya-remote-1-summary-opt-print-metadata-key}
:   Print the value of one metadata key.

    The command prints the value in the GVariant text form, with its type. If the global metadata has no such key, the command fails. --raw and --list-metadata-keys take precedence over this option.

[`--raw`]{#ostrya-remote-1-summary-opt-raw}
:   Show the raw variant data.

    The command prints the full summary in the GVariant text form, with the big-endian fields converted.

[`-u, --update`]{#ostrya-remote-1-summary-opt-update}
:   Write the summary of the bucket repository of NAME, or at the address NAME.

    This is an ostrya extension. The option conflicts with --raw, --list-metadata-keys, and --print-metadata-key. The command prints nothing.

[`--gpg-sign KEY-ID`]{#ostrya-remote-1-summary-opt-gpg-sign}
:   With -u, sign the summary with the GPG key that this selector names.

    The option uses the gpg engine, and it is not a key of a --sign-type. Each occurrence adds one signature. The option needs -u.

[`--gpg-homedir DIR`]{#ostrya-remote-1-summary-opt-gpg-homedir}
:   With -u, the GnuPG home directory where gpg resolves signing keys.

    Only the gpg engine reads it: for --gpg-sign, and for --sign under the gpg engine. The option needs -u.

[`--sign KEY-ID`]{#ostrya-remote-1-summary-opt-sign}
:   With -u, sign the summary with this key.

    The --sign-type before the key selects its engine. For ed25519 and spki, the key is the base64 of the secret key. An spki secret key is a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key, and its base64 can hold line breaks. For gpg, the key is a selector, as for --gpg-sign. Each occurrence adds one signature. The option needs -u.

[`-s, --sign-type NAME`]{#ostrya-remote-1-summary-opt-sign-type}
:   With -u, the signature engine of the --sign and --keys-file keys after it.

    The names are `ed25519`, `spki`, and `gpg`, and the command refuses any other name. Each key takes the engine of the nearest --sign-type before it on the command line. A key before the first --sign-type takes `ed25519`. The option can occur more than once, and each occurrence needs a key of its own: a key after it and before the next --sign-type. --gpg-sign is not a key of this option. The option needs -u.

[`--keys-file PATH`]{#ostrya-remote-1-summary-opt-keys-file}
:   With -u, sign the summary with the keys of this file, in the format of `ostrya sign`.

    For ed25519, the file has base64 secret keys, one per line. For spki, the file holds PEM `PRIVATE KEY` blocks, each a PKCS#8 DER of a P-256, a P-384, an Ed25519, an RSA, an ML-DSA, or an SLH-DSA key. The --sign-type before the file selects its engine. The command reads every file, and each key adds one signature after each --sign key. The gpg engine refuses this option. The option needs -u.

[`--x509-chain FILE`]{#ostrya-remote-1-summary-opt-x509-chain}
:   With -u, attach the X.509 certificate chain of FILE to the spki signatures of the run.

    FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates. The key of the leaf certificate must be the key of an spki secret key of the run. Each signature of that key carries the chain in the detached-metadata key `ostrya.x509.chains`. The command does not append a chain that the array already holds. The option can occur more than once, and does not take the engine of a --sign-type. FILE is a regular file of at most 1 MiB, with at most 8 certificates of at most 64 KiB each, and the array holds at most 16 chains. The command validates no chain. It refuses a chain whose leaf key is not the key of an spki secret key of the run, and it then writes nothing. A build without the spki engine refuses the option. The option needs -u. This option is an extension of ostrya.

[`--x509-crl FILE`]{#ostrya-remote-1-summary-opt-x509-crl}
:   With -u, attach the X.509 CRLs of FILE to the spki signatures of the run.

    FILE holds PEM `X509 CRL` blocks. Each spki signature of the run carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The command does not append a CRL that the array already holds. The option can occur more than once. FILE is a regular file of at most 1.5 MiB, with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs. The command checks no signature of a CRL. It refuses the option in a run with no spki secret key. A build without the spki engine refuses the option. The option needs -u. This option is an extension of ostrya.

[`--break-lock`]{#ostrya-remote-1-summary-opt-break-lock}
:   With -u, remove the writer lock of another writer of the bucket repository.

    The command reads the lock, deletes it, and then takes its own lock. It writes the holder of the removed lock to standard error after an update that succeeds. Use it only when the holder is gone, for example after a crash. The option needs -u.

[`--last-modified SECONDS`]{#ostrya-remote-1-summary-opt-last-modified}
:   With -u, set `ostree.summary.last-modified`, in seconds since the Unix epoch.

    A fixed value makes the output reproducible. Without this option, the command uses the current time. `SOURCE_DATE_EPOCH` does not change this value. The option needs -u.

[`--s3-region REGION`]{#ostrya-remote-1-summary-opt-s3-region}
:   The region of the signature of each request to the S3 server.

    It wins over the `s3-region` key of the remote, over `AWS_REGION` and `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The default is `us-east-1`. The command refuses this option for an address that is not `s3://`.

[`--s3-endpoint URL`]{#ostrya-remote-1-summary-opt-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path.

    It wins over the `s3-endpoint` key of the remote, over `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of the AWS profile. Without each of them, the server is AWS. An `http://` URL needs --allow-cleartext-credentials. The command refuses this option for an address that is not `s3://`.

[`--s3-addressing STYLE`]{#ostrya-remote-1-summary-opt-s3-addressing}
:   The addressing style of the bucket: `path` or `virtual`.

    `path` puts the bucket in the path of each request, and `virtual` puts it in the host name. The option wins over the `s3-addressing` key of the remote and over the `addressing_style` of the AWS profile. The default is `virtual` for AWS and `path` for a set server. A bucket name that holds a `.` gets `path` by default. The command refuses this option for an address that is not `s3://`. Possible values: path, virtual.

[`--s3-profile PROFILE`]{#ostrya-remote-1-summary-opt-s3-profile}
:   The profile of the shared AWS files.

    It wins over the `s3-profile` key of the remote and over `AWS_PROFILE`. A profile that this option or the key names skips the key pair, the region, and the endpoint of the environment. The default profile is `default`. The command refuses this option for an address that is not `s3://`.

[`--allow-cleartext-credentials`]{#ostrya-remote-1-summary-opt-allow-cleartext-credentials}
:   Send the signature of each request to an `http://` S3 server.

    The signature is a credential. Without this switch, the command refuses an `http://` S3 server before any request. Use it for a server on a loopback address or behind a proxy that terminates TLS. No key of the remote sets this switch. The command refuses it for an address that is not `s3://`.

### remote gpg-import {#ostrya-remote-1-gpg-import}

Import GPG keys into the trusted keyring of a remote.

The keyring is the file `NAME.trustedkeys.gpg` at the root of the repository. The keys come from the --keyring files or from standard input. A key source is a binary or an ASCII-armored public keyring. The command prints the number of keys that the keyring did not hold before.

A key that the keyring holds stays as it is. The command replaces it only for a key revocation that it can verify, or for a later expiry time of the key.

If the file system does not tell apart names that differ only in letter case or in Unicode normalization, the command refuses a keyring stored under another name, and writes no file. The error names both files.

```text
ostrya remote gpg-import [OPTIONS] [NAME] [KEY_IDS]...
```

Arguments:

[`NAME`]{#ostrya-remote-1-gpg-import-arg-name}
:   The remote to import into. Required.

[`KEY_IDS...`]{#ostrya-remote-1-gpg-import-arg-key_ids}
:   The keys to import, by fingerprint, key id, or user id.

    With no KEY\_IDS, the command imports each key of the source. The command reads a key name as `gpg --export` reads it. A run of 8 or 16 hex digits is a key id, and a run of 32, 40, or 64 hex digits is a fingerprint. Each other value matches a part of a user id, and the match ignores the case of ASCII letters. If a value names no key of the source, the command fails.

Options:

[`-k, --keyring FILE`]{#ostrya-remote-1-gpg-import-opt-keyring}
:   Import the keys of this keyring file.

    The file is a binary or an ASCII-armored public keyring. The option can occur more than once, and it conflicts with --stdin. The files together are at most 4 MiB.

[`--stdin`]{#ostrya-remote-1-gpg-import-opt-stdin}
:   Import the keys from standard input.

    The input is at most 4 MiB. This option conflicts with --keyring.

### remote gpg-list-keys {#ostrya-remote-1-gpg-list-keys}

List the GPG keys in the trusted keyring of a remote.

The command reads the file `NAME.trustedkeys.gpg` at the root of the repository, or, when that file is absent, in the remotes directory of the repository. For each key, it prints a `Key:` line with the fingerprint, a `Created:` line with the creation time in UTC, and one `UID:` line for each user id. If neither file exists, the command prints nothing.

If the file system does not tell apart names that differ only in letter case or in Unicode normalization, the command refuses a keyring stored under another name. The error names both files.

```text
ostrya remote gpg-list-keys [OPTIONS] [NAME]
```

Arguments:

[`NAME`]{#ostrya-remote-1-gpg-list-keys-arg-name}
:   The remote to report. Required.

## See also {#ostrya-remote-1-see-also}

[ostrya(1)](ostrya.1.md)
