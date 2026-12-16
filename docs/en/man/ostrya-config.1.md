# ostrya-config(1) {#ostrya-config-1}

## Name {#ostrya-config-1-name}

ostrya-config -- Read or write a repository configuration value

## Synopsis {#ostrya-config-1-synopsis}

```text
ostrya config [OPTIONS] [OPERATION] [ARGS]...
```

## Description {#ostrya-config-1-description}

Read or write a repository configuration value.

The command reads and writes the `config` file of the repository. `get` prints the value and a newline. `set` and `unset` print nothing. A missing group or key is an error for `get`. With --effective, `get` prints the value that ostrya uses, which can be the default of the key.

## Arguments {#ostrya-config-1-arguments}

[`OPERATION`]{#ostrya-config-1-arg-operation}
:   The operation: `get`, `set`, or `unset`.

    `get` prints the value. `set` writes the value, and creates the group if it does not exist. `unset` removes the key. `set` and `unset` check the edited file before the write, and refuse a bad value of a key that ostrya defines, and an unknown key of `ex-ostrya server`, of `ex-ostrya client "NAME"`, of `ex-ostrya trust "NAME"`, and of `ex-ostrya key "NAME"`, with no write. The check reads the `config` file alone. It does not check the remote groups of the `.conf` files of the remotes directory. If the key or its group does not exist and the file passes the check, `unset` changes nothing and exits 0. `set` and `unset` write the whole `config` file of the repository again. This write drops the comment lines and the blank lines of the file. `set` and `unset` refuse a key of the group `remote "NAME"` when NAME is a remote of the remotes directory.

[`ARGS...`]{#ostrya-config-1-arg-args}
:   The key to read or write, and for `set` the value.

    The key is `section.key`, split on the first `.`, or a bare key name with --group. The command refuses more operands than the operation takes.

## Options {#ostrya-config-1-options}

[`--group GROUP`]{#ostrya-config-1-opt-group}
:   The group of KEY. With this option, KEY is a bare key name.

    The key name can then hold `.` characters.

[`--effective`]{#ostrya-config-1-opt-effective}
:   Print the value that ostrya uses, in place of the text of the file.

    This option is an ostrya extension, and it applies to `get` alone. For a key that ostrya defines, the command prints the value of the file in its canonical form, or the default of the key if the file does not set it. For example, `fsync=1` prints `true`. A value that does not parse is an error. A key with no default that the file does not set is a missing key. `ex-integrity.fsverity` prints the value that `ex-integrity.composefs` gives to an absent key. `ex-ostrya.remotes-config-dir` prints the remotes directory of the repository. A key of `remote "NAME"` also reads the `.conf` files of the remotes directory. `ex-ostrya client "NAME".allow-unsigned` prints `true` without `verify` and `false` with it, if the file does not set it. The keys of `ex-ostrya trust "NAME"` and of `ex-ostrya key "NAME"` are keys that ostrya defines, and `gpgkeypath` of a remote group or a trust group prints with no decode. For each other key, the command prints the text of the file, as `get` does with no option.

The global options are listed in [ostrya(1)](ostrya.1.md).

## Configuration file {#ostrya-config-1-configuration-file}

The file `<repo>/config` is a key file.
[ostrya-repo(5)](ostrya-repo.5.md) gives its place in the repository.

- A line `[GROUP]` starts a group.
  A line `KEY=VALUE` sets a key in the current group.
  A line that starts with `#` is a comment.
- The key ends at the first `=`.
  Space and tab around the key, and at the start of the value, are removed.
  A repeated group adds to the first group, and a repeated key takes the last value.
- A boolean is `true`, `false`, `1`, or `0`, with no other bytes.
- An integer is a whole decimal number, with an optional `-` sign.
  A value with a `+` sign is refused.
- A list is a series of items, each followed by `;`.
  The last `;` is optional.
  `\;` is a `;` in an item.
- In a string, `\s` is a space, `\t` a tab, `\n` a newline, `\r` a carriage return, and `\\` a backslash.
  `ostrya config set` writes these escapes, and `ostrya config get` prints the value without them.

`ostrya config get` prints the text of the file.
`ostrya config get --effective` prints the value that ostrya uses.
It prints the value alone, and does not state where the value comes from.
The option is an ostrya extension.

- For a key that ostrya defines, the command prints the parsed value of the file in its canonical form.
  For example, `fsync=1` prints `true`, and a list ends with `;`.
  An item of a list that holds `;` prints with no escape, as `ostrya config get` prints it.
  `gpgkeypath` of a remote and of a trust group prints with no decode of escape sequences, because ostrya reads the raw value of the key.
  A value that does not parse is an error.
  If the file does not set the key, the command prints the default of the key, also when the file has no group of the key.
  A key with no default is then a missing key.
  The keys of `[ex-ostrya server]` have no default, so a server key that the file does not set is a missing key.
- In a group `[ex-ostrya client "NAME"]`, `allow` and `deny` default to an empty list and print an empty line.
  `tls-accept-claim`, `allow-privileged`, `disable-verify-bindings`, and `summary` default to `false`.
  `allow-unsigned` prints `true` without `verify` and `false` with `verify`, if the file does not set it.
  `auth`, `verify`, and `sign` have no default.
  A client group that the file does not hold is a missing group, also the implicit group `anonymous` of a config with no client group.
  A client group with a name that is empty or holds `"` is also a missing group.
- In a group `[ex-ostrya trust "NAME"]`, `gpg-verify` and `sign-verify` default to `false`, and `gpgkeypath` defaults to an empty list and prints an empty line.
  `verification-ENGINE-key` and `verification-ENGINE-file` have no default.
  The keys of a group `[ex-ostrya key "NAME"]` have no default.
  A trust group or a key group that the file does not hold is a missing group, and so is a group with a name that is empty or holds `"`.
- `[ex-integrity] fsverity` prints the value that `composefs` gives to an absent key.
  `[ex-ostrya] gc-weak-references` prints the positive entries first, and refuses a list with no positive entry.
  `mirrored-collection-ids` of a remote prints each ID one time, and refuses an ID that is the `collection-id` of the remote.
- `[ex-ostrya] remotes-config-dir` prints the remotes directory of the repository, in the order of "Remotes directory" under REMOTE KEYS.
  A relative value of the key prints as written.
  A relative `--remotes-config-dir` prints as an absolute path, relative to the current directory.
  If the repository has no remotes directory, the key is a missing key.
- A key of a group `[remote "NAME"]` also reads the `.conf` files of the remotes directory.
  A remote that no file defines is a missing group.
- For each other key, for example `[core] parent`, the command prints the text of the file, as `ostrya config get` does.

ostrya reads at most 1048576 bytes of `config`, and refuses a larger file.
ostrya checks `repo_version` and `mode` of `[core]` when it opens the repository.
The open also refuses a `collection-id` that holds a malformed escape sequence.
It reads each other key when a command needs it, and a malformed value makes that command fail.

`ostrya config set` and `ostrya config unset` check the edited file before they write it.
The check applies the checks of the open to `repo_version` and `mode`.
It parses the value of each key that ostrya defines in `[core]`, `[archive]`, `[ex-integrity]`, `[ex-ostrya]`, each `[remote "NAME"]` group of `config`, `[ex-ostrya server]`, and each `[ex-ostrya client "NAME"]`, `[ex-ostrya trust "NAME"]`, and `[ex-ostrya key "NAME"]` group.
It refuses a key of `[ex-ostrya server]`, of a client group, of a trust group, or of a key group that ostrya does not define, and the key `collection` of a client group, with the text of `ostrya serve`.
It also refuses a `collection-id` that is not a valid collection ID, a `gc-weak-references` list with no positive entry, a `mirrored-collection-ids` that holds the `collection-id` of the remote, and a `trust` of a remote that is empty or holds `"` or a control character.
The check reads the `config` file alone.
It does not read the remote groups of the `.conf` files of the remotes directory.
If the check fails, the command exits 1 and writes nothing.
So a bad value, or an unknown key of the server group, a client group, a trust group, or a key group, in the file stops each `config set` and `config unset`, also the `unset` of an absent key, except the command that repairs the key.
`ostrya config unset` refuses to remove `mode` or `repo_version`.

A `config` command cannot repair these keys:
`mode`, `repo_version`, `remotes-config-dir`, and a `collection-id` with a malformed escape sequence, because the open of the repository refuses a bad value;
`fsync`, `locking`, and `lock-timeout-secs`, because the command reads them before it writes.
Edit `config` by hand to correct such a value.
A `config set` or `config unset` of `collection-id` repairs an id that is not a valid collection ID.

Outside `[ex-ostrya server]` and the client, trust, and key groups, the check does not read a key that ostrya does not define.
It does not read a group whose name starts with `ex-` that ostrya does not define.
`ostrya config set` writes such a key as given.
In `[ex-ostrya server]`, the check does not check that the key groups that `sign-summary` names exist, and it does not apply the start checks of the server group.
In a client group, the check does not check the group name, that the groups of `verify` and `sign` exist, that `auth` holds an item, that no auth item is in two client groups, that `tls-accept-claim` has a TLS item, that `tls-accept-claim=true` has no `summary=true`, or that `allow-unsigned=false` has `verify`.
In a trust group, the check does not check the group name, the engines of `sign-verify`, that the group turns on a check, that `gpgkeypath` has `gpg-verify=true` and the reverse, the empty entries of `gpgkeypath`, that `sign-verify` selects the engine of each verification key, or that `verification-spki-identity` has `verification-spki-ca-file`.
In a key group, the check does not check the group name, that the group has a `type`, that the group holds no key of another type, or that the key that the type needs is set and not empty.
The check does not refuse a trust group or a key group whose engine the build does not have.
The check does not check that the trust group of the key `trust` of a remote exists.

ostrya keeps each group and each key that it does not know when it writes `config`.
A write removes the comments and the blank lines.

## Core keys {#ostrya-config-1-core-keys}

The keys of the group `[core]`.
`ostrya init` writes `repo_version`, `mode`, and `collection-id`.

[`repo_version` (integer)]{#ostrya-config-1-core-keys-repo-version}
:   The version of the repository format.
    It must be 1.
    ostrya refuses to open a repository without it, or with another value.

[`mode` (string)]{#ostrya-config-1-core-keys-mode}
:   The mode of the repository: `bare`, `bare-user`, `bare-user-only`, `archive-z2`, `archive`, `bare-user-shared`, or `bare-user-private`.
    `archive` is a second name of `archive-z2`.
    [ostrya-repo(5)](ostrya-repo.5.md) describes each mode.
    ostrya refuses to open a repository without this key, or with another value.

[`collection-id` (string)]{#ostrya-config-1-core-keys-collection-id}
:   The collection ID of the repository.
    The summary records it, and the collection refs below `refs/mirrors/` use it.
    The refs of this id are the local refs below `refs/heads/`.
    ostrya writes no ref below `refs/mirrors/` of this id.
    The resolve, the listing of `refs -c`, the ref listing, the summary, and the served files ignore that directory.
    `ostrya fsck` reports each ref in it, and `ostrya prune` keeps the commit of each ref in it.
    `ostrya init --collection-id` writes it.
    A change of the key applies at the next open of the repository and at the restart of a running `ostrya serve`.
    Until then, ostrya maps each collection ref with the old id, so it writes a ref `@NEW:NAME` of the new id `NEW` to `refs/mirrors/NEW/NAME`.
    `ostrya serve` also applies its client groups and the `anonymous` item and computes its access digests with the old id, and the `config` file that it serves shows the new value.
    In the `config` of a bucket repository, `ostrya remote init --collection-id` writes it, and it never changes.
    [ostrya-repo(5)](ostrya-repo.5.md) describes the `config` of a bucket repository.

[`fsync` (boolean, default true)]{#ostrya-config-1-core-keys-fsync}
:   Sync each write to disk before it completes.
    `ostrya commit --fsync=false`, and `--disable-fsync` of `ostrya pull` and `ostrya pull-local`, turn the sync off for one command.
    The summary that a command writes under `auto-update-summary` follows this key alone.
    On macOS, fsync(2) leaves the data in the drive cache.
    A full fsync, one fcntl(2) with `F_FULLFSYNC`, writes the data of the drive cache to the device.
    With this key true on macOS, each regular file that a transaction writes for an object gets fsync(2) when its write ends.
    `per-object-fsync` gives the exceptions.
    Where ostrya runs syncfs(2) on Linux, it runs one full fsync on macOS.
    A push session that stages no object runs no such full fsync before it takes the update lock.
    A transaction with a ref or a change of detached metadata runs one more full fsync after it writes the detached metadata and before it renames the first ref.
    It runs this full fsync only if it put an object in `objects/` or wrote detached metadata.
    A transaction that writes or removes a ref runs one more full fsync after it syncs the directories of the refs.
    A transaction with no ref and no change of detached metadata runs one more full fsync if a directory `objects/<xx>` got a new entry.
    This full fsync comes after the sync of each such directory and of `objects/`.
    Each write outside a transaction, such as a ref, `config`, the summary files, a keyring, or a delta index file, ends with one full fsync.
    A crash before that full fsync can keep the new name of a file while its data is not yet on the device.
    If the file system does not support `F_FULLFSYNC`, ostrya runs fsync(2) in its place.
    With false, ostrya on macOS also runs no full fsync.
    The create of a repository is an exception: it always syncs `config` and runs one full fsync.

[`per-object-fsync` (boolean, default false)]{#ostrya-config-1-core-keys-per-object-fsync}
:   Sync each content object when it is staged.
    `--per-object-fsync` of `ostrya pull` and `ostrya pull-local` turns it on for one command.
    On macOS this key and `--per-object-fsync` change no sync.
    On each platform, ostrya refuses a value of the key that is not a boolean.
    With `fsync` true, each object that a transaction stages gets fsync(2) when its write ends, a metadata object included.
    A symbolic link object of `bare` and `bare-user-only` and an object that ostrya stages as a hard link get no fsync(2) of their own.

[`locking` (boolean, default true)]{#ostrya-config-1-core-keys-locking}
:   Take the repository lock `.lock`.
    The update lock `.update.lock` is always taken.
    A push session of `ostrya receive` or `ostrya serve` refuses a repository with `locking=false`.
    `ostrya prune` writes a warning when it is false.

[`lock-timeout-secs` (integer, default 300)]{#ostrya-config-1-core-keys-lock-timeout-secs}
:   The time in seconds that a command waits for a lock.
    `-1` means no limit.
    A value less than `-1` is refused.

[`tmp-expiry-secs` (integer, default 86400)]{#ostrya-config-1-core-keys-tmp-expiry-secs}
:   The age in seconds after which a transaction removes a temporary entry of `tmp/`.
    A transaction removes a staging directory whose lock is free at any age.
    Each run of an `ostrya` command removes these entries at its first transaction start.
    A command that runs for a long time, such as `ostrya serve`, removes them again at most every `min(tmp-expiry-secs, 300)` seconds.
    With a value of 0 or less, each transaction start removes them.

[`min-free-space-size` (string)]{#ostrya-config-1-core-keys-min-free-space-size}
:   The free space that a transaction must leave on the file system.
    The value is a number followed by `MB`, `GB`, or `TB`.
    `MB` is 1048576 bytes, `GB` is 1024 `MB`, and `TB` is 1024 `GB`.
    Any other form is refused, for example `1gb`, `1.5GB`, or a value with a trailing space.
    When this key is set, `min-free-space-percent` has no effect.

[`min-free-space-percent` (integer, default 3)]{#ostrya-config-1-core-keys-min-free-space-percent}
:   The free space that a transaction must leave, as a percentage of the file system size.
    A value outside 0 to 100 is refused.

[`tombstone-commits` (boolean, default false)]{#ostrya-config-1-core-keys-tombstone-commits}
:   Write a `.tombstone-commit` object for each commit that `ostrya prune` deletes.
    The summary records the value as `ostree.summary.tombstone-commits`.
    `ostrya remote summary -u` records the value of the `config` of a bucket repository in its summary.
    `ostrya remote prune` writes no tombstone, so it refuses a bucket repository whose `config` sets this key to true.

[`indexed-deltas` (boolean, default true)]{#ostrya-config-1-core-keys-indexed-deltas}
:   The root summary records the value as `ostree.summary.indexed-deltas`.
    `ostrya remote summary -u` records the value of the `config` of a bucket repository in its summary.
    In an archive repository, the summary of each authentication item also records it, and `ostrya serve` copies the key into the `config` that it serves.

[`auto-update-summary` (boolean, default false)]{#ostrya-config-1-core-keys-auto-update-summary}
:   Write each summary again after a command that reads the key changes a ref, as `ostrya summary -u` writes them.
    `ostrya receive` and `ostrya serve` read it after a push that changes a ref.
    `ostrya commit` reads it after a run that writes a tag or a branch that is not a remote ref.
    `ostrya pull` and `ostrya pull-local` read it after a run that creates or moves a ref that is not a remote ref.
    `ostrya refs --create` and `ostrya refs --delete` read it after a run that writes or removes a ref that is not a remote ref.
    An alias under `refs/heads/` or `refs/mirrors/` is such a ref, and a removal that fails with an I/O error counts as a removal of the ref.
    `ostrya media import` reads it after a run that writes a ref, also when the run refuses other refs.
    A run that writes or removes no such ref does not read the key and writes no summary.
    `ostrya pull --mirror` with no ref keeps the summary that it copies from the remote, and does not read the key.
    The key groups that `sign-summary` of `[ex-ostrya server]` names sign each summary, the GPG keys first.
    With no `sign-summary`, the summary has no signature, and the old `summary.sig` is removed.
    In a repository with a collection id, `ostrya commit`, `ostrya pull`, `ostrya pull-local`, `ostrya refs`, and `ostrya media import` write no new `ostree-metadata` commit.
    `ostrya receive` and `ostrya serve` write one.
    After a run of `ostrya commit`, `ostrya pull`, `ostrya pull-local`, `ostrya refs`, or `ostrya media import` that writes or removes such a ref, a value that is not a boolean, or a failed write, makes the command exit 1.
    The objects and the refs stay as the run left them.
    If a prefix of `ostrya refs --delete` fails after an earlier prefix removed such a ref, the command prints the error, writes the summaries, and exits 1.
    If `ostrya media import` refuses a ref and writes another ref, the command prints the errors, writes the summaries, and exits 1.
    The summary write follows `fsync` alone, so `ostrya commit --fsync=false` and `ostrya pull --disable-fsync` do not change it.
    `ostrya receive --one-way` does not read the key and writes no summary.

[`add-remotes-config-dir` (boolean, default false)]{#ostrya-config-1-core-keys-add-remotes-config-dir}
:   Write a new remote of `ostrya remote add` into the remotes directory of the repository.
    With false, the add writes the group into `config`.
    When `config` does not set the key, the `ostrya` command takes true for the system repository `/ostree/repo` with no `--remotes-config-dir`, as the `ostree` tool writes into `/etc/ostree/remotes.d` there.
    Each other repository takes the default false.
    `ostrya config get --effective core.add-remotes-config-dir` prints the value that the repository takes.
    The key has an effect only for a repository with a remotes directory, and only in `config`.
    A value that is not a boolean makes the add fail.
    "Remotes directory" under REMOTE KEYS gives the rules of the write.

## Archive keys {#ostrya-config-1-archive-keys}

The keys of the group `[archive]`.

[`zlib-level` (integer, default 6)]{#ostrya-config-1-archive-keys-zlib-level}
:   The DEFLATE level of the `.filez` objects that ostrya writes into an archive repository, and that `ostrya serve` makes from another mode.
    A value less than 1 gives 1, and a value more than 9 gives 9.
    A pull stores each `.filez` that it copies or fetches from an archive repository as the source stores it.
    In the `config` of a bucket repository, `ostrya remote init --zlib-level` writes it.
    `ostrya push` and `ostrya push-tree` to an `s3://` address make each `.filez` at the level of the bucket, and not at the level of the local repository.
    `ostrya push-tree --compress=LEVEL` has precedence over the level of the bucket.
    `ostrya push` uploads each `.filez` of a local archive repository as it is stored.

## Integrity keys {#ostrya-config-1-integrity-keys}

The keys of the group `[ex-integrity]`.
Each key takes `no`, `maybe`, or `yes`, and ostrya refuses any other value.

[`fsverity` (default no)]{#ostrya-config-1-integrity-keys-fsverity}
:   Seal each loose object that is a regular file with fs-verity, in each mode.
    With `maybe`, a write continues if the file system cannot seal the object.
    With `maybe`, ostrya first seals a probe file in `tmp/` one time for each open of the repository.
    If the probe fails, the writes of that open seal no object.
    With `yes`, the write fails.
    With `yes`, the lookup of a composefs image commit also requires a sealed `/root.cfs`.
    If the key is absent and `composefs` is `maybe` or `yes`, the default is `maybe`.
    macOS has no fs-verity.
    On macOS, `maybe` seals no object and makes no probe file.
    On macOS, ostrya accepts the value `yes`, and the write of the first new loose object that is a regular file fails with the error `unsupported: fsverity required but could not be enabled: macOS has no fs-verity`.
    The write fails before it puts a byte of the object on disk.
    The transaction then puts no loose object in place.
    The write of an object that the repository holds succeeds.

[`composefs` (default no)]{#ostrya-config-1-integrity-keys-composefs}
:   Sets the default of `fsverity`.
    ostrya reads it for no other purpose.

## Remote keys {#ostrya-config-1-remote-keys}

The keys of a group `[remote "NAME"]`.
`ostrya remote add` writes the group into `config`, or into a file of the remotes directory.
`NAME` has one or more letters, digits, `-`, `_`, or `.`, and starts with a letter, a digit, or `_`.

### Remotes directory {#ostrya-config-1-remotes-directory}

A group `[remote "NAME"]` can also be in a `.conf` file of the remotes directory of the repository.
The `ostrya` command selects the remotes directory in this order:

1. the global option `--remotes-config-dir`;
2. the key `remotes-config-dir` of `[ex-ostrya]`;
3. `/etc/ostree/remotes.d`, when the repository is the system repository;
4. no remotes directory.

The system repository is the directory of `/ostree/repo`, by device and inode.
So a symlink to that directory and a bind mount of it are also the system repository.
The `ostree` tool uses `/etc/ostree/remotes.d` for the system repository alone.
The source repository of `ostrya pull-local` and each `--localcache-repo` take their remotes directory from the key alone.
The ostrya library detects no system repository.
A program that uses the library gives the remotes directory when it opens the repository.
Each open of the repository reads the directory.

ostrya reads each entry whose name ends in `.conf`, in the byte order of the names.
The match is case-sensitive.
A name that starts with `.` is read.
The open of the directory follows a symlink at each component of its path.
ostrya skips a directory, a FIFO, a socket, and a device by the type that the listing gives, and opens no such entry.
It opens a regular file and a symlink with `O_NONBLOCK`, and follows the symlink.
It then checks the type of the open file, and skips each entry that is not a regular file: a symlink to a directory, a FIFO, or a socket.
A symlink to a device opens the device before the type check, and the open of a device with a driver can have side effects.
ostrya skips the entry if the open succeeds or if the device has no driver.
Each other error of the open fails the open of the repository, for example `EACCES` for a device that the user cannot open or for a device on a `nodev` mount.
A symlink to an absent file is skipped.
Each other failure of the symlink, such as a loop or a path through a file, fails the open.
It does not read subdirectories.
An absent directory gives no remotes.

ostrya takes the `[remote "NAME"]` groups of a file and ignores each other group.
So a `[core]` key or an `[ex-ostrya]` key in a `.conf` file has no effect, and a `trust` key of a remote in a file names a trust group of `config`.
Two groups with one name in one file give one remote, and a key of the second group replaces the same key of the first.

These fail each open of the repository:
a path that is not a directory, a directory or a file that ostrya cannot read, a symlink that ostrya cannot follow for a reason other than an absent target, a file larger than 1 MiB (1048576 bytes), a file name or a file content that is not valid UTF-8, a file that is not a valid key file, and a remote name that two sources define.
The sources are `config` and each `.conf` file.
The `ostree` tool reads a larger file, and fails on a value that is not valid UTF-8 only when it reads that value.

`ostrya remote add` writes a new remote into the remotes directory when the repository has one and `add-remotes-config-dir` of `[core]` is true in effect.
The key is true in effect when `config` sets it to true, or when `config` does not set it and the repository is the system repository with no `--remotes-config-dir`.
Else it writes the group into `config`.
An add into the directory writes the file `NAME.conf` with the one group `[remote "NAME"]`, at mode 0666 with the umask applied.
If the directory is absent, the add creates it and each absent parent, at mode 0777 with the umask applied.
In a `bare-user-shared` repository, each directory that the add creates for a relative value of `remotes-config-dir` gets mode 02770.
A directory of an absolute path gets no forced mode.
The add needs search permission on each parent that exists, as `mkdir -p` does.
With `fsync` on, it also needs read permission on the parent of each directory that it creates, because it syncs that parent.
The add refuses NAME when a source holds the remote.
An add into the directory also refuses NAME when the directory holds an entry `NAME.conf` of any type.
`--if-not-exists` and `--force` do not change the refusal of such an entry.
The `ostree` tool writes over the entry, and the remotes in it are lost.

`ostrya remote add --force` and `ostrya remote delete` edit the file that holds the remote: `config` or a `.conf` file.
`--force` writes the new group at the end of the file, and the other groups of the file stay.
A delete removes the group.
If the file then holds no remote group, the delete removes the file, with each other group of it.
For a symlink, the delete removes the link, and the target stays.
The `ostree` tool writes a `.conf` file again with the new group alone, and removes the whole file of a deleted remote, with each other remote in it.

A write of a `.conf` file drops its comment lines and its blank lines, and keeps its groups and keys in their order.
ostrya writes a temporary file `.ostrya-tmp-PID-XXXXXX` in the directory, whose name does not end in `.conf`, and renames it over the file.
A rewrite of a regular file keeps its permission bits, and does not keep its owner.
A rewrite of a `.conf` file that is a symlink replaces the link with a regular file at mode 0666 with the umask applied.
The target of the link keeps its content.
The `ostree` tool writes through the link.
With `fsync` on, the write syncs the file and the directory with fsync(2) before the command completes.

The update lock of the repository covers each write.
It is the lock of one repository, so two repositories that share one remotes directory do not exclude each other.
Each write changes one entry of the directory, so a race of the two loses at most the edit of one file.
If another process removes a `.conf` file between the read and the write of an edit of that file, the write creates the file again with the groups that ostrya read, so a removed remote comes back.

Each command that edits a remote or `config` reads the directory again under the update lock.
So a `.conf` file that fails the open, and that comes into the directory after the open, makes the edit fail.

The remotes directory can also hold the GPG keyring `NAME.trustedkeys.gpg` of a remote.
ostrya reads it only when the repository holds no `NAME.trustedkeys.gpg`.
An empty repository keyring hides it.
A repository keyring that ostrya cannot read fails the verification, and ostrya does not read the keyring of the directory.
A symlink to an absent file is no keyring.
A keyring of the directory that ostrya cannot open or read for a reason other than its absence fails the verification, and the refusal names its path with the words "of the remotes directory".
`ostrya remote gpg-list-keys` reads the same keyring.
`ostrya remote gpg-import` writes `<repo>/NAME.trustedkeys.gpg`, also for a remote of the directory, and never writes a keyring of the directory.
When no file is at `<repo>/NAME.trustedkeys.gpg`, `ostrya remote gpg-import` and `ostrya remote add --gpg-import` create it, and that keyring then hides the keyring of the directory.
An import reads that path as a verification does: the read follows a symlink, and a symlink to an absent file is no keyring.
The import writes a temporary file and renames it at that path, so a symlink there becomes a regular file, and the target of the symlink does not change.
The import copies the keys, so a later change to the keyring of the directory has no effect.
To trust the keys of the directory too, import that keyring into the repository keyring, before or after the other keys, with `ostrya remote gpg-import --keyring PATH NAME`.
PATH is the keyring of NAME in the remotes directory, and a relative PATH is relative to the current directory.
For `ostrya remote add --gpg-import`, run this command after the add.
`ostrya remote delete` does not remove a keyring of the directory.
A later remote of the same name trusts that keyring while no file is at `<repo>/NAME.trustedkeys.gpg`.

`ostrya config get`, `ostrya config set`, and `ostrya config unset` read and write `config` alone.
`ostrya config get --effective` also reads the remote groups of the directory.
`ostrya config set` and `ostrya config unset` refuse a key of the group `[remote "NAME"]` when NAME is a remote of the directory, and write nothing.

### Paths in keys {#ostrya-config-1-paths-in-keys}

The keys `gpgkeypath`, `verification-ENGINE-file`, `verification-spki-ca-file`, `verification-spki-intermediates-file`, `verification-spki-crl-file`, `tls-ca-path`, `tls-client-cert-path`, `tls-client-key-path`, and `push-token-file` name files.
The keys `tls-cert`, `tls-key`, and `tls-client-ca` of `[ex-ostrya server]` also name files, and these rules apply to them.
A path is absolute, or relative to a base:

- A relative path in `config` is relative to the repository root.
  This also applies to a trust group, to `secret-key-file`, `certificate-chain-file`, and `crl-file` of a key group, and to the server group.
- A relative path in a `.conf` file of the remotes directory is relative to the remotes directory.
  A message names the file as the path of the remotes directory joined with the value.
  When a program gives the remotes directory as a descriptor, the message names the file as the value alone.
  An empty value names no file, as an empty value of a key of a remote in `config` does.
- A relative path in an option of the command, for example `--tls-ca-path`, is relative to the current directory.

ostrya refuses a relative path with a `..` component when it reads the key, and the command fails.
It accepts an absolute path with a `..` component.
It refuses an empty value of `tls-cert`, `tls-key`, or `tls-client-ca` of the server group, and the command fails.
`ostrya config set` refuses a relative path with a `..` component in a remote group, in the server group, in a trust group, and in `secret-key-file`, `certificate-chain-file`, and `crl-file` of a key group, and an empty value of a path of the server group.
ostrya does not expand `~`.
A read follows a symlink at each component of the path, also to a path outside the repository.
It opens the file with `O_NONBLOCK`, and refuses each file that is not a regular file.
So a FIFO, a device, or a socket at the path fails the read, and the read does not wait for a writer of a FIFO.
The `ostree` tool resolves a relative path of the keys of a remote against its current directory, and accepts a `..` component.

### Address {#ostrya-config-1-address}

[`url` (string)]{#ostrya-config-1-remote-keys-url}
:   The pull address that the `ostree` tool also reads: the base URL of a pull over HTTP, `http://` or `https://`, or the `file://` address of a local repository.
    When `pull-url` is set, a pull uses it in place of this key.
    When `push-url` is absent, a push uses this key if it starts with `http://` or `https://`.
    A pull refuses an ssh address and an `s3://` address in this key, and a push refuses an `s3://` address in it.
    `pull-url` states the kinds of an address.
    A pull also refuses a value with no `://` that is not a valid ssh address, for example `/srv/repo` or an empty value.
    A pull refuses a `file:` value by the form rules that `pull-url` states.
    `ostrya pull`, `ostrya pull --collection`, `ostrya remote refs`, and `ostrya remote summary` read a `file://` address here as a local repository, as `pull-url` states.

[`branches` (list)]{#ostrya-config-1-remote-keys-branches}
:   The refs that `ostrya pull NAME` fetches when the command names no ref.
    The pull also takes the refs of the summary that the key `pull-branches` selects, as that key states.
    A malformed value stops the pull before it connects.

[`collection-id` (string)]{#ostrya-config-1-remote-keys-collection-id}
:   The collection that the remote serves.
    `ostrya pull --collection ID` takes each remote whose `collection-id` is `ID`, or whose `mirrored-collection-ids` holds `ID`, as a candidate, in the order of the config.
    A pull that names the remote reads this key only for an operand that names a commit by its checksum with no ref.
    The `ostree.collection-binding` of that commit must then be this id, and a value with a malformed escape sequence stops the pull before it connects.
    This is true for a remote at a `file://` address too: the check reads this key, and does not read the `collection-id` of `[core]` of the local repository.
    The pull reads that `collection-id` of `[core]` to find the ref file of an `@ID:NAME` operand that the summary does not list, when it makes no summary check.
    `ostrya pull --collection` reads the key of each remote, so a value with a malformed escape sequence in any remote fails that command.
    A candidate whose `pull-url` is an `s3://` address serves the refs that the summary of its bucket repository lists, and the pull skips such a candidate if its bucket repository has no summary.
    A candidate whose pull address is a `file://` address is a local repository, which the pull reads through the file system.
    The client groups of that repository do not apply, and the file permissions are the access.
    `ostrya remote summary -u` writes the summary of a bucket repository.
    `ostrya refs -c` lists the refs of the remote under this id, if the id is valid and is not the `collection-id` of `[core]`.
    A remote whose value holds a malformed escape sequence gives no row in `ostrya refs -c`.

### Verification {#ostrya-config-1-verification}

These keys apply to `ostrya pull NAME` and to `ostrya pull-local --remote=NAME`.
The checks of the commits apply to each target, each parent that the depth takes, and each commit of a chain of static deltas.
A pull checks no signature of an attachment in field 2 of a commit, unless the attachment also has one of these roles.
When the keys of a remote at a `file://` address check the signatures of the commits or of the summary, `ostrya pull NAME` hashes each object that it imports from that remote, and so does `ostrya pull --collection` for such a candidate.
These keys do not make `ostrya pull-local --remote=NAME` hash an object.
For a source that is not trusted, give `--untrusted` to `ostrya pull-local`.
`ostrya remote fsck NAME` reads `gpg-verify-summary`, `sign-verify-summary`, and the trusted keys of these two checks.
A switch of the command that turns a check on or off wins over its key.
For a remote with the key `trust`, the switches of the checks of the commits follow the rule of that key.
`ostrya pull-local --trust=NAME` names a trust group for one pull, and the same rule applies.
When the config has no group for `NAME`, `ostrya pull-local` makes only the checks that its switches ask for.
`ostree pull-local` reads none of these keys.

[`gpg-verify` (boolean, default true)]{#ostrya-config-1-remote-keys-gpg-verify}
:   A pull checks the GPG signatures of its commits.
    The trusted keys are in `gpgkeypath` and in the keyring of the remote.
    The keyring of the remote is `<repo>/NAME.trustedkeys.gpg`, or, only when that file is absent, `NAME.trustedkeys.gpg` in the remotes directory of the repository.
    When neither `NAME.trustedkeys.gpg` exists, the global trusted keyrings take part too.
    The keyring of the remote and the global keyrings must be binary OpenPGP keyrings.
    A pull refuses an armored one: the repository keyring by its name, and each other keyring by its path.
    A build without GPG support refuses `true`.

[`gpg-verify-summary` (boolean, default false)]{#ostrya-config-1-remote-keys-gpg-verify-summary}
:   A pull checks the GPG signature of the summary in `summary.sig`.
    The commit of each ref then comes from the checked summary, and the pull reads no ref file, so a ref that the summary does not list fails the pull.
    A pull whose operands all name a commit by its checksum reads no summary, and makes no check of it.
    `ostrya remote fsck NAME` checks the signature of the summary of a bucket repository with these keys too.

[`gpgkeypath` (list)]{#ostrya-config-1-remote-keys-gpgkeypath}
:   More keyring files, or directories of keyring files, that `gpg-verify` trusts.
    A `;` separates the entries.
    ostrya reads the raw value and decodes no escape sequence, so `k\sspace.gpg` names the file with that name.
    One `;` at the end of the value gives no entry.
    Each other empty entry fails the pull, and so does an empty value.
    Each entry is a path by the rules of "Paths in keys".
    ostrya opens an entry as a file first, and lists it when it is a directory.
    ostrya reads each file that the listing of a directory gives as a regular file, with any name.
    The type in the listing decides which files ostrya opens, so ostrya follows a file that changes to a symlink after the listing.
    It does not open a subdirectory, a symlink, a FIFO, a socket, or a device of the directory.
    It also skips a file of the directory that is absent or is not a regular file when ostrya opens it.
    ostrya skips a file that does not hold the bytes `-----BEGIN PGP` and that is a GnuPG keybox or is not a whole OpenPGP packet stream, and the file adds no key.
    An entry that does not exist fails the pull, and so does an entry that is a FIFO, a device, or a socket.
    Each other file that ostrya cannot read whole as a keyring also fails the pull.
    Examples are a file that ostrya cannot open, a file larger than 4 MiB, a keyring with more than 256 certificates, armor that does not decode to a keyring, and a packet stream that the parser refuses.
    `ostrya show --gpg-verify-remote=NAME` also trusts these entries, and an entry that does not exist or is empty fails its signature report.

[`sign-verify` (boolean or list, default false)]{#ostrya-config-1-remote-keys-sign-verify}
:   A pull checks the signatures of its commits with the signature engines.
    `true` uses each engine that has a key.
    A list names the engines, and each engine must have a key.
    A `;` alone separates the names, and a `;` after the last name adds no name.
    A pull refuses a name that no engine answers to, for example a name with a `,` or a space, or an empty name before the last `;`.
    The engines are `ed25519`, and `spki` in a build with SPKI support.
    The keys are in the two keys below and in the system key stores of [ostrya-repo(5)](ostrya-repo.5.md).

[`sign-verify-summary` (boolean or list, default false)]{#ostrya-config-1-remote-keys-sign-verify-summary}
:   A pull checks the signature of the summary with the signature engines.
    The commit of each ref then comes from the checked summary, and the pull reads no ref file, so a ref that the summary does not list fails the pull.
    A pull whose operands all name a commit by its checksum reads no summary, and makes no check of it.
    It is independent of `sign-verify`.
    The value has the form of `sign-verify`.
    `ostrya remote fsck NAME` checks the signature of the summary of a bucket repository with these engines too.

[`verification-ENGINE-key` (string)]{#ostrya-config-1-remote-keys-verification-engine-key}
:   One trusted public key of the engine `ENGINE`, in base64.
    An `spki` key is the base64 of a SubjectPublicKeyInfo DER.
    The base64 of an `spki` key can hold line breaks, written as the escape `\n`, and ostrya removes each white space character before the decode.
    ostrya refuses an `spki` key that is the base64 of a raw SEC1 point, of the full PEM text, or of a secret key.

[`verification-ENGINE-file` (string)]{#ostrya-config-1-remote-keys-verification-engine-file}
:   A file of trusted public keys of the engine `ENGINE`, a path by the rules of "Paths in keys".
    An `ed25519` file holds one base64 key on each line.
    An `spki` file holds PEM `PUBLIC KEY` blocks, and ostrya ignores the text outside the blocks.
    ostrya refuses an `spki` file with a block of another label, a block that does not decode, or no block.
    An empty file, or a file of white space only, adds no keys.
    In an `spki` file, white space is space, horizontal tab, line feed, form feed, and carriage return.

[`verification-spki-ca-file` (string)]{#ostrya-config-1-remote-keys-verification-spki-ca-file}
:   A file of X.509 trust anchors of the `spki` engine, a path by the rules of "Paths in keys".
    The file holds PEM `CERTIFICATE` blocks, and the key of each certificate is of a key type of the engine.
    A signature whose certificate chain in the detached metadata reaches an anchor is from a trusted key, when the chain passes the path check of `verification-spki-eku` and `verification-spki-identity`.
    A pull checks the chain at the system time, with the anchors that are valid at that time, and refuses a commit whose chain holds an expired certificate.
    The refusal names the certificate, its date, and the system time.
    An anchor counts as a trusted key, so a remote with an anchor and no other key passes `sign-verify=spki`.
    The key needs `verification-spki-identity`.
    ostrya refuses a file with a block of another label, or with a certificate of another key type.
    A key in `revoked.spki` of the system key store removes each anchor and each intermediate certificate of the config that holds it, and a leaf certificate that holds it fails the check.
    A certificate of the chain below the leaf certificate that holds it also fails the check, and the refusal names that certificate.
    A trust group takes the key, as "Trust keys" states.
    The key is an extension of ostrya.

[`verification-spki-intermediates-file` (string)]{#ostrya-config-1-remote-keys-verification-spki-intermediates-file}
:   A file of X.509 intermediate certificates, a path by the rules of "Paths in keys", with PEM `CERTIFICATE` blocks.
    The path check builds a path through them and through the intermediate certificates of each chain.
    The key needs `verification-spki-ca-file` or `verification-spki-identity`.
    A trust group takes the key, as "Trust keys" states.
    The key is an extension of ostrya.

[`verification-spki-eku` (string, default 1.3.6.1.5.5.7.3.3)]{#ostrya-config-1-remote-keys-verification-spki-eku}
:   The EKU that the leaf certificate of a chain holds, an OID in dotted form.
    The default is codeSigning.
    The OID has 3 or more arcs, and each arc is a decimal number.
    An arc other than 0 does not start with 0.
    The first arc is 0, 1, or 2, and the second arc is 39 or less.
    Each other arc is less than 268435456 (2^28).
    It is not 128, not in the range 16384 to 16511, and not in the range 2097152 to 2113535.
    The DER content of the OID is 3 to 38 bytes.
    Each intermediate certificate with an EKU extension also holds it, and `anyExtendedKeyUsage` is not the EKU.
    The key needs `verification-spki-ca-file` or `verification-spki-identity`.
    A trust group takes the key, as "Trust keys" states.
    The key is an extension of ostrya.

[`verification-spki-identity` (list)]{#ostrya-config-1-remote-keys-verification-spki-identity}
:   The identities that the leaf certificate of a chain matches, split on `;`.
    `uri:VALUE` matches a URI of the subject alternative names of the leaf certificate, `email:VALUE` an email address, and `dns:VALUE` a DNS name.
    The match compares the bytes, with no case rule.
    `*` turns the check off, and is valid as the only item.
    With the key, the remote also trusts the anchors of the system key store, `trusted.x509` and `trusted.x509.d/` of [ostrya-repo(5)](ostrya-repo.5.md).
    The anchors in `/usr/share/ostree` come with the OS image, so they change with the OS, as "Rotation of an X.509 root" states.
    `ostrya sign --verify --remote=NAME` and `ostrya summary --verify --remote=NAME` read them too, and apply the system `revoked.spki` to the anchors, the intermediate certificates, and the leaf certificates alone.
    A remote without the key reads no system anchor.
    A pull refuses the key when no source holds an anchor.
    Where a third party holds the key of an intermediate certificate, give that certificate a permitted `dNSName` name constraint, and use `dns:` identities.
    A trust group takes the key, as "Trust keys" states.
    A trust group reads no system anchor, so in a trust group the key needs `verification-spki-ca-file`.
    The key is an extension of ostrya.

[`verification-spki-crl-file` (string)]{#ostrya-config-1-remote-keys-verification-spki-crl-file}
:   A file of X.509 CRLs, a path by the rules of "Paths in keys", with PEM `X509 CRL` blocks.
    The file has a cap of 1.5 MiB.
    A serial on a CRL that the check selects fails the chain, whatever the revocation date and the reason code.
    The check knows the CRLs of this file, then the system CRLs `crl.x509` and `crl.x509.d/` of [ostrya-repo(5)](ostrya-repo.5.md), which a remote with an X.509 trust always reads, then the CRL cache of the repository, then the CRLs of `summary.sig` of the pull, then the CRLs of the commit.
    For each issuer, the check uses the CRL with the highest `cRLNumber` whose signature verifies with the key of a certificate of a path to an anchor, or of an anchor, with the subject of the issuer.
    ostrya refuses a file with a block of another label, or with a CRL that it does not use: a CRL with no `cRLNumber`, a `cRLNumber` longer than 20 octets, an issuing distribution point, or a CRL that the parser refuses, for example a delta CRL or a CRL with no `nextUpdate`.
    The error is `the 'spki' CRL file '<path>': x509 CRL <n>: <reason>`.
    A pull ignores such a CRL in the detached metadata.
    The key needs `verification-spki-ca-file` or `verification-spki-identity`.
    A trust group takes the key, as "Trust keys" states.
    The key is an extension of ostrya.

[`verification-spki-revocation` (string, default best-effort)]{#ostrya-config-1-remote-keys-verification-spki-revocation}
:   The use of the X.509 CRLs at the admission of a commit: `best-effort` or `required`.
    With `best-effort`, a certificate with no CRL passes, and a CRL whose `nextUpdate` has passed still counts.
    A host that has no CRL does not learn a revocation, and an attacker can remove the CRLs from the detached metadata.
    With `required`, each certificate of the path below the anchor has a CRL whose `nextUpdate` is after the system time, or the pull refuses the commit, with the reason `UnknownRevocationStatus` or `CrlExpired`.
    A stale CRL then stops the updates, so the publisher attaches a fresh CRL, for example to `summary.sig` each time it writes the summary.
    A remote with `required` needs a signed summary to get a fresh CRL.
    `ostrya media import`, `ostrya static-delta apply-offline`, and each verify of a commit, a summary, or a static delta read the CRLs as `best-effort` with each value.
    `ostrya pull-local` follows the key of its remote, so set `best-effort` on the remote of carried media.
    A push and `ostrya receive --one-way --trust=NAME` follow the key of the trust group.
    The key needs `verification-spki-ca-file` or `verification-spki-identity`.
    A trust group takes the key, as "Trust keys" states.
    The key is an extension of ostrya.

[`trust` (string)]{#ostrya-config-1-remote-keys-trust}
:   The name of a trust group `[ex-ostrya trust "NAME"]`.
    The keys of the group check the commits of a pull from the remote: `ostrya pull` over each transport, `ostrya pull --collection`, and `ostrya pull-local --remote=NAME`.
    The group alone supplies the keys of the commits: no system key store, no `<repo>/NAME.trustedkeys.gpg`, no `NAME.trustedkeys.gpg` of the remotes directory, and no global trusted keyring.
    `gpg-verify-summary`, `sign-verify-summary`, and the keys that they read still set the check of the summary, and that check still reads these key sources.
    A pull refuses a value that is empty, holds `"` or a control character, or names no group.
    `ostrya config set` refuses a value that is empty or holds `"` or a control character, and writes a value that names no group.
    `ostrya config get --effective` also refuses a value that is empty or holds `"` or a control character, and prints a value that names no group.
    Beside this key, a pull refuses `gpg-verify=true` and a `sign-verify` value other than false, because the group sets the checks of the commits.
    `gpg-verify=false` and an absent `gpg-verify` give no GPG check of the commits.
    A pull also refuses `gpgkeypath` when `gpg-verify-summary` is not true, and a `verification-ENGINE-key` or a `verification-ENGINE-file` of an engine that `sign-verify-summary` does not select.
    `sign-verify-summary=true` selects `ed25519` and `spki` here.
    These refusals read the keys of the config, and a switch of the command does not change them.
    `ostrya pull-local --trust=NAME` names a trust group for one pull.
    The option wins over this key, and the pull then does not read the key.
    A switch that turns on a check of the commits is refused.
    A switch that turns off a check of the commits turns off that check of the group.
    `ostrya remote fsck NAME` checks the group and the keys beside this key, and reads no key of the group.
    The key is an extension of ostrya, and the `ostree` tool keeps it and ignores it.

### The X.509 certificate authority {#ostrya-config-1-the-x-509-certificate-authority}

ostrya does not check these rules for the certificate authority of the operator.
Obey them, or the CRLs do not give the result that the operator expects:

- Keep an expired certificate that the CA revoked on its CRLs.
  The verify of a commit in the repository passes an expired certificate, and the CRL with the highest number wins, so a CRL that drops the entry makes the certificate trusted again.
- Give each CA key its own subject name, for example `MNO-B Signing CA 2026`.
  The check matches a CRL by the issuer name and keeps one CRL for each issuer name of the paths of a chain, so with two CA keys of one name on the paths of a chain, the CRL of one key hides the CRL of the other.
  The CRL cache keeps the CRLs of each CA key apart.
- Do not revoke a leaf certificate at its routine rotation.
  A revocation makes each commit of the leaf fail, and expiry does not.
- Let the CA that issued the certificates on a CRL sign the CRL: the root signs the CRL of the intermediate certificates, and each intermediate certificate signs the CRL of its leaf certificates.
  ostrya does not use an indirect CRL.
  An intermediate certificate with a `keyUsage` extension holds `cRLSign`, or each path that uses a CRL of its key fails.
- Give an intermediate certificate whose key a third party holds a permitted `dNSName` name constraint and `pathLenConstraint` 0, and use `dns:` identities on the hosts of that third party.
  The check applies name constraints to DNS names and IP addresses, and refuses each URI and email name constraint.
  A `dNSName` constraint does not limit a URI, so a `uri:` identity cannot be limited.
- Sign each media export and each bundle for an air-gapped site with a leaf certificate whose remaining life is longer than the transit time.
  The admission checks the leaf certificate at the system clock of the site.

### Rotation of an X.509 root {#ostrya-config-1-rotation-of-an-x-509-root}

Use this procedure to replace a root of the certificate authority of the operator.

1. Before the old root expires, put the new root into the OS image, in a file of `/usr/share/ostree/trusted.x509.d/`.
   A host gets the new root when it updates to that image.
   A root in the file of `verification-spki-ca-file` does not change with the OS image, so put the new root in that file too.
2. During the overlap, sign each commit, each summary, and each static delta with one key, and attach one chain to each root.
   Give `--x509-chain` one time for each root.
   The leaf certificate of each chain holds the same key.
   A key group holds one chain in `certificate-chain-file`.
   For a key group, put the leaf certificate in the chain file, then the intermediate certificate that each root issued for one intermediate key (a cross-signed intermediate).
   The path check takes the path through either root.
   A host with the old root or with the new root admits the commit.
   With `verification-spki-revocation=required`, each certificate of a path below the anchor needs a CRL of its issuer, so also attach a CRL of each root, with `--x509-crl` or in `crl-file` of the key group.
3. Keep the old root in the image until no deployed commit needs it.

After the old root expires, a host with the new root updates through the new root.
A host with the old root alone admits no new commit.
It updates again when an administrator puts the new root in `/etc/ostree/trusted.x509.d/`.
The verify of a commit in the repository still passes the commits under the old root, with a warning.

An expired anchor retires: the verify of a commit in the repository passes the commits under it, with a warning.
A pull admits no new commit under it.
A removed anchor, or an anchor whose key is in `revoked.spki`, is distrusted: each check fails the commits under it.
To end the life of a root, let it expire.
Remove a root, or put its key in `revoked.spki`, only when its key is not safe.

### TLS and proxy {#ostrya-config-1-tls-and-proxy}

A TLS file is a path by the rules of "Paths in keys".
ostrya refuses a TLS file that is larger than 1 MiB.

[`tls-ca-path` (string)]{#ostrya-config-1-remote-keys-tls-ca-path}
:   A PEM file of the CA certificates that verify the server, in place of the trust store of the host.

[`tls-client-cert-path` and `tls-client-key-path` (string)]{#ostrya-config-1-remote-keys-tls-client-cert-path}
:   The PEM files of a client certificate and its private key.
    Set both or neither.
    A key that needs a passphrase is refused.

[`tls-permissive` (boolean, default false)]{#ostrya-config-1-remote-keys-tls-permissive}
:   A pull accepts each certificate chain, and still checks the host name.
    A push to an `https://` address or to an `s3://` address refuses `true`.

[`proxy` (string)]{#ostrya-config-1-remote-keys-proxy}
:   The proxy URL of each request to the remote: `http://HOST[:PORT]`, `socks5://HOST[:PORT]`, or `socks5h://HOST[:PORT]`.
    The default port of a SOCKS5 proxy is 1080.
    With `socks5://`, ostrya resolves the host name of the remote and sends each address to the proxy in turn.
    With `socks5h://`, the proxy resolves the host name of the remote.
    A value with another scheme, for example `socks4://`, is refused.
    The `no_proxy` variables do not apply to it.
    When the key is empty or absent, the proxy variables of the environment apply.
    A value with white space at its start or end is refused.

### Push and pull extensions {#ostrya-config-1-push-and-pull-extensions}

These keys are extensions of ostrya.
The `ostree` tool keeps them and ignores them.

[`pull-url` (string)]{#ostrya-config-1-remote-keys-pull-url}
:   The pull address: `ssh://[USER@]HOST[:PORT]/PATH`, `[USER@]HOST:PATH`, an `http://` or `https://` URL, `s3://BUCKET[/PREFIX]`, or `file://PATH`.
    It has precedence over `url`, and `ostrya pull --url` has precedence over it.
    A value that starts with `s3://` is the address of a bucket repository of an S3 server.
    `ostrya pull`, `ostrya remote refs`, and `ostrya remote summary` read the bucket repository at such an address.
    A value that starts with `ssh://`, or that holds no `://` and does not start with `file:` in ASCII letters of either case, is an ssh address.
    `ostrya remote add` writes an ssh address and an `s3://` address to `pull-url` and `push-url`, and writes no `url`.
    A value whose first five bytes are `file:`, in ASCII letters of either case, is `file://` followed by the absolute path of a local repository.
    Each pull refuses such a value with no `//` after `file:`, with a host part (`localhost` too), with an empty path, or with `%`, `?`, or `#` in the path.
    The refusal applies to this key, to `url`, and to `ostrya pull --url`.
    `ostrya pull` and `ostrya pull --collection` read a valid value as a local repository, and take the path as written.
    `ostrya pull NAME` reads the names, writes the refs, and makes the checks of a pull over HTTP, and imports the objects as `ostrya pull-local` does.
    It reads the commit of a ref from the summary of the repository, and else, with no summary check, from the ref file.
    `ostrya remote refs` and `ostrya remote summary` read the summary of the local repository at the path.
    The commands ignore the TLS keys, `proxy`, and the ssh keys of such a remote.
    A remote that the `ostree` tool also reads keeps an HTTP URL or a `file://` address in `url`.

[`push-url` (string)]{#ostrya-config-1-remote-keys-push-url}
:   The push address: an ssh address, an `http://` or `https://` URL, or `s3://BUCKET[/PREFIX]`, in the forms of `pull-url`.
    A push refuses a `file://` address.
    If this key is absent and `url` does not start with `http://` or `https://`, a push to the remote fails.
    `ostrya push` and `ostrya push-tree` write the bucket repository at an `s3://` address.
    The bucket repository needs a `config` first, which `ostrya remote init` writes.
    `ostrya remote init`, `ostrya remote fsck`, `ostrya remote prune`, and `ostrya remote summary -u` take the `s3://` address of this key, else the `s3://` address of `pull-url`.

[`push-branches` (list)]{#ostrya-config-1-remote-keys-push-branches}
:   The refs that `ostrya push` sends to the remote when the command line gives no refspec.
    The command lists each local ref and each ref under `refs/mirrors/ID/`.
    For each ref that the list selects, it sends the commit that the listing read to the ref of the same name on the remote.
    It sends the local refs in the order of their names, and then the collection refs in the order of their ids and names.
    The listing reads only the ref files that the list selects.
    A remote ref is never sent.
    With `--collection=ID`, the push keeps only the selected local refs and the selected refs of `refs/mirrors/ID/`, and drops each other selected ref with no message.
    A selected local ref `NAME` and a selected ref `@ID:NAME` then name one ref of the remote, and the push refuses them before it connects.

    The value is a list of ref patterns, separated by `;`.
    A pattern has one of these forms:
    `NAME`, a local ref;
    `REMOTE:NAME`, a ref of the remote `REMOTE`;
    `@ID:NAME`, a ref of the collection `ID`.
    In `NAME`, a part `*` matches one part of a ref name, and a part `**` matches one or more parts.
    A pattern that starts with `!` is an exclusion.
    A ref is selected when a pattern with no `!` matches it, and no exclusion matches it.
    If the list has no pattern without `!`, each ref that no exclusion matches is selected.
    Thus an empty value selects each ref.
    The order of the patterns has no effect.
    The `collection-id` of `[core]` names the local refs, so `@ID:NAME` of that id matches the local ref `NAME`.

    If no ref matches, also after the filter of `--collection`, `ostrya push` writes a message to standard error, writes nothing to standard output, and exits 0.
    Before it exits, it checks the options, the keys of the remote, and the environment as a push of a refspec checks them, up to the first file read.
    A refused value fails at exit 1 with the error of a push of a refspec.
    The push then does not read the token file, the TLS files, or the shared AWS files, and does not connect.
    A malformed pattern stops the push before it connects.
    `ostrya push` refuses `--tag` with no refspec when it reads the key, before it lists the refs and before it connects.
    A refspec on the command line has precedence over the key, and the push then does not read it.
    `ostrya push --onto` and a push to an address do not read the key.

[`pull-branches` (list)]{#ostrya-config-1-remote-keys-pull-branches}
:   The refs that `ostrya pull NAME` fetches when the command names no ref.
    The pull reads the summary of the remote, and takes each ref of the summary that the list selects.
    A ref of the ref list of the summary is the ref `NAME`, and a ref of the entry of `ID` in its collection map is the ref `@ID:NAME`.
    The `ostree.summary.collection-id` of the summary names the refs of its ref list, so `@ID:NAME` of that id matches the ref `NAME` of the ref list.
    A pattern `REMOTE:NAME` matches no ref of the summary.
    The pull writes each ref as a pull that names it does: a ref `NAME` to `refs/remotes/REMOTE/NAME`, and a ref `@ID:NAME` to `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` if `ID` is the `collection-id` of `[core]`.

    The value is a list of ref patterns in the form of `push-branches`.
    The pull takes each ref of `branches` and each ref of the summary that this key selects.
    The refs of `branches` come first, in the order of that key, and then the selected refs, in the order of the summary.
    A name `NAME` of `branches` and a selected ref `NAME` of the ref list of the summary write one ref `refs/remotes/REMOTE/NAME`, and the pull takes it one time.
    A ref on the command line has precedence over both keys, and the pull then reads neither key.
    `ostrya pull --mirror` and `ostrya pull --collection` read neither key.

    A malformed pattern stops the pull before it connects.
    If the remote has no summary, the pull fails, also when `branches` holds refs.
    If no ref of the summary matches, the pull takes the refs of `branches`.
    If no ref of the summary matches and `branches` holds no ref, the pull fails.
    A pull that fails for one of these reasons exits 1, and writes no object and no ref.

[`ssh-command` (string, default ssh)]{#ostrya-config-1-remote-keys-ssh-command}
:   The ssh command line of a push or a pull over ssh, split at ASCII white space with no quoting rule.
    For a push, `--ssh-command` and `OSTRYA_SSH_COMMAND` have precedence over it.
    For a pull, `OSTRYA_SSH_COMMAND` has precedence over it.

[`receive-command` (string, default ostrya receive)]{#ostrya-config-1-remote-keys-receive-command}
:   The command that the remote side runs for a push over ssh.
    The remote shell parses it.
    `--receive-command` has precedence over it.

[`send-command` (string, default ostrya send)]{#ostrya-config-1-remote-keys-send-command}
:   The command that the remote side runs for a pull over ssh.
    The remote shell parses it.

[`mirrored-collection-ids` (list)]{#ostrya-config-1-remote-keys-mirrored-collection-ids}
:   The collections that the remote serves from `refs/mirrors/ID/`.
    The summary of the remote lists the refs of each of these collections in `ostree.summary.collection-map`.
    `ostrya pull --collection ID` takes the remote as a candidate when the list holds `ID`.
    The key does not need `collection-id`.
    Each id passes the collection-id rule and is at most 255 bytes.
    An empty list, an empty id, and the `collection-id` of the same remote are refused.
    An id that occurs two times counts one time.
    `ostrya pull --collection` reads the key of each remote, so a refused value in any remote fails that command.
    A pull that names the remote does not read this key.
    `ostrya remote add --mirrored-collection-id` writes the key.

[`push-token-file` (string)]{#ostrya-config-1-remote-keys-push-token-file}
:   A file whose first line is the token of a push over HTTP, a path by the rules of "Paths in keys".
    The token is token68: letters, digits, `-`, `.`, `_`, `~`, `+`, and `/`, then zero or more `=`.
    A push to an `http://` address refuses to send it, unless the command has `--allow-cleartext-credentials`.
    A push to an `s3://` address refuses it.
    `--push-token-file` has precedence over it.

[`push-user` (string)]{#ostrya-config-1-remote-keys-push-user}
:   The user name of a Basic credential, with the token as the password.
    Without it, the push sends the token as a bearer token.
    A name that is empty or holds `:` is refused, and so is a name with no token file.
    A push to an `s3://` address refuses it.
    `--push-user` has precedence over it.

[`s3-region` (string, default us-east-1)]{#ostrya-config-1-remote-keys-s3-region}
:   The region of the signature of each request to an `s3://` address, and the region of the AWS endpoint.
    A server that does not check the region needs no value.
    A server that checks its own region, and an AWS bucket outside `us-east-1`, need it.

[`s3-endpoint` (string)]{#ostrya-config-1-remote-keys-s3-endpoint}
:   The `http://` or `https://` URL of the S3 server, with no path, no query, and no userinfo.
    The default is the AWS endpoint of the region.
    A command refuses an `http://` endpoint without `--allow-cleartext-credentials`, because the signature of each request is a credential.

[`s3-addressing` (path or virtual)]{#ostrya-config-1-remote-keys-s3-addressing}
:   The addressing style of the bucket: the bucket in the path of each URL, or in the host name.
    The default is `virtual` for the AWS endpoint, and `path` for an `s3-endpoint` and for a bucket name that holds a `.`.
    Each other value is refused.

[`s3-profile` (string)]{#ostrya-config-1-remote-keys-s3-profile}
:   The profile of the shared AWS files of [ostrya-repo(5)](ostrya-repo.5.md).
    The default is `AWS_PROFILE`, else `default`.
    A profile that this key names turns off the key pair, the region, and the endpoint of the environment.

The `ostrya` command built without its feature `s3` refuses an `s3://` address, with a message that names the feature.
The options `--s3-region`, `--s3-endpoint`, `--s3-addressing`, and `--s3-profile` of a command have precedence over the key of the same name.

A pull and a push refuse an S3 key in a remote whose `pull-url` and `push-url` hold no `s3://` address.
So a remote can pull a bucket over its `https://` URL in `url`, and keep an `s3://` address in `push-url`.
For each S3 setting, the first source that sets it wins: the option, the key, the environment, the profile in the shared config file, and the default.

The key pair of a pull from an `s3://` address needs the permission `s3:GetObject` alone on the bucket.
Without `s3:ListBucket`, AWS answers the read of an absent key with 403 `AccessDenied` in place of 404.
The pull reads a 403 for an optional file, for example `summary.sig` or a `.commitmeta` object, as an absent file, and the pull continues.
A 403 for `config` stops the pull.
A 403 for `summary.sig` or `summary` with an S3 code other than `AccessDenied`, for example `SignatureDoesNotMatch`, stops the pull too.
A key that holds an object that the key pair cannot read is absent to the pull.
A key pair that S3 accepts and that cannot read the bucket gets 403 `AccessDenied` for each key.
A pull then stops, and `ostrya remote summary` and `ostrya remote refs` report a remote with no summary.
The `ostree` command pulls a bucket repository with no signature, and reads a 403 for an optional file as an absent file.
[ostrya-repo(5)](ostrya-repo.5.md), section BUCKET REPOSITORIES, gives the bucket policy for a pull with the `ostree` command.

The key pair of a push or a tree push to an `s3://` address needs the permissions `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, `s3:DeleteObject`, and `s3:AbortMultipartUpload` on the bucket.
The key pair of the init of a bucket repository needs `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`.
The key pair of `ostrya remote prune` needs the permissions of a push and `s3:ListBucketMultipartUploads`, also with `--no-prune`.
The key pair of `ostrya remote summary -u` needs `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`.
Each of these writers takes and removes the writer lock of the bucket repository, which [ostrya-repo(5)](ostrya-repo.5.md) describes.
The key pair of `ostrya remote fsck` needs `s3:GetObject`, `s3:ListBucket`, and `s3:ListBucketMultipartUploads`.
With `--delete`, it also needs `s3:PutObject` and `s3:DeleteObject`, and the repair takes and removes the writer lock.

For an ssh address, a push reads `ssh-command` and `receive-command`, and ignores the HTTP keys.
For an HTTP address, a push reads `push-token-file`, `push-user`, `proxy`, and the TLS keys.
For an `http://` address, a push reads no file that a TLS key names, and does not read `tls-permissive`.
For an `s3://` address, a push, a tree push, `ostrya remote init`, `ostrya remote fsck`, `ostrya remote prune`, and `ostrya remote summary -u` read the S3 keys, `proxy`, and the TLS keys.
It refuses `tls-permissive=true`, `push-token-file`, and `push-user`, and ignores `ssh-command`, `send-command`, and `receive-command`.

For an ssh address, a pull reads `ssh-command` and `send-command`, and ignores `proxy` and the TLS keys.
For an HTTP address, a pull ignores `ssh-command` and `send-command`.
For an `s3://` address, a pull reads the S3 keys, `proxy`, and the TLS keys, and ignores `ssh-command`, `send-command`, `push-token-file`, and `push-user`.
It signs each request with the key pair of the environment or of the shared AWS files.

A push or a pull reads each file that it uses one time, before the first request.
If ostrya cannot read a file that a TLS key or `push-token-file` names, the error names the key and the path, and holds no byte of the file.

## Extension keys {#ostrya-config-1-extension-keys}

The keys of the group `[ex-ostrya]`.
The group is an extension of ostrya, and the `ostree` tool ignores it.

[`gc-weak-references` (list)]{#ostrya-config-1-extension-keys-gc-weak-references}
:   The refs that `ostrya prune` marks weak.
    Each other ref is strong.
    A strong ref is a root of the walk of the prune.
    A weak ref is not a root.
    A weak ref stays if the walk reaches its commit from a strong ref or from a commit that the prune keeps, for example as the parent of the commit of a strong ref.
    Otherwise the prune deletes the weak ref, and then deletes its commit and the objects that no kept commit reaches.

    The value is a list of ref patterns, separated by `;`.
    A pattern has one of these forms:
    `NAME`, a local ref;
    `REMOTE:NAME`, a ref of the remote `REMOTE`;
    `*:NAME`, a ref of each remote;
    `@ID:NAME`, a ref of the collection `ID`.
    In `NAME`, a part `*` matches one part of a ref name, and a part `**` matches one or more parts.
    A pattern that starts with `!` is an exclusion.
    A ref is weak when a pattern with no `!` matches it, and no exclusion matches it.
    The list must hold at least one pattern without `!`.
    An empty value and a list of exclusions alone are not valid.
    The order of the patterns has no effect.
    The `collection-id` of `[core]` names the local refs, so `@ID:NAME` of that id matches the local ref `NAME`.
    A ref under `refs/mirrors/` of that id is always strong.

    `ostrya prune` applies the key only when the walk starts from the refs alone: with `--refs-only`, `--only-branch`, `--retain-branch-depth`, or `--keep-younger-than`.
    With `--no-prune`, the prune deletes no ref.
    The prune writes no line for a deleted ref.
    Each prune reads and checks the key, also a prune that does not apply the key.
    A malformed pattern, an empty value, or a list of exclusions alone stops the prune before it deletes anything.
    `ostrya remote prune` does not read the key.

[`keep-detached-related` (boolean, default true)]{#ostrya-config-1-extension-keys-keep-detached-related}
:   Store the detached metadata key `ostrya.related` that a transfer gives.
    With false, `ostrya pull`, `ostrya pull-local`, `ostrya receive`, and `ostrya serve` remove `ostrya.related` from each `.commitmeta` that they write.
    A local write ignores the key: `ostrya commit`, `ostrya sign`, and the add of a supplement store `ostrya.related`.
    A pull, also through `ostrya pull-local` and through a static delta, and a push to a bucket repository replace the whole stored `.commitmeta` with the dict that the key leaves.
    So a stored `ostrya.related` stays only if that dict is empty: the transfer then writes nothing, and the destination keeps its `.commitmeta`.
    `ostrya receive` and `ostrya serve` merge the incoming dict into the stored dict, so a stored value stays.
    A pull refuses a value that is not a boolean before its first request.
    `ostrya receive` and `ostrya serve` refuse it at the start of a session.
    In the `config` of a bucket repository, `ostrya push` to an `s3://` address reads the key and removes `ostrya.related` from each `.commitmeta` that it uploads.
    `ostrya push`, `ostrya push-tree`, `ostrya remote prune`, and `ostrya remote summary -u` refuse a bucket repository whose value is not a boolean, and `ostrya remote fsck` reports it as a `config` error.

[`remotes-config-dir` (string)]{#ostrya-config-1-extension-keys-remotes-config-dir}
:   The remotes directory of the repository: a directory of `.conf` files that hold remotes.
    A create of a repository through the ostrya library with a remotes directory writes the key into the new `config`.
    A path value, which is absolute, gives its path as given.
    An in-repository value gives its relative path as given.
    A descriptor value gives no key.
    `ostrya init --remotes-config-dir=PATH` writes the key with the absolute form of PATH.
    Each open of the repository reads the key.
    The option `--remotes-config-dir` of the `ostrya` command comes before the key, and `/etc/ostree/remotes.d` for the system repository comes after it.
    A remotes directory that a program gives through the ostrya library comes before the key, and a default of the program comes after it.
    An absolute value is a path.
    A relative value is relative to the repository directory.
    ostrya refuses an empty value and a relative value with a `..` component at each open, also when a program gives a remotes directory.
    An absolute value with a `..` component is accepted.
    `ostrya config set` refuses an empty value and a relative value with a `..` component, and writes nothing.
    A repository whose `config` holds such a value does not open, so no `ostrya` command can change the value, `ostrya config set` and `ostrya config unset` included.
    Edit `config` by hand to correct the value.
    A change of the key takes effect at the next open.
    The `ostree` tool ignores the key.
    "Remotes directory" under REMOTE KEYS gives the rules of the read.

## Client and server groups {#ostrya-config-1-client-and-server-groups}

Client groups control the access to a repository through `ostrya serve`, `ostrya receive`, and `ostrya send`.
A client group states how a client authenticates, which refs it can read and change in each namespace, how the server verifies its commits, and which keys sign them.
These groups are extensions of ostrya, and the `ostree` tool ignores them:

[`[ex-ostrya server]`]{#ostrya-config-1-client-and-server-groups-ex-ostrya-server}
:   The settings of `ostrya serve`.

[`[ex-ostrya client "NAME"]`]{#ostrya-config-1-client-and-server-groups-ex-ostrya-client-name}
:   One client group.

[`[ex-ostrya trust "NAME"]`]{#ostrya-config-1-client-and-server-groups-ex-ostrya-trust-name}
:   A set of trusted keys.

[`[ex-ostrya key "NAME"]`]{#ostrya-config-1-client-and-server-groups-ex-ostrya-key-name}
:   A signing key that `ostrya serve`, `ostrya receive`, and a program that uses the ostrya library sign with.

ostrya refuses an unknown key, a reference to a group that does not exist, and a group name that starts with `ex-ostrya ` and has no form of this list.
It refuses `[ex-ostrya receive]` and `[ex-ostrya receive "PATTERN"]`, with a message that names `[ex-ostrya client "NAME"]`.
It refuses the key `collection` of a client group, with a message that names `@ID:PATTERN`.
The quoted part of a group name is not empty and holds no `"` and no control character.
A repeated key takes the last value, so each list key is one line in a group.
`ostrya config set` and `ostrya config unset` refuse an unknown key and a bad value of `[ex-ostrya server]`, of a client group, of a trust group, and of a key group, and the key `collection` of a client group, and write nothing.
They do not check a group name, a reference to another group, the start checks, or the rules of a trust group and a key group between their keys.
They check the X.509 rules of a remote that a trust group takes.

`ostrya receive` and `ostrya send` without `--one-way`, and `ostrya serve`, read and check the client groups and the server group at start.
`ostrya receive` without `--one-way` and `ostrya serve` also build each trust group and each key group one time, also a group that no client group names.
Thus a key source that ostrya cannot read stops the command.
`ostrya send` reads no key of a trust group or a key group.
`ostrya receive --one-way` and `ostrya send --one-way` read no client group, no server group, and no key group.
A pull from a remote with the key `trust`, `ostrya pull-local --trust=NAME`, and `ostrya receive --one-way --trust=NAME` check and build the one trust group that they name, and no other group.
A program that uses the ostrya library can check and build the one key group that it names, and no other group.
In a command, a bad group stops the command with status 1.
Each ref of a push session names its own namespace: `NAME` is a local ref, and `@ID:NAME` is a ref of the collection `ID`.
The `collection-id` of `[core]` names the local refs, so `@ID:NAME` of that id is the local ref `NAME`.
One session can write local refs and the refs of more than one collection.
`ostrya receive` gives a session the client group that holds the `ssh:NAME` item of the client name.
With no such group, the session gets `ref-denied`.
`ostrya serve` gives a session the client group that holds the item that identified the request.
With no such group, the request gets 403.
The session takes the allow items and the deny items of the group for the namespace of each ref.
A ref of a collection other than the `collection-id` of `[core]` is below `refs/mirrors/ID/`.
`ostrya send` serves the refs that the group of the `ssh:NAME` item reads.
With client groups and no group that holds that item, it writes an error line and exits 1 before it reads its input.
`ostrya serve` takes its settings from the server group, and an option of the command has precedence over the key of its name.

### Server keys {#ostrya-config-1-server-keys}

The keys of `[ex-ostrya server]`.
An option of `ostrya serve` with the name of a key has precedence over the key.
A path in `tls-cert`, `tls-key`, or `tls-client-ca` follows "Paths in keys" of REMOTE KEYS.
A relative path is relative to the repository root, and a relative path with a `..` component is refused.
The read follows a symlink at each component of the path, and refuses a FIFO, a device, a socket, or a directory at the path with no wait for a writer.
A relative path in an option of `ostrya serve` is relative to the current directory.
`ostrya serve` reads each file one time, at start, and refuses a file larger than 1 MiB.
An empty value of `listen`, `trusted-proxy`, `sign-summary`, `tls-cert`, `tls-key`, or `tls-client-ca` is refused.
To get the default, remove the key.
A default in this list is the value that a command takes for an absent key.
The config holds no default of a server key, so `ostrya config get --effective` gives the text of a missing key for a server key that the file does not set.

[`listen` (list of `ADDR:PORT`, default `127.0.0.1:8080`)]{#ostrya-config-1-client-and-server-groups-listen}
:   The addresses to listen on.
    A host name is refused.

[`tls-cert` (string)]{#ostrya-config-1-client-and-server-groups-tls-cert}
:   The PEM certificate chain.
    It needs `tls-key`.

[`tls-key` (string)]{#ostrya-config-1-client-and-server-groups-tls-key}
:   The PEM private key.
    It needs `tls-cert`.

[`tls-client-ca` (string)]{#ostrya-config-1-client-and-server-groups-tls-client-ca}
:   The PEM CA certificates that verify a client certificate.
    It needs `tls-cert` or `trusted-proxy-client-cert`.
    A server with neither of them ignores the key, so a plain HTTP server can use the config of an HTTPS server.
    The server verifies the certificate of the TLS handshake and the certificate that a proxy forwards with these certificates.

[`trusted-proxy` (list of CIDR)]{#ostrya-config-1-client-and-server-groups-trusted-proxy}
:   The peers whose forwarding data the server reads.
    It needs `trusted-proxy-header`.
    From such a peer, the server reads the client address from the header of `trusted-proxy-header`, and walks the hops of the header from the right.
    It skips each hop in a trusted network, and the first other hop is the client address.
    When all hops are trusted, the client is the leftmost hop.
    A hop with no address, for example `unknown`, gives a client with no address, which matches no `net:` item.
    A header that is absent, or that has one line of white space alone, keeps the peer address.
    A header with other text and no hop, for example an `X-Forwarded-For` value of commas alone, gives no address.
    A trusted proxy must set or remove the forwarding header, `X-Forwarded-Proto`, and the header of `trusted-proxy-client-cert` in each request.
    From a peer that is not trusted, the server reads none of these headers.

[`trusted-proxy-header` (`forwarded`, `x-forwarded-for`, or `x-real-ip`)]{#ostrya-config-1-client-and-server-groups-trusted-proxy-header}
:   The one request header from which the server reads the client address of a request from a trusted proxy: `Forwarded` of RFC 7239, `X-Forwarded-For`, or `X-Real-IP`.
    It needs `trusted-proxy`.
    A hop of `Forwarded` is the `for` value of one element.
    A hop of the other two headers is `ADDR`, `IPV4:PORT`, or `[IPV6]:PORT`.
    The request counts as TLS when the trusted proxy reports `https`, in any case: with `forwarded`, in the `proto` of the client hop, and with the other two, in the rightmost value of `X-Forwarded-Proto`.

[`trusted-proxy-client-cert` (string)]{#ostrya-config-1-client-and-server-groups-trusted-proxy-client-cert}
:   The name of the request header that carries the client certificate from a trusted proxy.
    The name is one or more ASCII letters, digits, and the characters ``!#$%&'*+-.^_`|~``.
    It needs `tls-client-ca` and `trusted-proxy`.
    The server percent-decodes the value.
    The value is then a PEM certificate, as nginx `$ssl_client_escaped_cert` gives it, or a base64 DER certificate, as HAProxy `ssl_c_der,base64` and Traefik `passTLSClientCert` give it.
    An empty value is no certificate.
    A value with more than one certificate, for example with a comma, a value that does not parse, and a certificate that `tls-client-ca` does not verify get 403.
    The server uses no intermediate certificate from the proxy, so `tls-client-ca` must hold each intermediate CA.
    From a trusted proxy, this header alone gives the certificate, and the server does not use the certificate of the TLS handshake.
    A request with no such header gives no certificate.

[`proxy-protocol` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-proxy-protocol}
:   Each connection starts with a PROXY protocol v1 or v2 header, before the TLS handshake.
    The source address of the header is the client address.
    A header with no address, for example `UNKNOWN`, keeps the peer address.
    The server closes a connection with no valid header within 30 seconds, and sends no response.
    Each peer that can connect states its own client address in the header, so only the proxy must be able to reach the listener.
    The check of `trusted-proxy` uses the source address of the header, so the server does not read the forwarding headers and the forwarded certificate of a proxy that states the address of its client in the PROXY header.

[`allow-cleartext-credentials` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-allow-cleartext-credentials}
:   Take a bearer or Basic credential on a connection with no TLS.
    A request from a trusted proxy that reports `https` counts as TLS.

[`session-timeout` (integer, 1 or more)]{#ostrya-config-1-client-and-server-groups-session-timeout}
:   The idle time of a push session, in seconds.

[`max-sessions` (integer, 1 or more)]{#ostrya-config-1-client-and-server-groups-max-sessions}
:   The number of push sessions at the same time.

[`parallel-uploads` (integer, 1 to 31)]{#ostrya-config-1-client-and-server-groups-parallel-uploads}
:   The number of object streams of a push session at the same time.

[`body-timeout` (integer, 1 or more)]{#ostrya-config-1-client-and-server-groups-body-timeout}
:   The time in seconds that a response waits for the client to take its next bytes.

[`sign-summary` (list)]{#ostrya-config-1-client-and-server-groups-sign-summary}
:   The key groups whose keys sign each summary that a push writes again, and each summary that a command writes again under `auto-update-summary`.
    A name that occurs two times counts one time.
    `ostrya serve` has no option for the key, because `ostrya receive` reads it too.

A CIDR value, in `trusted-proxy` and in a `net:` item, is `ADDR/LEN` or a bare `ADDR`.
A bare IPv4 address is `ADDR/32`, and a bare IPv6 address is `ADDR/128`.
`LEN` has decimal digits alone, with no sign and no leading zero.
A value with host bits set, for example `10.0.0.1/24`, is refused.
An IPv6 address with a zone id is refused.
An IPv4-mapped IPv6 address is refused, and the IPv4 form names the same network.

### Client keys {#ostrya-config-1-client-keys}

The keys of `[ex-ostrya client "NAME"]`.

[`auth` (list)]{#ostrya-config-1-client-and-server-groups-auth}
:   The authentication items of the group.
    The key is necessary.
    An item that occurs two times counts one time.

[`allow` (list)]{#ostrya-config-1-client-and-server-groups-allow}
:   The allow items, each `[MODES:]PATTERN` for the local refs or `[MODES:]@ID:PATTERN` for the collection `ID` (see "Access modes and patterns").
    Without the key, the group has no right on a ref.

[`deny` (list)]{#ostrya-config-1-client-and-server-groups-deny}
:   The deny items, each `PATTERN` for the local refs or `@ID:PATTERN` for the collection `ID`.

[`tls-accept-claim` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-tls-accept-claim}
:   Read the claims of the client certificate (see "Claims").
    The claims of a namespace replace the allow items and the deny items of the group for that namespace.
    A group with no `tls:` or `tls-sha256:` item refuses the key, with any value.

[`verify` (string)]{#ostrya-config-1-client-and-server-groups-verify}
:   `trust:NAME`, the trust group that verifies each new commit of a ref update that a client builds and pushes.
    The trust group verifies no other commit: no staged parent and no attachment in field 2 of a commit, unless a ref update also takes that commit as its new commit.
    The checksum of an attachment is in field 2 of a commit.
    A new commit is that commit, or binds it through the parent checksums of its history, and the signatures of the new commit cover these checksums.
    Each other value is refused, `off` and `remote:NAME` included.
    The message of `remote:NAME` names the form `trust:NAME`.
    Without the key, the group verifies no signature.

[`allow-unsigned` (boolean)]{#ostrya-config-1-client-and-server-groups-allow-unsigned}
:   Accept a new commit of a ref update that a client builds and pushes, when it has no signature.
    A commit has no signature if its detached metadata holds no blob under `ostree.gpgsigs`, `ostree.sign.ed25519`, `ostree.sign.spki`, and `ostree.sign.dummy`.
    A commit with a signature must verify on each axis of the trust group, also when the key is true, so a signature of an engine that the trust group does not read is refused.
    The default is true without `verify`, and false with `verify`.
    `allow-unsigned=false` needs `verify`.

[`sign` (list)]{#ostrya-config-1-client-and-server-groups-sign}
:   The key groups whose keys sign each new commit of a ref update of the group, and each server commit of the group.
    The keys sign no other commit: no staged parent and no attachment in field 2 of a commit, unless a ref update also takes that commit as its new commit.
    A key that already signed a commit adds no signature.
    A name that occurs two times counts one time.
    An empty value is refused.

[`allow-privileged` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-allow-privileged}
:   In a `bare` repository, accept the setuid and setgid bits, and the extended attributes `security.capability` and `security.selinux`.
    The rule applies to each content object and each dirmeta object that a session receives, also to an object that the repository already holds.
    A session on a `bare` repository needs a server that runs as root.

[`disable-verify-bindings` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-disable-verify-bindings}
:   Skip the check of `ostree.ref-binding` for each ref update of a push session of the group, each tag included.
    A new commit can then have an `ostree.ref-binding` list that does not hold the name of its ref, or an empty list.
    The check of `ostree.collection-binding` stays on, and a commit with no collection binding still goes to the local refs alone.
    A server commit gets no such check, because the server writes its bindings.
    A ref that a push writes under this key can point at a commit whose `ostree.ref-binding` does not hold the name of the ref.
    A pull of such a ref fails without `--disable-verify-bindings`, also a pull by the `ostree` command.
    `ostrya fsck --verify-bindings` reports such a ref.

[`summary` (boolean, default false)]{#ostrya-config-1-client-and-server-groups-summary}
:   Give each authentication item of the group a summary (see "Summaries").
    A group with `tls-accept-claim=true` refuses `summary=true`.

### Authentication items {#ostrya-config-1-authentication-items}

`auth` is a list.
A group matches when one of its items matches.

[`anonymous`]{#ostrya-config-1-client-and-server-groups-anonymous}
:   A request with no credential and no client address match.

[`tls:*`]{#ostrya-config-1-client-and-server-groups-tls}
:   A client certificate that `tls-client-ca` verified.

[`tls:NAME`]{#ostrya-config-1-client-and-server-groups-tls-name}
:   A verified client certificate whose subject holds exactly one CN, of type UTF8String or PrintableString, equal to `NAME` byte for byte.

[`tls-sha256:HEX`]{#ostrya-config-1-client-and-server-groups-tls-sha256-hex}
:   A verified client certificate whose DER bytes have the SHA-256 digest `HEX`.

[`token-sha256:HEX`]{#ostrya-config-1-client-and-server-groups-token-sha256-hex}
:   A bearer token whose SHA-256 digest is `HEX`.
    The digest covers the whole token.

[`basic-sha256:USER:HEX`]{#ostrya-config-1-client-and-server-groups-basic-sha256-user-hex}
:   A Basic credential whose user name is `USER` and whose password has the SHA-256 digest `HEX`.
    The item splits at the last `:`.
    `USER` is not empty and holds no `:` and no control character.

[`ssh:NAME`]{#ostrya-config-1-client-and-server-groups-ssh-name}
:   An ssh session whose client name is `NAME`.

[`net:CIDR`]{#ostrya-config-1-client-and-server-groups-net-cidr}
:   A request whose client address is in `CIDR`.

`HEX` is 64 lowercase hex digits.
`NAME` and `USER` do not start or end with white space.
On a server with no `tls-client-ca`, the `tls:` and `tls-sha256:` items match no request, and the other items of their groups still match.
Two items are the same when their values are equal after the parse, so `net:2001:0db8::/56` and `net:2001:db8::/56` are the same item.

### Access modes and patterns {#ostrya-config-1-access-modes-and-patterns}

An allow item is `[MODES:]PATTERN` for the local refs, or `[MODES:]@ID:PATTERN` for the refs of the collection `ID`.
A deny item is `PATTERN` or `@ID:PATTERN`.
`MODES` comes before `@ID:`.
`ID` is a literal collection id: it passes the collection-id rule and is at most 255 bytes.
The item splits at the first `:` after the `@`.
No item names more than one collection.
`@ID:PATTERN` with the `collection-id` of `[core]` is the same as `PATTERN`.
The items of one namespace give no right in another namespace.

`MODES` is one or more of these letters, each at most one time, in any order, and an item with no `MODES` has the mode `r`:

[`r`]{#ostrya-config-1-client-and-server-groups-r}
:   Read the ref.

[`w`]{#ostrya-config-1-client-and-server-groups-w}
:   Write a commit that the client built to the ref, as a fast-forward.

[`c`]{#ostrya-config-1-client-and-server-groups-c}
:   Let the server make a commit on the branch.

[`t`]{#ostrya-config-1-client-and-server-groups-t}
:   Create the ref as a tag.
    An update with `t` and no `w` creates an absent ref, and gets `ref-mismatch` for a ref that exists, also with the current commit.

[`d`]{#ostrya-config-1-client-and-server-groups-d}
:   Delete the ref.

`w`, `c`, and `t` add `r`, and `d` does not.
`wd` allows a push that is not a fast-forward, when the client sends `--force`.
`cd` allows a server commit with no parent on a branch that exists.

`PATTERN` is a series of parts split at `/`.
Each part is a literal, `*` for exactly one part, or `**` for one or more parts.
For example, `apps/*` matches `apps/web` and does not match `apps/web/db`.
`apps/**` matches both, and neither pattern matches `apps`.
A pattern has no remote part.

The effective rights of a ref are the union of the modes of each allow item of its namespace that matches the ref.
When a deny item of its namespace matches the ref, the ref has no mode.
A push session follows these rules:

- A group opens a push session only when an allow item of any namespace has `w`, `c`, `t`, or `d`.
- Each ref of the session needs `r` in its namespace.
  So a delete needs `r` and `d`, for example the item `rd:PATTERN`.
- An update that writes a commit needs `w` or `t`.
- A server commit needs `c` on its branch.
  The branch and the tags of a server commit are in one namespace.
  A server commit with no parent on a branch that exists needs `cd`, else it is `non-fast-forward`.
  Each tag of a server commit needs `t` or `w`, and a tag that exists gets `ref-mismatch`, also with `w`.
  A bound name of a server commit gets no ref and needs no mode.
  `verify` and `allow-unsigned` do not apply to a server commit.
- A push writes no remote ref, and no `ostree-metadata` in the local refs of a repository with a collection id.
- The `ostree.collection-binding` of a new commit that the client built must name the collection of the namespace of its ref.
  For the local refs, that is the `collection-id` of `[core]`, and in a repository with no collection id, each collection binding is refused.
  A commit with no collection binding passes on a local ref, and is refused on a ref of another collection.
- A new commit that the client built with the key `ostree.ref-binding` must hold the name of its ref in that list, without `@ID:`.
  An empty list holds no name, so it is refused.
  A commit with no such key passes.
  `disable-verify-bindings=true` skips this check.
- The parent chain of a new branch can stop at any depth.
  On a branch that exists, the chain of the new commit must reach the current commit, else the update is `non-fast-forward`.

### Claims {#ostrya-config-1-claims}

A claim is a URI SAN of a client certificate.
A group with `tls-accept-claim=true` reads the claims of the certificate that gives its `tls:` or `tls-sha256:` item.
A claim has one of these forms:

[`ostrya:ref:[MODES:]PATTERN`]{#ostrya-config-1-client-and-server-groups-ostrya-ref-modes-pattern}
:   An allow item of the local refs.

[`ostrya:ref:!PATTERN`]{#ostrya-config-1-client-and-server-groups-ostrya-ref-pattern}
:   A deny item of the local refs.

[`ostrya:ref:[MODES:]@ID:PATTERN`]{#ostrya-config-1-client-and-server-groups-ostrya-ref-modes-id-pattern}
:   An allow item of the collection `ID`.

[`ostrya:ref:!@ID:PATTERN`]{#ostrya-config-1-client-and-server-groups-ostrya-ref-id-pattern}
:   A deny item of the collection `ID`.

The text after `ostrya:ref:` is an allow item of "Access modes and patterns", or `!` and a deny item, and a claim with no `MODES` has the mode `r`.
`MODES` comes before `@ID:`, and `!` comes before `@ID:`.
A claim with `@ID:` of the `collection-id` of `[core]` is a claim of the local refs.

- When the certificate holds one or more claims for a namespace, they replace the allow items and the deny items of the group for that namespace.
  In each other namespace, the items of the group apply.
- `verify`, `allow-unsigned`, `sign`, `allow-privileged`, and `disable-verify-bindings` come from the group.
- A URI whose scheme is not `ostrya`, in any case, has no effect.
- A URI whose scheme is `ostrya`, in any case, and that is no claim refuses the request with 403.
  A claim has the one kind `ref`, and the scheme and the kind are lowercase.
  So a URI that starts with `ostrya:collection:` refuses the request.
  More than 256 such URIs also refuse the request.
  So do a certificate that does not decode, a certificate with more than one subjectAltName extension, and a subjectAltName extension that does not decode.
  Each case has its own reason.
  The server writes an error to standard error that names the SHA-256 digest of the certificate and the URI.

The claims can give more rights than the group, so the CA of `tls-client-ca` grants the rights of each certificate that it signs.
A credential, a `net:` item, and the `anonymous` item take no claims.

### Read access {#ostrya-config-1-read-access}

`ostrya serve` identifies the client of each read of a file and of the ref listing, as it identifies a push.
A read that identifies no item gets 401 or 403 and no file.
`ostrya send` identifies the client of a session by the `ssh:NAME` item of the client name.
The group of the item then gives the read rights:

- `refs/heads/NAME` is in the local refs, and `refs/mirrors/ID/NAME` is in the collection `ID`.
  When `ID` is the `collection-id` of `[core]`, no path under that directory is served, also to a client that reads the local ref `NAME`.
- The server serves such a ref when the group of the item has `r` on `NAME` in its namespace.
  An alias needs `r` on its name and on its target.
- The ref listing holds the local refs that the client reads.
  A request that names the collection refs gets them too: each collection takes the items of the group for that collection.
  The items of two namespaces never combine.
- A directory under `refs/mirrors/` whose name is not a collection id gives no right.
  Its refs are not served, and the ref listing leaves out the directory.
  The server writes one warning that names the directory.
- `refs/remotes/`, each other path under `refs/`, and `extensions/ostrya/` are not served.
- `summary` and `summary.sig` are the files of the summary of the item (see "Summaries").
- Objects, deltas, `config`, and the other files under `extensions/` are served to each identified client.

A path that the client cannot read gets the answer of an absent path: 404 over HTTP, and no file over ssh.
With `tls-accept-claim=true`, the claims of the certificate set the read rights too, and claims that do not parse refuse each read with 403.

### Summaries {#ostrya-config-1-summaries}

An authentication item has a summary when its group has `summary=true`.
Each other item has no summary.
The summary of an item holds the refs that the item reads in each namespace.
The claims of a client certificate do not apply.

`ostrya summary -u` writes the summary of each item under `extensions/ostrya/summary/`, `anonymous` included (see [ostrya-repo(5)](ostrya-repo.5.md)).
It also writes `summary` in the repository root, which holds each ref, whatever the client groups.
The command also writes the access digest of each item: a digest of `collection-id` of `[core]`, and of the allow items, the deny items, and `summary` of the group of the item in each namespace.
So the digest changes when a change to the config can change the refs of the summary.
The group names are not in the digest.
`ostrya summary -u -c` writes the summary of each item alone, and leaves `summary` and `summary.sig` in the repository root as they are.

`ostrya serve` and `ostrya send` serve `summary` and `summary.sig` of the identified item, and never the files in the repository root.
An item with no summary gets the answer of an absent path.
When a change to the config changes the access digest of an item, the summary of the item gets the answer of an absent path until `ostrya summary -u`, and the server writes one error that names the item.

### No client group {#ostrya-config-1-no-client-group}

A repository with no client group has one group, `anonymous`.
It holds the item `anonymous`, has `summary=true`, and gives `r` on each local ref and on each ref of each collection.
No value of `allow` names each collection, so a client group cannot state these rights.

So each client reads each local ref and each mirror ref, and gets the summary of `anonymous`, which holds each ref.
No client opens a push session.
An ssh session of `ostrya send` gets the `anonymous` item in such a repository, whatever its client name, so this group applies to it.
An ssh session of `ostrya receive` uses no `anonymous` item.

### Start checks {#ostrya-config-1-start-checks}

ostrya refuses the config in these cases:

- Two groups carry the same item.
- A value of `tls-cert`, `tls-key`, or `tls-client-ca` is a relative path with a `..` component.
- A group has the key `collection`.
- A group has `tls-accept-claim` and no `tls:` or `tls-sha256:` item.
- A group has `tls-accept-claim=true` and `summary=true`.
- A group has `allow-unsigned=false` and no `verify`.
- The `ID` of an item `@ID:PATTERN` fails the collection-id rule or is longer than 255 bytes.
- A `verify`, `sign`, or `sign-summary` value names a trust group or a key group that does not exist.

`ostrya serve` also refuses to start in these cases.
It runs these checks after each option replaces the key of its name:

- `trusted-proxy-client-cert` is set, and the server has no `tls-client-ca` or no `trusted-proxy`.
- `trusted-proxy` is set, and the server has no `trusted-proxy-header`, or the reverse.
- `tls-cert` is set and `tls-key` is not, or the reverse.
- `--tls-client-ca` is given, and `tls-cert` and `trusted-proxy-client-cert` are not set.

### Trust keys {#ostrya-config-1-trust-keys}

A trust group takes the remote keys `gpg-verify` (default false here), `gpgkeypath`, `sign-verify`, `verification-ENGINE-key`, and `verification-ENGINE-file`.
It also takes the X.509 keys of the `spki` engine: `verification-spki-ca-file`, `verification-spki-intermediates-file`, `verification-spki-eku`, `verification-spki-identity`, `verification-spki-crl-file`, and `verification-spki-revocation`, with the rules and the errors of REMOTE KEYS.
A `verification-ENGINE-key` and a `verification-ENGINE-file` have the form of the remote keys.
A path of `gpgkeypath` and of `verification-ENGINE-file` follows "Paths in keys" of REMOTE KEYS: a relative path is relative to the repository root.
An `spki` key is the base64 of a SubjectPublicKeyInfo DER, and it can hold line breaks.
A `verification-ENGINE-file` holds base64 lines for `ed25519`, and PEM `PUBLIC KEY` blocks for `spki`.
It trusts the keys that it names, and no system key store or keyring.
A trust group reads no file of the system key store: no anchor, no CRL of `crl.x509` or `crl.x509.d/`, and no `revoked.spki`.
So the anchors of the group are the certificates of `verification-spki-ca-file` alone.
`verification-spki-identity` without `verification-spki-ca-file` is refused when ostrya reads the group, with the error `[ex-ostrya trust "NAME"] holds 'verification-spki-identity', and no verification-spki-ca-file: a trust group reads no system anchor`.
A build without the X.509 support of the library refuses a group with an X.509 key.
A push and `ostrya receive --one-way --trust=NAME` check each chain at the system time, and write the CRLs that the check uses to the CRL cache of the repository, also for a commit that they refuse.
A trust group that turns on no check is refused.
`gpgkeypath` without `gpg-verify=true` is refused, and so is `gpg-verify=true` with no `gpgkeypath`.
ostrya reads `gpgkeypath` as it reads the remote key: it reads the raw value, decodes no escape sequence, and splits the value at each `;`.
One `;` at the end of the value gives no entry.
Each other empty entry of `gpgkeypath` is refused when the config is read, and so is an empty value.
An entry of `gpgkeypath` that names neither a file nor a directory is refused, and so are keyrings that hold no certificate.
A relative path of `gpgkeypath` or of `verification-ENGINE-file` with a `..` component is refused when the config is read.
A `verification-ENGINE-key` or `verification-ENGINE-file` key of an engine that `sign-verify` does not select is refused.
`gpg-verify-summary` and `sign-verify-summary` are refused, because a trust group sets a commit policy alone.
A `verification-ENGINE-key` or a `verification-ENGINE-file` of an engine other than `ed25519` and `spki` is refused.
`ostrya config set` refuses each key that a trust group does not take, with the same text, and a bad value of a key, for example `gpg-verify=maybe` or a relative `gpgkeypath` with a `..` component.
It also refuses the X.509 keys with the rules of a remote, for example `verification-spki-ca-file` with no `verification-spki-identity`.
It writes a group that the rules between the keys refuse, for example `gpgkeypath` without `gpg-verify=true`, or `verification-spki-identity` without `verification-spki-ca-file`, so it can set the identity before the CA file.
A trust group checks the new commits of a push that a client group with `verify=trust:NAME` accepts, the commits of a pull from a remote with `trust=NAME`, and the commits of `ostrya pull-local --trust=NAME`.
Thus the keys that `ostrya remote gpg-import NAME` writes to `<repo>/NAME.trustedkeys.gpg` check no commit of a pull with a trust group, from the key `trust` or from `--trust`.
The GPG check of the summary of the remote `NAME` still reads them.
The option `--trust` wins over the key `trust` of the remote that `--remote` names, and needs no `--remote`.
With `--remote`, the refusals of the remote keys beside `trust` apply to that remote, and its summary keys set the check of the summary.
Without `--remote`, the pull checks no summary.

### Signing key keys {#ostrya-config-1-signing-key-keys}

A key group refuses a key of another type, for example `gpg-key` in an `ed25519` group.
`ostrya config set` refuses each key that a key group does not take, a bad `type`, and a relative `secret-key-file`, `certificate-chain-file`, or `crl-file` with a `..` component.
It writes a group with no `type`, a key of another type, an empty key that the type needs, and an empty `certificate-chain-file` or `crl-file`.
ostrya refuses each of these when it reads the key group.

[`type` (string)]{#ostrya-config-1-client-and-server-groups-type}
:   `ed25519`, `spki`, or `gpg`.
    The key is necessary.
    `dummy` is refused.
    The message of a refused type starts with `malformed [ex-ostrya key "NAME"] type value`, and names the type and the reason.

[`secret-key-file` (string)]{#ostrya-config-1-client-and-server-groups-secret-key-file}
:   For `ed25519` and `spki`: a regular file of at most 1 MiB.
    A relative path is relative to the repository root, and a relative path with a `..` component is refused when ostrya reads the key group, in a command and in a program that uses the ostrya library.
    The read follows a symlink, and a FIFO, a device, or a socket at the path is refused.
    For `ed25519`, the file holds exactly one line that is not blank, the base64 of the 64-byte seed and public key.
    For `spki`, the file holds PEM `PRIVATE KEY` blocks, each a PKCS#8 DER of a P-256, a P-384, an Ed25519, an RSA, an ML-DSA, or an SLH-DSA key, as `ostrya sign --keys-file` takes them.
    Each block gives one signing key, in the order of the file.
    An empty file, a file with no block, a block with another label, and a block that holds no valid PKCS#8 key are refused.
    An SLH-DSA key of a small set, a set whose name ends in `s`, signs slowly.
    In a release build on an x86-64 host, a signature takes about 0.18 s with SLH-DSA-SHA2-128s and up to 1.4 s with SLH-DSA-SHAKE-192s.
    A key of a fast set, a name that ends in `f`, signs in less than 0.15 s, and its signature is larger.
    The server signs each push with each key of the group.

[`certificate-chain-file` (string)]{#ostrya-config-1-client-and-server-groups-certificate-chain-file}
:   For `spki`: the X.509 certificate chain of a key of the group.
    It is optional.
    The file is a regular file of at most 1 MiB, and holds the PEM `CERTIFICATE` blocks of one chain: the leaf certificate first, then the intermediate certificates, at most 8 certificates of at most 64 KiB each.
    The key of the leaf certificate must be the key of a `PRIVATE KEY` block of `secret-key-file`.
    The summaries that the groups of `sign-summary` sign carry the chain in the detached-metadata key `ostrya.x509.chains`, if the array does not hold the chain.
    A commit that the group signs for `sign` of a client group, a pushed commit or a server commit, carries the chain too, if the array does not hold the chain.
    A key that signed the commit before makes no signature and adds no chain.
    ostrya validates no chain.
    A path is relative as for `secret-key-file`.
    An empty value, a chain of another key, a file with no block, a block with another label, a block that holds no strict DER certificate, and a leaf key of a type that the spki engine does not have are refused.
    A group of another type refuses the key.
    A build without the X.509 support of the library refuses the key.

[`crl-file` (string)]{#ostrya-config-1-client-and-server-groups-crl-file}
:   For `spki`: the X.509 CRLs that the signatures of the group carry.
    It is optional, also with no `certificate-chain-file`.
    The file is a regular file of at most 1.5 MiB, and holds PEM `X509 CRL` blocks, at most 16 CRLs of at most 1 MiB each.
    The summaries that the groups of `sign-summary` sign carry the CRLs in the detached-metadata key `ostrya.x509.crls`, if the array does not hold them.
    A commit that the group signs for `sign` of a client group, a pushed commit or a server commit, carries the CRLs too, if the array does not hold them.
    ostrya checks no signature of a CRL.
    A path is relative as for `secret-key-file`.
    An empty value, a file with no block, a block with another label, and a block that holds no strict DER CRL are refused.
    A group of another type refuses the key.
    A build without the X.509 support of the library refuses the key.

[`gpg-key` (string)]{#ostrya-config-1-client-and-server-groups-gpg-key}
:   For `gpg`: a selector that names exactly one secret key.

[`gpg-homedir` (string)]{#ostrya-config-1-client-and-server-groups-gpg-homedir}
:   For `gpg`: the GnuPG home directory.
    It is optional.

## Keys without effect {#ostrya-config-1-keys-without-effect}

ostrya keeps these keys and does not use them:

[`[core] disable-xattrs`, `[core] parent`, `[core] default-repo-finders`]{#ostrya-config-1-keys-without-effect-core-disable-xattrs}
:   ostrya does not use these keys.
    The default of `default-repo-finders` is `config;mount`.
    `ostrya config set` checks that `disable-xattrs` is a boolean and `default-repo-finders` is a list.
    It writes `parent` as given, and does not open the path.

[`[core] commit-update-summary`]{#ostrya-config-1-keys-without-effect-core-commit-update-summary}
:   The `ostree` command reads this key as an alias of `auto-update-summary`, and ostrya does not read it.
    `ostrya config get --effective` prints the text of the file for this key and for `parent`.

[`contenturl`, `metalink`, and `custom-backend` of a remote]{#ostrya-config-1-keys-without-effect-contenturl}
:   `ostrya remote add` writes them, and a pull does not read them.

ostrya reads and writes the remote groups of a remotes directory only when the repository has one.
The `ostrya` command finds the directory in the order of "Remotes directory" under REMOTE KEYS: the option `--remotes-config-dir`, the key `remotes-config-dir` of `[ex-ostrya]`, then `/etc/ostree/remotes.d` for the system repository.
A program that uses the ostrya library can also give the directory when it opens the repository.

## Environment {#ostrya-config-1-environment}

[`OSTRYA_SSH_COMMAND`]{#ostrya-config-1-environment-ostrya-ssh-command}
:   The ssh command line.
    It has precedence over the `ssh-command` key.

[`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`]{#ostrya-config-1-environment-aws-access-key-id}
:   The key pair that signs each request to an `s3://` address, and its session token.
    They have precedence over the shared AWS files.

[`AWS_REGION`, `AWS_DEFAULT_REGION`]{#ostrya-config-1-environment-aws-region}
:   The region of an `s3://` address, if `s3-region` is absent.
    `AWS_REGION` has precedence.

[`AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL`]{#ostrya-config-1-environment-aws-endpoint-url-s3}
:   The endpoint of an `s3://` address, if `s3-endpoint` is absent.
    `AWS_ENDPOINT_URL_S3` has precedence.

[`AWS_PROFILE`]{#ostrya-config-1-environment-aws-profile}
:   The profile of the shared AWS files, if `s3-profile` is absent.

[`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`]{#ostrya-config-1-environment-aws-shared-credentials-file}
:   The paths of the shared AWS credentials file and config file.

A profile that `s3-profile` or `--s3-profile` names turns off `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ENDPOINT_URL_S3`, and `AWS_ENDPOINT_URL`.

The commands that read and write a bucket repository at an `s3://` address read the AWS variables: `ostrya pull`, `ostrya push`, `ostrya push-tree`, `ostrya remote init`, `ostrya remote fsck`, `ostrya remote prune`, `ostrya remote refs`, and `ostrya remote summary`.
The `ostrya` command built without its feature `s3` refuses an `s3://` address, and does not read them.

[`http_proxy`, `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY`, `no_proxy`, `NO_PROXY`]{#ostrya-config-1-environment-http-proxy}
:   The proxy of a remote whose `proxy` key is empty or absent.
    ostrya does not read `HTTP_PROXY`.

[`OSTREE_GPG_HOME`]{#ostrya-config-1-environment-ostree-gpg-home}
:   The directory of the global trusted GPG keyrings, in place of `/usr/share/ostree/trusted.gpg.d`.
    A value that names a file that is not a directory is refused when ostrya reads the global keyrings.

## Examples {#ostrya-config-1-examples}

Show the mode of the repository:

```text
ostrya --repo=repo config get core.mode
```

Show the zlib level that ostrya uses, which is the default 6 if `config` does not set it:

```text
ostrya --repo=repo config get --effective archive.zlib-level
```

Read a key of a remote:

```text
ostrya --repo=repo config --group='remote "origin"' get url
```

A remote that pulls over HTTP and pushes over ssh:

```text
[remote "origin"]
url=https://ostree.example.com/repo
push-url=ssh://builder@ostree.example.com/srv/repo
gpg-verify=false
sign-verify=ed25519
verification-ed25519-file=/etc/ostrya/origin.ed25519
```

A client group that reads each ref and pushes the refs below `apps/` with a trusted signature:

```text
[ex-ostrya client "builder"]
auth=ssh:builder
allow=r:**;w:apps/**
verify=trust:release
[ex-ostrya trust "release"]
sign-verify=ed25519
verification-ed25519-file=/etc/ostrya/release.ed25519
```

A client group that reads each local ref, mirrors the refs below `os/` of the collection `com.example.Os`, and cannot read `os/secret` of that collection:

```text
[ex-ostrya client "mirror"]
auth=tls:mirror.example.com
allow=r:**;w:@com.example.Os:os/**
deny=@com.example.Os:os/secret
```

## See also {#ostrya-config-1-see-also}

[ostrya(1)](ostrya.1.md)
