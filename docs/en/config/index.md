# Configuration {#config}

This page is for the operator who reads or changes the settings of a repository.
It describes the file `config`, its groups, the remotes directory, and the
command `ostrya config`. Each key, its values, and its default are in
[ostrya-config(1)](../man/ostrya-config.1.md).

## The config file {#config-file}

Each repository has the file `config` at its root. `ostrya init` writes it. The
file is a key file:

- A line `[GROUP]` starts a group.
- A line `KEY=VALUE` sets a key in the current group.
- A line that starts with `#` is a comment.

A value is a boolean, an integer, a list, or a string. See [Configuration
file](../man/ostrya-config.1.md#ostrya-config-1-configuration-file) in
`ostrya-config(1)` for the syntax of each type. See
[`config`](../man/ostrya-repo.5.md#ostrya-repo-5-layout-repo-config) in
`ostrya-repo(5)` for the place of the file.

The `ostree` command reads the same file. The groups whose names start with
`ex-ostrya` are Ostrya extensions, and the `ostree` command ignores them. See
[Configuration keys of Ostrya](../format/extensions/config-keys.md) for the
groups and keys that only Ostrya reads.

## The groups {#config-groups}

The keys are in these groups:

- `[core]`: the mode, the collection id, the sync, the locks, and the summary
  update. See [Core keys](../man/ostrya-config.1.md#ostrya-config-1-core-keys).
- `[archive]`: the compression level of an `archive` repository. See [Archive
  keys](../man/ostrya-config.1.md#ostrya-config-1-archive-keys).
- `[ex-integrity]`: the fs-verity seal of each loose object that is a regular
  file. See [Integrity
  keys](../man/ostrya-config.1.md#ostrya-config-1-integrity-keys).
- `[remote "NAME"]`: the address, the signature checks, TLS, and the push
  settings of one remote. See [Remote
  keys](../man/ostrya-config.1.md#ostrya-config-1-remote-keys).
- `[ex-ostrya]`: the weak refs of a prune, the detached metadata of a transfer,
  and the remotes directory. See [Extension
  keys](../man/ostrya-config.1.md#ostrya-config-1-extension-keys).
- `[ex-ostrya server]` and `[ex-ostrya client "NAME"]`: the settings of the
  server and the access of each client. See [Client and server
  groups](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups).
- `[ex-ostrya trust "NAME"]`: a set of trusted keys. See [Trust
  keys](../man/ostrya-config.1.md#ostrya-config-1-trust-keys).
- `[ex-ostrya key "NAME"]`: a signing key of the server. See [Signing key
  keys](../man/ostrya-config.1.md#ostrya-config-1-signing-key-keys).

Ostrya accepts the keys `disable-xattrs`, `parent`, `default-repo-finders`, and
`commit-update-summary` of `[core]`, and keeps them in the file. It does not use
them. It also does not use the keys `contenturl`, `metalink`, and
`custom-backend` of a remote. See [Keys without
effect](../man/ostrya-config.1.md#ostrya-config-1-keys-without-effect).

## The remotes directory {#config-remotes-dir}

A remote can also be in a `.conf` file of the remotes directory of the
repository. The `ostrya` command selects the directory in this order:

1. The global option
   [`--remotes-config-dir`](../man/ostrya.1.md#ostrya-1-opt-remotes-config-dir).
2. The key
   [`remotes-config-dir`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-remotes-config-dir)
   of `[ex-ostrya]`.
3. `/etc/ostree/remotes.d`, for the system repository `/ostree/repo`.

`ostrya remote add` writes a new remote into the remotes directory of the
repository when these two conditions are true:

- The repository has a remotes directory.
- The key
  [`add-remotes-config-dir`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-add-remotes-config-dir)
  of `[core]` is true in effect.

In each other case, `ostrya remote add` writes the remote into `config`.

The key `add-remotes-config-dir` is true in effect in these cases:

- `config` sets the key to true.
- `config` does not set the key, and the repository is the system repository
  with no `--remotes-config-dir`.

In each other case, the key is false in effect. See [Remotes
directory](../man/ostrya-config.1.md#ostrya-config-1-remotes-directory) for the
rules of the read and the write.

A file system that does not tell apart names that differ only in letter case or
in Unicode normalization, such as APFS by default on macOS, keeps `origin.conf`
and `Origin.conf` in one file. On such a file system, `ostrya remote add`
refuses the remote `Origin` when the remotes directory holds `origin.conf`, and
writes nothing. The error names the two files. A file system that stores each
name in one Unicode normalization, such as HFS+, stores a composed character in
the decomposed form. On such a file system, `ostrya remote add` refuses a remote
whose file name the file system stores in another form, and removes the new
file. The error names the file and its stored name.

A file system that does not tell apart names that differ only in letter case,
such as APFS by default on macOS, keeps two keyrings in one file. An example is
the keyrings `origin.trustedkeys.gpg` and `Origin.trustedkeys.gpg`. The file
`origin.trustedkeys.gpg` is not the keyring of the remote `Origin`. Thus, a
signature check of `Origin` and `ostrya remote gpg-list-keys Origin` refuse that
file in the remotes directory and at the repository root. The error names the
two files. At the repository root, `ostrya remote gpg-import Origin` also
refuses the file, and `ostrya remote delete Origin` keeps it.

## Paths in keys {#config-paths}

The keys that name a file take an absolute or a relative path, for example
`gpgkeypath`, `tls-ca-path`, and `secret-key-file`. A relative path in `config`
is relative to the repository root. A relative path in a `.conf` file of the
remotes directory is relative to that directory. Ostrya refuses a relative path
with a `..` component. See [Paths in
keys](../man/ostrya-config.1.md#ostrya-config-1-paths-in-keys).

## Read and write a value {#config-read-write}

The command `ostrya config` has these operations:

- `ostrya config get` prints the text of a key in the file.
- `ostrya config get --effective` prints the value that Ostrya uses. For a key
  that the file does not set, this value is the default of the key.
- `ostrya config set` and `ostrya config unset` change one key and write the
  whole file again. The write removes the comments and the blank lines.

See [ostrya-config(1)](../man/ostrya-config.1.md).

Give a key as `GROUP.KEY`. If the name of the group is in quotes, give the group
with [`--group`](../man/ostrya-config.1.md#ostrya-config-1-opt-group). Then give
the bare key name.

## Refused values {#config-refused}

`ostrya config set` and `ostrya config unset` check the edited file before the
write. If the check fails, the command exits 1 and writes nothing. The check
parses each key that Ostrya defines. It refuses a key of a server, client,
trust, or key group that Ostrya does not define. Outside these groups, the check
ignores a group or a key that Ostrya does not define.

When Ostrya opens a repository, it checks
[`repo_version`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-repo-version),
[`mode`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-mode), the escape
sequences of
[`collection-id`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-collection-id),
and
[`remotes-config-dir`](../man/ostrya-config.1.md#ostrya-config-1-extension-keys-remotes-config-dir).
A bad value of one of these keys makes each command fail. Each command reads the
other keys when it needs them. A bad value of such a key makes that command
fail.

`ostrya config` cannot correct a bad value of these keys:

- `repo_version`, `mode`, `remotes-config-dir`, and the escape sequences of
  `collection-id`, because Ostrya refuses the bad value when it opens the
  repository.
- [`fsync`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-fsync),
  [`locking`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-locking), and
  [`lock-timeout-secs`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-lock-timeout-secs),
  because `ostrya config` reads them before it writes.

Correct such a value with an editor. See [Configuration
file](../man/ostrya-config.1.md#ostrya-config-1-configuration-file).

If a value starts with `-`, put `--` before the value, for example `set
core.lock-timeout-secs -- -1`. Without `--`, `ostrya config` reads the value as
an option and refuses it.

## Example {#config-example}

This example reads and writes the keys of an `archive` repository. Run the
commands in an empty working directory.

1. Make a repository:

   ```sh
   ostrya init --repo=repo --mode=archive
   ```

2. Read the mode. `ostrya init` writes `archive` as `archive-z2`:

   ```sh
   ostrya config --repo=repo get core.mode
   ```

   ```text
   archive-z2
   ```

3. Read the compression level. The file does not set the key, so `get` fails and
   `get --effective` prints the default:

   ```sh
   ostrya config --repo=repo get archive.zlib-level
   ostrya config --repo=repo get --effective archive.zlib-level
   ```

   ```text
   error: Key file does not have group “archive”
   6
   ```

4. Set the compression level, and read it again:

   ```sh
   ostrya config --repo=repo set archive.zlib-level 9
   ostrya config --repo=repo get archive.zlib-level
   ```

   ```text
   9
   ```

5. Try to set a value that is not a boolean. The command refuses it and writes
   nothing:

   ```sh
   ostrya config --repo=repo set core.fsync maybe
   ```

   ```text
   error: keyfile: value 'maybe' for core.fsync is not a boolean
   ```

6. Set a negative value. Without `--`, the command refuses the value:

   ```sh
   ostrya config --repo=repo set core.lock-timeout-secs -1
   ```

   ```text
   error: unexpected argument '-1' found

     tip: to pass '-1' as a value, use '-- -1'

   Usage: ostrya config [OPTIONS] [OPERATION] [ARGS]...

   For more information, try '--help'.
   ```

   With `--`, the command writes the value:

   ```sh
   ostrya config --repo=repo set core.lock-timeout-secs -- -1
   ostrya config --repo=repo get --effective core.lock-timeout-secs
   ```

   ```text
   -1
   ```

7. Show the file:

   ```sh
   cat repo/config
   ```

   ```text
   [core]
   repo_version=1
   mode=archive-z2
   lock-timeout-secs=-1

   [archive]
   zlib-level=9
   ```

## Environment variables {#config-environment}

These environment variables change the work of the commands:

- `OSTREE_REPO` names the repository when the command has no
  [`--repo`](../man/ostrya.1.md#ostrya-1-opt-repo) and the current directory is
  not a repository. See
  [ostrya(1)](../man/ostrya.1.md#ostrya-1-environment-ostree-repo).
- `OSTRYA_SSH_COMMAND`, the AWS variables, the proxy variables, and
  `OSTREE_GPG_HOME` apply to a transfer and to GPG verification. See
  [Environment](../man/ostrya-config.1.md#ostrya-config-1-environment) in
  `ostrya-config(1)`.
- `OSTRYA_MOUNTD_SOCKET` names the socket of the mount daemon. See
  [mount.ostrya(8)](../man/mount.ostrya.8.md#mount-ostrya-8-environment-ostrya-mountd-socket)
  and
  [ostrya-container(1)](../man/ostrya-container.1.md#ostrya-container-1-environment-ostrya-mountd-socket).

## Reference {#config-reference}

- [ostrya-config(1)](../man/ostrya-config.1.md): each key, its value, its
  default, and the command `ostrya config`.
- [ostrya(1)](../man/ostrya.1.md): the global options and `OSTREE_REPO`.
- [ostrya-repo(5)](../man/ostrya-repo.5.md): the place of `config` and of the
  remotes directory.
- [Configuration keys of Ostrya](../format/extensions/config-keys.md): the
  groups and keys that only Ostrya reads.
