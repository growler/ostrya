# Configuration keys of Ostrya {#format-extensions-config-keys}

These groups and keys are extensions of Ostrya:

- the `[ex-ostrya]` group, the server group, the client groups, the trust
  groups, and the key groups;
- 15 keys of a `[remote "NAME"]` group: `push-url`, `push-branches`,
  `pull-branches`, `ssh-command`, `receive-command`, `push-token-file`,
  `push-user`, `pull-url`, `send-command`, `mirrored-collection-ids`, `trust`,
  `s3-region`, `s3-endpoint`, `s3-addressing`, and `s3-profile`.

The `ostree` tool defines none of them and reads none.

`ostrya-config(1)` states each key, its type, its default, its precedence, each
refusal, and the operations that read it. In `ostrya-config(1)`, the sections
"EXTENSION KEYS" and "CLIENT AND SERVER GROUPS" state the groups. The section
"REMOTE KEYS" states the keys of a remote. In [Credential
files](credential-files.md), the section [The push token file of a
client](credential-files.md "The push token file of a client") states the
grammar of the file that `push-token-file` names.

These operations read the groups and keys of Ostrya:

- The receive path of a server reads the client groups, the server group, the
  trust groups, and the key groups from `<repo>/config`. It also reads
  `[ex-ostrya] keep-detached-related` and `[core] auto-update-summary` from
  `<repo>/config`.
- A pull from a remote with the key `trust` reads the one trust group that the
  key names.
- A pull with `PullOptions::trust_group` reads the one trust group that the
  field names, and does not read the key `trust`. `ostrya pull-local
  --trust=NAME` sets this field.
- `TrustedKeys::from_trust_group` reads the one trust group that its argument
  names.
- `SigningKey::from_key_group` reads the one key group that its argument names.
- `Repo::regenerate_summaries_if_configured` reads `[core] auto-update-summary`.
  If the key is true, the function also reads the client groups, the server
  group, and each key group that `sign-summary` names.

The key `[ex-ostrya] remotes-config-dir` names the remotes directory of the
repository: a directory of `.conf` files that hold remotes. When the library
creates a repository with a remotes directory, it writes the key into the new
`config`:

- For a path value (`RemotesDir::Path`), the key holds the path as given. A path
  value is absolute. The library refuses a relative path value.
- For an in-repository value (`RemotesDir::InRepo`), the key holds the relative
  path as given. The library refuses an in-repository value with a `..`
  component.
- For a descriptor value (`RemotesDir::Fd`), the library writes no key.

`ostrya init --remotes-config-dir=PATH` writes the key with the absolute form of
PATH. If PATH is relative, the command makes it absolute against its working
directory with `std::path::absolute`. This function resolves no symlink.

Each open of the repository reads the key, except an open in the strict open
mode. The open selects the remotes directory in this order:

1. the directory that the program gives through the library;
2. the key;
3. the default directory that the program gives;
4. no directory.

An absolute value of the key names a path. A relative value names a path
relative to the repository directory. The open refuses an empty value and a
relative value with a `..` component, also when the program gives a directory.
The open accepts an absolute value with a `..` component.

The open reads the key only at the open. Thus a change of the key takes effect
at the next open. The `ostrya` command gives `--remotes-config-dir` as the
directory of the program, and `/etc/ostree/remotes.d` as the default directory
for the system repository ([Config file (`<repo>/config`, GKeyFile /
INI)](../object-store-layout.md "Config file (`<repo>/config`, GKeyFile / INI)")).

The open reads the `.conf` files of the selected directory, by the rules of
`ostrya-config(1)`, "Remotes directory". `RepoConfig::sections` of the remote
group gives the remotes of `config` first, then the remotes of each file in the
byte order of the file names. `Section::source` gives the file that holds a
remote. The open refuses a remote name that two sources define.

The `ostree` tool ignores the key.

The tool gives no meaning to a quote in a group name. Thus Ostrya splits the
name of a group itself. The server group has the exact name `ex-ostrya server`.
The name of each other group starts with one of the literal prefixes `ex-ostrya
client "`, `ex-ostrya trust "`, and `ex-ostrya key "`, with one space between
the words. After the prefix, the quoted part and a `"` end the name.

Ostrya refuses each other group name that starts with `ex-ostrya `. For
`[ex-ostrya receive]` and `[ex-ostrya receive "PATTERN"]`, the message of the
refusal names `[ex-ostrya client "NAME"]`. `ostrya-config(1)`, "CLIENT AND
SERVER GROUPS", states the refusals of a group name. [Ref
patterns](ref-patterns.md) states the grammar of a pattern of an allow item and
of a deny item.

No key changes the encoding or the checksum of an object.
`keep-detached-related` and the key `sign` of a client group change the bytes of
a `.commitmeta` file. The commit checksum does not cover detached metadata. Thus
these keys change no commit checksum.

Observed behavior: the tool keeps the `[ex-ostrya]` group and the groups whose
names start with `ex-ostrya `, and ignores them.

- `commit` and `prune --refs-only` exit 0 and act as they do without the groups.
- `refs`, `fsck`, and `summary -u` exit 0 and write nothing to standard error.
  `summary -u` writes `summary`.
- `config get` (dotted and with `--group`), `config set`, `remote list`, and
  `remote list -u` exit 0. `config get` prints a value as written, for example
  the list `app.roots;app.other;`. `config set` keeps each group and its keys in
  order. `remote list` shows no such group as a remote.
- Dotted `config get` splits `GROUP.KEY` at the first `.`. So `config
  --group=GROUP get KEY` reads a key of a group whose pattern holds a `.`.

Observed behavior: the tool keeps the push and pull keys of a remote, and
ignores them. The keys form three sets:

- the ssh push keys: `push-url`, `ssh-command`, and `receive-command`;
- the token keys: `push-user` and `push-token-file`;
- the pull keys: `pull-url` in the ssh form or the scp form, and `send-command`.

In each observation, the remote also has an HTTP `url`:

- With each set, `remote list -u` and `remote show-url` print the `url`. `config
  get` prints each key as written. `config set` rewrites `config` and keeps the
  keys in order. Each of these commands exits 0.
- With the token keys or the pull keys, `config set` also keeps the keys as
  written. `pull` fetches the commit from `url`, and `fsck` then passes. With
  the pull keys, `remote refs` and `remote summary` also exit 0. No command
  writes a diagnostic to standard error.
- With the token keys, no system call of `remote list -u`, `remote show-url`, or
  `pull` names the token file.
- With the pull keys, no system call of `remote list -u`, `remote show-url`, or
  `pull` names the ssh address or the `send-command` value. The pull runs no
  other program.

Observed behavior: the tool keeps the remote key `trust` and ignores it. A
`pull` from a `file://` URL and a `pull-local --remote=NAME` import an unsigned
commit in each of these cases:

- `trust=grp`, with the group `[ex-ostrya trust "grp"]`;
- `trust=grp`, without the group;
- `trust=`.

## Paths in keys

These keys name a file:

- of a remote: `gpgkeypath`, `verification-ENGINE-file`, `tls-ca-path`,
  `tls-client-cert-path`, `tls-client-key-path`, and `push-token-file`;
- of a trust group: `gpgkeypath` and `verification-ENGINE-file`;
- of a key group: `secret-key-file`, `certificate-chain-file`, and `crl-file`;
- of `[ex-ostrya server]`: `tls-cert`, `tls-key`, and `tls-client-ca`.

A path is absolute, or relative to a base:

- A relative path in `<repo>/config` is relative to the repository root.
- A relative path in a `.conf` file of the remotes directory is relative to that
  directory. This rule applies to each form of the directory: a path value, an
  in-repository value, and a descriptor value. A message names such a file as
  the path of the directory joined with the value. For a descriptor value, the
  message names the file as the value alone. An empty value names no file. An
  empty value of a key of a remote in `<repo>/config` also names no file.
- A path of a caller, for example the option `--tls-ca-path` of `ostrya push` or
  the option `--tls-cert` of `ostrya serve`, is relative to the working
  directory. The `ostrya` command makes each such option absolute against the
  working directory before the library reads it. A `..` component stays in the
  path, and the command does not refuse the option.

Ostrya refuses a relative path with a `..` component. The check reads the text
of the path alone. Ostrya accepts an absolute path with a `..` component.

The read follows a symlink at each component of the path, also to a path outside
the repository. The read opens a file with `O_NONBLOCK`. Then it refuses each
file that is not a regular file. Thus a FIFO, a device, or a socket at the path
fails the read and does not block it. A directory entry of `gpgkeypath` is the
exception ([GPG](../signing.md "GPG") in [Signing details](../signing.md)).
`ostrya-config(1)`, [Paths in keys](config-keys.md "Paths in keys"), states the
rules and the refusals.

The `ostree` tool resolves a relative path of the keys of a remote against its
working directory, and accepts a `..` component.
