# Ostrya -- Design Decisions

This document records the design decisions of the port and the alternatives that
were rejected, with the reason for each. The on-disk format is in
`en/format/index.md`. The observed behavior of the `ostree` command is in
`conformance/cli-behavior.md`, and each difference from it is in
`conformance/cli-surface.md`. The rustdoc of each crate documents the API.

## Dependency policy

The port is pure Rust. The Rust crate ecosystem is in scope, and C libraries are
excluded. `CLAUDE.md`, "Goals", states the two exceptions: `liblzma` for xz, and
PCRE2 in the `ostrya-cli` binary alone. Each is built from source and linked
statically under its feature, and needs no C runtime beyond the libc that `std`
links.

These C libraries are excluded, with the Rust path that replaces each:

- `openssl-sys` -- TLS through `rustls` with the `rustls-graviola` provider, and
  the spki signatures through `p256`, `p384`, `rsa`, `ed25519-dalek`, `ml-dsa`,
  and `slh-dsa`.
- `libgpg-error` and `gpgme` -- GPG signing through the system `gpg` binary, and
  GPG verification through the `pgp` crate.
- `libcurl` and `libsoup` -- HTTP through `hyper`.
- `libarchive` -- tar through `smol-tar`.
- `libcomposefs` -- composefs images through `ostrya-composefs`.
- `glib` -- GVariant through `ostrya-gvariant`, and the key file through
  `ostrya-core`.

Two CI steps in `.github/workflows/ci.yml` hold the rules over the whole graph.
One step holds the permissive-license rule. The other step fails on a package
that declares a `links` key and is not on its allowlist. The comments of the two
steps state their rules.

## Foundation crates

The workspace crates take these external crates directly. `CLAUDE.md`,
"Authorized crates", lists the terms of each crate that has a written
authorization, and `dependencies.md` holds the record of each one.

- `rustix` -- the syscalls that a portable async file API cannot express:
  fd-relative open, stat, link, rename, readlink and mkdir, xattrs, statx,
  statvfs, FICLONE, O_TMPFILE with linkat, record locks, and fsync and syncfs.
- `smol` -- the default runtime backend, in `ostrya-rt` alone.
- `tokio` -- the optional runtime backend, in `ostrya-rt` alone.
- `futures-io` and `futures-lite` -- the async traits and the combinators that
  the library is written against.
- `pin-project-lite` -- pin projection for the stream wrapper types.
- `sha2` -- SHA-256, for object checksums, for fs-verity digests, and for the
  SigV4 signer of the `s3` feature of `ostrya-remote`.
- `hmac` -- HMAC-SHA256 for the SigV4 signer, in `ostrya-remote` under its `s3`
  feature. See "SigV4 and the AWS credentials".
- `miniz_oxide` -- the raw DEFLATE encoder of archive-mode content objects.
  `ostrya-core` takes it directly, so the stored `.filez` bytes for a given
  `[archive] zlib-level` are the same under each feature set. The golden SHA-256
  vectors in `crates/ostrya-core/src/deflate.rs`, one for each level from 1 to
  9, fail the test suite if a new version writes other bytes.
- `async-compression` -- streaming DEFLATE inflate of archive-mode content
  objects, and streaming xz of static-delta parts.
- `liblzma` -- the xz codec behind `async-compression`.
- `bsdiff` -- bspatch stream generation for static deltas. It has no
  dependencies and no `unsafe`. The port reads the streams with its own bspatch.
- `smol-tar` -- async tar import and export.
- `ed25519-dalek` -- the ed25519 sign engine and the Ed25519 key type of the
  spki sign engine, in `ostrya-sign`.
- `p256` -- the spki sign engine, in `ostrya-sign`.
- `pgp` -- OpenPGP keyring parsing and signature verification, in `ostrya-sign`
  under the feature `gpg`.
- `hyper` -- the HTTP/1.1 and HTTP/2 engine of `ostrya-fetch` and
  `ostrya-server`. Both crates take version 1.11.1 or later. Version 1.11.0 can
  keep the last chunk of a response body in its write buffer when the first poll
  of the body is pending, and then the response does not end.
- `rustls`, `rustls-graviola`, `futures-rustls`, `rustls-native-certs` and
  `rustls-pemfile` -- TLS. See "TLS stack".
- `url` and `pkcs8` -- in `ostrya-fetch`.
- `getrandom` -- in `ostrya-server`.
- `x509-cert` -- in `ostrya-server`, and in `ostrya-sign` under the feature
  `x509`.
- `rustls-webpki` and `rustls-pki-types` -- the path check of the X.509 chains
  of the spki engine, in `ostrya-sign` under the feature `x509`. See "X.509
  certificate chains".
- `thiserror` -- the error types.
- `libc` -- in `ostrya-sys`, `ostrya-remote` and `ostrya-sign`.
- `clap` -- command-line parsing, in `ostrya-cli`, `ostrya-mountd`, and
  `ostrya-container`.
- `pcre2` -- the `commit --tar-pathname-filter` expression, in `ostrya-cli`
  alone. See "The expression engine of `--tar-pathname-filter`".
- `indicatif` -- the progress bar of `push` and `push-tree`, in `ostrya-cli`.
- `serde` and `serde_json` -- the parser of an OCI image configuration, in
  `ostrya` under the feature `oci`. See "The OCI image configuration".
  `serde_json` also reads and writes the JSON arrays of the entrypoint, in
  `ostrya-container`. See "The container launcher".

## The repository lock

The lock on `<repo>/.lock` is a classic `fcntl` record lock (`F_SETLK`, through
`rustix::fs::fcntl_lock`). The open of a lock file and each record lock call go
through the lock primitives of `repo_fs` (`crates/ostrya/src/repo_fs/lock.rs`).
An OFD lock was rejected: `rustix` does not expose the OFD commands, and a raw
OFD call needs the `libc` crate and `unsafe` code.

A record lock and an OFD lock share one lock space. Thus the port and the
`ostree` command exclude each other on the same repository. This was verified in
both directions: each side held its lock while the other side tried to get the
lock.

A record lock belongs to the process, and the kernel releases it when the
process closes any descriptor of the file. Thus a process-global registry, keyed
by the `(device, inode)` of the lock file, keeps one descriptor and one
reference count for each repository. The probe of the registry reads the
`(device, inode)` of the lock file with no follow, so a symlink at a lock file
never matches a registered lock. `crates/ostrya/src/lock.rs` documents the
registry.

## The reap schedule of `tmp/`

A transaction start can reap `tmp/`. The reap lists `tmp/` and runs one or more
syscalls for each entry, so its time grows with the number of entries. It keeps
in memory only the names of the `staging-*` directories and of the aged entries.
Each repository handle keeps a reap schedule, and all clones of the handle share
it:

- The handle reaps at its first transaction start.
- After that, it reaps at a start only when `min(max(tmp-expiry-secs, 0), 300)`
  seconds have passed since its last reap.
- With `tmp-expiry-secs` of 0 or less, each transaction start reaps.

The schedule is a field of the shared state of the handle. Separate opens of one
repository keep separate schedules. The time comes from `Instant`, which does
not count the time that the system is suspended. The handle records the time of
a reap before the listing. After a listing that fails, or that stops before its
end, the next reap waits for the interval. The reap gives no error to the
transaction. On Linux, the start reads the boot id for the name prefix before it
claims the reap. A failed read of the boot id then fails the start before the
listing and keeps the reap due. The cache of the prefix holds only a prefix that
was read with success.

Rejected alternatives:

- One reap for each handle, at its first transaction start alone. A long-lived
  server keeps one handle, and it then never reaps again.
- An interval equal to `tmp-expiry-secs`, with no upper limit. With the default
  of 86400, a staging tree that a crashed transaction leaves can hold disk space
  for a day in a server.
- A fixed interval with no relation to `tmp-expiry-secs`. A value of 0 then does
  not give a reap at each transaction start.
- A process-global map of the reap times, keyed by repository. The map grows
  with each repository that the process opens, and each start needs one more
  `stat` to find the key.
- A record of the time after a reap that succeeds. A listing that fails at each
  start, for example with `EACCES`, then lists `tmp/` at each start.
- A new config key for the interval, or a public call that reaps. The schedule
  above needs neither.

## The resolve rule of a repository path

Each file operation on a path inside a repository is a primitive of the module
`repo_fs` of `ostrya` (`crates/ostrya/src/repo_fs.rs`). Each open of a path
below a `RepoDir` is one `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`,
relative to the descriptor of the `RepoDir`. The opens of a tree removal also
have `RESOLVE_NO_XDEV`, so the open of a mount point gives `EXDEV`, and the
removal does not go into a mount. The tree removal goes up one level with an
`openat` of `..`. It then compares the device and the inode of that directory
with the directory that it left. A listing opens `.` of its directory with
`openat`, and an anonymous temp file is an `openat` of `.` with `O_TMPFILE`.

The calls that have no `openat2` form follow no symlink in the repository:

- `unlinkat`, `renameat`, `renameat2`, `mkdirat`, and `linkat` act on the leaf
  in its parent directory. One `openat2` opens the parent. A path of one
  component has the `RepoDir` as its parent. The source of a publish is a temp
  name in the temp home. `unlinkat`, `renameat`, and `renameat2` act on a
  symlink at the leaf itself. `linkat` has no `AT_SYMLINK_FOLLOW`, so it links a
  symlink as the symlink itself.
- The link of an anonymous temp file is one `linkat` with `AT_SYMLINK_FOLLOW`.
  Its source is the path of the file descriptor in `/proc/self/fd`, and its
  destination is the leaf in the parent directory.
- `statx` and `readlinkat` of a path of one component are one call relative to
  the `RepoDir`. `statx` has `AT_SYMLINK_NOFOLLOW`, and `readlinkat` reads the
  symlink at the leaf.
- `RepoDir::lstat` and `RepoDir::read_link` of a path of more than one
  component, and each read of a symlink object, open the leaf itself. The open
  is one `openat2` with `O_PATH|O_NOFOLLOW`. Then one `statx` with
  `AT_EMPTY_PATH`, or one `readlinkat` with an empty path, acts on that
  descriptor.
- Each other `statx` acts on an open descriptor with `AT_EMPTY_PATH`, or on one
  name with `AT_SYMLINK_NOFOLLOW`, relative to the directory that holds the
  name.
- `symlinkat` and `fchownat` act on a temp name of one component in the temp
  home of the kind, which is `tmp/` or the directory of the kind. `fchownat` has
  `AT_SYMLINK_NOFOLLOW`.
- `llistxattr`, `lgetxattr`, and `lsetxattr` read and write the xattrs of a
  symlink through the path `/proc/self/fd/<dir>/<leaf>`. `<dir>` is the
  descriptor of the parent directory or of the temp home.

A primitive refuses a `..`, `.`, or empty component, and an absolute path, from
the text of a path below a `RepoDir`, before the call. The primitives have no
fallback to `openat`. `ENOSYS` and an `EPERM` from a seccomp filter fail the
call. A kernel older than Linux 5.6 is not a target.

`link_xattrs_at` reads the xattrs of an entry in a tree outside the repository
below a plain descriptor, for example the source tree of a commit. It reads
through the path `/proc/self/fd/<dir>/<name>` with no path rule.

A symlink in a repository can be at these locations alone:

- a ref alias in `refs/`;
- a symlink object in `objects/<xx>/` of the modes `bare` and `bare-user-only`;
- the staged copies of these entries in `tmp/`.

The port reads such a symlink with `readlinkat`, and the kernel never follows
it. An alias resolves by the alias rule of `en/format/object-store-layout.md`,
"Ref files". Each other symlink fails the operation. This includes a symlink at
a fixed name of the layout, for example `objects`, `refs/heads`, `tmp`,
`deltas`, or `config`.

These paths follow a symlink:

- The path of the repository root. The caller names it, and `RepoDir::open_root`
  follows a symlink at each component.
- A keyring file at the root. Its open follows a symlink at the file name.
- The paths that a config names, and the remotes directory. Each follows a
  symlink at each component. "The read of the remotes directory" states the
  rule.

A `RepoDir` holds a descriptor that it opens with
`O_RDONLY|O_DIRECTORY|O_CLOEXEC`, its kind, its path relative to the root, and
the context of the repository. No caller keeps the descriptor of a fan-out
directory between calls.

The rule has a cost. An `lstat` of a path of more than one component is one
`openat2` with `O_PATH|O_NOFOLLOW`, one `statx` with `AT_EMPTY_PATH`, and one
`close`. An `exists` of such a path is one `openat2` with `O_PATH|O_NOFOLLOW`
and one `close`. A path of one component costs one `statx` with
`AT_SYMLINK_NOFOLLOW`. On btrfs with a warm cache, an `exists` of an object
takes 793-871 ns for a present entry and 398-469 ns for an absent entry. One
`statat` of the same path, with no resolve rule, takes 514-557 ns and 246-321
ns.

These alternatives were rejected:

- A walk of opens with `O_PATH|O_NOFOLLOW`, one for each component. It takes one
  open and one close for each component, and each caller must apply the `..`
  rule.
- A follow at the fixed names of the layout. A symlink at `objects`,
  `refs/heads`, `tmp`, `deltas`, or `config` then takes writes and removals
  outside the repository. For example, a prune of the delta indexes unlinks
  files in the target of a symlinked fan-out directory. The `ostree` command
  follows such names (`conformance/cli-surface.md`, "Global conventions").
- A fallback to `openat` with `O_NOFOLLOW`. It gives two rules, and it cannot
  refuse a symlink at a component before the last.
- The rule in the strict open mode alone. It gives two rules for one path.
- Kept descriptors of the fan-out directories, as a table for each walk, each
  load, or each batch. Many transactions in one process can then use all the
  descriptors of the process.
- One `statx` of `xx/leaf` relative to `objects/` with `AT_SYMLINK_NOFOLLOW`.
  `statx` has no `RESOLVE_*` flags, and it follows a symlink at the fan-out
  directory.
- A follow of an alias by the kernel at a read. It reads an absolute target, a
  target outside `refs/`, and a chain of aliases.
- `getxattrat` and `setxattrat` (Linux 6.13) for the xattrs of a symlink.
  Kernels from Linux 5.6 are a target, so the module reads and writes these
  xattrs through `/proc/self/fd/<parent>/<leaf>`.

The last paragraph of "The options of an open and of a create" states the open
of `objects` and the reads that do not depend on the open mode.

Each read and write of the summaries of the client groups refuses a symlink at
`extensions/`, `extensions/ostrya/`, and `extensions/ostrya/summary/`. A symlink
there makes a write or a removal reach a file outside the repository. Each open
of these paths is one `openat2` with `RESOLVE_BENEATH` and
`RESOLVE_NO_SYMLINKS`: one for `extensions/`, one for the directory below it,
and one for a file. The error names the path of the open, relative to the
repository root: `invalid format: PATH passes through a symlink; ostrya refuses
a symlink in the repository`. The read of a summary is one `openat2` of the path
of the file, with `O_NONBLOCK`, and one `statx` of the open file, so a symlink
in the path and a file that is not a regular file fail the read with
`InvalidFormat`, and a FIFO does not block it. `ostrya serve` reads a summary
with the same opens, relative to a handle of `extensions/ostrya/summary/`. A
symlink there gives no error, and the server answers 404, as for an absent
summary.

## The options of an open and of a create

`OpenOptions` holds the options of an open, in the form of
`std::fs::OpenOptions`. `Repo::open` and `Repo::open_at` open with the default
options. A new option is a new method of `OpenOptions`, and adds no constructor
to `Repo`. These forms were rejected:

- `Repo::open_with_config` and `Repo::open_at_with_config`. They give the
  function of `OpenOptions` with two more methods on `Repo`. Also, a reader can
  read `open_with_config` as "a config in place of `config`".
- `Repo::open_with` and `Repo::open_at_with`. They also add two methods to
  `Repo`.
- A command that reads the config itself, or opens a repository two times, to
  apply a default remotes directory. With `OpenOptions::default_remotes_dir`, a
  library user with a default of its own gets the order of selection from one
  open.

`RemotesDir::Fd` holds an `Arc<OwnedFd>`. The handle keeps the value for its
life, so the value owns the descriptor. `Arc` keeps a clone cheap, so
`OpenOptions` and `CreateOptions` are `Clone`. A borrowed descriptor
(`BorrowedFd<'a>`) was rejected: it gives each options type a lifetime, and the
open must duplicate it.

`RemotesDir::InRepo` holds a path relative to the repository directory. After
`open_at`, no path from the working directory names that directory, so a `Path`
value cannot hold it. A form with the two variants `Path` and `Fd` was rejected.
In that form, `Repo::remotes_dir` gives a relative path as written, and the
value names a different directory from each working directory.

`CreateOptions` has private fields and the builder methods `collection_id`,
`remotes_dir`, `set`, and `fallback`. `OpenOptions` has private fields and the
builder methods `remotes_dir`, `default_remotes_dir`, `force`, and `fallback`.
So the two options types have one form, and a new option is a new method, which
is additive. A struct expression of `CreateOptions` and an assignment to its
fields do not compile outside the crate.

A `RemotesDir::Path` value is an absolute path. A create with a
`RemotesDir::Path` value writes its path as given into `[ex-ostrya]
remotes-config-dir`, so the key names the directory that the create took. A
create with a `RemotesDir::InRepo` value writes its path as given, and a
`RemotesDir::Fd` value writes no key. The `ostrya` command resolves a relative
`--remotes-config-dir` against its working directory with `std::path::absolute`,
and gives the absolute path. That call needs no existing directory and resolves
no symlink.

An open and a create refuse these values with `Error::InvalidInput`, before they
open or write a file:

- An empty path. It names no directory.
- A path that holds a NUL byte. It names no file for a system call, and a create
  would write the NUL byte into `config`, which the `ostree` tool then does not
  open.
- A relative `Path` value.
- An absolute `InRepo` value. An `openat` call with an absolute path ignores the
  directory descriptor, so an absolute `InRepo` value acts as a `Path` value.
  The port refuses it and does not give it that meaning. A caller with an
  absolute directory gives a `RemotesDir::Path` value.
- An `InRepo` value with a `..` component. The check reads the text of the path
  alone. A relative value of `[ex-ostrya] remotes-config-dir` with a `..`
  component gives `Error::InvalidFormat` for the same rule. An absolute path
  with a `..` component is accepted.

A create also refuses a path that is not valid UTF-8, because `config` is UTF-8.
An open takes such a path.

A relative `Path` value that the library resolves against the working directory
of the process was rejected. The working directory is a property of the process,
so one value names a different directory in each process and after each `chdir`.
In that form, a create writes the absolute form into the key, so the key and the
handle can name two directories. The command line is the one place where a path
relative to the working directory is the expected form, so the command resolves
it.

The open of `objects`, the read of `config`, each read of an object, each read
of a summary of the repository by `Repo`, the server, and the media finder, and
each read and write of a static delta and of a delta index file do not depend on
the open mode. Each is one `openat2` with `RESOLVE_BENEATH` and
`RESOLVE_NO_SYMLINKS`, with no fallback to `openat`. A local pull reads
`summary`, `summary.sig`, and the files of a static delta of its source
repository by the same rule, with `O_NONBLOCK`. A symlink at `objects` or at
`config` fails each open. A symlink at `objects/<xx>`, or at an object that the
repository mode stores as a regular file, fails each read of the object.
`Repo::open_at_strict` reads no remotes directory, and that is the one
difference of the strict open mode. The open follows a symlink in the path of
the root, because the caller names that path.

## The create of a repository

`Repo::create` and `Repo::create_at` create a new repository only. If the path
holds an entry `config` of any type, the create refuses with `Error::RepoExists`
and writes nothing. The error gives the path as the caller gave it. The check is
an lstat of `config` after the mkdir of the root and before the first layout
directory, so the create also refuses a damaged repository and a dangling
symlink `config`. The create writes the new `config` to a temp file in `tmp/`.
It puts the file in place only if no entry `config` exists, with `linkat` or
with `renameat2` and `RENAME_NOREPLACE`. If another process writes `config`
after the check, the create refuses in the same way and keeps that file. A crash
leaves no partial `config`. An exclusive open and a write in place were
rejected, because a crash can leave a partial `config` that each open then
refuses. Where the file system has `O_TMPFILE`, the temp file has no name, and
the create links it into place through `/proc/self/fd`. The create then needs
`/proc`. Without it, the create fails after it writes the layout directories,
and a later create writes `config`. If the create refuses after the check, the
layout directories that it wrote stay. A directory that has entries and no
`config` gets the layout and a new `config`. A caller that wants an existing
repository calls `Repo::open`. `Repo::export_media` calls `Repo::open` when the
create refuses.

The reason is `ostrya init` with no `--repo`. The command resolves the
repository from the chain of the global option, and the chain ends at
`/ostree/repo`. A refusal writes nothing into the live system repository, and
the error names the path.

This form was rejected:

- An idempotent create, as the `ostree init` command does. The tool exits 0 on
  an existing repository and keeps `config`. Through the chain, an idempotent
  create on `/ostree/repo` exits 0, ignores `--mode` and `--collection-id` with
  no diagnostic, and writes each missing layout directory into the live
  repository. `cli-surface.md`, "Global conventions", records the divergence
  from the tool.

## Typed config keys

The modules `ostrya_core::config` and `ostrya::config` read and write each key
of `config` through a type. The rules:

- Keys. Each key is a zero-sized type that implements `Key<G>`. The impl states
  the key name, the value type, the built-in default, and the type that a read
  gives. A key with a default or with the word `required` gives its value type.
  Each other key gives `Option` of its value type.
- Reads. `RepoConfig::get::<K>()` gives the value in effect, `file_value::<K>()`
  gives the value of the file alone, and `lookup::<K>()` gives the value and its
  source as a `Lookup`. Each read parses the value of the file when it is
  called. The reads use the `KeyFile` that `RepoConfig` holds, and borrow the
  raw text from it. The open checks only the keys that it checks without the
  types.
- Text. `Value::parse` takes the raw text of a value, as the key file holds it,
  and `Value::format` gives raw text. The value types of the port that hold text
  decode the escape sequences first. `SizeSpec` reads the raw text, as the
  `ostree` command does. The helper functions give the codec of the key file to
  a value type of a library user. The functions are `decode_string`,
  `encode_string`, `decode_bool`, `encode_bool`, `decode_integer`,
  `encode_integer`, `decode_string_list`, and `encode_string_list`. They call
  hidden functions of `ostrya_core::KeyFile`, and the getters of `KeyFile` call
  the same functions, so `ostrya-core` has one copy of the codec.
- Ranged values. A ranged value is a newtype with `TryFrom`, so a value out of
  range cannot be built: `LockTimeout`, `FreeSpacePercent`, `CollectionIdValue`,
  `RemotesConfigPath`, `ConfigPath`, `CollectionIdList`, and the values of the
  server group: `ListenAddrs`, `TrustedNets`, `HeaderName`, `PemPath`,
  `PositiveInt`, `UploadStreams`, and `KeyGroupNames`. `KeyringPaths`, the value
  of `gpgkeypath`, comes from a parse alone. So do the values of the client
  group: `AuthItems`, `AllowItems`, and `DenyItems` give their items through
  accessors and have no constructor other than the parse and `Default`, and
  `TrustRef` takes a `GroupRef` of the trust group. `TrustGroupName`, the value
  of the `trust` key of a remote, is a `GroupRef` of the trust group with a name
  that is not empty and holds no `"` and no control character. `SigningKeyType`,
  the value of `type` of a key group, is an enum of `ed25519`, `spki`, and
  `gpg`, with each variant in each build.
- Groups. `Group` is sealed. `ostrya-core` and `ostrya` implement it for their
  own groups. A library user implements `UserGroup`, and a blanket impl makes it
  a `Group`. The blanket impl checks the group name and the key list in a
  `const` block. The name starts with `ex-`. It is not `ex-integrity`,
  `ex-ostrya`, or a name that starts with `ex-ostrya` and a space. It holds no
  `[`, `]`, `"`, or line break. Each key name is a key that a key file can hold,
  and no key name occurs two times. A name that breaks a rule fails the build
  with error E0080. A direct impl of `Group` that does not name the hidden
  module `sealed` fails with error E0277.
- Single keys. `Key<G>` is generic over its group, so a turbofish with the key
  alone cannot name the group. The trait `SingleKey` names the group of a key of
  a single group, and `RepoConfig::get::<K>()` and `ConfigView::get::<K>()` take
  it. A key of a named group does not implement it, so its read on `RepoConfig`
  or `ConfigView` does not compile. A read of a section, `Section<'_,
  G>::get::<K>()`, takes a key of `G` alone.
- Key lists. Each typed read and write checks at compile time that the key name
  is in `Group::KEYS`. Thus a direct impl of `Key` by a library user cannot add
  a key name to a group of the port. Such an impl can name a key that the group
  lists, and a read of it gives the value with the value type of the impl. The
  check fails the build with error E0080 when the compiler instantiates the
  call, so `cargo check` does not run it.
- Markers. `Overridable` marks a key that takes an override of the repository
  handle. `Settable` marks a key that a create can write into a new `config`.
  Both traits have `SingleKey` as their supertrait.
- Marker lists. `Group::OVERRIDABLE` and `Group::SETTABLE` list the names of the
  keys that take an override and a create value. The macro fills them from the
  same words that add the marker traits, and `UserGroup` declares them. The
  blanket impl checks that each name of the two lists is in `KEYS`, and that
  both lists of a named group are empty. The lists decide which keys of a group
  take an override or a create value. A marker impl by a library user changes
  neither list.
- Macro. `config_group!` defines one group, single or named, and writes a module
  with the marker type `Group` and one type for each key. Its words are `named`,
  `closed`, `required`, `default`, `overridable`, and `fixed`. `overridable`
  adds `Overridable`. Each key of a single group implements `Settable`, and
  `fixed` removes it. A key of a named group takes no `overridable` and no
  `fixed`. A key line takes doc comments alone as attributes. The grammar of the
  macro is part of the semver surface of `ostrya-core`. The `@builtin` arm of a
  named group also takes the line `use MODULE::KeyType: TYPE = "key-name",
  default EXPR;` or `use MODULE::KeyType: Option<TYPE> = "key-name";`. Such a
  line re-exports a key type of another group of the port and implements `Key`
  of this group for it, with its own default. The public arm refuses the line,
  so the public grammar does not change.
- Errors. A value that does not parse gives the error of its kind. A text that
  is not a boolean or an integer, and a malformed escape sequence, give
  `ConfigError::Core` with the text of the getters of `KeyFile`. A `ValueError`
  of `ValueError::malformed_item` or `ValueError::malformed_value` gives
  `ConfigError::InvalidFormat` with the text `malformed [GROUP] KEY item 'TEXT':
  WHY` or `malformed [GROUP] KEY value 'TEXT': WHY`. Each other refusal gives
  `ConfigError::InvalidFormat` with the text `[GROUP] KEY REASON`, where `GROUP`
  is the group header. A read through `ostrya` gives the variant of
  `ostrya::Error` with the same name and the same text.
- Modules. The groups of the port are the modules `config::repo` for `[core]`,
  `config::archive`, `config::ex_integrity`, `config::ex_ostrya`,
  `config::remote` for `[remote "NAME"]`, `config::server` for `[ex-ostrya
  server]`, `config::client` for `[ex-ostrya client "NAME"]`, `config::trust`
  for `[ex-ostrya trust "NAME"]`, and `config::key` for `[ex-ostrya key
  "NAME"]`. A module named `core` hides the `core` crate in the scope of a
  caller: after `use ostrya::config::*;`, `core::mem::swap` fails with error
  E0433. A scratch test on rustc 1.92.0 showed this. The crate root also has a
  module `remote`, the re-export of `ostrya_remote`. A caller that uses both
  names one of them by its path. The key types `remote::SignVerify` and
  `remote::Proxy` have the names of the types `config::SignVerify` and
  `fetch::Proxy`, so a glob import of both modules makes the names ambiguous.
  `config::trust::SignVerify`, the re-export of `remote::SignVerify`, has the
  same clash.
- Remote sections. A remote is a `Section<'_, remote::Group>`.
  `RepoConfig::section`, `sections`, and `resolve` of the remote group read
  `config` and the `.conf` files of the remotes directory that the open read.
  `section` takes `config` first and then the first file that holds the section.
  `sections` gives the sections of `config` in the order of the file, and then
  the sections of each file: the files in the byte order of their names, and the
  sections of each file in the order of the file. The reads detect the remote
  group by a `const` comparison of the group name. The `.conf` files give no
  section of another group. `Section::source` names the file of a remote
  section, and a relative path of a key resolves against the base of that file.
  `Section::name` gives a name borrowed from the key file. A remote group with
  an empty name or with a name that holds `"` is no section, as for each named
  group.
- The remote group. The group is open: a key that it does not list is valid, and
  the port does not read it. `custom-backend` and `unconfigured-state` have no
  key type. The keys of the port in the group have no override and no create
  value. The value of a path key is a `ConfigPath`, which refuses a relative
  path with a `..` component. `gpgkeypath` reads the raw text, as the `ostree`
  command does, and each other key decodes the escape sequences first. The
  `collection-id`, `s3-addressing`, and `proxy` keys of a remote give the text
  of the file, and the code that uses a value checks it. The `trust` key of a
  remote is a `TrustGroupName`, whose parse gives the text of the name refusal
  of a pull from the remote. The parse does not check that the trust group
  exists.
- Shared keys. A trust group, `[ex-ostrya trust "NAME"]`, takes the key names of
  a remote group. The keys that the two groups share are one key type each, in
  `config::remote`: `GpgVerify`, `GpgKeyPath`, `SignVerify`, the four
  `Verification*` keys, one for each engine of the port and for each kind, and
  the six keys of the X.509 trust of the spki engine. `config::trust` re-exports
  them, and each key type implements `Key` of each group with the default of
  that group: `gpg-verify` has the default `true` in a remote group and `false`
  in a trust group. The verify code reads a remote section and a trust section
  with the same functions, which are generic over a group whose key list holds
  the shared keys. The keys `verification-ENGINE-key` and
  `verification-ENGINE-file` of an engine with no key type give no value.
- The trust group. `[ex-ostrya trust "NAME"]` is a closed named group, and its
  keys are the shared keys in the order of `ostrya-config(1)`. A key that the
  group does not list gets the unknown-key text, except `gpg-verify-summary`,
  `sign-verify-summary`, and the keys `verification-ENGINE-key` and
  `verification-ENGINE-file` of an engine other than `ed25519` and `spki`, which
  get a text that states the reason. One function private to the crate gives
  these texts in the order of the file, and `RepoConfig::check` and the reader
  of the trust groups share it. The public closed check gives the unknown-key
  text for these keys, because it checks the key list alone. The reader keeps
  the rules that need more than the value of one key: an engine of `sign-verify`
  other than `ed25519` and `spki`, a group that turns on no check, `gpgkeypath`
  without `gpg-verify=true`, `gpg-verify=true` with no keyring or with an empty
  entry, a verification key of an engine that `sign-verify` does not select,
  `verification-spki-identity` with no `verification-spki-ca-file`, and the
  refusals of an engine or of the X.509 path check that the build does not have.
  The check of the group applies the X.509 rules of a remote section, with the
  header of the group. The reader keeps its read order, and it reads the value
  of an inline verification key when it builds the keys, after its checks.
- The key group. `[ex-ostrya key "NAME"]` is a closed named group with the keys
  `type`, `secret-key-file`, `certificate-chain-file`, `crl-file`, `gpg-key`,
  and `gpg-homedir`, in the order of `ostrya-config(1)`. `type` is `required`,
  and its value type `SigningKeyType` refuses a value other than `ed25519`,
  `spki`, and `gpg` with the malformed-value text, also `dummy`, with its own
  reason. `secret-key-file`, `certificate-chain-file`, and `crl-file` are
  `ConfigPath` values, so the check of the group refuses a relative path with a
  `..` component in each, and the two GnuPG keys are text. The reader keeps its
  read order: the closed check, `type` with its own text for an absent key, and
  a key of another type. Then the keys of the type, one key at a time, in the
  order `secret-key-file`, `certificate-chain-file`, `crl-file`, `gpg-key`: a
  relative path with a `..` component, a key that the type needs and that is
  absent or empty, and an empty `certificate-chain-file` or `crl-file`. Last,
  the refusal of a type that the build cannot sign with.
  `certificate-chain-file` and `crl-file` are keys of an `spki` group alone. The
  reader refuses them in a group of another type, and the check of the group
  does not, as for the other keys of another type. A build without `sign-x509`
  refuses them with `Error::Unsupported`. The key of the leaf of the chain must
  be the key of a `PRIVATE KEY` block of the group, and
  `SigningKey::from_key_group` refuses another key with `Error::Signature` and
  the prefix `[ex-ostrya key "NAME"]: `. `sign` of a client group and
  `sign-summary` of the server group stay `KeyGroupNames` of text names, and the
  reader checks that each name names a key group.
- The server group. `[ex-ostrya server]` is a closed single group. Its keys have
  no default, they are `Settable`, and they are not `Overridable`. The group
  defines its keys in the order of `ostrya-config(1)`. The value types and
  `ClientAccess::from_config` give the same texts for an empty list, an empty
  path, a relative path with a `..` component, a value out of range, a malformed
  item, and a malformed value. `access::ForwardedHeader` implements `Value`. The
  integer values read with the integer decoder of the key file, so a value above
  `i64::MAX` is not an integer. `ClientAccess::from_config` refuses an unknown
  key of the group first, and then reads each key through its key type. The
  reader reads the keys in its own order, so the first error of a server start
  and the first error of `RepoConfig::check` can differ. The reader also checks
  that each name of `sign-summary` names a key group. That check needs the other
  groups of the document, so the value type does not make it. The closed check
  refuses the first key in the order of the file that the group does not list,
  with the text `[GROUP] holds the unknown key 'KEY'`.
- The client group. `[ex-ostrya client "NAME"]` is a closed named group. Its
  keys are not `Settable` and not `Overridable`, as each key of a named group.
  The group defines its keys in the order of `ostrya-config(1)`. `auth` is
  `required`, and its value type `AuthItems` accepts an empty list, so `config
  set` writes an empty `auth`, and the reader refuses a group with no auth item.
  `allow` and `deny` default to the empty list, and the four booleans other than
  `allow-unsigned` default to `false`. `allow-unsigned` has no default: its
  value in effect depends on `verify`, and `ClientSectionExt::allow_unsigned`
  gives it. `verify` is a `TrustRef`, a `GroupRef` of `config::trust::Group`,
  and `sign` is a `KeyGroupNames`, as `sign-summary`. A `verify` value that
  starts with `remote:` gives the malformed-value text with a reason that names
  `trust:NAME`. `ClientAccess::from_config` refuses the removed key `collection`
  first, then an unknown key, and then reads each key through its key type in
  its own order. `RepoConfig::check` and the reader share the refusal of
  `collection`. The reader keeps the rules that need the other keys or the other
  groups: the references of `verify` and `sign`, a group with no auth item, an
  auth item in two groups, the TLS item of `tls-accept-claim`, the rule of
  `tls-accept-claim=true` and `summary=true`, and `allow-unsigned=false` without
  `verify`. An allow item and a deny item keep their collection id as text in
  the value type. The reader puts an item of the own collection id in the rules
  of the local refs, because the parse reads the value alone.
- The closed check. `Section::refuse_unknown_keys`,
  `ConfigView::refuse_unknown_keys`, and `RepoConfig::refuse_unknown_keys` are
  public, and apply to each `Group`: they check nothing for an open group. The
  first checks one section. The second and the third check a single group, or
  each section of a named group in `config`. `RepoConfig::check` and the readers
  of the port call the check for the closed groups of the port. No call of
  `ostrya-core` or `ostrya` checks a group of a library user. So a library user
  with a `closed` group calls one of the three methods. The three methods check
  against the key list of the group alone. So they give the unknown-key text for
  the removed key `collection` of a client group. `RepoConfig::check` and
  `ClientAccess::from_config` give the removed-key text for this key.
- Mirrored collections. The value of `mirrored-collection-ids` is a
  `CollectionIdList`: the parse refuses an empty list and an id that fails the
  collection-id rule, and keeps one copy of an id that occurs again.
  `RemoteSectionExt::mirrored_collection_ids` also refuses the `collection-id`
  of the same group, and gives an empty list for an absent key. It parses the
  list before it reads `collection-id`. `remote add` parses its value with
  `CollectionIdList` and checks the own id with the same texts.
- Edits. `ConfigEdit` edits the document of `config` in memory, through the key
  types. A write takes each key of a single group, also a key that is not
  `Settable`. `ConfigEdit::new` gives an edit of any `KeyFile`.
  `UpdateGuard::edit_config` reads `config` under the config lock of the guard
  and runs a closure on a `ConfigEdit` of it. Then it writes the document as
  `UpdateGuard::write_config` writes it. It writes the file also when the
  closure changes nothing, and an error of the closure writes nothing. The
  handle keeps the config that it read at open. The edit does not check the
  values of the other keys. So a bad value of one key does not stop an edit of
  another key. The exception is the `[core]` keys that the parse of `config`
  checks. A missing or bad `repo_version`, a missing or bad `mode`, and a
  malformed escape in `collection-id` stop each edit. The edit does not call
  `RepoConfig::check`. The `ostrya config set` and `ostrya config unset`
  commands call it on the edited document.
- Check. `RepoConfig::check` parses the value of each key of `[core]`,
  `[archive]`, `[ex-integrity]`, and `[ex-ostrya]` that the file sets, then
  applies the rule of `gc_weak_references`, then checks each section of
  `sections::<remote::Group>()`: the value of each key of the group, then the
  rule of `RemoteSectionExt::mirrored_collection_ids`. The sections include the
  remotes of the `.conf` files that the config holds. Then the check reads
  `[ex-ostrya server]`: the closed check first, and then the value of each key
  in the order of the definition. Then it reads each section of
  `sections::<client::Group>()` in the order of the file: the refusal of the
  removed key `collection`, the closed check, and the value of each key in the
  order of the definition. Then it reads each section of
  `sections::<trust::Group>()` and then each section of
  `sections::<key::Group>()`, each in the order of the file: the closed check
  with the texts of the reader of the group, and the value of each key in the
  order of the definition. It does not check the names of `sign-summary` and
  `sign` against the key groups, the trust group of `verify`, the group-name
  rules of the readers, the rules of a client group, a trust group, or a key
  group that the readers apply, or the rules between the server keys of
  `ClientAccess::check_server`. The check reads the file values alone, so an
  override does not hide a bad value of the file. It gives the first error, with
  the text of the typed read. The `@builtin` arm of `config_group!` writes a
  function that parses each key of the group, so the check follows the key list
  of each group. The arm takes the visibility of the function as an argument:
  private to the crate for the groups of `ostrya`, and public and hidden from
  the documentation for the groups of `ostrya-core`. The check does not read an
  unknown key of an open group, or a group that the port does not define.
  `ostrya config set` and `ostrya config unset` build a `RepoConfig` of the
  edited document and call the check before the write, also before the update
  lock. This `RepoConfig` holds no `.conf` file, so the commands check the
  `config` document alone. They do not check the remote groups of the `.conf`
  files of the remotes directory. A refusal writes nothing, so a bad value in
  the file blocks each such command except the one that repairs the key. The
  commands cannot repair `mode`, `repo_version`, `remotes-config-dir`, and a
  `collection-id` with a malformed escape, because the open refuses them, or
  `fsync`, `locking`, and `lock-timeout-secs`, because the update guard reads
  them from the handle. A hand edit repairs them. The commands repair a
  `collection-id` that fails the collection-id rule. The tool refuses each
  `config` command at its open over a bad value that the open checks, so it
  repairs no such key either. The tool repairs a bad value of a key that its
  open does not check, such as `tombstone-commits` or `lock-timeout-secs`.
- Methods. `RepoConfig` has no named getter for a key. A caller reads each key
  with `get::<K>()`. `mode`, `repo_version`, and `collection_id` stay as
  methods: they give the values that the open checks, and they do not fail.
  `min_free_space`, `fsverity`, and `gc_weak_references` stay as methods,
  because each one adds a rule to the reads of its keys: `min_free_space` reads
  `min-free-space-size` first and `min-free-space-percent` only if the size is
  absent, `fsverity` gives the default from `composefs`, and
  `gc_weak_references` refuses a list with no positive entry. Each one reads its
  keys with `get::<K>()`, and gives the error texts of the typed read.
- Value in effect. `ostrya config get --effective` prints the value in effect of
  a key that the command names by text. The `@builtin` arm of `config_group!`
  writes a function for each group that maps a key name to the typed read of the
  key, with the overrides of the handle and the default of the key. The function
  has the visibility of the check function of the group. Each group that the
  port defines with the `@builtin` arm gets this function, and the dispatch of
  `RepoConfig::text_in_effect` calls the function of each such group. The public
  grammar of the macro does not change. `RepoConfig::text_in_effect` and its
  result type `TextInEffect` are hidden from the documentation, and are not a
  stable API. The dispatch gives the text of `Value::format`, or the marker
  `TextInEffect::NoKey` or `TextInEffect::NoGroup`, and the command writes the
  text of `config get` for an absent key or an absent group. A key of
  `[ex-ostrya server]` has no default, so a key that the file does not set gives
  `TextInEffect::NoKey`. A group `ex-ostrya client "NAME"` reads the section
  that `RepoConfig::section` gives, and a name with no section gives
  `TextInEffect::NoGroup`: an empty name, a name that holds `"`, and the
  implicit client group `anonymous`. `allow-unsigned` reads through
  `ClientSectionExt::allow_unsigned`. A group `ex-ostrya trust "NAME"` and a
  group `ex-ostrya key "NAME"` read the section that `RepoConfig::section` gives
  in the same way. The command prints `gpgkeypath` of a remote group and of a
  trust group with no decode, and finds a trust header with the hidden function
  `config::trust_group_name`, as it finds a remote header with
  `config::remote_group_name`. `fsverity` and `gc-weak-references` read through
  their methods, and `mirrored-collection-ids` of a remote reads through
  `RemoteSectionExt::mirrored_collection_ids`. A key that the group does not
  list, and a group that the port does not define, give the text of the file.
  The command reads `remotes-config-dir` from the handle, with
  `Repo::remotes_dir`, so it prints the directory that the handle uses. The
  command prints the value alone, with no source.
- Overrides. `OpenOptions::force` and `OpenOptions::fallback` set an override of
  a key on the handle, in memory. A forced value is in effect whether the file
  sets the key or not, and a read of the key does not parse the value of the
  file. A fallback value is in effect when the file does not set the key. The
  order of a read is the forced value, the value of the file, the fallback
  value, and the default of the key, and `Lookup` names the source. An override
  applies to a key of a single group that implements `Overridable` and that
  `Group::OVERRIDABLE` lists. The call checks the list at compile time. The
  handle stores the text of `Value::format`, keyed by the group name and the key
  name, and a read parses the text with the value type of the key.
  `RepoConfig::get`, `lookup`, and each method that reads through them apply the
  overrides. `file_value`, `keyfile`, a `Section`, and each write path read the
  file alone, so an override never goes to disk. `UpdateGuard::read_config` and
  `UpdateGuard::read_config_file` give a config with the overrides of the
  handle, so each read of one handle sees the same values. A `RepoConfig` with
  no handle, such as the result of `RepoConfig::parse`, has no override. The
  `config` that an `ArchiveView` serves copies the text of `indexed-deltas` from
  the file, and an override does not change it.
- Create values. `CreateOptions::set` writes a key into the new `config`. It
  takes a key that implements `Settable` and that `Group::SETTABLE` lists, and
  the call checks the list at compile time. A repeat of a key replaces its value
  in place. The create writes `[core]` with `repo_version`, `mode`, and
  `collection-id` first, then the other keys in the order of their first call,
  each group at the place of its first key. The key of `remotes_dir` comes last
  in `[ex-ostrya]`. `collection_id` and `set::<repo::CollectionId>` store one
  value, and the last call wins. The create checks the text of `collection-id`
  and `remotes-config-dir` with the value types of the port, and writes the text
  of each other key as given. It refuses `remotes_dir` together with
  `set::<ex_ostrya::RemotesConfigDir>`, and a text that a key file cannot hold,
  with `Error::InvalidInput` before it writes. With
  `set::<ex_ostrya::RemotesConfigDir>`, the handle takes the directory of the
  key, as an open takes it. `CreateOptions::fallback` sets a fallback value on
  the new handle, as `OpenOptions::fallback` does.
- Transactions. A `Transaction` reads `[core] fsync`, `[core] per-object-fsync`,
  and `RepoConfig::fsverity` when it starts, and in an archive repository also
  `[archive] zlib-level`. It keeps the values, and each staged object uses them.
  A bad value of one of these keys fails the start of the transaction. The
  reason: a read for each staged object parses the keys again for each object of
  a commit.

`[core] parent` and `[core] commit-update-summary` have no key type.

These alternatives were rejected:

- A derived setting type, or a `Setting` trait, for a value that the port
  computes from more than one key. Such a value is a method of `RepoConfig`, for
  example `RepoConfig::fsverity`, which reads its key and the default from
  `composefs`.
- A named getter for each key next to the typed read. Two read paths of one key
  can give two values or two error texts, and each new key would need a new
  method.
- A raw read on `Section`. The documented API of `Section` has no raw read. The
  raw paths to the text of a key are `RepoConfig::keyfile`, the `KeyFile` that a
  caller gives to `ConfigView::new`, and `ConfigEdit::keyfile_mut`.
- A type `Remote` that wraps a `Section<'_, remote::Group>`. Two types of one
  section give two read paths of one key.
- A public read of a verification key by the engine name, as a string argument.
  The key types name the keys of each engine of the port, and the dispatch on
  the name stays inside the crate.
- A parse of each key at open. The open checks the keys that it checks without
  the types, and a read parses its key when it is called.
- A direct impl of `Group` by a library user. The impl would skip the check of
  the name.
- A public type for the overrides of a handle. The builder calls of
  `OpenOptions` and `CreateOptions` set each override, and a public type would
  add a second path to set one. `Overrides` of `ostrya-core` is public and
  hidden from the documentation, for `ostrya` alone.
- A store of the overrides as typed values in `Box<dyn Any>`. A read would need
  the value type of the call to match the stored type, and a key type of a
  library user can name a key of the port with another value type. The text of
  `Value::format` gives one form for each value type.
- An override of a key of a remote. The key of a remote comes from `config` or
  from a `.conf` file, and the values of a remote describe the remote, not the
  handle.
- `CreateOptions::force`. The create writes the keys of the new `config`, so
  `set` gives the value of the file, and `fallback` gives a value in memory.

## The typed config in `ostrya-core`

A program that links `ostrya-core` and not `ostrya` reads and edits the keys of
a `KeyFile` through key types. An example is a program of an initrd. It reads
`[core] repo_version` and `[core] mode`, writes `[ex-integrity] fsverity`, and
defines its own group. Such a program has no async runtime and no repository
handle.

`ostrya_core::config` holds each part of the typed config that uses `std` and
`ostrya-core` alone. These parts are the traits with their `const` checks,
`Value`, `ValueError`, the codec functions, `Lookup`, and `config_group!`. They
are also the groups `repo` and `ex_integrity`, each value type that uses no item
of `ostrya`, `ConfigView`, `Section`, `RemoteSource`, `ConfigEdit`,
`SectionMut`, and `ConfigError`.

`ostrya` holds `RepoConfig`, the groups `archive`, `ex_ostrya`, `remote`,
`server`, `client`, `trust`, and `key`, and `MinFreeSpace`. It also holds the
value types that use `ostrya::access` or name `trust::Group`. It holds the impls
of `Value` for `access::ForwardedHeader` and `ReceiveSelector`, and the reads
and writes of the `config` file. It re-exports each documented item of
`ostrya_core::config` under `ostrya::config`, and the macro as
`ostrya::config_group!`.

- Read type. `ConfigView` borrows a `KeyFile` and holds nothing else. It has no
  override and no remotes directory, so a lookup gives `Lookup::File` or
  `Lookup::Default`. `RepoConfig` calls the same read helpers with its overrides
  and its remote files, so both types give the same texts.
- Errors. `ConfigError` is `#[non_exhaustive]` and has the variants `Core`,
  `InvalidFormat`, and `InvalidInput`. Each variant prints the same text as the
  variant of `ostrya::Error` with the same name. `ostrya::Error` converts each
  variant to that variant with `From`, as it converts `ostrya_sign::Error`. The
  extension traits of a section and `RepoConfig` return `ostrya::Error`.
- Sections. `Section::source` is a method of each section. A section of a group
  other than `remote` gives `RemoteSource::Config`. `mirrored_collection_ids`
  and `allow_unsigned` need the groups `remote` and `client` of `ostrya`. Rust
  allows an inherent method only in the crate of the type. So these two methods
  are in the sealed traits `RemoteSectionExt` and `ClientSectionExt` of
  `ostrya::config`. A caller imports the trait.
- Edits. `ConfigEdit::new` gives an edit of a `KeyFile` in memory, with no file
  I/O. A program that links `ostrya-core` alone writes the file with its own
  writer. `ostrya` reads and writes `config` with a cap of 1 MiB (1048576
  bytes). A program that links `ostrya-core` alone reads at most that many bytes
  before `KeyFile::parse`. It does not write a larger document, because the open
  of `ostrya` refuses such a file.
- Hidden items. `ostrya` calls some items of `ostrya-core` across the crate
  boundary. Each such item is public and `#[doc(hidden)]`, and it is not part of
  the stable API. The items are `Overrides` and its helpers, the read helpers,
  `Section::from_parts`, `Section::keyfile`, `Section::header`, `sealed`,
  `ValueOf`, and `OutputOf`. They are also `lists`, `str_eq`, `value_error`,
  `relative_with_parent`, `__config_group!`, and the functions `check_file` and
  `text_in_effect` of `repo` and `ex_integrity`. A downstream crate can name
  `sealed`, and then implement `Group` for its own type with no `const` check.
  Such an impl uses a hidden item, so it is outside the stable API. Each group
  of `config_group!` implements `UserGroup`, and the blanket impl applies the
  `const` checks to it.
- `X509Revocation`. The impl of `Value` for `ostrya_sign::X509Revocation` is in
  `ostrya-sign`, below the enum. The orphan rule allows the impl only in the
  crate of the trait or in the crate of the type.
- Documentation. The docs of the items of `ostrya-core` name the items of
  `ostrya` as plain text. The examples that use `RepoConfig` or a group of
  `ostrya` are in `ostrya`.
  - These re-exports of `ostrya::config` are `#[doc(no_inline)]`:
    `config_group!`, the groups, the value types, `Section`, `RemoteSource`,
    `ConfigView`, `ConfigEdit`, and `SectionMut`. Each example then shows under
    the crate whose paths it uses.
  - The traits, `Value`, `ValueError`, `Lookup`, `ConfigError`, and the codec
    functions show inline.

Rejected alternatives:

- `RepoConfig` in `ostrya-core`, with its remote files and its overrides as
  plain data. Its methods that give types of `ostrya`, such as
  `gc_weak_references` and `min_free_space`, cannot be inherent methods of a
  type of `ostrya-core`. Also, the remote files come from the remotes directory,
  which `ostrya` reads.
- A new variant of `ostrya_core::Error`. The enum is not `#[non_exhaustive]`, so
  a new variant breaks an exhaustive `match`. A separate enum with the same
  variant names keeps the map to `ostrya::Error` one-to-one.
- An error type parameter on `Section`, `ConfigEdit`, and `SectionMut`. The
  parameter goes into each signature and each type annotation of a caller, and
  `?` already converts `ConfigError`.
- `fsverity` on `ConfigView`. `RepoConfig::fsverity` gives a derived value, and
  "Typed config keys" keeps such a value as a method of `RepoConfig`.
- These value types in `ostrya-core`: `TrustedNets`, `HeaderName`, `AuthItems`,
  `AllowItems`, `DenyItems`, `ForwardedHeader`, `TrustRef`, and
  `TrustGroupName`. Each uses `ostrya::access` or names `trust::Group`.

## The bare-user-private mode

`bare-user-private` is a repository mode of the port. It is the host repository
of a host that mounts its deployments with composefs alone and makes no hardlink
checkout. A repository with an unprivileged owner also works. The name pairs
with `bare-user-shared`: both modes use the `bare-user` storage, and only the
permission policy changes.

The rules of the mode:

- Each content object has the inode mode 0400. This includes a symlink object,
  which is a regular file. Each metadata object keeps 0644, as in each other
  mode.
- The 0400 mode protects the backing inode of a composefs mount, the `.file`
  inode that the overlay reads. It does not hide the content of the repository.
  Each metadata object gets 0644, delta parts and files in `tmp/` follow the
  rules of `bare-user`, and the metadata objects hold each file name and each
  tree layout.
- Directories follow the rules of `bare-user`. The umask applies, and the port
  forces no directory mode.
- The mode is for new repositories alone. `ostrya init --mode=bare-user-private`
  makes one, and a pull fills it.
- A process that reads a content object must be the owner of the object or root.
  A local pull from the repository is such a reader.
- The write order of a content object is `user.ostreemeta`, then the fs-verity
  seal, then the mode 0400. The kernel checks a `user.*` xattr and
  `FS_IOC_ENABLE_VERITY` against the write permission of the inode. A regular
  file and a symlink take the same code path, so one site holds the order.
- A checkout copies or reflinks each regular file. `checkout
  --require-hardlinks` refuses a regular file of non-zero length and no symlink.
- A local pull hardlinks a content object only from a source of the same mode.
  The link shares the inode, so the object keeps the mode 0400.
- `fsck` does not check the inode mode of a content object, as in each other
  mode.
- `RepoMode` has no `#[non_exhaustive]` ("`#[non_exhaustive]` on the public
  types").

`en/format/extensions/bare-user-private.md`, "bare-user-private mode", states
the format.

These alternatives were rejected:

- Forced directory modes, as in `bare-user-shared`. The mode serves one owner,
  so the umask gives the directory modes. A forced mode also needs a change of
  the module `repo_fs`.
- The conversion of a repository of another mode. A pull into a new repository
  gives the same objects and the same checksums.
- An `fsck` check of the mode 0400. No other mode has an `fsck` check of the
  inode mode, and a wrong mode does not change the content of an object.
- `checkout --require-hardlinks` that refuses a symlink. The checkout creates
  the link again, as in `bare-user` and `bare-user-shared`.
- The mode 0400 before the xattr and the seal, or a write through the path of a
  named file that sets the mode first. The kernel refuses the xattr and the seal
  on a 0400 inode for an owner who is not root.
- A `bare-user` repository with a `chmod 0400` over `objects/`. A later write
  gives a new object the mode of `bare-user`, and a local pull links objects
  with other modes.

## The read of the remotes directory

The open selects the remotes directory of the handle in this order: the value of
`OpenOptions::remotes_dir`, the key `[ex-ostrya] remotes-config-dir` of
`config`, the value of `OpenOptions::default_remotes_dir`, and no directory. No
option turns off the key. The open reads and checks the key also when an option
comes before it, so a repository with an invalid key fails each open, whatever
the options.

The key is in `[ex-ostrya]`, the group of the port keys, so that a later
`[core]` key of libostree cannot clash with it. An absolute value gives a
`RemotesDir::Path`. A relative value gives a `RemotesDir::InRepo`, so it names
the same directory from each working directory. The open refuses an empty value
and a value with a NUL byte with `Error::InvalidFormat`. `Repo::open_at_strict`
reads no key and no directory, so `ostrya-mountd` reads no `.conf` file.

The open reads `config` and each `.conf` file into the snapshot of
`Repo::config`, and `UpdateGuard::read_config` reads both again. A read on first
use was rejected: `Repo::config` is not async, so the read would block the task,
or each reader would change. A create reads the directory of its value, so the
handle of a create agrees with its `Repo::remotes_dir`. A later open gives the
same remotes when the key names the same directory. A `Fd` value writes no key,
so a later open can select another directory.

The own collection id of a handle, `[core] collection-id`, is in the same
snapshot. A handle and each `UpdateGuard` of it map a collection ref with the id
that the open read, so a change of the key applies to a handle of a new open
alone. Until it restarts, `ostrya serve` maps the collection refs, applies its
client groups and the `anonymous` item, and computes its access digests with the
old id, and the `config` file that it serves shows the new value. Each open
reads `config` one time, and the path of a ref name stays the same over the life
of a handle. A live update of the handle on `write_config` was rejected: it
makes `Repo::config` take a shared lock and changes its return type for each
caller, and the server must build its client groups again.

`RepoConfig` keeps the name and the parsed key file of each `.conf` file.
`RepoConfig::keyfile` gives `config` alone, so no write of `config` copies a
remote of the directory into `config`. `Section::source` of a remote section
gives the file that holds a remote.

The read follows the rules of the tool for the names, the symlinks, and the
entry types. It also refuses a file larger than 1 MiB and a file whose name or
content is not valid UTF-8, as it refuses such a `config`. The tool reads such a
file, and the cap bounds the memory of the read. The open skips a symlink to an
absent file, as the tool does, and fails on each other failure of a symlink,
such as a loop: the tool result for these is not observed, and a skip would hide
an error of the administrator.

The open of the directory follows a symlink at each component of its path, also
for an `InRepo` value: the remotes directory is not a directory of the
repository layout, and an administrator can link it to a shared directory. The
read skips a directory, a FIFO, a socket, and a device by the type that the
listing gives, with no open. It opens a regular file and a symlink with
`O_NONBLOCK`, and follows the symlink. It then reads the type of the open file,
and skips the entry if it is not a regular file. One open and one `statx` on the
descriptor give the type of the file that the read reads, so a FIFO that comes
in after the listing does not block the read. A `stat` of the name before the
open was rejected: an entry can change between the two calls.

The read thus opens the device of a symlink to a device before the type check,
and the open of a device with a driver can have side effects. The read skips the
entry if the open succeeds or if the device has no driver. Each other error of
the open fails the read, for example `EACCES` for a device that the user cannot
open or for a device on a `nodev` mount.

The read takes the `[remote "NAME"]` groups of a file and ignores each other
group, as the tool does. The trust groups stay in `config` alone. The open
refuses a remote name that two sources define, as the tool does, because a
choice of one of the two sources reinterprets the configuration.

A key of a remote that names a file has a base for a relative path. The keys are
`verification-<type>-file`, `gpgkeypath`, `tls-ca-path`, `tls-client-cert-path`,
`tls-client-key-path`, and `push-token-file`. A relative path in `config` is
relative to the repository root, also in a trust group, and so are
`secret-key-file`, `certificate-chain-file`, and `crl-file` of a key group and
`tls-cert`, `tls-key`, and `tls-client-ca` of `[ex-ostrya server]`. A relative
path in a `.conf` file is relative to the remotes directory, for each form of
the directory. A path of a caller is relative to the working directory. A
relative path with a `..` component is refused, and the check reads the text of
the path alone. The `ostrya` command makes a path of an option absolute against
the working directory before the library reads it, so a `..` component stays in
the path, and the command does not refuse the option. Each reader gets the
source of the value with the value, and opens the file from the descriptor of
its base. The open follows a symlink at each component, uses `O_NONBLOCK`, and
refuses each file that is not a regular file, so a FIFO does not block it.

The working directory of the process as the base of a key was rejected, although
the tool resolves a relative path in this way. A config names its files for the
repository, and the working directory of a process that reads the repository is
not part of the repository. So the same config names another file in each
working directory. The base of the remotes directory keeps the files of a
`.conf` file beside it, so a directory of `.conf` files and their keys moves as
one tree. The refusal of `..` keeps a relative path below its base. A FIFO, a
device, or a socket at a path fails the read, because a FIFO blocks the read
until a writer comes, and its writer can supply a trusted set of its own. A
member of a `gpgkeypath` directory is read only when the listing gives it as a
regular file, as the tool does, so the listing opens no FIFO and no device.

A create refuses a collection id that fails the collection-id rule, with
`Error::InvalidInput`, before it writes. The rule refuses a line break. The
create writes the id into `config` as text, so a line break would add groups to
`config`, such as an `[ex-ostrya]` group with the key of the remotes directory.
`ostree init --collection-id` also refuses such an id before it writes
(`conformance/cli-behavior.md`, "`init`").

## The write of the remotes directory

`UpdateGuard::add_remote` writes into the remotes directory when the handle has
one and the value in effect of `[core] add-remotes-config-dir` is `true`. Else
it writes into `config`. The default of the key is `false`. The tool writes into
`/etc/ostree/remotes.d` for the system repository alone, and the open of the
library detects no system repository. So the library writes into `config`, as
the tool does for each other repository. The `ostrya` command gives the system
repository the fallback value `true` with `OpenOptions::fallback`, when it opens
the repository with no `--remotes-config-dir`. So `remote add` on `/ostree/repo`
writes into `/etc/ostree/remotes.d`, as the tool does. A program for an ostree
host gives the same fallback next to `default_remotes_dir`. The key stays in
`[core]`, where the tool reads it.

The add writes `<dir>/<name>.conf` with the one group of the remote, through a
temp file in the directory and a move. The name of the temp file starts with `.`
and does not end in `.conf`, so an open, which takes no lock, never reads a
partial file. The name is `.ostrya-tmp-<pid>-XXXXXX`, with six random
characters, and its length does not depend on the name of the remote, so the
write takes each name whose `<name>.conf` fits in a file name. The temp file
stays in the remotes directory, which is outside `tmp/`, so the reaper of `tmp/`
does not remove a temp file that a crash leaves. The tool creates the file in
place with `O_EXCL`, and the result on disk is the same. The file mode is `0666`
with the umask applied, and an absent directory and its absent parents get
`0777` with the umask applied, as the tool gives them. In a `bare-user-shared`
repository, each directory that the add creates for an `InRepo` value gets
`02770`, as each other directory of that repository gets it, so each member of
the group can write the remotes. A directory of a `Path` value or of an `Fd`
value is outside the repository, and gets no forced mode.

The add refuses a name when the directory holds an entry `<name>.conf` of any
type and no source holds the remote. The tool replaces such a file, and the
remotes in it are lost. The rule "refuse rather than reinterpret" applies: the
entry can hold remotes of the administrator. The move of the temp file to
`<name>.conf` is the check: `renameat2` with `RENAME_NOREPLACE` gives `EEXIST`
for an existing entry of any type, also a symlink, and the entry stays. A file
system that does not support `RENAME_NOREPLACE` gives `EINVAL`, and the add then
makes a hard link from the temp name to `<name>.conf` and unlinks the temp name.
The link gives `EEXIST` in the same way. A `stat` of the name before a plain
rename was rejected: the update lock excludes the writers of one repository
alone, and two repositories can share one remotes directory, so an entry can
come in between the `stat` and the rename.

`set_remote_key`, `unset_remote_key`, `delete_remote`, and
`UpdateGuard::replace_remote` edit the file that holds the remote: `config` or
its `.conf` file. A remote never moves between two sources, so `--force` of
`remote add` replaces the remote where it is, as the tool does. The replace
removes the group and writes the new group at the end of the same file, as
`--force` writes it in `config`. The other groups of a `.conf` file stay. The
tool writes the file again with the new group alone, and a delete of the tool
removes the whole file. Each of the two loses remotes that the user did not
name, so the port edits the one group. A delete removes the file when no remote
group stays in it. A delete removes `<repo>/<name>.trustedkeys.gpg` and keeps
`<dir>/<name>.trustedkeys.gpg`, as the tool does. A later remote of the same
name trusts the keys of the directory while the repository holds no keyring of
that name.

A rewrite of a regular `.conf` file keeps the permission bits of the old file,
so a file that the administrator made private stays private. The owner is not
kept, because a change of the owner needs a privilege that the writer can lack.
A rewrite of a `.conf` file that is a symlink replaces the link with a regular
file at the mode of a new file, `0666` with the umask applied. The target of the
link keeps its content. A delete of a file that is a symlink removes the link,
as the tool does. These rejected alternatives apply:

- A write through the link, as the tool makes it. The target can be outside the
  remotes directory, for example a file that a package owns, and a write through
  the link changes that file.
- A refusal of the rewrite. The user cannot then edit a remote of a linked file
  with the remote calls.

A delete of a remote also removes `<repo>/<name>.trustedkeys.gpg` when it is a
symlink: the unlink removes the link, and the target stays, as the tool does.

With `[core] fsync` on, each write of the directory syncs the temp file and the
directory with `fsync` before the call returns, and the create of an absent
directory syncs the parent of each new directory. The directory is outside the
repository, so the syncs of `UpdateGuard::finish`, which name directories
relative to the repository, cannot hold it. The remotes directory follows the
sync rule of the repository files: each file sync is `fsync`.

The update lock covers the writes of the directory. It is the lock of one
repository, so two repositories that share one directory do not exclude each
other. Each write changes one entry with one rename or one unlink, so a race of
the two loses at most the edit of one file. A lock in the directory was rejected
for this reason. If another process removes a `.conf` file between the read and
the write of an edit of that file, the write creates the file again with the
groups of the read, so a removed remote comes back. Each guard call reads
`config` and the directory again under the lock, so a `.conf` file that fails
the open and that comes in after the open fails each edit. The edit then reports
the file that the administrator must correct.

`UpdateGuard::write_config` and `Repo::write_config` refuse a document with a
`[remote "NAME"]` group when a `.conf` file defines `NAME`, with
`Error::RemoteExists`. A write of such a document gives a name in two sources,
which fails each later open. Both writers share one check, which reads the
directory again under the lock. The check reads the remote groups of the
document alone, so a document with no `[core]` group still writes. `ostrya
config set` and `config unset` of a key in such a group refuse before the lock,
as the tool refuses `config set`.

## The remotes directory of the `ostrya` command

The `ostrya` command selects the remotes directory of a repository in this
order:

1. the global option `--remotes-config-dir`, through `OpenOptions::remotes_dir`;
2. the key `[ex-ostrya] remotes-config-dir` of `config`;
3. `/etc/ostree/remotes.d`, when the repository is the system repository,
   through `OpenOptions::default_remotes_dir`;
4. no remotes directory.

`ostrya init` gives the option to `CreateOptions::remotes_dir`, so the create
writes the key. The create does not apply step 3. With no `--repo`, `init` opens
the current directory, `OSTREE_REPO`, and `/ostree/repo` in the four steps, as
each other subcommand does. The create then refuses the repository that the
chain gives, so `init` with no `--repo` writes nothing ("The create of a
repository"). The option has no environment variable. These forms were rejected:

- A command that reads the key alone. The tool reads the remotes of the system
  repository from `/etc/ostree/remotes.d` with no key, and it ignores the key.
  So that command does not see the remotes that the tool reads on an ostree
  host.
- A command that gives `/etc/ostree/remotes.d` to each repository. Then a
  `remote add` on a scratch repository writes into `/etc/ostree/remotes.d`, each
  `remote add` cell of the conformance harness changes the live directory of the
  test host, and each command fails on a repository whose `config` has a remote
  name of the directory. With the default for the system repository alone, the
  harness never reaches the directory, and the command needs no option to turn
  the default off.

With no `--repo`, the `ostrya` command resolves the repository from the current
directory, then `OSTREE_REPO`, then `/ostree/repo`. The chain ends at
`/ostree/repo`, as the chain of the tool does. The reason is functional
compatibility with the tool. The port runs on ostree hosts, and there the users
of the tool expect a command with no `--repo` to act on the system repository.
So a command that writes also acts on the system repository, and `remote add` on
it writes into `/etc/ostree/remotes.d`.

The system repository is the directory of `/ostree/repo`, as the tool selects
it. The command compares the device and the inode of the two paths, and it
follows symlinks. A compare of the path text was rejected: it misses a symlink
to the repository and a bind mount of it, which the tool takes as the system
repository. The command makes the check before the one open of the repository,
because `default_remotes_dir` is an option of the open, and `Repo` gives no
descriptor of its directory. A path that does not stat is not the system
repository. With `--remotes-config-dir`, the command makes no check.

The library detects no system repository. It takes a remotes directory from
`OpenOptions` or from the key alone, so the remotes of a handle follow from the
inputs of the open. A program for an ostree host gives
`RemotesDir::path("/etc/ostree/remotes.d")` for the system repository.

In step 3, the command also gives the fallback value `[core]
add-remotes-config-dir=true` through `OpenOptions::fallback`, so `remote add` on
the system repository writes into `/etc/ostree/remotes.d` when `config` does not
set the key. With `--remotes-config-dir`, or with the key `[ex-ostrya]
remotes-config-dir` on another repository, the command gives no fallback, and
`remote add` writes into `config` unless `config` sets the key to `true`. The
fallback in each step that gives a remotes directory was rejected: the tool
writes into a remotes directory for the system repository alone ("The write of
the remotes directory").

The source repository of `ostrya pull-local` and each `--localcache-repo` open
with the key alone, with no option and no default. An open of such a repository
with the option was rejected: the option names the remotes of the repository of
the command, and a second repository that defines one of these names in its
`config` then fails its open with a name in two sources.

The command refuses an empty `--remotes-config-dir` when it parses the command
line, with the usage error of the parser at exit 1. A refusal at the open, from
the check of the library, was rejected: the parse refusal comes before the
command resolves a repository, as the refusal of an empty `--repo` does.

## The GVariant codec

`ostrya-gvariant` is a GVariant codec written in the tree for the fixed type set
of ostree. No crate was taken, because the port needs byte-exact normal form and
decode with no heap allocation on the read paths.

Each object type has a hand-written codec impl. A proc-macro derive was
rejected. The set of object types is small and fixed, and a derive adds a
proc-macro crate together with `syn`, `quote` and `proc-macro2`. A derive needs
a dependency proposal under the confirmation rule of `CLAUDE.md`.

## The composefs writer

`ostrya-composefs` writes the composefs EROFS image. It is written in the tree
because no crate writes byte-exact composefs images under the no-C rule. These
crates were examined and rejected:

- `erofs/erofs-rs` and `Dreamacro/erofs-rs` read EROFS images and do not write
  them. Neither knows composefs.
- `composefs` (`containers/composefs-rs`, MIT OR Apache-2.0) writes images that
  are byte-identical to `mkcomposefs`. It has a non-optional `zstd`, which links
  C through `zstd-sys`, and a full `tokio`. No feature turns either off.
- `am-fs-erofs` writes generic EROFS images. It has no overlay xattrs and no
  fs-verity, and its byte layout is different from composefs.
- `lamfold-erofs`, `gobblytes-erofs`, `liberofs`, `erofs` and `nydus-rs` read
  images only, are stubs, or are container-image stacks.

`ostrya-composefs` writes only the metadata subset that composefs uses, and no
EROFS compression.

The fs-verity digest is a SHA-256 Merkle calculation over `sha2`. The
`fs-verity` crate was rejected because it takes `libc` with no condition.

The XATTR_FILTER field hashes each xattr name with xxHash32. The xxHash32 in
`crates/ostrya-composefs/src/xxhash.rs` is written in the tree to add no crate.
The golden filter bytes verify it.

## The mount daemon

`ostrya-mountd` mounts a commit as composefs for a caller in a user namespace of
its own. The kernel forced these choices:

- Each request runs in a worker process, the daemon binary run again. The kernel
  refuses `setns(CLONE_NEWUSER)` in a process with more than one thread. A
  process that enters a user namespace cannot go back to its parent namespace.
  Thus a thread of the runtime pool cannot do the steps on the side of the
  caller.
- The worker gives the daemon `open_tree(OPEN_TREE_CLONE)` copies of the
  repository directory and of `objects`. overlayfs takes a layer only from the
  mount namespace of the mounter or from a detached mount, and the daemon mounts
  in its own mount namespace.
- The worker makes an `open_tree(OPEN_TREE_CLONE)` copy of the composefs mount
  of the daemon. overlayfs takes a detached layer only from a process with
  `CAP_SYS_ADMIN` in the user namespace that owns the detached mount. The daemon
  makes the composefs mount in the initial user namespace, so the top overlay of
  the worker on the detached mount of the daemon fails with EPERM. The copy
  belongs to the user namespace of the caller.

The daemon checks that the sent user namespace owns the sent mount namespace,
and that it is not the initial user namespace. It does not check that the peer
is a member of the namespaces that it sends. A client such as ostree-podman
sends the namespaces of podman, which are not its own.

The daemon opens the repository in the strict open mode, which reads no remotes
directory. Each read of an object, of a `.commitmeta`, and of `config` takes
`openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK` in
each open mode, so a symlink at any component of the path stops the read, a FIFO
does not block it, and a file that is not a regular file fails it. The open has
no fallback to `openat`: kernels older than 5.6 are not a target of the port,
and `ENOSYS` is an error of the open, as each other errno is.

The daemon reads the repository as root. For op 1, it reads the commit object
and the `.commitmeta` of the commit, and the commit object, the root dirtree,
and the file object of `/root.cfs` of the image commit. Each of them is below
`objects`, so the check of the `objects` directory covers its path. The daemon
also checks the partial marker of the image commit under `state`. The access to
the socket is the trust boundary, and the documents state the files that a
member of the group of the socket can make the daemon read.

Rejected alternative: the worker reads `config` with the credentials of the
caller. This needs a new message between the worker and the daemon.

The reply of the daemon for a supplement image commit whose `/root.cfs` does not
match the key of the commit names the commit, the field, and the image commit,
and neither digest. The error of the library keeps both digests. For each other
defect, also a supplement of a commit with no key and a `/root.cfs` with no seal
under `fsverity=yes`, the reply is the text of the error of the library. A
commit that names no image commit gets the reply `commit <commit> has no
attachment or supplement composefs`, with the code `repository`. For a built
image whose digest is not the key, the reply is `composefs image of commit
<commit>: the built image does not match the key of the commit`, with the code
`repository`, and holds neither digest.

After the reply `Mounted`, the daemon closes its descriptor of the root, and
then ends the connection with `shutdown`. The client waits for this end before
it returns the root. The two descriptors are one open file description, which
keeps the mount in use until the last close, so an unmount directly after the
reply can fail with `EBUSY` while the daemon has its descriptor. The daemon
cannot close the descriptor before the send. The shutdown ends the connection
also if another process has a copy of the socket. The messages are the same, so
the version of the protocol stays 1. A client without the wait, or a daemon that
closes the connection first, gives a correct mount, and an unmount at once can
fail. The wait has no time limit of its own, as the wait for the reply has none.
A message or an error in place of the end does not turn the result into an
error, because the mount exists.

Rejected alternatives:

- An acknowledgement message from the client. The client still has to wait for
  the close in the daemon, so the exchange needs a second message and a new
  version of the protocol.
- A new attempt of the unmount after `EBUSY`. The caller cannot know if the
  daemon or another process uses the mount.

### The mount helper

`mount.ostrya` is the helper that mount(8) runs for `mount -t ostrya -o ro
<repo>:<rev> <dir>`. It is a second binary of `ostrya-mountd`, which already
links `ostrya` and `clap` and holds the repository reads of a mount. The two
binaries share these reads through the library target `ostrya_mountd_shared` of
the package. The crate is not published to crates.io, so the library gives no
public API. Cargo takes no dot in the name of a binary target, so the target is
`mount-ostrya`. The Debian package installs it as `/usr/sbin/mount.ostrya`, and
the Nix package as `bin/mount.ostrya`, each with the man page `mount.ostrya(8)`.

The library target has three modules:

- `spec` splits the spec `<repo>:<rev>`.
- `prepare` opens the repository, resolves the revision, and prepares the image.
  Its type `Resolved` holds the open repository and the resolved commit
  together. A caller can read the repository through it before it prepares the
  image, and a ref that moves in this time does not change the commit. The
  fields are private, so each value comes from the resolution.
- `repo` holds the reads that the daemon also uses: the check of the mode, the
  verity choice, and the open or the build of the image.

The errors of `spec` and `prepare` are texts, because each caller prints the
text and sets one exit status. The helper keeps the parse of its options, the
line of `-v`, the namespace changes, the mount, and the exit status.

The spec is `<repo>:<rev>`. The helper splits it at the first colon, so a
revision can hold a colon, as `remote:ref` and `@ID:REF` do. A repository path
cannot hold a colon. The helper resolves the revision with `Repo::resolve_rev`
under its own credentials.

The commit of a mount must be complete. The resolution of `prepare` calls
`Repo::load_commit` on the commit, and refuses an absent commit object and a
commit with a partial marker. The rules of this check:

- The check is in the resolution, so it applies to the two paths of the helper,
  also with `-f`. It comes before the selection of the image and before a
  connect to the daemon. A partial commit can name a complete image commit. The
  lookup of the image reads the partial marker of the image commit alone, so it
  does not find that the commit is partial.
- Each partial marker gives the refusal. `ostrya fsck` also writes the marker
  for a commit whose tree is complete, but which has an absent or a partial
  attachment. The helper does not mount such a commit.
- `Repo::resolve_rev` gives a full checksum and the target of a ref with no read
  of the commit object, and `Repo::commit_state` checks the marker alone.
  `Repo::load_commit` does both checks. The selection of the image reads the
  commit object again, because its calls take a checksum.
- The base commit and each commit before the final commit can be partial,
  because a pull of a revision chain leaves them partial.
  `Repo::resolve_rev_chain_strict` refuses such a path, so `prepare` does not
  use it.
- The check reads the commit object and the marker, and walks no tree. It takes
  no lock, so a prune or an fsck can change the repository after it.
- The daemon does not check the commit of a request for a partial marker. The
  protocol and the replies to other clients stay the same.

The helper selects its path with `ostrya_mount::is_privileged`:

- Root in the initial user namespace mounts in its own process. The helper opens
  the repository in the strict open mode, refuses an `archive` repository, reads
  `[ex-integrity] fsverity`, and finds or builds the image. With no `-N`, it
  calls `Direct::mount_image`. With `-N`, it mounts the tree with
  `sys::mount_composefs` in its own mount namespace, calls
  `ostrya_sys::unshare_fs`, enters the target mount namespace with `setns`,
  opens the target there, and moves the mount onto it with `sys::move_onto`. The
  kernel refuses `setns` into a mount namespace for a thread that shares its
  file system attributes, and the threads of the blocking pool of the runtime
  share them. A built image has the limit of 100 MiB, the default of the daemon.
- Each other caller asks the daemon. The helper opens the repository with
  `Repo::open` under its own credentials, resolves the revision, and reads the
  relations of the commit. If a field has an entry `composefs`, it sends op 1,
  else op 2. A duplicate entry is left to the lookup of the daemon. The helper
  sends the commit checksum, so the bytes of the wire protocol do not change.

The two paths share the build of an image and the comparison of its digest with
the key.

The source label of each mount is the commit checksum.

The namespaces of a mount:

- With no `-N`, the mount goes into the namespaces of the helper. On the daemon
  path, the helper sends its own user namespace and mount namespace, as
  `Helper::new` does. The daemon refuses the initial user namespace. A caller
  that is not root and is in the initial user namespace gets that refusal from
  the helper before a connect, also with `-f`. The helper reads the answer from
  `ostrya_mount::in_initial_user_namespace`. The message names `podman unshare
  mount ...` and a direct call with `-N <pid>`.
- With `-N`, a value of digits alone is a process id, and the target is
  `/proc/<pid>/ns/mnt`. Each other value is a namespace file. The daemon path
  sends the mount namespace and the user namespace that owns it, from
  `NS_GET_USERNS`, with `Helper::with_namespaces`. The helper reads the
  repository path in its own namespace, and the daemon opens it in the target
  namespace. The in-process path gives the mount no ID mapping.
- With `-N`, a relative target is refused. With no `-N`, the helper makes a
  relative target absolute against its working directory.
- With `-N`, a relative repository path is refused on each path, also on a
  direct run. With `-N`, mount(8) runs the helper with its working directory at
  `/`, so a relative repository path resolves against `/`. With no `-N`, the
  daemon path makes a relative repository path absolute with
  `std::path::absolute`.

The image is the image of the attachment `composefs`, else of the supplement
`composefs`, else a built image. A defect of the selected image commit stops the
mount, and the helper does not try the next source.

The options:

- `-o` accepts `ro`, `nosuid`, `nodev`, and `exec`. It refuses `rw`, because
  each mount is read-only, also with `-s`. The in-process path also accepts
  `noexec`, `suid`, and `dev`, and the last option of a name wins. The daemon
  path refuses `noexec`, because the daemon cannot set it, and refuses `suid`
  and `dev`, because the daemon sets `nosuid` and `nodev` on each mount. With no
  `-o`, a direct run of the helper mounts read-only. The values of more than one
  `-o` are joined.
- `nofail`, `_netdev`, `user`, `users`, `owner`, and `group` are out of the
  scope of the helper. It refuses each of them unless `-s` is given.
- `-s` ignores each option that the helper does not know.
- `-f` does each check and finds the image, and mounts nothing. The in-process
  path builds no image. The daemon path does not connect.
- `-n` has no effect, because the helper writes no mtab and no utab.
- `-v` writes one line to standard error: `mount.ostrya: commit <hex>, image
  attachment <C>|supplement <C>|built, path in-process|daemon`.
- `-t` accepts `ostrya` alone, and refuses a subtype.

The exit status follows mount(8): 1 for a usage error or a refused argument, and
32 for each failure after the check of the arguments. The unmount is
`umount <dir>` in the namespace of the mount. There is no `umount.ostrya`.

mount(8) of util-linux 2.41 and 2.42, observed on Debian and NixOS, gives the
helper these arguments:

- mount(8) runs `/sbin/mount.<type> <spec> <dir> [-sfnv] [-o <options>] [-N
  <ns>]`. On NixOS it looks first in `/run/wrappers/bin` and in
  `/run/current-system/sw/bin`, where the NixOS module puts the package.
- With no `-o`, mount(8) gives `-o rw`. `-w` and `-o defaults` also give `-o
  rw`, and `-r` gives `-o ro`. The helper cannot tell an `rw` of mount(8) from
  an `rw` of the user, so `mount -t ostrya <spec> <dir>` with no `-o` gets the
  refusal of `rw`, and its message names `-o ro` and `-r`.
- mount(8) merges the options. The last option of a name wins. `user` and
  `users` add `noexec,nosuid,nodev`, and `owner` and `group` add `nosuid,nodev`.
  `comment=`, `x-*`, `auto`, `noauto`, and the propagation options do not reach
  the helper. `loop`, `bind`, and `rbind` stop mount(8) before it runs the
  helper.
- mount(8) opens the namespace of `-N` itself and gives the helper `-N
  /proc/<pid of mount>/fd/<N>`, for a process id and for a file. The helper runs
  in the mount namespace of mount(8), with its working directory at `/`. With
  `-N`, if a relative target resolves at the root of the target namespace,
  mount(8) makes it absolute against that root. A relative target that does not
  resolve there reaches the helper as the user writes it, and the helper refuses
  it. With no `-N`, mount(8) gives the canonical absolute path.
- A user who is not root runs mount(8) with no setuid rights, so the helper runs
  as that user. Such a user in the initial user namespace cannot give `-N` to
  mount(8): mount(8) fails to enter the namespace and runs no helper. A direct
  run of the helper accepts `-N`.
- `-t ostrya` gives the helper no `-t`. `-t ostrya.sub` gives `-t ostrya.sub`.
- The exit status of the helper is the exit status of mount(8).
- umount(8) runs no helper for an overlay mount. It calls `umount2(<dir>, 0)`,
  and the kernel then releases the layers and detaches the loop device.

Rejected alternatives:

- The helper is a crate of its own. It would repeat the dependencies of
  `ostrya-mountd`.
- The helper is an `argv[0]` mode of the `ostrya` command. That binary also
  links the HTTP client, the TLS stack, and the S3 support.
- With no `-N`, the helper finds the pause process of rootless podman by itself.
  That ties the helper to the private layout of podman.
- The helper mounts the recorded image alone, and builds an image only with `-o
  build`.

## The container launcher

`ostrya-container` is the launcher of a commit as a container with `podman run`
or with `systemd-nspawn`. The crate is not published to crates.io, and its
library `ostrya_container_launcher` gives no public API. The library name
differs from `ostrya_container`, because `cargo doc` skips a binary that has the
crate name of the library of its own package. The library has content on Linux
alone. The program parses the command line, calls the library, and prints the
error with the prefix `ostrya-container: `. On another target, it prints that it
runs on Linux alone and exits with the status 125.

The Debian package `ostrya-container` has a source package of its own. It
recommends `ostrya-mountd`, because only a user who is not root needs the
daemon. It suggests `podman` and `systemd-container`, because a run needs only
one of the two engines.

The module `launch` connects the other modules. The rules:

- The revision resolves one time. The image configuration, the mount directory,
  the image, and the request to the daemon use the commit of that resolution. A
  ref that moves during a launch cannot give the image configuration of one
  commit and the tree of another commit.
- `check_privilege` is the first step, for each caller. A launch of nspawn by a
  caller that is not root in the initial user namespace thus opens no
  repository, creates no directory, and starts no program.
- For a caller that is root in the initial user namespace, the order is: the new
  mount namespace, the open of the repository and the resolution, the image
  configuration with the platform check, the arguments of the engine, the image,
  the mount, and the start of the engine. All these steps start in the main
  thread. The runtime starts its blocking threads after the new namespace, so
  each thread of the process is in that namespace.
- For each other caller, the engine is Podman, and the order is:
  `check_user_namespace`, `runtime_dir`, the open of the repository and the
  resolution, the mount directory, the image configuration with the platform
  check, the arguments of Podman, the source of the image, `discover`, the
  request to the daemon, and the start of Podman. A wrong commit, a wrong
  configuration, and a wrong argument thus give an error before the first start
  of Podman.
- The repository reads run in one `block_on`. The steps that block run outside
  it.
- The start of the engine is an `exec` of the program `podman` or
  `systemd-nspawn`, which `PATH` finds. The engine thus has the process id of
  the launcher, and its exit status and its signals go to the caller directly.
  The mount namespace of the calling thread stays. The engine gets the
  environment and the working directory unchanged. Each descriptor of the
  launcher closes at the `exec`. A descriptor that the caller left open stays
  open, so `--preserve-fds` of Podman keeps its meaning. The error of a failed
  `exec` starts with `start podman: ` or `start systemd-nspawn: `.
- If the `exec` fails, the mount of a root caller goes away with the process.
  The mount of another user stays in the namespaces of Podman, and the next
  launch of the commit uses it. The launcher has no cleanup step.
- `systemd-nspawn` gives 1 for a program that exits with the status 133, 1 or
  255 for a program that a signal ends, and 1 for its own errors. Each other
  exit status of the program goes to the caller unchanged.
- Each failure has the exit status 125, the status that Podman uses for its own
  errors. A failed write of the help or of the version to standard output is
  such a failure, and it gives no text. If the write of an error text to
  standard error fails, the status is also 125.
- A failed `exec` of the standard library sets SIGPIPE to its default action. A
  write to a pipe or a socket that gets `EPIPE` then ends the launcher with this
  signal, and the status is not 125. If standard error is a pipe or a socket,
  the launcher thus polls it with no wait before it writes an error text, and
  writes nothing if the result has `POLLERR` or `POLLHUP`. The poll shows a pipe
  with no reader, a Unix socket whose peer is closed, and a TCP connection that
  is reset. It does not show a TCP peer that is closed with no reset. The first
  data to such a peer gets no error, and the reset is the answer to it. The
  launcher thus writes the text with one call.
- After a failed `exec`, SIGPIPE can still end the launcher in three cases:
  - the reader goes away between the poll and the end of the write;
  - the peer of a Unix socket closed its read side alone;
  - the reset of a TCP connection arrives between the poll and the end of the
    write. It is the answer to an earlier message, or to the first part of a
    text that is too large for one write.

The module `args` parses the command line:

```text
ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]
ostrya-container [OPTIONS] nspawn [NSPAWN OPTIONS] -D SPEC [COMMAND...]
```

The rules of the parse:

- The launcher reads its own options before the engine alone. `clap` reads these
  options, and the engine is the first word of one trailing argument, so `clap`
  gives all later words back unchanged. A `--` before the engine is accepted.
- `--entrypoint=VALUE` needs the `=`. With the value in a word of its own, a
  forgotten value takes the word `podman` as its value. A repeated option of the
  launcher is refused.
- An empty VALUE is an empty vector. A VALUE that starts with `[` is a JSON
  array of strings. Each other VALUE is the name of one program, and the
  launcher does not split it into words. A VALUE that is not UTF-8 is refused
  for each engine, because an image configuration and Podman hold the entrypoint
  as JSON text. The parse keeps an empty element and a NUL character.
- `run` comes directly after `podman`. Each other subcommand is refused.
- The first word that is exactly `--rootfs` (Podman) or `-D` (nspawn) ends the
  options of the engine, and the next word is SPEC. The launcher interprets no
  option of the engine, so it needs no list of these options. A joined form,
  such as `--rootfs=SPEC`, does not end the options. If the value of an engine
  option is one of the two words, the operator uses the joined form of that
  option.
- The options of the engine and the words after SPEC are OS strings. They keep
  their bytes, their order, and their count, also an empty word.
- SPEC is the spec of the mount helper, and `spec` of `ostrya_mountd_shared`
  splits it. Its errors are the errors of the helper.
- For Podman, the text after the last colon of the revision part is a mount
  option if it is `O` or `idmap`, or if it starts with `idmap=`. The split comes
  before the parse of the revision, because a mapping can hold a `#`. Podman
  checks the mapping. `repo:O` names the ref `O`, and `repo:origin:O` names the
  ref `origin` with the option `O`. nspawn has no such option: the text after
  the first colon is the revision in full.

`parse` returns a value and does not write or exit. `ArgsError` has two
variants: an error of `clap`, which has its own form and usage lines, and a text
of the launcher. `ArgsError::status` gives 0 for the help and the version, and
125 for each refusal. If the program cannot write the help or the version, it
exits with 125 in place of 0.

The module `checks` holds the checks before a mount:

- `check_privilege` refuses nspawn for a caller that is not root in the initial
  user namespace. Without root, `systemd-nspawn -D` of systemd 257 runs no
  directory tree: it exits with the status 1 and the text
  `Invoking container from plain directory tree is currently not supported if called without privileges.`
  The text of the refusal also names a `systemd-nspawn` that runs a tree whose
  files have owners in the foreign UID range. A mounted commit keeps the owners
  of its files, so the refusal is correct for the two. No test ran such a
  `systemd-nspawn`. Podman runs with and without root. The module `launch` calls
  the check first.
- `check_user_namespace` refuses a caller outside the initial user namespace.
  The check comes before the first start of Podman. In `podman unshare`, the
  mount of an earlier launch hides the directory that the launcher checks. In
  another user namespace, Podman can remove the file `pause.pid` of the user.
- `check_platform` accepts an image if its `os` is `linux` and its
  `architecture` is the OCI name of the build target. The Rust names and the OCI
  names are `x86_64` and `amd64`, `aarch64` and `arm64`, `arm` and `arm`, `x86`
  and `386`, `riscv64` and `riscv64`, `s390x` and `s390x`, little-endian
  `powerpc64` and `ppc64le`, and `loongarch64` and `loong64`. A build for
  another target refuses each image. The check ignores the `variant` of an
  image. A commit with no image configuration has no check.
- The check of a target takes the architecture and the byte order as arguments,
  so the tests cover each target on one host.

The module `argv` makes the arguments of the engine from the parsed command
line, the image configuration, and the directory of the mount. The rules of
`podman`, which makes the arguments of `podman run`:

- The entrypoint is that of the launcher option `--entrypoint`, or else that of
  the image. The option also clears the `Cmd` of the image. The command is the
  words after SPEC, or else `Cmd`. The launcher adds no command of its own.
- An entrypoint that is not empty is one JSON array in `--entrypoint=JSON`. An
  entrypoint of one empty string is not empty, so it goes to Podman as `[""]`.
  Podman reads it as no entrypoint.
- The options of the image come before the options of the operator, in this
  order: `--entrypoint`, `--user`, `--workdir`, `--env`, `--label`, `--expose`,
  `--volume`, `--stop-signal`. `Env` keeps its order, and the labels, the ports,
  and the volumes are in the byte order of their keys. An empty value of a field
  gives no option. `--no-volumes` removes the volumes of the image alone.
- An `--entrypoint` option of the operator after `podman run` goes to Podman
  unchanged. The `Cmd` of the image stays.
- The mount option of the spec follows the directory after a colon. The last
  component of the directory has no colon, because Podman reads a last part such
  as `:O` as a mount option. The mount directories end with a checksum.
- Podman checks the values. The launcher does not check a port, a comma in a
  volume path or in a port, two volumes that differ in a last `/`, or a relative
  or absent working directory. The `PATH` of the image replaces the default
  `PATH` of Podman. Podman refuses a bind mount, a tmpfs, or a named volume of
  the operator at the destination of a volume of the image, and `--no-volumes`
  removes that volume. An equal `--volume=PATH` option of the operator gives one
  volume.
- The image environment goes to Podman as `--env`. The manual of Podman gives
  `--env` precedence over `--env-file`, `--env-host`, and `--http-proxy`, so a
  value of the image replaces a value from one of these options. An
  `--env NAME=VALUE` option of the operator comes later and replaces the value
  of the image. `--env NAME` gives the value of the host, and keeps the value of
  the image if the host does not have the variable.
- One check refuses a NUL character in the elements of the entrypoint and in the
  finished arguments. JSON escapes the NUL, so a check of the finished arguments
  alone does not find it in the entrypoint. A value of the image that the
  arguments do not use has no effect.
- The launcher does not check the size of the arguments. The kernel refuses
  arguments that are too large at the start of Podman, which is after the mount.

The rules of `nspawn`, which makes the arguments of `systemd-nspawn`:

- The vector is `--read-only`, the options of the image, the options of the
  operator, `-D`, the directory, and then `--` with the entrypoint and the
  command. The name of the program is not in the vector. The function does not
  read the mount option of a spec, which the parser gives for Podman alone.
- `--read-only` is in each vector, also for a commit with no image
  configuration. The mount is read-only without the option, but `systemd-nspawn`
  then acts as on a tree that it can write. It locks the tree, so a second run
  of one commit fails with `Directory tree DIR is currently busy.`, also with a
  machine name of its own. `/etc/resolv.conf` of the container is then the file
  of the commit, and the container has no name server of the host. With the
  option, a second run with a `--machine` name of its own works, and
  `systemd-nspawn` mounts the `resolv.conf` file of the host on the file of the
  tree. The cost is that mount, and one warning for a tree with no
  `/etc/resolv.conf`. The option works with `--bind`, `--tmpfs`, and
  `--volatile`, and the operator can give it a second time.
- The options of the image come before the options of the operator, in this
  order: `-u USER`, `--chdir=PATH`, `-E NAME=VALUE` for each `Env` entry in its
  order, `--bind=:PATH` for each volume in the byte order of the paths, and
  `--kill-signal=SIGNAL`. `-u` and `-E` have their value in the next word, and
  the other options are one word each. An empty value of a field gives no
  option. `--no-volumes` removes the binds of the image alone. `Labels` and
  `ExposedPorts` give no option.
- The empty source of `--bind=:PATH` makes `systemd-nspawn` mount a new
  temporary directory at the path. `systemd-nspawn` reads a backslash in the
  path as an escape: `--bind=:/a\b` names the path `/ab`. The launcher thus
  doubles each backslash. A space, `"`, a comma, and `$` pass with no escape.
  `OciConfig::parse` refuses a volume path with a colon, so a colon needs no
  escape. No test covers a tab, a newline, `'`, `%`, a byte outside ASCII, and a
  backslash at the end of a path.
- The entrypoint and the command are one vector after `--`, so the name of the
  program and each argument can start with `-`. With an empty vector, the
  launcher gives no `--`, and `systemd-nspawn` starts a login shell.
- The launcher refuses a vector whose first word is empty, before the mount. One
  check covers an `Entrypoint` of `[""]`, a `Cmd` of `[""]` with no entrypoint,
  and an empty first word after SPEC. For such a command, `systemd-nspawn` exits
  with the status 1 and the text `execv() failed: No such file or directory`,
  which names no cause. An empty word after the first word is an argument of the
  program, and passes. The refusal is for nspawn alone. Podman gets `[""]`
  unchanged.
- The launcher refuses a `User` with a colon. `systemd-nspawn` resolves a user
  name or a user id, and no group: `-u 1234:1234` gives the status 1 and
  `Failed to resolve user 1234:1234.` The launcher does not interpret the
  options of the engine, so no option removes the user of the image.
- The checks have this order: the empty first word, the user with a group, and
  the NUL character in a finished argument. The two functions share the NUL
  check. Each element of the entrypoint is an argument of `systemd-nspawn`, so
  the check of the finished arguments is sufficient.
- `systemd-nspawn` checks the other values, and the launcher passes them
  unchanged. It refuses a `WorkingDir` that is relative or has a `..` component,
  and an `Env` name that has a character other than an ASCII letter, a digit,
  and `_`, or that starts with a digit. For a user other than root, it runs
  `getent` in the tree, and needs the home directory of the user there.
- The options of the operator come last. `systemd-nspawn` uses the last value of
  `-u`, `--chdir`, `--kill-signal`, `--machine`, and of an `-E` name, and an
  empty value of one of the first four is an error. A mount of the operator at
  the path of a volume of the image is on top of the volume, so the launcher has
  no check for two mounts at one path.
- The image environment has no entry without `=`, because `OciConfig::parse`
  refuses one. `-E NAME` of the operator gives the value of the host. If the
  host does not have the variable, the variable is empty in the container, and
  the value of the image is lost. Podman keeps the value of the image.
- With no `StopSignal`, the launcher gives no `--kill-signal`. A SIGTERM to
  `systemd-nspawn` then ends the program with SIGKILL.

The rules of `nspawn` come from runs with systemd 257 (`257.13-1~deb13u1`) on
Debian 13, on amd64 with the kernel 7.1.8 and SELinux in the permissive mode. No
test covers these points:

- SELinux in the enforcing mode, another version of systemd, and arm64.
- The `getent` of glibc. The tree of the tests has a script in its place.
- A run with an id mapping and a volume, the `--network-*` options, and
  `machinectl shell`, `bind`, and `copy-to`.
- A program that is process 1 and ends by a signal of its own.

The module `dirs` creates and checks the directories of the launcher:

- `ensure` creates each directory with the mode 0700, opens it relative to the
  directory before it with `O_NOFOLLOW`, and checks the open directory. The
  owner must be the wanted user, and the mode must be 0700 exactly. The group
  has no check. A symlink is refused.
- The function returns the descriptor of the last directory. The module
  `rootless` puts its lock on this descriptor.
- The function changes no mode and no owner, because a directory that exists can
  be the root of a mount. The umask applies to a new directory, so a umask that
  clears a bit of the owner gives a refusal. A new directory also takes the
  set-group-ID bit of the directory that holds it, so a `/run` with that bit
  gives a refusal.
- A directory that exists is not an error of the create, so launchers can run at
  the same time. No launcher removes a directory, because another launcher of
  the same commit can use it. `/run` is empty after a boot.

The module `root` mounts a commit for a caller that is root in the initial user
namespace. The mount directory is `/run/ostrya-container/<commit>`, with the
full checksum. The rules:

- The launcher gives its thread a mount namespace of its own with
  `ostrya_sys::unshare_mount_ns`. It mounts there, and the engine then takes the
  place of the launcher in that namespace. The host does not see the mount, and
  the mount goes away with the last process of the namespace.
- With the mount option `:O`, Podman mounts its writable layer in its storage,
  and that mount is also on the host. The mount of the commit is its lower
  layer. A normal end of the container removes the layer. If `conmon` is killed,
  the layer and the loop device of the commit stay until `podman rm -f`. The
  cleanup of Podman on the host needs the layer there, so the launcher does not
  hide it.
- Each mount of the namespace stays in the peer group of its original on the
  host. `/run/ostrya-container` alone is a private mount, which the host does
  not have. Podman mounts the file of the network namespace of a container in
  `/run/netns`, and a command of Podman on the host opens this file to remove
  the network. With a private copy of each mount, the host has an empty file
  there: `podman stop`, `podman rm -f`, and `podman run --replace` exit with the
  status 125 and leave network state on the host. This also occurs for a run in
  the foreground, if the cleanup of the host command comes first.
- The private mount is a bind mount of the directory on itself. A new mount
  below a shared mount appears in each peer, so `/run` is private for the time
  of the bind mount. The launcher first makes a detached copy of `/run` with
  `open_tree`, which stays in the peer group. After the bind mount, `move_mount`
  with `MOVE_MOUNT_SET_GROUP` puts `/run` back in the group of the copy. A mount
  that the host makes directly below `/run` in this time is absent in the
  namespace.
- If `/run/ostrya-container` is already a mount point, a bind mount of it goes
  below that mount and not below `/run`, and thus appears in each peer of that
  mount. The launcher makes this mount and each mount below it private in place
  of the bind mount.
- If `/run` is not a mount point, the change to private gives `EINVAL`. If
  `/run` is a private mount, `move_mount` gives `EINVAL`. The launcher then
  makes each mount of the namespace private. The container runs, and the host
  commands have the limit that the copy of each mount gives. Each other error
  stops the launcher.
- If the launcher runs in another mount namespace than the host, `/run` can be a
  slave of the mount of the host, for example in a systemd unit with
  `ProtectHome=yes` or `PrivateMounts=yes`. `move_mount` then succeeds, but the
  mounts of Podman do not reach the host, and the host commands have the same
  limit. The launcher does not detect this case.
- The calls are safe functions of `rustix::mount`, so the launcher calls them
  directly.
- The new namespace comes before the open of the repository. On Linux 7.1.8, the
  overlay refuses an `objects` directory that the process opened in the old
  namespace: `fsconfig composefs overlay` gives `EINVAL`. A test does the steps
  in the other order. It accepts both results of the kernel and expects that no
  mount reaches the host.
- A mount namespace belongs to a thread. The functions of the module block, and
  they run in one thread. A thread of the blocking pool can be in the old
  namespace, and its mount then appears on the host.
- The mount is read-only, and its source label is the checksum of the commit. It
  has no `nosuid`, `nodev`, or `noexec`, because the root of a container needs
  its set-user-ID programs. `mount.ostrya` has the same default.
- `Direct::mount_image` takes the path of the mount directory after the check.
  Root owns each directory of the launcher, and no other user can change one.
- A mount that the copy of the namespace already has at the directory gets no
  special case. The checks apply to the root of that mount.
- The mount steps hold descriptors alone until the last one, which puts the
  mount in place. A failure thus leaves no mount and no loop device, and the
  launcher has no cleanup step.
- The change of each mount to private starts at the root directory of the
  process. If that directory is not a mount point, for example in a chroot, the
  change fails with `EINVAL`, and the launcher stops.
- An unmount on the host also occurs in the namespace. The overlay of the commit
  keeps the file system of `objects` in use until the last process of the
  namespace ends.
- `podman start` and `podman restart` run in the namespace of the host, where
  the mount directory is empty, so they fail with the status 125. With `:O`, a
  `podman restart` of a running container works, because the layer of Podman is
  on the host. The container is then in the namespace of the host. A restart
  policy works while the namespace exists, because Podman restarts the program
  from its cleanup process in the namespace.
- For root, a Podman service of `CONTAINER_HOST` or `CONTAINER_CONNECTION` does
  not run in the namespace, and finds an empty mount directory. The man page
  gives the limit, and the launcher does not read the two variables.
- `/run` stays in the peer group of the host, so one mount of `systemd-nspawn`
  reaches the host while a container runs: a tmpfs at
  `/run/systemd/nspawn/unix-export/NAME`, where NAME is the machine name.
  `systemd-nspawn` removes it at a clean end. The mount of the commit, the
  volumes, and the tmpfs mounts of the container are not on the host.
- After a SIGKILL of `systemd-nspawn`, the container continues. The mount on the
  host, the loop device, the machine, and the directory of each volume in
  `/var/tmp` stay. No process of the launcher exists after the `exec`, so it has
  no cleanup step, and the man page gives the recovery steps.
- The default machine name is the name of the mount directory, which is the full
  checksum. `systemd-nspawn` accepts the 64 characters and does not cut them.
  The launcher gives no `--machine` option, and a second container of one commit
  needs one from the operator.

The module `namespaces` finds the user namespace and the mount namespace that
rootless Podman runs a container in. A mount for a container of a user who is
not root must be in that mount namespace. The rules:

- `discover` starts `podman unshare` with a shell that writes its process id and
  waits for the end of its standard input. It opens the namespaces of the shell
  and then ends the probe. Podman 5.8.9 enters the namespaces of its pause
  process for each command that uses containers or storage, `podman run`
  included. On a first start, such a command makes the namespaces and starts the
  pause process in them, and a later `podman run` uses the same two. With a
  pause process, the probe takes about 15 ms.
- The probe has the environment and the working directory of the launcher, so it
  uses the directories of the later `podman run`. `podman` comes from `PATH`.
- The standard error of the probe is that of the launcher. The user sees the
  reason that Podman gives. A warning of Podman can appear two times, from the
  probe and from the run.
- The output must be one positive decimal number and a newline, with at most 32
  bytes. The read stops at the newline, because a process that keeps the output
  open delays its end. The probe has about 60 seconds, which is also the time
  limit of a request to the mount daemon. The standard output is a socket,
  because the standard library gives a read timeout for a socket and none for a
  pipe.
- The launcher opens the directory of the process in `/proc` one time, and opens
  the two namespaces relative to that descriptor. The descriptor stays bound to
  the process, so a process id that the kernel uses again cannot give the
  namespaces of two processes.
- The user namespace must own the mount namespace, as the mount daemon also
  requires. The initial user namespace is refused.
- Each return of the function closes the standard input of the probe, waits up
  to 5 seconds, and sends SIGTERM if the probe still runs. If the probe runs 5
  seconds after the SIGTERM, it gets SIGKILL. The launcher then reaps the probe.
  Each wait polls a pidfd of the probe. If the open or the poll of the pidfd
  fails, the wait ends early, and the next signal follows. At the time limit,
  the launcher sends SIGTERM with no wait, because a Podman that waits for a
  lock has no shell that reads the end of the input. The function then returns
  after about 60 seconds if the probe ends at the SIGTERM, and after about 65
  seconds if it does not. In total, the function takes about 70 seconds at most.
  The exit status has no meaning after a success, because the shell gets the end
  of its input.
- With no pause process, `podman unshare` is two processes, and the outer one
  waits for the inner one. SIGTERM to the outer process ends the two with Podman
  5.8.9 and 6.2.1. After a SIGKILL of the outer process, the inner one stays
  until it gets the lock. A Podman that ignores SIGTERM can thus leave its inner
  process. The pause process of Podman stays in each case.
- Podman 6 can run with no pause process if `PODMAN_NO_PAUSE_PROCESS` is set.
  With Podman 6.2.1, each value other than `0` selects this mode, also `false`
  and an empty value. After the probe, the descriptors of the launcher can then
  be the last reference to the namespaces, and a mount in them goes away when
  the launcher closes these descriptors. Podman then exits with the status 127,
  because the program is not in the empty mount directory. If a container or a
  pause process of the user runs, the launch works. The launcher has no step for
  this mode, and the manual page gives the limit. Podman 5.4.2 and 5.8.9 start a
  pause process with each value.
- Podman removes its file `pause.pid` if it runs in another user namespace from
  which it cannot enter the namespaces of the pause process. The next command of
  Podman then makes new namespaces, and a container does not see a mount in the
  old ones. The launcher does not start Podman in such a namespace, and it has
  no step for a Podman that the user starts there.

The module `rootless` mounts a commit for a user who is not root. The mount
daemon makes the mount in the namespaces that the module `namespaces` finds. The
mount stays there after the container ends, and a later launch uses it again.
The mount directory is:

```text
$XDG_RUNTIME_DIR/ostrya-container/<device>-<inode>/<mode>-<fsverity>/<commit>
```

The rules:

- If the mount directory already has a read-only overlay mount with the wanted
  source label, the daemon returns that mount and does not open the repository.
  The source label is the checksum of the commit. The path thus holds each other
  value that selects a mount.
- `<device>` and `<inode>` are the decimal numbers of the open `objects`
  directory, so each path to one repository gives one mount directory. A mount
  keeps the `objects` directory in use, so no other directory gets the same
  numbers while the mount exists.
- `<mode>` is the mode of the repository, and `<fsverity>` is the value of
  `[ex-integrity] fsverity` with its default applied: `yes`, `maybe`, or `no`.
  The daemon mounts `maybe` and `no` in the same way. The path shows the value
  of the config, and a change between the two values costs one more mount.
- The identity, the mode, the verity setting, and the commit come from one open
  repository. An `archive` repository is refused before a directory is created.
- `runtime_dir` accepts `XDG_RUNTIME_DIR` if it is the absolute path of a
  directory, if the effective user owns the directory, and if the group and the
  others have no write permission. A user who can write the directory can rename
  the launcher directory after its check. The check follows a symlink. A mode
  such as 0755 is accepted, because the launcher directories have the mode 0700.
- A colon in `XDG_RUNTIME_DIR` is accepted. Podman 5.4.2, 5.8.9, and 6.2.1 do
  not split a path that ends with `/` and a checksum. If the run root of Podman
  is below a path with a colon, crun 1.21 and 1.27.1 start no container, and the
  error is `unknown log type`. The storage configuration of Podman can name
  another run root.
- `mount` creates and checks the directories in the mount namespace of the
  launcher. The mount is not visible there, so the check applies to the
  directory below the mount.
- `mount` holds an exclusive `flock` on the last directory during the request.
  Without the lock, six launches of one commit at the same time made four
  mounts, one on the other, and each mount keeps a loop device. The descriptor
  closes at the return of the function and at an exec, so the engine does not
  hold the lock.
- The launcher sends the canonical path of the repository, because the daemon
  follows no symlink in the last component of the path. The daemon opens the
  repository only if the mount is absent, so a symlink in the request works only
  after a launch that made the mount.
- The launcher selects `mount_stored` or `mount_built` with a `match` that has
  no default arm. A new source of an image then stops the build.
- The request has no time limit in the launcher. A request has 60 seconds in the
  daemon. The errors of the daemon go to the user unchanged.
- The launcher removes no mount and no directory.

The limits of the mount for rootless Podman:

- The mount option `:O` of the spec needs `fuse-overlayfs` as the
  `mount_program` of the Podman storage. The mount of the daemon is an overlay
  on an overlay, and the kernel stacks two at most. The kernel overlay of `:O`
  is the third, and Podman reports `invalid argument`. The tests run `:O` with
  `fuse-overlayfs` 1.17 and with the Debian package 1.14-1+b1.
- The mount options `:idmap` and `:idmap=MAP` give the status 126 with Podman
  5.4.2, 5.8.9, and 6.2.1. For `:idmap`, the kernel refuses the id map of the
  container. For `:idmap=uids=0-0-1;gids=0-0-1`, the kernel refuses
  `mount_setattr` on the mount. The launcher gives the options to Podman
  unchanged.
- A commit whose root directory the user cannot read, for example the owner 1
  with the mode 0700, mounts one time. The daemon opens the target of the next
  request as the user, and refuses it with `open target: Permission denied`
  until the namespaces of Podman end.
- The launcher and the daemon each open the repository and read its config. If
  the path or the verity setting changes between the two, the mount has the new
  state in the directory of the old one.
- The daemon opens the repository path in the mount namespace of Podman, and the
  launcher reads the device and the inode in its own. If the two namespaces have
  different directories at the path, the mount has the state of the directory in
  the namespace of Podman, and later launches use that mount.
- A built composefs image is a sealed memory file that stays in the memory of
  the host while its mount exists, and the launcher removes no mount.
- If Podman makes new namespaces between the probe and its run, the container
  gets the empty mount directory.

The manifest names `ostrya` with the feature `oci`, `ostrya-mountd` with no
default features, `ostrya-rt`, `ostrya-mount`, `ostrya-sys`, `rustix` 1 with the
features `std`, `fs`, `mount`, and `process`, `clap`, and `serde_json`. The
features `smol`, `tokio`, and `lzma-static` go through `ostrya-mountd`, which
forwards them to `ostrya`. `smol` and `tokio` also go to `ostrya-rt`, which runs
the repository reads. The dev-dependencies name `rustix` with the feature `net`,
for the socket of the daemon that a test plays.

Rejected alternatives:

- A `clap` subcommand for each engine. `clap` then removes a `--` that comes
  directly after the engine, so the words of the engine are not complete.
- The external subcommand of `clap`. It is no argument of the command
  definition, so the help does not list the engine, and an engine name that is
  not UTF-8 gets a general error.
- A list of the engine options that take a value, to find a delimiter that is
  such a value. The list follows each release of Podman and systemd.
- A parser of the launcher itself for the JSON array. It must also decode the
  escapes of a JSON string.
- For Podman, an entrypoint `[""]` as an empty entrypoint, or a refusal of it.
  Podman gives the same run for the first, and the launcher needs one more rule
  for each.
- A refusal of a NUL character in each field of the image configuration. The
  options `--entrypoint` and `--no-volumes` can then not replace a wrong value.
- The image environment in a file for `--env-file`. The launcher must then write
  a file, and the file format holds no newline in a value.
- `SYSTEMD_NSPAWN_LOCK=0` in place of `--read-only`. The variable changes the
  lock of the tree alone: with it, a second run of a commit fails with one
  machine name and works with two machine names. The bind mount of
  `/etc/resolv.conf` of the host comes with `--read-only`, which was measured
  without the variable.
- No `--read-only` from the launcher, and a text in the man page that tells the
  operator to give it. Each second run of a commit and each container that needs
  a name server then needs the option from the operator.
- A generated `--tmpfs` for each volume of the image, with the ids of the image
  user. The data of the volume is then in memory, and the launcher must resolve
  the user of the image to its ids. The launcher keeps `--bind=:PATH`, and the
  guide gives the options for an image user.
- A generated `--kill-signal=SIGTERM` for an image with no `StopSignal`. A
  program that is process 1 and has no handler ignores the signal, and the stop
  then needs a second SIGTERM.
- A generated `--console=autopipe` for a standard input that is no terminal. The
  manual of `systemd-nspawn` tells the caller to use the pipe mode only if the
  program is trusted or the descriptors are safe, so the operator selects it
  with `--pipe`.
- A check for two mounts at one destination. `systemd-nspawn` stacks the mounts
  with no error, and the launcher has no parser for the mount options of the
  engine.
- A refusal of `--env-file`, `--env-host`, and `--http-proxy`. The launcher must
  then interpret the options of Podman.
- A check of the argument size before the mount. The limits come from the host,
  and the limit of the total size includes the environment.
- A check of the ports or of the mount destinations. It is a second parser of
  the options of Podman.
- `cfg` attributes on the rows of the platform table. A host can then test its
  own row alone.
- The safe function `rustix::thread::unshare`. It is deprecated, because
  `CLONE_FILES` makes it unsafe.
- A start of the launcher again through `unshare -m`. It needs a program of the
  host and a second parse of the command line.
- A private copy of each mount for a root caller on each host, with the limit in
  the user pages. The operator then must not use `podman stop`, also for a run
  in the foreground.
- A slave propagation of the mounts of the host. The host then does not get the
  file of the network namespace.
- `/run/netns` alone as a shared mount. The launcher then depends on an internal
  path of Podman, and must detach the older copies of the mounts below it.
- The mount of the commit on the host. `podman start` then works, but the mount
  and its loop device stay after the container ends, and the next launch of the
  commit must accept or replace that mount.
- A refusal of `-d` for root. The launcher must then interpret the options of
  Podman, and a run in the foreground keeps the limit.
- A refusal or a removal of `CONTAINER_HOST` and `CONTAINER_CONNECTION` for
  root. Podman gets the environment of the operator with no change.
- A removal of the mount directory after a failure. Another launcher of the same
  commit can lose the directory between its check and its mount.
- A read of the file `pause.pid` of Podman before the probe. The location is
  private to Podman and differs between its versions, and a process id that the
  kernel uses again can name another program with namespaces of its own.
- A pidfd with a check that the process still runs, for the open of the
  namespaces. The descriptor of the `/proc` directory gives the same guarantee.
- A capture of the standard error of the probe. It needs a second reader with a
  size limit while the probe runs.
- The checksum of the commit alone as the mount directory of rootless Podman.
  Two repositories with the same commit, or two verity settings, then get one
  mount.
- A mount in the mount namespace of the launcher for rootless Podman. A
  container does not see it.
- The absolute path of the repository in the request, with its symlinks. If the
  last component is a symlink and no mount exists, the daemon refuses it.
- A refusal of a colon in `XDG_RUNTIME_DIR`. Podman takes the mount directory,
  and the containers start if the run root of Podman has no colon in its path.
- A mount root as the last directory, with no check of its owner and its mode,
  so that the launcher works in `podman unshare`. The launcher cannot check the
  directory below the mount there.
- A refusal of `PODMAN_NO_PAUSE_PROCESS`. It also stops each launch with Podman
  5, and a launch with a running container.
- A refusal of `:O` for a user who is not root. It also stops the setup with
  `fuse-overlayfs`, which works.
- One preparation step for the launcher and `mount.ostrya`. The common part is a
  `match` with two arms.

## The split of the mount library

A composefs mount has three functions:

- The in-process mount, `ostrya_mount::Direct`. A process that is root in the
  initial user namespace mounts in its own process. `Direct::mount_image` takes
  the image and the `objects` directory as descriptors that the caller opens,
  and the `verity` option of the overlay as a `Verity` value. The call opens no
  repository.
- The mount daemon, `ostrya-mountd`. It mounts for a caller in a user namespace
  of its own. It opens the repository of a request, checks the mode, reads
  `[ex-integrity] fsverity`, and opens the image of an image commit or builds an
  image. It depends on `ostrya`, `ostrya-mount`, `ostrya-rt`, `ostrya-sys`,
  `clap`, and `rustix`.
- The client of the daemon, `ostrya_mount::Helper`. It sends the path of the
  repository and the checksum of the commit to the daemon. It opens no
  repository.

`Direct` and `Helper` are in `ostrya-mount`. The crate depends on `ostrya-core`,
`ostrya-sys`, `rustix`, and `thiserror`, and has no features. It links no
repository code, no async runtime, no HTTP client, no TLS stack, and no xz
library. `ostrya` and `ostrya-rt` are dev-dependencies of the crate alone: the
integration tests make repositories, commits, and images with them. The CI step
"ostrya-mount links no repository code and no runtime" reads the normal and the
build graph of the crate. It fails when the graph holds `ostrya`, a package
`ostrya-*` other than `ostrya-mount`, `ostrya-core`, `ostrya-sys`, and
`ostrya-gvariant`, or one of `smol`, `tokio`, `async-io`, `async-executor`,
`blocking`, `hyper`, `rustls`, and `liblzma-sys`.

Each call of `ostrya-mount` is synchronous. The mount steps and the exchange on
the socket of the daemon block the calling thread. A caller on an async runtime
runs them on the blocking pool of its runtime. The daemon runs
`sys::mount_composefs` with `ostrya_rt::unblock`.

The package `ostrya-mountd` holds the resolution of a revision and the
repository reads of a mount. `ostrya-mount` makes the items that the daemon uses
public, with documentation:

- `proto`, the wire protocol between the client and the daemon.
- `sys`, the mount steps. `sys::mount_composefs` mounts an EROFS image and
  stacks the read-only composefs overlay on it.
- `is_privileged`, which tells if the process is root in the initial user
  namespace. The daemon refuses to start if the answer is `false`.
- `Verity`, the `verity` option of the overlay. It is a required argument of
  `Direct::mount_image`. The caller reads `[ex-integrity] fsverity` itself and
  gives `Verity::Require` for `yes` alone. The daemon gives the same type in its
  `sys::Plan`.

Rejected alternatives:

- The daemon code stays in `ostrya-mount` behind a feature `server`, with
  `ostrya` and `ostrya-rt` as optional dependencies. The mount library holds no
  repository code under any feature.
- The mount steps go into a hidden public module. The daemon is a separate crate
  that calls the steps, so the steps are documented public items.
- The `verity` option is a field of `MountOptions`. Its default `Off` lets a
  caller that does not set the field mount a sealed repository with no verity
  check and no error. `Helper` also ignores the field, because the daemon reads
  the key from the repository.
- `is_privileged` stays private. Each caller then holds its own copy of the read
  of `/proc/self/status` and `/proc/self/uid_map`.
- The name `build_composefs` for `sys::mount_composefs`. It is close to the
  names of the calls that write an image, such as
  `ostrya::Transaction::write_composefs_content`. The function mounts an image.

## The composefs image commit

The composefs image of a commit A can be a second commit C, the image commit
(`en/format/extensions/composefs-image-commit.md`, "The composefs image
commit"). The tree of C holds one file, `/root.cfs`, which is the EROFS image.
The file is `root:root` with the mode `0400`. The root directory is `root:root
0755` with no extended attributes. C has the subject "composefs image", the
timestamp 0, no parent, and no metadata key, so it carries no
`ostree.composefs.digest.v0`. The shape is fixed, so the same image gives the
same C. C is a usual commit, so the `ostree` command reads it, and each transfer
of the port carries it as it carries other commits.

The image commit is the one form in which the port keeps an image, and only
`commit --generate-composefs` and `composefs-image --add` build one. A rejected
alternative is a file of the image of each commit outside `objects/`, which a
config key makes each writer build. No transfer carries such a file, the prune
and fsck need a second kind of file, and a labeled image has no place in it. The
port does not read or remove the files of an earlier version below
`extensions/`.

The names:

- A names C as the attachment `composefs` in field 2, as the supplement
  `composefs` in `ostrya.related`, or as both. If A has both, the attachment
  wins. The commit checksum of A covers the attachment, and the supplement is a
  local cache that a repository adds after the commit.
- An attachment goes with each transfer that carries attachments, so C goes with
  A. No transfer follows a supplement, so the supplement stays in the repository
  that added it.

The key:

- `ostree.composefs.digest.v0` stays on A, and it is optional. It records the
  fs-verity digest of the image that an export of the tree of A writes with
  `ComposefsOptions::RECORDED` and no entry hook: the rebuilt image. The digest
  of a labeled image never goes under the key.
- For an attachment, the lookup does not read or compare the key. The checksum
  chain from A to C, the tree of C, and `/root.cfs` binds the image to A, and
  the repository checked each object when it wrote it. The lookup hashes no
  commit object, no dirtree, and no image for an attachment. A labeled image can
  therefore be an attachment.
- For a supplement, A must carry the key, and the lookup compares the key with
  the fs-verity digest of `/root.cfs`. The supplement is in `.commitmeta`, which
  the commit checksum and the signature do not cover. A pull keeps the
  `ostrya.related` of the remote by default, so a remote or a writer of
  `.commitmeta` can name another image commit that the repository holds, for
  example the image of an older release. A labeled supplement cannot match the
  key, so the lookup refuses it.
- The lookup builds no image to check the key.
- `checkout --composefs`, `Repo::export_composefs`, and
  `Repo::export_composefs_to` make no comparison with the key. The caller of
  `checkout --composefs` selects the verity option.
- `Repo::export_composefs_for_mount` compares the key under
  `VerityPolicy::Computed` alone.

The lookup of the image of A:

1. If A has the attachment `composefs`, C must be held and complete, and its
   tree must hold `/root.cfs` as a regular file and no other entry. The lookup
   does not read the key. Each failure is an error, and the lookup does not try
   the supplement.
2. Else, if A has the supplement `composefs`, A must carry the key. With no key,
   the lookup fails before it reads C. The rules of step 1 apply, and the
   fs-verity digest of `/root.cfs` must be the key. Each failure is an error.
3. Else the lookup gives no image.

With `[ex-integrity] fsverity=yes`, the object of `/root.cfs` must be sealed
with SHA-256, 4096-byte blocks, no salt, and its full size, for both sources. An
object with no such seal fails the lookup. The lookup reads `fsverity` itself,
so each caller gets the rule, also the check of an existing supplement in
`Repo::add_composefs_supplement`. The lookup reads `fsverity` only if A names an
image commit.

A bad attachment or supplement is damage or a change from outside the port. A
fallback to the next source gives an image that A does not name, so the lookup
stops. For a supplement, the digest comes from the kernel if the file is sealed,
and else from one hash of the file. A writer can change a file with no seal
after the hash. With `fsverity=no` or `maybe`, each other backing object has the
same exposure, so the lookup makes no copy of the file. The lookup does not
check the owners, the modes, or the extended attributes of C, because a caller
reads the image through the descriptor that the lookup gives. The lookup refuses
an `archive` repository, because the repository stores `/root.cfs` compressed
and a mount needs the raw image.

The checks guard against damage and against a writer of the repository other
than the caller. They do not guard against the caller, who can write both A and
C. The lookup and the mount daemon check no signature of A.

The library surface, in `ostrya`:

- `Transaction::write_composefs_content` stages the image of a tree as a content
  object, and returns its checksum and the digest of the image. The owner, the
  mode, and the extended attributes of the object come from the caller.
- `Transaction::write_composefs_commit` writes C and returns the checksum of C
  and the digest of the image. The shape of C is in this one call. The call
  accepts an `archive` repository, where `/root.cfs` is a `.filez` object, so a
  server repository in `archive` mode can hold C and send it to its clients.
- `Repo::open_composefs_image` is the one lookup call. It gives the open file of
  `/root.cfs`, its size, its source, and the checksum of C, or no image. It
  reads the repository through `repo_fs`, and it reads `[ex-integrity] fsverity`
  from the config of the repository.
- A defect of C, or of the way A names C, is `Error::InvalidComposefsImage`,
  with A, the source, C, and a `ComposefsImageDefect`.
  `ComposefsImageDefect::NoKey` is a supplement of a commit with no key, and
  `ComposefsImageDefect::NotSealed` is a `/root.cfs` with no seal under
  `fsverity=yes`. The enum is `#[non_exhaustive]`.
- `Repo::add_composefs_supplement` writes C and the supplement of A, with the
  steps of `composefs-image --add` below. It gives `ComposefsSupplementAdd`:
  `Valid` with C if A has a valid supplement, and `Written` with C and the
  replaced entry if it wrote C.
- `CheckedAttachments::add` checks one more attachment and adds it to the
  attachments that `Transaction::check_attachments` checked. It checks the new
  entry alone, so each attachment is checked one time. A C that the same
  transaction staged passes the check.

The commands:

- `commit --generate-composefs` turns on `--generate-composefs-metadata`. It
  builds the image of the tree of A with the verity digests of the files one
  time, writes C in the same transaction, and writes A with the key and the
  attachment `composefs` that names C. The key is the digest of the image in C.
  The attachment makes A a commit with C in its closure, so each transfer of A
  carries its image.
- `commit --generate-composefs` refuses `--related=composefs=CHECKSUM`,
  `--replace-related=composefs=CHECKSUM`, and `--drop-related=composefs` before
  it takes the repository lock and before it reads the tree. The command writes
  the attachment itself, and two entries of one name are refused. The attachment
  replaces an attachment `composefs` that `--inherit-relateds` copies.
- `composefs-image --add REV` refuses a commit that has the attachment
  `composefs`. The attachment is part of the commit checksum, and a supplement
  under the same name is never read. It then refuses a commit with no key, with
  `Error::InvalidInput`, before the build: the lookup refuses a supplement of
  such a commit. The text of the library names
  `Repo::commit_add_composefs_metadata`. The text of the command and its help
  name `commit --generate-composefs-metadata` and `--generate-composefs`. If the
  commit has the supplement `composefs` and its C passes the checks of the
  lookup, the command does nothing. Else it builds the image of the tree of the
  commit with the verity digests of the files. If the digest of the image is not
  the key, the command refuses. A commit with the key of a labeled image
  therefore gets a refusal, because the build cannot give the labels. It writes
  C and sets the supplement `composefs` of the commit to C. This replaces an
  entry that names another C, a C that the repository does not hold or holds
  partial, or a C whose tree has a defect. The transaction does not write an
  object that the repository already holds, so a changed `root.cfs` object of
  the C that the build gives stays. A changed object is a defect that `fsck`
  reports, and `--add` adds no check for it.
- With `fsverity=yes`, `composefs-image --add` checks the seal of `/root.cfs`
  two times. If the supplement names a C whose `/root.cfs` has no seal, the
  command hashes the file. If the digest is the key, the build gives the same
  object, which the transaction does not write again, so the command refuses the
  commit with `InvalidComposefsImage` and `NotSealed`. Else it replaces the
  entry as for each other defect. After the build, the command refuses the built
  C with the same error if the repository holds its `/root.cfs` with no seal.
  Each refusal writes nothing. Such an object can come from a write before the
  repository set `fsverity=yes`.
- Both commands accept an `archive` repository, where `/root.cfs` is a `.filez`
  object, so a server repository can hold C and send it. The lookup refuses an
  `archive` repository, as the mount does. In `archive` mode, `composefs-image
  --add` checks the digest of a supplement through an inflate of the object, in
  one call on the blocking pool.

A partial C:

- `Transaction::write_composefs_commit` does not remove the partial marker of a
  C that the repository holds partial.
- `composefs-image --add` removes the partial marker of C after its transaction
  commits, because the repository then holds each object of C. So a partial C
  from an interrupted pull becomes complete.
- `commit --generate-composefs` refuses a C that the repository holds partial.
  The check of the attachment refuses it, as it refuses each partial attachment,
  and the command writes no object and no ref. A run that `--skip-if-unchanged`
  skips does not refuse it.

The mount daemon:

- Op 1 of the protocol is the image of the attachment or of the supplement
  `composefs`, by the lookup above. The daemon refuses op 1 with `repository` if
  the commit names no image commit, and does not build an image in its place. Op
  2 builds. The client selects the op. The bytes of the wire protocol are the
  same for the two ops.
- The daemon gives the loose object of `/root.cfs` to the loop device. With
  `fsverity=yes`, the lookup requires a sealed object. With another value, the
  daemon does not copy an unsealed object into a sealed memory file, so a
  process that can write the object can change the image while it is mounted.
  The daemon refuses an image whose size is 0 or not a multiple of 4096 bytes,
  as the loop device reads the image in blocks of 4096 bytes. The limit of the
  size of a built image does not apply to op 1.
- Op 2 builds the image of the commit. `mount.ostrya` sends op 2 for a commit
  that names no image commit. If the commit carries the key and the repository
  sets `fsverity=yes`, the daemon builds the image with the digests of the
  kernel, computes the fs-verity digest of the image as it writes it, and
  compares the digest with the key. A mismatch fails the mount. With
  `fsverity=no` or `maybe`, the built image holds no digest of a file and cannot
  match the key, so the daemon builds and mounts it with no comparison. A commit
  with no key gets the build and the mount with no check. The author of the
  commit decides, and no permission of the caller or of the admin is necessary.

The key and the `ostree` command:

- The `ostree` command does not check `ostree.composefs.digest.v0` against the
  tree. A commit whose key is not the digest of the image of its tree passes
  `ostree commit`, `ostree fsck` (also with `-a`, and with
  `ex-integrity.composefs` true), `ostree pull-local` (also with `--untrusted`,
  and into an `archive` repository), and `ostree checkout` with no message about
  the key. The probe ran on libostree 2026.4 with the features `composefs` and
  `ex-fsverity`. So the fsck and the pulls of the port do not check the key
  either.

Accepted consequences:

- A pull with the default config copies the `.commitmeta` of A, with the
  supplement, and does not copy C. The lookup then fails with an absent C until
  `composefs-image --add` writes C. `keep-detached-related=false` drops the
  supplement.
- `commit --skip-if-unchanged --generate-composefs` builds the image when the
  tree is equal to the tree of the parent, and compares the attachment
  `composefs` with the parent. A parent with no such attachment gives a new
  commit. The run skips also when the repository holds C partial or does not
  hold C, and it does not repair C. The cost of the build in a run that skips:
  - The build reads the content of each file in an `archive` repository, and of
    each file with no fs-verity seal in the other modes. This read is in
    addition to the read of the ingest. With `--link-checkout-speedup`, it can
    be the only read of the content.
  - The build writes the image to the staging directory two times: to a temp
    file, and then to the object of `/root.cfs`. The abort of the transaction
    removes the staged object.
  - If the repository does not hold the objects of C, the staged objects need
    space in the free-space budget. So the run can fail with `insufficient free
    space`.
- `commit --table-output --generate-composefs` counts the objects of C with the
  objects of A.
- `commit --generate-composefs` with a sign option signs A alone. C has no
  signature.
- `commit --generate-composefs-metadata --related=composefs=CHECKSUM` writes the
  attachment of the caller with no check of C against the key. The lookup and
  the mount do not compare the key with an attachment either. The checksum chain
  from A to `/root.cfs` binds C to A, and the caller who writes A selects C.
- A commit with no key cannot mount a supplement, and `composefs-image --add`
  refuses it. Such a commit mounts an attachment or a built image.
- After a repository sets `fsverity=yes`, the lookup refuses each C whose
  `/root.cfs` the repository wrote with no seal.
- With `fsverity=no` or `maybe`, a built image gets no check against the key. A
  writer of the repository can change the mode, the owner, or the xattrs of a
  loose object, and the built image shows the change.
- A built image of a commit with no key gets no check under each `fsverity`
  value, and has the same exposure. fs-verity seals the content of a file. It
  does not seal the mode, the owner, or the xattrs.

Rejected alternatives:

- The lookup checks the key with a build of the image of the tree of A. The
  build cannot reproduce a labeled image.
- The lookup tries the supplement when the attachment is bad. It then gives an
  image that A does not name.
- The lookup compares the key with an attachment. A labeled attachment on a
  commit whose key records the rebuilt image then fails, and the checksum chain
  already binds the attachment to A.

## The composefs entry hook

A caller can give the composefs export an entry hook. The export calls the hook
for each node of the tree and for each top-level directory that it adds. The
hook can change the mode, the owner, the mtime, and the extended attributes of
the node. For example, the image gets the SELinux labels of a policy of the
caller, and the objects of the commit do not change. The rustdoc of
`ostrya::composefs::ComposefsEntryFn` states the rules of the hook.

The type of the hook:

- The hook is `&(dyn Fn(&Path, EntryKind, &mut Metadata) -> Result<()> + Sync)`.
  A labeler is a function of the path and the metadata, so `Fn` fits it. The
  hook is `Sync`, so the reference is `Send`, the future of an export stays
  `Send`, and concurrent exports can share one hook.
- The hook returns an `ostrya::Error` of its choice. The export stops at the
  first error and returns that error unchanged.

The place of the hook:

- Each call that takes the hook has the separate argument `filter:
  Option<ComposefsEntryFn<'_>>`.

The calls with no hook:

- `Transaction::composefs_digest`, `Repo::commit_add_composefs_metadata`, and
  `Repo::export_composefs_for_mount` take no hook. The `ostrya` command gives no
  hook.
- The first two give and record the digest of the image that a target machine
  computes from the tree at boot. A hook changes the image, and the computation
  at boot then gives another digest.
- `export_composefs_for_mount` builds the image of a mount from the tree of the
  commit. A labeled image goes into an image commit, and the mount opens it from
  there.
- The library has no SELinux policy backend, so a command has no hook to give.

The labeled image commit:

- A caller stages the tree and calls `Transaction::write_composefs_commit` with
  its hook. The call writes the image commit C and returns the checksum of C and
  the digest of the labeled image.
- The caller writes the commit A of the tree. A names C as the attachment
  `composefs`. A carries `ostree.composefs.digest.v0` with the digest of the
  image with no hook, which `Transaction::composefs_digest` gives, as an `ay`
  value, or carries no key. The digest of the labeled image never goes under the
  key. `ostrya` exports the name of the key as `COMPOSEFS_DIGEST_KEY`.
- C carries no `ostree.composefs.digest.v0`.
- The lookup does not read the key for an attachment ("The composefs image
  commit"), so it gives the labeled image. A labeled image can only be an
  attachment. A labeled supplement cannot match the key, and the lookup refuses
  it.
- `Repo::add_composefs_supplement` and `composefs-image --add` build the image
  with no hook. If they build the image of a commit whose key records the digest
  of a labeled image, they refuse the commit.

Rejected alternatives:

- A boxed `FnMut + Send`, the form of `CommitModifier::label_callback`. An
  `FnMut` needs exclusive access, so one hook cannot serve two exports at the
  same time.
- A field of `ComposefsOptions`. A reference to a `dyn Fn` has no `Debug` and no
  `PartialEq`, so `ComposefsOptions` loses its derives of `Debug`, `PartialEq`,
  and `Eq`. The field also adds a lifetime parameter to `ComposefsOptions`.

## The OCI image configuration

`OciConfig::parse` in `crates/ostrya/src/oci.rs` reads the fields of an OCI
image configuration that start a container. The feature `oci` gates it and is
off by default. The rules:

- The text has at most 1,048,576 bytes, and the limit is inclusive.
- The parser checks the full text for UTF-8 before the JSON parse, because
  `serde_json` does not check a string that it ignores.
- Each JSON object that the parser reads goes through a visitor with `visit_map`
  alone. A struct with a derived `Deserialize` also reads a JSON array, with the
  fields by position.
- A repeated checked field is refused, also after a null. For a repeated key in
  `Labels`, `Volumes`, or `ExposedPorts`, the last value applies, and the type
  of each value is checked.
- A field name in another letter case is an unknown field, and the parser
  ignores it. The JSON decoder of Go matches a name without regard to case.
- A null value of a label, a volume, or a port is refused. The JSON decoder of
  Go accepts it.
- The value of an ignored field can hold a lone surrogate escape, for example
  `\ud800`. A string that the parser reads cannot, and neither can a field name
  of an object that the parser reads. The value of a volume or a port is such an
  object. `serde_json` decodes each of these names.
- The parser accepts NUL in a string, and an empty `architecture` or `os`.
- An error for a value gives the path of the field, for example
  `config: Volumes: /data`. An error of the JSON parse also gives the line and
  the column. An error for the size or for the UTF-8 of the text gives no path,
  no line, and no column. An error can contain the value that is refused, with
  escapes.
- An unset string and an empty string give the same value.
- The types that implement `Deserialize` are private.

Rejected alternatives:

- A JSON parser written in the tree. It must handle escapes, ignored values, and
  repeated fields.
- A parse into `serde_json::Value`. It loses the repeated fields.
- `#[serde(flatten)]` and an untagged enum, to refuse an array. Both keep each
  unknown value in memory.
- The crate `serde_path_to_error` for the path of a field. An adapter of the map
  access gives the path with no dependency.

## The OCI config commit

`Transaction::write_oci_config_commit` stages the commit that holds an OCI image
configuration. The rules:

- The call parses the text with `OciConfig::parse` before it stages an object. A
  refused text leaves the transaction with no new object.
- The commit stores the bytes of the text with no change. A field that the
  parser ignores stays in the file.
- Each field of the commit, of the root directory, and of the file is fixed: the
  subject `oci config`, the timestamp 0, the owner `0:0`, the modes `040755` and
  `0100644`, no parent, no metadata, and no xattrs. The same text gives the same
  commit in each repository mode.
- The call does not go through `Transaction::write_commit`. That call adds
  `ostree.sizes` in an `archive` transaction that generates the sizes.
  `Transaction::stage_single_file_commit` in `crates/ostrya/src/commit.rs`
  stages the root directory and the commit. The composefs image commit takes the
  same function.
- The call keeps a partial marker of the commit. The caller owns the
  transaction.
- In a `bare` repository that does not hold the file object, the write sets the
  owner `0:0` on the file, and fails if the process cannot set it. A user who is
  not root gets `EPERM`. The composefs image commit has the same limit.
- The parse runs on the calling task. The text has at most 1 MiB. The store of
  the file also hashes the same bytes on that task, and compresses them there in
  an `archive` repository.
- A completed write of the OCI config commit or of the composefs image commit
  adds nothing to the `ostree.sizes` of another commit of the transaction. After
  a call of `Transaction::begin_tree_source`, the transaction holds the scope of
  the key, with the number of records of each object. `stage_single_file_commit`
  takes one record of each object of the generated commit out of the scope. So
  the key lists no object that the tree has only from a `--base` layer and that
  the generated commit also has. An object that the last tree source also adds
  stays in the key, also if the transaction reads the source during the write of
  the generated commit. The key is then the key of the same tree sources with no
  generated commit.
- The rule has conditions, which the rustdoc of `Transaction::begin_tree_source`
  states. It does not cover a generated commit whose write fails or is dropped,
  and it does not cover a commit that the caller writes during that write.
  `ostrya commit` makes the writes one after the other and stops at an error, so
  the rule holds for each run of the command.
- The walk of a committed tree source records each object of the source, also an
  object that the scope holds, and keeps its own set of the visited dirtrees. A
  dirtree in the scope does not show that the scope holds its files. The files
  of an earlier source leave the scope and its dirtrees stay. The objects of a
  generated commit leave the scope at the end of the write.
- `ostrya commit` opens the scope only with `--generate-sizes`. In an `archive`
  repository, the scope has an entry for each object that the run writes, and a
  run that writes no key does not read it.

Rejected alternatives:

- A normalized JSON text. It changes the bytes that the operator gives, and the
  parser does not keep the fields that it ignores.
- The owner of the process in `bare` mode. The commit then depends on the user
  who writes it.
- A check of the mode and the user before the write. The write gives the error
  of the system, and the composefs image commit has no such check.
- A parse on the blocking pool. The pool needs a copy of the text.
- A generated object with no size record. If the tree source then adds the same
  object, the transaction holds no sizes for it, and the object is not yet in
  `objects/`.
- The end of the scope at the end of `Transaction::write_mtree`. A caller can
  stage the generated commit before the tree.
- The removal of the scope during the write of the generated commit. A tree
  source that runs at the same time then loses its records.
- A flag through each writer, which leaves the object out of the scope. It
  changes the writers of content and of metadata in four files.
- A drop guard that takes the records back after a write that fails or that the
  caller drops. A commit that the caller writes during that write can still list
  the objects, so the conditions stay.

### The lookup

`Repo::read_oci_config` finds the OCI config commit that a commit names, checks
it, and gives the `OciConfig`. The rules:

- The lookup reads field 2 of the commit alone. A supplement `oci/config` has no
  effect, and the lookup does not read the detached metadata.
- The lookup does not check the state of the commit that names the
  configuration. The composefs lookup has the same rule.
- The checks of the OCI config commit run in this order: the commit object, the
  partial marker, the entry `oci.json` of the root directory, each other entry,
  the type of the file object, and the content. The lookup reads the commit
  object before the marker, so a pull that starts between the two reads does not
  make the commit look complete.
- The lookup accepts each value of the other fields of the OCI config commit,
  and each owner, mode, and xattr of the file. It does not read the root
  dirmeta, because it uses none of its fields.
- An error of a check names both commits and an `OciConfigDefect`. An absent
  dirtree or file object of a complete OCI config commit is also a defect,
  because `Error::ObjectNotFound` names neither commit. An object that does not
  parse and a read that fails give the errors of the reads.
- The error has no `source()`, so an error chain prints the text of the defect
  one time. The text can have 6 times the size of the content.
- The text of an entry name has escapes, because a name can hold a newline or a
  terminal escape sequence. It has at most the first 256 characters of the name,
  because a name can have almost the size of the dirtree, up to 128 MiB. The
  field of the defect holds the whole name.
- The size limit is on the bytes that the reader gives, because the size in the
  header of an `archive` object is a declared value. The lookup reads at most
  1,048,577 bytes of the content. The size from the load of the file object sets
  only the reserve of the buffer, which has at most 32 bytes more than this
  limit.
- The lookup frees the bytes of the first commit before it reads the OCI config
  commit. Each commit object can have up to 128 MiB.
- The file object opens one time, for its header and its content.
- The parse runs on the blocking pool. The lookup owns the text, so the pool
  needs no copy.
- `Repo::open_single_file_blocking` in `crates/ostrya/src/commit.rs` and
  `attachment_named` in `crates/ostrya/src/related.rs` hold the checks. The
  composefs lookup takes the same functions.

Rejected alternatives:

- The supplement as a second source. A supplement is not part of the commit
  checksum, and the configuration selects the command and the user of the
  container.
- A refusal from the size in the file header, before the read. The value can be
  wrong, so the lookup needs the limit on the bytes also.
- A refusal of other fixed fields. They make the commit reproducible, and the
  lookup does not use them.
- A check of the checksums of the objects. The load calls of `Repo` do not make
  it. `Repo::fsck` makes it.

### The command

`commit --oci-config=FILE` writes the OCI config commit of the text in FILE and
names it as the attachment `oci/config` of the new commit. The rules:

- The feature `oci` of `ostrya-cli` gives the option, and is a default feature.
  Without the feature, the option parser does not know the option, and no text
  of the help names it. The sentences on `--oci-config` in the help of five
  other options are `doc` attributes under `cfg_attr`.
- `generated_attachments` lists the options of the run that write an attachment,
  each with the name of the attachment: `--generate-composefs` with `composefs`,
  and `--oci-config` with `oci/config`. `attachment_edit_refusal` and
  `edited_attachments` take this list. So the two options have the same rules:
  no edit option can name the attachment, and the generated attachment replaces
  the inherited one.
- The command reads FILE after the checks of the attachment options that need no
  repository lock, the commit of `--inherit-relateds` included. FILE can be a
  pipe, and a refusal of one of these checks consumes nothing. The read comes
  before the body file, the editor, and the repository lock. So no edit is lost
  for a defect of FILE, and a wait for the writer of a pipe holds no lock. The
  command checks the attachments under the lock, thus after the read. So it
  reads FILE before it refuses an empty NAME or an attachment that is absent or
  partial.
- The read stops one byte after the size limit. The command checks the text at
  the read, and `Transaction::write_oci_config_commit` checks it again. A check
  of 1 MiB takes up to 30 ms.
- An error on FILE has the form `--oci-config FILE: REASON`, also for the text
  of the parser. The `ostree` command has no equivalent text to copy.
- The command stages the OCI config commit one time, after the tree and before
  the compare of `--skip-if-unchanged`. The compare needs the checksum of the
  commit. If the command writes the new commit, the write needs it.
- The check of the attachment refuses an OCI config commit that the repository
  marks partial. It comes after the compare, so a run that skips does not refuse
  it. If the compare did not build the composefs image, the check comes before
  the build, so a refusal builds no image.
- In a `bare` repository, the write of the file object as a user who is not root
  fails after the read of the tree, with the text of the library.
  `--generate-composefs` has the same limit.

Rejected alternatives:

- `-` as the name of standard input. `--body-file`, `--skip-list`, and
  `--statoverride` take `-` as the name of a file. `/dev/stdin` gives standard
  input.
- The last value for an option that occurs two times. The option is an extension
  of Ostrya, and a second value is an error of the caller.
- The text `openat(FILE): REASON` of `--body-file`. It does not name the option.
- A check of the owner before the tree is read in `bare` mode. The command has
  no such check for the composefs image commit.

## The spki sign engine

The spki engine is pure Rust. It has these key types: ECDSA on NIST P-256 with
SHA-256 over `p256`, ECDSA on NIST P-384 with SHA-256 over `p384`, pure Ed25519
over `ed25519-dalek`, RSA PKCS#1 v1.5 with SHA-256 over `rsa` 0.10.0, ML-DSA-44,
ML-DSA-65, and ML-DSA-87 of FIPS 204 over `ml-dsa` 0.1.2, and the 12 parameter
sets of SLH-DSA of FIPS 205 over `slh-dsa` 0.2.0. The engine signs ECDSA with
RFC 6979 nonces, so one ECDSA key and one data give the same signature bytes.
The `ostree` command builds this engine only with OpenSSL, and it signs ECDSA
with a random nonce. The two forms verify the same way. Ed25519 (RFC 8032) and
RSASSA-PKCS1-v1_5 (RFC 8017) are deterministic on both sides. ML-DSA and SLH-DSA
are hedged on both sides, so two ML-DSA signatures or two SLH-DSA signatures of
one key and one data differ.

The `ostree` command signs ECDSA with SHA-256 on each curve, also on P-384. The
default `Signer` and `Verifier` of `p384` hash the data with SHA-384, so the
engine does not call them. It hashes the data with SHA-256 and calls
`sign_prehash` and `verify_prehash`. `sign_prehash` makes the RFC 6979 nonce of
a prehash with HMAC-SHA-384. So a P-384 signature of the port is the same bytes
for one key and one data, and it differs from the RFC 6979 test vectors for
P-384 with SHA-256, which use HMAC-SHA-256. The verify does not depend on the
nonce. A round trip of the port alone does not find a wrong digest, so the P-384
fixtures that the `ostree` command signs are part of the tests.

`p256` and `p384` take the feature `precomputed-tables`, a table of multiples of
the base point. In a release build on the development host, a P-256 signature
takes about 55 us with the table and about 215 us without it. A P-384 signature
takes about 155 us with the table and about 518 us without it. The tables of the
two crates cost about 90 KiB of the stripped `ostrya` binary. A build without
the tables was rejected: a signature then takes 3 to 4 times as long, and a
P-256 signature takes longer than with `p256` 0.13.2, about 142 us.

An Ed25519 key signs the data itself, with no prehash and no context. The
signature is 64 bytes, `R || S`. The verify is `VerifyingKey::verify` of
`ed25519-dalek`, the verify of the ed25519 engine. It checks `[S]B = R + [k]A`
with no cofactor, refuses an `S` that is not below the group order, and accepts
a public key of small order. The `ostree` command gives the same result for each
of these cases. `verify_strict` was rejected: it refuses a public key of small
order, which the `ostree` command accepts. The ed25519 engine and the Ed25519
key type of the spki engine share no code. They write the same bytes for one
seed and one data, under two metadata keys, and the verifier of each engine
trusts only the keys of its own engine. The feature `pkcs8` of `ed25519-dalek`
reads the SubjectPublicKeyInfo of a key and writes it again. The engine reads
the fields of a PKCS#8 key itself, because the `KeypairBytes` of `ed25519` wipes
its copy of the seed only with a feature that the build does not turn on.

The RSA signer blinds each private-key operation with a random value from the
operating system. The blinding does not change the signature. `rsa` 0.10.0 holds
the fix of RUSTSEC-2023-0071. `rsa` 0.9.10 stays in the graph under the feature
`gpg`, through `pgp`, which verifies with public keys alone. `CLAUDE.md`,
"Advisory exceptions", states the terms of the exception.

The engine takes an RSA modulus of 2048 to 16384 bits. OpenSSL verifies no
signature of a modulus above 16384 bits: `openssl dgst -verify` writes `modulus
too large`. The `ostree` command signs with such a key, and its verify then
fails. The `ostree` command signs and verifies with a 512-bit key, and the port
refuses it. The public-key decoders of `rsa` 0.10.0 cap the modulus at 8192 bits
(`PublicKey::MAX_SIZE`). The private-key decoders of the crate call
`PrivateKey::from_components`, which refuses a two-prime key when a prime does
not fit in half the bits of the modulus, rounded up. The decoders give general
errors, such as `KeyMalformed`, that do not state the reason of a refusal. So
the engine does not use the decoders of the crate. It reads the `RSAPublicKey`
and `RSAPrivateKey` structures with the `pkcs1` crate that `rsa` exports, checks
the size of the modulus and the number of primes, and gives a message for each
refusal. It then calls `PublicKey::new_with_size_limits` with the range of 2048
to 16384 bits or `PrivateKey::from_components_with_wide_primes`. A signature of
a 16384-bit key has 2048 bytes, and `Signature::try_from` of the crate takes
1024 bytes at most. So the engine and the X.509 path check decode a signature
with `Signature::from_bytes_with_max_len` and 2048 bytes. A direct dependency on
`pkcs1` was rejected, because the re-export gives the same crate.

The engine makes each RSA secret key with
`PrivateKey::from_components_with_wide_primes`. The `ostree` command signs with
a key whose two primes have unequal widths, for example 1100 and 948 bits for a
2048-bit modulus, and the port signs with such a key too.
`PrivateKey::from_components` refuses a two-prime key when a prime does not fit
in half the bits of the modulus, rounded up, so it refuses this key. The wide
form takes the key, and the engine takes each key that passes the other checks
of `rsa`. The wide form keeps each prime and each CRT exponent at the width of
the modulus, so a signature takes longer. In a release build on the development
host, a signature of a 2048-bit key takes about 7.8 ms, of an 8192-bit key about
418 ms, and of a 16384-bit key about 3.4 s. With `from_components`, the same
signatures take about 1.7 ms, 61 ms, and 0.43 s. A retry with the wide form
after a refusal of `from_components` was rejected: the choice then depends on
the widths of the secret primes, and the documentation of `rsa` forbids that.
The receive endpoint signs each push with the key of its group, so a 16384-bit
RSA key adds about 3.4 s to each push.

The engine checks an RSA secret key before it calls
`PrivateKey::from_components_with_wide_primes`. The function checks the modulus,
the primes, and the private exponent before it makes the key. When one of these
checks fails, the function drops the secret integers and does not wipe them. So
the engine checks the public exponent and the modulus first. Then it checks that
each prime is above 1, that the product of the primes is the modulus, and that
the private exponent is not wider than the modulus. Until the call, it keeps the
private exponent and the primes in storage that it wipes. After these checks, a
refusal of the function comes from a key that the function made, and the key
wipes its integers when it drops. A key with more than one fault gets the
message of the first check that fails. Each check gives the message of `rsa`:
for example, a prime of 0 or 1 gives `the RSA key is not valid: invalid prime
value`, and a public exponent of more than 64 bits gives `public exponent too
large`. The public key gets the checks of the public exponent and the modulus
too.

`pkcs1` 0.8.0 refuses a PKCS#1 key of the version 1 whose `otherPrimeInfos`
field is empty. The engine refuses this key as a key of more than two primes.

`rsa` makes copies of the primes that it does not wipe, and the engine cannot
prevent them. `PrivateKey::precompute` copies the primes into temporary values,
and each signature copies the parameters of the primes.

`rsa` 0.10.0 refuses a secret key whose private exponent is not below the
modulus, with the message `the RSA key is not valid: invalid exponent`, and a
key whose two primes are equal. The `ostree` command also refuses to sign with a
key whose private exponent is not below the modulus: it writes `Failed to sign`.

The engine refuses a secret key of more than two primes. The `ostree` command
signs with keys of 3, 4, and 5 primes.
`PrivateKey::from_components_with_wide_primes` takes more than two primes, so
the engine reads the version of the `RSAPrivateKey` before the call. The public
key of a multi-prime key is a modulus and an exponent, and the engine takes it.
The engine refuses an `rsaEncryption` key whose parameters are not `NULL`. The
`ostree` command verifies with a key with no parameters field, and with a key
with an OID in the field.

An ML-DSA key signs pure ML-DSA over the data itself, with an empty context,
through `ExpandedSigningKey::sign_randomized` of `ml-dsa` and the random source
of the operating system, `SysRng` of the crate. The engine signs with the
expanded key that the `SigningKey` of the key holds. FIPS 204 makes the hedged
variant the default, and the `ostree` command hedges its ML-DSA signatures too.
The deterministic `Signer` of `ml-dsa` was rejected: it selects the variant that
FIPS 204 makes optional, and the tool does not use it. The search of
`SigningKey::has_signed` for a signature of its own key verifies each signature
and makes no byte comparison, so it finds a hedged signature. A failure of the
random source gives `spki: the ML-DSA signature failed: <reason>`.

An ML-DSA secret key is a PKCS#8 key in the form `seed` or `both` of RFC 9881.
The engine expands the seed of the form `both` and compares the result with the
stored expanded key, and refuses a key whose bytes differ. The `ostree` command
refuses such a key too. The engine refuses the form `expandedKey`, the expanded
key with no seed. The engine cannot check an expanded key with no seed against a
seed, and `ExpandedSigningKey::from_expanded` of the crate can panic on bytes
that are not a valid expanded key. The engine never calls `from_expanded`. It
also refuses the forms of the key that RFC 9881 does not define, which the tool
takes. `conformance/cli-surface.md`, `sign`, records the forms.

The engine reads the `privateKey` field of an ML-DSA key itself. The
`TryFrom<PrivateKeyInfoRef>` of `ml-dsa` reads the seed into a local copy that
it does not wipe. The engine copies the 32-byte seed into storage that it wipes,
and borrows the other bytes of the key DER.

The engine makes the `SigningKey` of the seed one time, with
`SigningKey::from_seed`, when it reads the key. One key generation gives the
seed, the expanded key, `ExpandedSigningKey`, and the public key,
`VerifyingKey`, and the `SigningKey` holds the three. With the feature `alloc`,
`ml-dsa` keeps the seed, the expanded key, and the matrices of the public key on
the heap. The expanded key holds the matrix of the key and is 24 to 47 KiB, and
a `SigningKey` is 64 bytes, so the engine does not box it. With the feature
`zeroize`, `ml-dsa` wipes the seed and the secrets of the expanded key when the
`SigningKey` drops. The engine encodes the public key from the `SigningKey`, and
does not copy the key. In a release build on the development host, a key load of
the form `seed` takes about 152 us for ML-DSA-44, 239 us for ML-DSA-65, and 368
us for ML-DSA-87, and the load uses at most 120, 164, and 212 KiB of stack.

These alternatives were rejected:

- A key of the expanded key and the public key alone, from
  `ExpandedSigningKey::from_seed` and `ExpandedSigningKey::verifying_key`.
  `ExpandedSigningKey::from_seed` makes a full `SigningKey` and drops its public
  key, and `verifying_key` computes the public key again. A key load takes about
  34 to 37 % longer: 203 us for ML-DSA-44, 319 us for ML-DSA-65, and 503 us for
  ML-DSA-87. The load uses at most 180, 224, and 276 KiB of stack, because the
  expanded key is on the stack before the engine boxes it.
- A key that keeps the seed alone and expands it for each signature. A signature
  then takes 30 to 40 % longer.

The `Signer` of `SigningKey` is the deterministic variant, and `SigningKey` has
no randomized signer. So the engine signs with the expanded key that
`SigningKey::expanded_key` gives. `ml-dsa` hides this item from its docs, and
gives it no semver promise. The engine calls it at one site. A release of
`ml-dsa` can change or remove the item, and the build then fails. The lock file
pins `ml-dsa` 0.1.2, so a move to another release checks the item again.

A key generation leaves copies of key values on the stack, and a move of a key
value leaves copies too. `ml-dsa` does not wipe them, and the engine cannot
prevent them.

The compare of the form `both` encodes the expanded key of the `SigningKey` with
`ExpandedSigningKey::to_expanded`, which the crate marks as deprecated, because
the seed is the form of a key to keep. The engine calls it at one site, with
`#[allow(deprecated)]`, and wipes the encoding when it drops.

A signature blob carries no set. The signature lengths of the three sets differ:
2420 bytes for ML-DSA-44, 3309 bytes for ML-DSA-65, and 4627 bytes for
ML-DSA-87. An ML-DSA key tries a blob only when the length of the blob is the
signature length of its set. The first key of the set that tries a blob decodes
it one time for the verify call, and the other keys of the set verify with this
decoded signature. `Signature::try_from` of the crate checks the length, the
hint, and the norm of `z`.

An ML-DSA verify hashes the public key, the context, and the data into the value
mu of FIPS 204, and then checks the signature against mu. Mu does not depend on
the signature, so the engine computes it one time for each key in a verify call,
with `VerifyingKey::compute_mu` and the empty context, when the first blob of
the key decodes. The key then checks each blob with `VerifyingKey::verify_mu`.
In a release build on the development host, mu of ML-DSA-87 over 64 MiB takes
about 156 ms, and the check of one blob against mu about 0.12 ms. So 64 blobs
over a summary of 64 MiB take about 0.16 s for one key, against about 10 s with
a hash of the data for each blob.

The engine reads the canonical DER of an ML-DSA public key with no decode of the
key, where it compares keys alone: a revoked key, the key of an X.509 anchor or
intermediate, the leaf key of a chain file, and the key of a certificate of a
chain below the leaf. It checks the OID, the absent parameters, the unused bits,
and the length of the key, and encodes the SubjectPublicKeyInfo again. Each byte
string of the length of the set is the encoding of one public key, and the key
encodes to the same bytes. So the DER is the DER of the decoded key, and the
engine accepts and refuses the same keys. A decode of the key computes its
matrix, and takes about 54 to 160 us. For the same reason,
`SpkiVerifier::from_signers` makes a verifier from the public keys that signers
hold, with no decode. `SigningKey::spki` and `SigningKey::spki_x509` of `ostrya`
make their verifiers with it. `X509ChainSigner::signer` gives the `SpkiSigner`
of a chain signer.

The engine takes the 12 parameter sets of SLH-DSA over `slh-dsa` 0.2.0, the
RustCrypto crate. `fips205` 0.5.0 was rejected. It has a public key generation
from the seeds, and its decoder of a secret key computes the root again, but it
takes `rand_core` 0.6, `sha2` 0.10, and `sha3` 0.10. A build of `ostrya-sign`
with `spki` would then compile these crates next to the generation of RustCrypto
crates that the engine takes.

An SLH-DSA key signs pure SLH-DSA over the data itself, with an empty context,
through `RandomizedSigner::try_sign_with_rng` of `slh-dsa`. The crate has no
random source of its own. The engine gives it `SysRng` of `getrandom` 0.4.3,
which it reaches as `ml_dsa::common::getrandom::SysRng`, so the random source of
ML-DSA and SLH-DSA is one value. The signer takes `n` random bytes for each
signature: 16, 24, or 32 bytes by the security level of the set. FIPS 205 makes
the hedged variant the default, and the `ostree` command hedges its SLH-DSA
signatures too. The deterministic `Signer` of `slh-dsa`, which takes `PK.seed`
in the place of the random bytes, was rejected for the reason that ML-DSA
states. A failure of the random source gives `spki: the SLH-DSA signature
failed: <reason>`.

An SLH-DSA secret key is a PKCS#8 key whose `privateKey` field holds the raw key
of RFC 9909, `SK.seed || SK.prf || PK.seed || PK.root`, `4n` bytes. OpenSSL
3.6.5 reads this form alone. The engine reads the field itself. It compares the
public key of a version 2 key with `PK.seed || PK.root` first, and needs no key
generation for this compare. Then it computes `PK.root` from the three seeds,
and refuses a key whose stored root differs. The decoders of `slh-dsa`,
`TryFrom<&[u8]>` and `TryFrom<PrivateKeyInfoRef>` of `SigningKey`, take the
stored root as it is, and the `ostree` command signs with such a key and writes
a signature that no key verifies. A key that takes the stored root with no check
was rejected for this reason. `SigningKey::slh_keygen_internal` is the one item
of the crate that makes a key from its seeds and computes the root. `slh-dsa`
hides it from its docs, and gives it no semver promise. The engine calls it at
one site. A release of `slh-dsa` can change or remove the item, and the build
then fails. The lock file pins `slh-dsa` 0.2.0, so a move to another release
checks the item again.

A load of an SLH-DSA key costs one key generation, the computation of the root.
In a release build on the development host, a load takes about 0.4 to 6.1 ms for
a set whose name ends in `f`, and 23 to 150 ms for a set whose name ends in `s`.
SLH-DSA-SHAKE-192s is the slowest. A PEM block of such a key is 213 bytes, so a
key file of 1 MiB, the cap of a secret key file, holds about 4,900 keys and
loads in about 12 minutes. The engine sets no cap on the count of SLH-DSA keys:
the key file is a local file that the operator writes.

The engine keeps the raw bytes of a key in storage that it wipes, and keeps a
table of the 12 sets. Each entry holds the OID, the names, the lengths, and
three pointers to generic functions of the set: the root of the seeds, the
signature, and the verify. The key values of `slh-dsa` hold no computed part,
because `PK.root` is stored, so the engine makes them from the raw bytes for
each signature and each verify, and the cost is a copy. Two enums of 12
variants, of `SigningKey<P>` and `VerifyingKey<P>`, as the engine has for the
three sets of ML-DSA, were rejected: each dispatch is a match of 12 arms, and
the enums give no speed. `Signature::try_from` of the crate checks the length
alone, so the engine keeps no decode cache of an SLH-DSA blob.

With the feature `zeroize`, `slh-dsa` wipes `SK.seed` and `SK.prf` of a
`SigningKey` when it drops. The intermediate values of a key generation and of a
signature, the WOTS+ and FORS secrets, are on the stack, and the crate does not
wipe them. `SigningKey` derives `Debug`, which writes the secret parts, and the
engine does not format a key.

A signature blob carries no set. The SHA2 set and the SHAKE set of one name
part, for example SHA2-128f and SHAKE-128f, have the same signature length, and
no SLH-DSA length is the length of a signature of another key type. A key tries
a blob only when the length of the blob is the signature length of its set, so a
key also tries each blob of the other set of its length. This verify fails. In a
release build, it takes at most about 3.3 ms over data of a few bytes. It also
hashes the data, so over 64 MiB it takes about 158 ms with SLH-DSA-SHAKE-128f
and about 39 ms with SLH-DSA-SHA2-128f.

The "s" sets sign slowly. In a release build on the development host, a
signature takes about 0.18 s with SLH-DSA-SHA2-128s, 0.34 to 0.36 s with
SLH-DSA-SHA2-192s and SLH-DSA-SHA2-256s, and 0.8 to 1.4 s with the SHAKE "s"
sets. An "f" set signs in 8 to 125 ms. A verify over data of a few bytes takes
about 0.2 to 3.3 ms. `ostrya-config(1)` states the signing time, and the receive
endpoint refuses no key type.

`slh-dsa` builds each signature on the stack, and a signature of SLH-DSA-256f is
49856 bytes. One key load, one signature, and one verify use at most about 382
KiB of stack in a release build, for SLH-DSA-SHA2-256f and SLH-DSA-SHAKE-256f,
and about 135 KiB for SLH-DSA-SHA2-128f. With no optimization they use up to
about 1.13 MiB, and with the `profile.dev` overrides below about 436 KiB. The
default stack of a thread of the Rust standard library, of the test harness, and
of a `tokio` worker is 2 MiB, so it holds each case. The engine does not box the
signature, because the crate builds it on the stack.

The functions of `slh-dsa` are generic over the set, so the compiler builds them
in the crate that names the sets, `ostrya-sign`. A `profile.dev` override of
`slh-dsa` changes nothing. A test build of the workspace with no override of
`ostrya-sign` and `keccak` signs with a SHAKE "s" set in 52 to 91 seconds, and
loads such a key in 7 to 10 seconds. A program that takes `ostrya-sign` and
builds with no override signs with a small SLH-DSA set in up to about 2 minutes,
and loads such a key in up to about 14 seconds: it also compiles `sha2` with no
optimization. The root `Cargo.toml` sets `opt-level = 3` for `ostrya-sign`, for
`keccak`, which computes the Keccak-f permutation of the SHAKE sets, and for
`sha2`, which computes the hashes of the SHA2 sets. The code of `keccak` and
`sha2` is not generic, so the override of `ostrya-sign` does not reach it. The
`debug_assert!` checks of `slh-dsa`, `sponge-cursor`, and `hybrid-array` are
also compiled in `ostrya-sign`, and make each SLH-DSA signature and verify take
up to about twice as long. So the root `Cargo.toml` also sets
`debug-assertions = false` for `ostrya-sign`, which holds no `debug_assert!` of
its own. With these overrides, a test build signs with SLH-DSA-SHAKE-192s in
about 1.4 seconds, and with debug assertions in about 2.6 seconds. A profile of
the workspace does not reach a program that takes `ostrya-sign` as a dependency.
Such a program can set `[profile.dev.package.ostrya-sign] opt-level = 3` and
`debug-assertions = false`, and `[profile.dev.package.keccak]` and
`[profile.dev.package.sha2]` `opt-level = 3`, in its own `Cargo.toml`. With the
overrides of `ostrya-sign` and `keccak` alone, a signature with a SHA2 "s" set
takes up to about 7 seconds.

On 2026-12-03, OpenSSL 3.6.5 verified a signature of the engine for each of the
12 sets with `openssl pkeyutl -verify -rawin`, and the engine verified a
signature of OpenSSL for each set. The engine refused each signature of OpenSSL
with the context `x`. The unit tests pin the SHA-256 of the SubjectPublicKeyInfo
DER and of the PKCS#8 DER that OpenSSL 3.6.5 writes for the seeds `00 01 ..
(3n - 1)` of each set.

The engine tells the three secret key forms apart by their ASN.1 structure.
After the version, a PKCS#8 `PrivateKeyInfo` holds an `AlgorithmIdentifier`, a
PKCS#1 `RSAPrivateKey` holds an `INTEGER`, and a SEC1 `ECPrivateKey` holds an
`OCTET STRING`. A PKCS#1 key is RSA. The version of a PKCS#1 key is 0 or 1, so a
multi-prime PKCS#1 key gets the refusal of its primes.

The engine has one feature, `spki` of `ostrya-sign`, with each key type: P-256,
P-384, Ed25519, RSA, ML-DSA, and SLH-DSA. `ostrya` forwards it as `sign-spki`.
The code of the engine names `der`, `spki`, `pkcs8`, and `pem-rfc7468`, so it
takes them as direct dependencies. A build of `ostrya-sign` with neither `spki`
nor `gpg` has no ECDSA crate tree. One feature for each key type was rejected:
each gate of the shared code named each key feature, and a build without a key
type needed code, tests, and CI builds of its own that refused a key of that
type.

The algorithm OID of a key selects its key type, and the curve OID selects the
curve of an EC key. The engine refuses each key type and each curve outside its
set, and an EC key with explicit curve parameters. Explicit parameters let a key
name a curve of its own. The `ostree` command signs and verifies with such a
key. `conformance/cli-surface.md` records the differences.

The verify is strict. A trusted key tries a blob only when the blob parses in
the signature form of its key type, and a blob is valid only when a trusted key
verifies it. The `ostree` command with OpenSSL reports a valid signature for
blobs that no trusted key verifies. `conformance/cli-surface.md`, `sign`,
records the observed results.

The revocation compare and the fingerprint use one rule. The port encodes the
SubjectPublicKeyInfo DER of a key again from the decoded key, with an
uncompressed EC point, with `id-Ed25519` and no parameters for an Ed25519 key,
with `rsaEncryption` and `NULL` parameters for an RSA key, or with the OID of
its set, no parameters, and the raw key for an ML-DSA key or an SLH-DSA key. The
DER of an Ed25519 key holds the 32 bytes of the key as they were given: the port
does not encode the point again, so a non-canonical encoding of a point is a key
of its own. A trusted key whose DER is in the revoked set is not trusted. The
fingerprint of a verified signature is the SHA-256 of this DER in lowercase hex.
So two forms of one key give one key and one fingerprint. A compare of the typed
values of each key type was rejected: the DER is a function of the decoded key
and holds the algorithm OID, so one compare serves each key type. The ed25519
engine gives the same fingerprint for an Ed25519 key. It puts the 32 bytes of
the key, as they were given, after a DER prefix constant of its own, the 12
bytes of RFC 8410. The encoder of the feature `pkcs8` of `ed25519-dalek` was
rejected: the feature is behind `spki`, and the ed25519 engine has no feature
gate. The GPG engine keeps its uppercase hex fingerprint. The report of `sign
--verify` and `summary --verify` prints the fingerprint under the GPG engine
alone.

The OpenSSL build of the `ostree` command on the development host has the spki
engine. The tests in `crates/ostrya/tests/sign_spki_fixtures.rs` compare the
engine with this build in both directions for the P-256, P-384, Ed25519, RSA,
ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128f,
SLH-DSA-SHAKE-128s, and SLH-DSA-SHAKE-128f key types: the port verifies the
signatures of the fixtures that the tool wrote, and the tool verifies a commit,
a summary, and a static delta that the port signs. Without this build, the
second direction skips. The test `spki_openssl_interop` compares the engine with
the `openssl` command in both directions.

The spki signer signs in the call to `Signer::sign`, and its future is ready at
once, so a program with no async runtime can sign. `Verifier::verify` is
synchronous: each verifier does its work in the call, so a program with no async
runtime can verify. The call holds its thread for the time of the verification,
and the caller selects the thread. An RSA signature with a 16384-bit key takes
about 3.4 seconds of CPU time. The receive endpoint of `ostrya` signs with the
spki key of an `[ex-ostrya key]` group on the blocking pool, through
`ostrya_rt::unblock`, so the signature does not hold the async executor.

Each path of `ostrya` that verifies runs each verifier, on both axes, on the
blocking pool, with one copy of the payload for each check. A caller that holds
the payload in an `Arc` gives the `Arc`, and the pool gets no copy. These paths
are the commit check, the summary check, and the delta check of a pull, the
trust check of the receive endpoint, the search of the receive endpoint for a
signature of its own key, and the summary check of `remote fsck` of a bucket.
Each of these paths, other than the search for a signature of the own key, runs
the verifiers of one axis in one call on the blocking pool. The call runs them
in order and stops at the first valid signature. A client sets the number of
signature blobs that the receive endpoint verifies, up to 64 blobs under the key
of one engine ("The signature limit of one engine"), and a summary can be as
large as 64 MiB. `Repo::verify_commit`, `Repo::verify_summary`, and
`Repo::verify_static_delta` take `Arc<dyn Verifier>` and run the verifiers on
the blocking pool too. `DeltaSuperblock::verify` and `sign::verify_all` verify
in the calling thread, because they need no repository and no runtime. The
`ostrya` command calls `Verifier::verify`, `sign::verify_all`, and
`DeltaSuperblock::verify` in the calling task, because it runs one command in
each process.

These alternatives were rejected:

- A sign future in `ostrya-sign` that moves the work to the blocking pool,
  because the engine then needs a runtime.
- A verify future whose engine moves the work to the blocking pool, because the
  engine then needs a runtime.

The spki verifier computes the SHA-256 of the data one time for each call, when
the first ECDSA or RSA key tries a blob. Each of these keys verifies the blob
with this hash. A store of many keys then hashes a commit one time, and a blob
that no key tries computes no hash. An Ed25519 key verifies with the data and
computes no SHA-256.

With the feature `x509`, `ostrya-sign` has the trait `X509Signer`, with the
supertrait `Signer`. The trait gives the values of a CMS `SignerInfo` for a
signature with an X.509 certificate chain, for example an Authenticode signature
of a UEFI image. `certificates()` gives the DER of each certificate: the
certificate of the signer first, then the intermediate certificates in chain
order. `signature_algorithm()` and `digest_algorithm()` give DER
`AlgorithmIdentifier` values. `Signer::sign` hashes the data with the digest
algorithm and signs the hash. For Authenticode, the data is the DER of the CMS
signed attributes. The methods other than `sign` need no private key. So a
signer whose key is in a hardware token, an HSM, or a key service can implement
the trait with no change to the traits.

`SpkiSigner::with_certificates` consumes a signer and gives an `X509SpkiSigner`,
which implements `Signer` and `X509Signer`. `SpkiSigner` does not implement
`X509Signer`, so `certificates()` always holds the certificate of the signer.
The constructor refuses an empty list, and a first certificate whose key is not
the key of the signer. It compares the two keys by the rule of the revocation
compare. It decodes each intermediate certificate, and does not read its key.

The signature algorithm of an RSA key is `rsaEncryption` with `NULL` parameters.
`sha256WithRSAEncryption` is not used: `sbsign` and `systemd-sbsign` of Debian
trixie write `rsaEncryption` with `NULL`, and firmware reads this form. The
signature algorithm of a P-256 key and of a P-384 key is `ecdsa-with-SHA256`
with no parameters, because the engine signs with SHA-256 on each curve. The
digest algorithm is SHA-256 with `NULL` parameters. The engine keeps these
values as DER constants.

Ed25519 is outside the trait. An Ed25519 key signs the data and not a hash, and
Authenticode for UEFI does not use Ed25519. `with_certificates` refuses an
Ed25519 signer. ML-DSA and SLH-DSA are outside the trait too: an ML-DSA key and
an SLH-DSA key sign the data and not a hash. `with_certificates` refuses an
ML-DSA signer and an SLH-DSA signer.

The port builds no CMS structure and no Authenticode structure, and it reads no
PE file. The caller builds these structures with the values of the trait.

`SpkiVerifier::from_certificates` trusts the SubjectPublicKeyInfo of each
certificate that it gets as DER or as PEM `CERTIFICATE` blocks. It validates no
chain, no signature of a certificate, and no validity period. A key from a
certificate, from a PEM `PUBLIC KEY` block, and from a SubjectPublicKeyInfo DER
is one trusted key, with one fingerprint. The function trusts the key of an
Ed25519 certificate.

The engine decodes a certificate with `x509-cert`, which reads strict DER. A
hand-written walk of the ASN.1 structure to the SubjectPublicKeyInfo was
rejected: a strict decode of the full structure refuses each malformed
certificate, and a walk to one field does not. `ostrya-sign` and `ostrya-server`
take `x509-cert` 0.3.1.

The feature `spki` does not turn on `x509`. `X509SpkiSigner` and
`SpkiVerifier::from_certificates` need `x509` and `spki`. `x509` alone gives the
trait `X509Signer` alone.

## GPG

Signing runs the system `gpg` binary as a subprocess over its `--status-fd`
interface. Thus keys in an agent and keys on a hardware token work through `gpg`
with no code of their own, and the private key stays with `gpg`.

Verification is in the process, over the `pgp` crate. `sequoia-openpgp` was
rejected for its LGPL license. The port owns the trust policy: issuer
resolution, subkey bindings, expiry, revocation, the signature class and the
digest policy. No fallback to the `gpgv` binary exists, so one engine and one
policy give each verdict.

The GPG verifier verifies in the call to `Verifier::verify`, as the other
verifiers do, and the caller selects the thread.

`GpgVerifier::with_ignore_time` turns off the time checks of the GPG verifier.
With the option, no expiry makes a signature invalid: the expiry of the data
signature, the key expiry, and the expiry of a self-signature. A revocation
still makes a signature invalid. The record still reports the expiry fields.
Their values come from the certificate as the option reads it, with expired
self-signatures in effect, and from the clock. The reason is a trust store that
is written one time and not updated, for example the trust files of a sealed
boot image. A key renewal cannot get into such a store, and the clock at an
early boot stage can be wrong. A fixed instant in place of the clock was
rejected. A key that expired before that instant is still refused, and the store
has no instant to give. The tests compare the verdict without the option with
`gpgv`. The tests with the option set use fixed expected values, because `gpgv`
has no such option to compare with. The option is on the verifier alone. The
keyring import applies the time checks at the clock.

The GPG verifier, the parse of a keyring, the key listing, and the keyring merge
of an import are in `ostrya-sign`, next to the GPG signer, under the feature
`gpg`. So one crate parses OpenPGP, and a build with `gpg` holds no runtime.
`ostrya` reads and writes the keyring files, takes the locks, and holds the
constructors that read the ostree keyrings, as the trait `FromOstreeKeyrings`. A
second parse in `ostrya` for the import and the listing was rejected, because
two crates would then parse OpenPGP.

`FromOstreeKeyrings` reads the keyring of a remote through a repository handle
alone. `for_remote_in` reads `<repo>/<remote>.trustedkeys.gpg` and, only when
that file is absent, the keyring of the remote in the remotes directory of the
handle. `for_remote_keyrings` takes the bytes of the keyring from the caller. So
`for_remote_in` reads the same keyring of a remote as a pull. Constructors that
take the path of a repository were rejected. A path does not give the remotes
directory of the handle. When the keyring of a remote is only in that directory,
such a constructor trusts the global trusted set, and a pull trusts the keyring
of the directory. The two trusted sets of one remote are then different, with no
message. `for_repo_in` reads `gpgkeys.gpg` of the repository through the handle.
`ostrya show` and `ostrya log` use it. No constructor takes the path of this
keyring.

`GpgSigner::export_public` gives the minimal public certificate of a signing
key, for a trust store such as the trust files of a sealed boot image. It runs
`gpg --export` with `--export-options export-minimal`, keeps the primary user
id, and drops each subkey that cannot sign. `--no-armor` keeps the output binary
when a `gpg.conf` sets `armor`. Before `gpg` runs, the method refuses a value
that is not 40 or 64 hex digits. The parse of `GpgVerifier::add_binary_keyring`
checks the output in the process, so the method gives only bytes that the
verifier loads. The method gives the bytes of `gpg` unchanged, so the returned
bytes are the bytes that the parse accepted. A serialization of the parsed
certificate was rejected for this reason. A second `gpg --show-keys` run to
check the output was rejected, because the parse in the process already checks
it. The read of the output stops at the keyring limit plus one byte, through the
capped output read of `ostrya-rt`, so `gpg` cannot make the process hold a
larger output. The method needs the feature `gpg` with `gpg-sign`. A `gpg-sign`
that turns on `gpg` was rejected, so a build with the signer and no OpenPGP
parser stays possible.

## X.509 certificate chains

A verifier of the spki engine can trust X.509 anchors in place of each signing
key. A signature is valid when the key of the leaf certificate of a chain in
`ostrya.x509.chains` verifies it, and the chain passes the path check.
`en/format/extensions/x509-chains.md`, "X.509 chains", gives the format, the
limits, and the check. The chains serve a vendor that holds a root offline and
signs an intermediate for each customer, where a CI system issues a short-lived
leaf for each build and the hosts hold the root alone.

`rustls-webpki` builds the paths. The crate has the path build, the name
constraints, the `basicConstraints` check, and the CRL check that a later step
uses. It gives its own signature algorithms through the features `ring` and
`aws-lc-rs`, which build C code. So the port takes it with the feature `alloc`
alone, and gives it the certificate signature algorithms over the crates of the
spki engine: `p256`, `p384`, `rsa`, `ed25519-dalek`, `ml-dsa`, `slh-dsa`, and
`sha2`. A certificate with another algorithm ends its path. The port reads the
EKU, the `keyUsage`, and the identity of the leaf with `x509-cert` before webpki
builds a path, because webpki gives one EKU rule to each certificate of the path
and reads `keyUsage` for the issuer of a CRL alone. A certificate has at most 64
KiB. webpki parses a certificate of at most 65538 bytes, so the cap keeps each
certificate that the port takes in the range of webpki. An SLH-DSA-SHA2-256f or
SLH-DSA-SHAKE-256f signature has 49856 bytes, so a certificate that such a key
signs has about 50 KB.

In a release build, one SLH-DSA certificate signature takes 0.16 to 3.3 ms to
verify, and a signature that does not verify takes the same time.
SLH-DSA-SHAKE-192f and SLH-DSA-SHAKE-256f take about 3.2 to 3.3 ms. webpki
checks at most 100 signatures in each path build, and a verify runs up to three
path builds for each of 16 chains. Six certificates with the issuer name of the
leaf as subject and issuer give more than 100 paths to one certificate under an
SLH-DSA anchor, and webpki checks the signature of that certificate again on
each path. Without a memo, such a payload costs up to 4800 verifies, about 16 s.

So the path check keeps the result of each certificate signature check and each
CRL signature check of a verifier in a memo, by the SHA-256 of the two
`AlgorithmIdentifier` values of the algorithm, the key, the signed data, and the
signature, each after its length. The memo keeps a bad signature too. A
signature that the memo holds costs the SHA-256 and no verify, in each path
build, each chain, and each later verify of the verifier and its clones. The
check is a function of these inputs alone, so the memo changes no result, and
webpki counts each check against its budget.

webpki checks the signatures of a path from the anchor down, and a key checks
only a certificate or a CRL whose issuer name is its subject. So the
certificates and the CRLs that no key of the trust signed reach only the keys of
the trust. A payload holds at most 128 certificates and 16 CRLs, and each
context dict at most 16 CRLs. With the memo, a verify makes each key of the
trust verify each of these signatures at most one time: for a payload with no
CRL, at most 128 verifies, about 0.42 s at 3.3 ms, and 3.3 ms more for each CRL.
The memo holds at most 4096 results, about 270 KiB, and a new result clears a
full memo. A clear can make a verify check a signature again. A verify that adds
at most 4096 results meets at most one clear, so it costs at most two times
these numbers, when no other verify of the verifier or of its clones runs at the
same time.

Each certificate signature check computes its memo key, also when the memo holds
the result. A verify makes up to 4800 checks, and the signed data of a
certificate has at most 64 KiB, so the memo keys of a verify hash up to about
300 MiB. On the development host, with the SHA extensions of x86-64, SHA-256
takes about 38 ms for each 64 MiB, so these hashes take about 0.18 s. A CPU with
no SHA extensions takes more time.

The verify also tries each blob with the leaf key of each chain before the path
check of the chain. This order keeps the detail and the CRLs of a chain that
fails in the outcome, for each blob that its leaf key verifies. A payload holds
at most 16 chains and 64 blobs, so a verify makes up to 1024 leaf verifies over
the signed data, and the memo does not reduce them. An Ed25519 key and an
SLH-DSA key hash the whole data in each verify. In a release build on the
development host, such a verify takes about 1.6 ms for each MiB of data with
Ed25519 (SHA-512), about 2.4 ms with SLH-DSA-SHAKE-128f, and about 0.6 ms with
SLH-DSA-SHA2-128f. A summary has at most 64 MiB, so a payload with 16 chains of
SLH-DSA-SHAKE-128f leaf keys and 64 blobs costs about 160 s for one summary
check, and about 105 s with Ed25519 leaf keys. An ML-DSA leaf key computes mu
one time for each verify call, so 16 chains of ML-DSA-87 leaf keys cost about
2.6 s for the same summary.

The operation selects the check kind, and no config key selects it:

- Admission brings an object into a repository from outside: each pull, a local
  pull with a remote or a trust group, `media import`, `static-delta
  apply-offline` with a key source, the receive endpoint, a one-way receive, and
  `remote fsck` of a bucket repository. The check time is the system clock, and
  the anchors that are not valid at that time take no part, because a webpki
  anchor holds no validity period. An expired certificate stops the update, and
  a host whose clock is wrong cannot update. The refusal names the certificate
  and the system time.
- The existing check verifies an object that is in a repository: `sign
  --verify`, `static-delta verify`, `summary --verify`, and
  `Repo::verify_commit` in the boot and deploy paths of a library user. The
  check time is the `notBefore` of the leaf, because the chain was valid when
  the leaf was issued, and a publisher can sign an old commit again with a new
  key. An expired certificate gives a warning and passes, so a stale host keeps
  the commits that it has, and a boot with a lost real-time clock gets the
  verdict of the deploy. The admission check runs on each commit that enters the
  repository from outside, and a change to the repository from outside the port
  is out of scope. So the existing check does not check the system clock: it
  checks that the chain still reaches a trusted anchor, and it warns.

`X509Check` names the kind. `SpkiVerifier::with_x509` takes it with the
`X509Trust` of the anchors. The policy of a pull, of a local pull, of `media
import`, and of a trust group takes admission. `RemoteKeys` takes the existing
check, so `sign --verify --remote=NAME` reports what the existing check gives
for the keys that a pull of `NAME` trusts. The builder of a trust group takes
the kind from its caller: `TrustedKeys::from_trust_group`, a push, and a pull
take admission, and `RemoteKeys` builds the trust group of a remote with
`trust=NAME` with the existing check. The `ostrya` command selects the kind for
the verifiers of its own commands. A library user selects the kind where it
builds a verifier, and holds the rule of its boot and deploy paths: at the boot
of an installed deployment it logs a failed verdict and boots, and at a deploy
or an upgrade it refuses a failed verdict. The rustdoc of `Repo::verify_commit`
and of `X509Check` states this pattern.

The verify runs in the synchronous verifier, on the thread or the pool job where
the verifiers run, and adds no pool job. `Verifier::verify_metadata` takes the
whole detached-metadata dict, so the verifier reads the chains beside its blobs.
Its default reads the blobs and calls `Verifier::verify`, so a verifier of
another crate does not break. `sign::verify_all` and the policy check call it.
The policy check gives the pool job a copy of the entries of the dict that its
verifiers read: their blobs and the chains. `Verifier::verify` takes no dict, so
the X.509 verifier verifies with its raw keys alone there.

`SignatureInfo` gets `warnings` and `detail`, and `SignatureInfo` and
`VerifyOutcome` get `#[non_exhaustive]`, so a later field is not a break.
`detail` states why a blob with a chain did not verify. The refusal of an
admission adds the details of the first 4 blobs, because the blobs are unsigned
input. The admission paths report no warning. The `ostrya` command writes each
warning to standard error as `warning: TEXT`, and each detail in its report.

An anchor counts as a trusted key of the spki engine, so a remote with an anchor
and no raw key passes `sign-verify=spki`. A key in `revoked.spki` removes each
anchor and each intermediate certificate of the config that holds it, and fails
a leaf that holds it, also with a valid chain. A certificate of the chain below
the leaf that holds it fails the chain and sets `revoked`, so the refusal names
the revoked certificate, and not a missing path. The leaf checks run first, so a
failed leaf gives its own detail.

The system key store holds the anchors in `trusted.x509` and the files of
`trusted.x509.d/`, in `/etc/ostree` and `/usr/share/ostree`, as it holds
`trusted.spki`. The OS image is the normal place of the anchors, so the anchors
change with the OS. A remote reads them only when it sets
`verification-spki-identity`, so a remote that trusts raw keys alone does not
start to accept the chains of a system CA. A trust group reads no file of the
system key store, as for its raw keys: no anchor, no CRL, and no `revoked.spki`.
So the anchors of a trust group are the certificates of its
`verification-spki-ca-file` alone, and the reader of the group refuses
`verification-spki-identity` with no CA file, which would otherwise give an
empty anchor set and the remote text "no anchor source holds an anchor", which
names a system store that the group does not read. `config set` does not apply
this rule, so `config set` can set the identity before the CA file. `RemoteKeys`
reads them by the same rule. The anchors, the CRLs, and the revoked set
`revoked.spki` of the system key store are the system sources that it reads, and
it reads the CRLs and `revoked.spki` only for a remote that sets
`verification-spki-ca-file` or `verification-spki-identity`. The system
`revoked.spki` applies to the X.509 trust alone, and the raw keys of the remote
keep the rule of `RemoteKeys`. The trust keeps the first copy of a byte-equal
anchor, so a certificate that is in the CA file and in both system directories
is one anchor, and the report names it one time.

An anchor source needs `verification-spki-identity`. Without an identity, an
anchor trusts each certificate that it signs. The identity is an exact match
against the SANs of the leaf, with no case rule, and `*` turns it off. A third
party that holds the key of an intermediate gets a `dNSName` name constraint,
which webpki applies, and its hosts use `dns:` identities.

A CRL revokes a leaf key that leaks, an intermediate key that leaks, and a leaf
issued in error. The routine rotation of a leaf uses expiry. A CRL cannot revoke
a root: `revoked.spki` does that. A serial on a known CRL fails both check
kinds, whatever its revocation date and its reason code, because a revocation is
a decision of the operator to distrust a key.

webpki takes the first CRL in its list whose issuer matches the issuer name of a
certificate. With the CRLs of each source in one list, an older CRL of the
payload hides a revocation that a newer CRL of the config or of the cache
states. So the port selects one CRL for each issuer before the revocation check:
the CRL with the highest `cRLNumber`, from all the sources together. A forged
intermediate certificate in the payload with the name of a real issuer could
sign a CRL with a high number and push out the real CRL. So a CRL takes part
only when its signature verifies with the key of a trusted CRL signer of its
issuer: an anchor, or an intermediate certificate of a path that reaches an
anchor. A first path build with no CRL records these signers in the
`verify_path` callback of webpki, which refuses each path, so webpki tries each
path within its limits. webpki verifies the signature of a CRL in a function
that it does not export, so the port verifies it with the signature algorithms
of the path check.

The port does not use a CRL with no `cRLNumber`, with a number of more than 20
octets, with an issuing distribution point, or that webpki does not parse. RFC
5280 requires the number, and the selection needs it. A CRL with an issuing
distribution point covers a part of the certificates of its issuer, so it cannot
be the one CRL of the issuer. A file of the config or of the system store with
such a CRL is refused, as a file block with another label is refused. A CRL of
the payload or of a context dict is unsigned input, so the port ignores it and
gives a warning.

The cache `extensions/ostrya/x509-crl/` keeps each CRL that an admission
selects, so a later verify knows a revocation that an earlier pull learned. A
deploy reads it through `Repo::verify_commit`, and refuses a commit whose
certificate a CRL revoked after the commit entered the repository. The cache
needs no lock: a file name holds the number, a writer never removes a higher
number, and a reader takes the highest. A writer also caches a CRL of a failed
admission, because the CRL that revokes the leaf of a refused commit is the CRL
that the operator wants to spread. A check that brings nothing into the
repository, `remote fsck` of a bucket and the probes of `pull --collection`,
reads the cache and writes nothing. The verifier reads no file: the caller reads
the cache and gives its CRLs as context dicts, and the verifier gives the CRLs
that it selects in `VerifyOutcome::crls`, each with the key of the signer that
verifies it.

Each remote of a repository shares the cache. A directory of the cache holds the
CRLs of one issuer name and one signer key: its name is the SHA-256 of the
issuer name followed by the SubjectPublicKeyInfo of the trusted signer that
verifies the CRL. With a directory for each issuer name alone, the CRL of the CA
of another remote with the same name and a higher number replaces the CRL of the
first CA, and blocks each later write of it. A deploy then passes a commit that
the first CA revoked. The highest-number rule applies in each directory. A
verify reads only the directories of its candidate CRL signers: the anchors and
the intermediate certificates of the trust, and the certificates of the chains
of the signature dict. So the CRLs of the CAs of other remotes cost no read and
no parse, and the number of directories in the cache does not set the cost of a
verify.

A pull checks many commits with one verifier, and each check gets the same CRLs
of the cache and of `summary.sig`. The X.509 check of a verifier keeps the CRLs
that it parsed, by the SHA-256 of their DER, with the reason of each CRL that it
does not use, and the result of each signature check of a CRL with a signer key.
The memo holds at most 32 MiB of DER, and removes the items that the checks used
least recently. So a pull parses each CRL of the cache and of `summary.sig` one
time. A CRL with the same bytes as a CRL of an earlier source is skipped before
the parse.

The context dict of a pull is `summary.sig`. A publisher attaches a fresh CRL to
`summary.sig` each time it writes the summary, so the hosts learn a revocation
with no new signature on each commit. The pull gives the dict to each commit
check and each delta check after the summary check passes. The probe of `pull
--collection` checks the summary of a candidate, and the pull from the selected
candidate takes the checked summary and the dict of its `summary.sig`. So the
commit checks and the delta checks of a pull of collection refs get the same
context dict as a pull, and write the CRLs of `summary.sig` that they select to
the cache.

`verification-spki-revocation` is `best-effort` by default. A host with no CRL
does not learn a revocation, but a CRL that is late does not stop the updates.
`required` asks for a CRL that is valid now for each certificate of the path,
and so needs a signed summary that carries a fresh CRL. The existing check,
`media import`, and `static-delta apply-offline` always read the CRLs as
`best-effort`: the existing check does not depend on the clock, and the CRL of
carried media is fixed when the media is made, so media in transit after the
`nextUpdate` of its CRL would stop the update. A local pull follows the key of
its remote, and the operator sets `best-effort` on the remote of carried media.
A push and a one-way receive follow the key of their trust group, and the
operator sets `best-effort` on a group that admits carried streams.

The receive endpoint signs a pushed commit and a server commit with the key
groups of `sign`. A one-way stream makes no server signature. Each signature
carries the chain and the CRLs of its key, by the append rule, as a summary that
a key group of `sign-summary` signs does. A host that trusts the anchor of the
server key, and not the key itself, needs the chain to admit the commit. A key
that signed the commit before makes no signature, and appends no chain and no
CRL, because the attachments travel with a signature in each writer. A union of
the stored, the incoming, and the server chains or CRLs over the limit of 16
fails the receive as `internal` before a write, as a union of the stored and the
incoming chains does. The count builds no value and comes before a server key
signs, so a session that the limit refuses makes no signature. As a result, the
count takes the chains and the CRLs of each server key of the commit, also a key
that then makes no signature.

`x509-cert` 0.3.1 makes a certificate from a decode of DER alone: the fields of
`Certificate` and `TbsCertificate` are private. So the unit tests of
`ostrya-sign` build and change test certificates with test-only structures that
derive the `der` traits, in `crates/ostrya-sign/src/spki/test_x509.rs`. A decode
and an encode of such a structure give the same DER. The test `Validity` keeps
the form of each time, so a test can write a `GeneralizedTime` before 2050. The
CRL types of the crate keep public fields, and the tests build a CRL with them.
The test certificates of `ostrya-server` need an encode alone, and the crate has
no direct `der` dependency. So its tests assemble the DER with two helpers over
the `der` re-export of `x509-cert`, which write a `SEQUENCE` and an `EXPLICIT`
field. The feature `builder` of `x509-cert` was rejected: it pulls `sha1`, and
`signature` with `rand_core`, into the graph.

## The signature limit of one engine

A verification reads at most 64 signature blobs under the metadata key of one
engine in one signature dict. `ostrya_sign::signatures_in` reads the blobs, and
so do `sign::signatures_for` and the default of `Verifier::verify_metadata`,
which call it. Each path that verifies reads them through it: the commit, the
summary, the static delta, the pull, the receive endpoint, the `ostrya` command,
and the search for the signature of a signing key (`SigningKey::has_signed`).
Only the byte strings under the key count. A dict with more blobs under the key
is refused with `Error::Signature`, and the message is `the signature dict holds
more than 64 signatures under '<key>'`. The constant is
`ostrya_sign::MAX_SIGNATURES_PER_ENGINE`, which
`sign::MAX_SIGNATURES_PER_ENGINE` re-exports.

The refusal comes before any verifier of that engine runs, also when the dict
holds a valid blob. `sign::verify_all` reads and counts the blobs of all its
verifiers first, so no verifier of the call runs. The verification of an axis
reads and counts the blobs of all verifiers of the axis first. The axes run one
after the other. So a pull with GPG and sign-api verification verifies the GPG
signatures before it reads the sign-api blobs. `ostrya sign --verify` with
several engines verifies one engine before it reads the blobs of the next
engine.

The receive endpoint gives `signature-required` for the trust check and for the
search for the signature of a server key. That search reads the dict of the
commit with no server signature of the session. It checks the signatures that
the keys before it in the session made on their own, with no limit. So the
server signatures of the session do not count to the limit, and a client dict of
64 blobs under the key of an engine gets the signature of each server key of
that engine.

The limit is a difference from the `ostree` command, which
`docs/conformance/cli-surface.md`, "The signature limit of one engine", records.

The reason is the CPU time of a verification. It grows with the number of blobs,
the number of trusted keys, and the size of the payload. The party that writes
the dict sets the number of blobs: a remote for a pull, and a client for the
receive endpoint. The 128 MiB cap of a metadata object lets a dict hold over a
million ed25519 blobs. The GPG verifier reads at most 64 signature packets in
all blobs of one verification together, and it counts them before it verifies a
signature. So one verification of the GPG engine verifies at most 64 packets,
and the verification of each other engine verifies at most one signature for
each blob. The limit gives a bound to the number of blobs.

These alternatives were rejected:

- No limit. A remote or a client then sets the CPU time of each verification.
- A limit inside each verifier of `ostrya-sign`. A verifier of another crate
  then gets no limit, and the caller copies each blob before the verifier sees
  the number.
- A verification of the first 64 blobs alone. A valid blob after position 64
  then fails with no message, and the verdict depends on the stored order of the
  blobs.

## The signature policy of a local pull

`Repo::pull_local` takes each field of `PullVerify` that is `None` from the
`[remote "NAME"]` section that `PullOptions::remote` names. The four keys apply:
`gpg-verify` (default true), `gpg-verify-summary`, `sign-verify`, and
`sign-verify-summary`. For a remote with a section, the defaults are those of
`Repo::pull`. So a local pull and a pull over HTTP of one remote apply one
policy. The rule is in the library, so each caller of `Repo::pull_local` gets
it.

A remote name with no section gives no check. So `--remote` can name a ref
namespace alone. A field that is `Some(true)` turns on its check for a name with
no section too, and with no key the check fails. `Repo::pull` applies the
defaults of a described remote to a name with no section, so its GPG check of
the commits is on.

`ostrya pull-local` has the off switches `--no-gpg-verify`,
`--no-gpg-verify-summary`, `--no-sign-verify`, and `--no-sign-verify-summary`.
Each switch sets its field of `PullVerify` to `Some(false)`. The two summary off
switches need `--remote`. `--no-gpg-verify` and `--no-sign-verify` need
`--remote` or `--trust`, because each one also turns off an axis of the trust
group that `--trust` names. Each off switch conflicts with its positive switch.
`--sign-verify` and `--sign-verify-summary` set `sign` and `sign_summary` to
`Some(true)` and need `--remote`. Each one selects each engine of the build, as
`ostrya pull --sign-verify` does. The two GPG switches and the two sign switches
take no value. The `ostree` command reads `--gpg-verify=false` as
`--gpg-verify`, so a valued form of a GPG switch in the port would give that
spelling a different meaning. The `ostree` command has no `pull-local
--sign-verify` or `--sign-verify-summary`, so the two sign switches take no
value to match the GPG switches.

Two alternatives were rejected:

- The rule of the `ostree` command, where only a switch turns on a check. The
  command reads none of the four keys for `pull-local`
  (`conformance/cli-behavior.md`, "Signature verification during a pull"). So a
  local pull accepts an unsigned commit from a remote whose config requires a
  signature, and a pull over HTTP of the same remote refuses it.
- The config read with no off switch. A configured check would then apply to
  each local pull of the remote, and a command line could not turn it off.

The signature check of a commit keeps the SHA-256 of the `.commitmeta` that it
read from a source. The import reads the `.commitmeta` again. If the sources do
not hold the same bytes, the import fails the pull with `Error::Pull` and stages
no `.commitmeta`. So the pull stores the `.commitmeta` that the check verified.
The rule applies to each pull whose policy checks the signatures of the commits,
with or without `PullFlags::UNTRUSTED`.

Two alternatives were rejected:

- A carry of the verified bytes to the import. The pull would keep one buffer
  for each commit of the chain, and a `depth=-1` pull puts no bound on the
  number of commits.
- A second signature check at the import. The pull would verify each commit two
  times.

## The trust group of a remote

The remote key `trust=NAME` names a trust group `[ex-ostrya trust "NAME"]`. The
group supplies the commit keys of each pull from the remote. The key name has no
prefix, as the other remote keys of the port (`ssh-command`, `push-user`,
`s3-region`). The value is the quoted part of the group name.

Each pull reads the key: `pull` over HTTP, over ssh, and from an `s3://`
address, `pull --collection`, and `pull-local`. `PullTrust::resolve` reads it,
and each pull calls that function.

The group sets the commit policy alone. The remote keys `gpg-verify-summary` and
`sign-verify-summary`, and the key sources that they read, set the summary
policy. So `ostrya remote fsck NAME` keeps its summary check. A trust group
refuses `gpg-verify-summary` and `sign-verify-summary` on the receive side and
on the pull side, because a trust group sets a commit policy alone. The commit
policy and the summary policy share no verifier. So the GPG check of the summary
cannot take the verifier of the group, which reads no repository keyring.

With a trust group, the pull refuses `Some(true)` in `PullVerify::gpg` or
`PullVerify::sign` with `Error::InvalidInput`. `Some(false)` in one of the two
fields turns that commit axis of the group off. The summary fields override the
summary keys of the remote, as without a trust group. `ostrya remote fsck NAME`
sets both commit fields to `Some(false)`, so it reads no key of the group.

Beside `trust`, the pull refuses a remote key that turns on a commit check:
`gpg-verify=true`, and a `sign-verify` value other than false. It accepts
`gpg-verify=false`, which `remote add --no-gpg-verify` writes. An absent
`gpg-verify` gives no GPG check of the commits, because the group sets the
commit policy. The pull also refuses a key source of the remote that no summary
check reads: `gpgkeypath` without a GPG summary check, and a
`verification-ENGINE-key` or a `verification-ENGINE-file` of an engine that the
summary check does not select. This rule reads the summary keys of the config,
and not the overrides of `PullVerify`. So an override that turns the summary
check off for one pull does not make the remote refused. A summary key of the
remote that the pull reads and cannot parse is refused too. Each refusal comes
before the pull reads a key source and before it fetches anything.

A pull checks and builds the one trust group that it names, and no other group.
`ostrya receive` and `ostrya serve` keep their check of each group.

The commit policy of a group reads no repository keyring
`<repo>/NAME.trustedkeys.gpg` and no system key store. So the keys that `ostrya
remote gpg-import NAME` writes do not check the commits of a remote with
`trust=NAME`. The GPG check of the summary still reads them. The pull does not
refuse the keyring file, and `ostrya-config(1)` states the rule.

Three alternatives were rejected:

- A key that `pull-local` alone reads. A pull over HTTP of the same remote would
  then use the keys of the remote, with no message.
- A trust group with no summary check. The summary keys of the remote would then
  apply to no check, and `ostrya remote fsck NAME` would verify no summary of
  such a remote.
- A refusal of each `Some` field of `PullVerify`. `Some(false)` makes the policy
  of the group smaller and never larger, and `ostrya remote fsck NAME` sets it.
  The summary fields do not touch the group.

## The trust group of one pull

`PullOptions::trust_group` names a trust group `[ex-ostrya trust "NAME"]` for
one pull. The field applies to each pull that reads its policy from the config:
`Repo::pull` over HTTP, over ssh, and from an `s3://` address,
`Repo::pull_collection`, and `Repo::pull_local`. `Repo::pull_with_session` takes
its keys from the trust of the caller, so it refuses the field with
`Error::InvalidInput`.

The field wins over the remote key `trust`, and the pull then does not read the
key. The rules of "The trust group of a remote" apply to the group that the
field names: the refusal of `Some(true)` in `PullVerify::gpg` and
`PullVerify::sign`, the refusal of the commit keys of the remote, and the
summary policy from the summary keys of the remote. A name that is malformed or
names no group is `Error::InvalidInput`, because the name comes from the caller
and not from the config.

A local pull with the field needs no remote. With no remote, no section supplies
the summary keys, so the pull checks no summary. A summary field that is
`Some(true)` then fails with `Error::Pull`, as it does with no field.
`PullOptions::remote` still names the ref namespace.

The option `--trust=NAME` of the command is on `ostrya pull-local` alone.
`ostrya pull --trust` is in `roadmap.md`.

Two alternatives were rejected:

- `--trust` on each pull command now. The library field gives each pull the
  rule, and the option of the other commands can come later with no change to
  the library.
- A field that `Repo::pull_local` alone reads. A pull over HTTP with the same
  options would then use the keys of the remote, with no message.

## The signing keys of a key group

`SigningKey::from_key_group(repo, name)` builds the signing keys of one key
group `[ex-ostrya key "NAME"]` of `Repo::config`. It checks and builds that
group alone, as `TrustedKeys::from_trust_group` does for a trust group. It reads
no client group, no server group, no trust group, and no other key group, so a
bad group that the caller does not name does not stop it. One group holds one
key for `ostrya serve`, `ostrya receive`, and a program that uses the library.

The rules of the group are the rules of the receive path, and the messages name
the group. An `Error::Core` for a malformed escape sequence or for an `ed25519`
key line that is not valid base64 does not name the group. An `ed25519` group
and a `gpg` group give one key. An `spki` group gives one key for each `PRIVATE
KEY` block, in the order of the file. A malformed name and a name of no group
are `Error::InvalidInput`, because the caller gives the name.

`SigningKey` is in the module `sign`, which no feature gates, with the reader of
the key groups. The receive policy reads each key group with the same reader,
and `ReceivePolicy::signers`, `ReceivePolicy::summary_signers`,
`StreamPolicy::summary_signers`, and `StreamRule::signers` hold
`Arc<SigningKey>`. A caller with no feature `receive` builds the keys of a
group, and finds a signature of a key with `SigningKey::has_signed` and
`Repo::has_signed_commit` before it signs.

One alternative was rejected: the call in the module `receive`, with a caller
that turns on the feature `receive`. That keeps the change small, and gives a
signing program the whole receive side for one call.

## The engine of each signing key

Each command that takes `--sign-type` gives each key the engine of the nearest
`--sign-type` before it on the command line. A key before the first
`--sign-type` takes `ed25519`. A key is a value of `--sign`, `--sign-from-file`,
`--keys-file`, or a positional key. `--gpg-sign` keeps the gpg engine, and it is
not a key of a `--sign-type`. The `ostree` command applies the last
`--sign-type` to each key, so the two can write different signatures for one
command line. `conformance/cli-surface.md`, "P2", records the difference in each
command.

Each `--sign-type` needs a key of its own: a key after it and before the next
`--sign-type`. A command refuses a `--sign-type` with no key of its own before
the first signature and before the verification. The refusal of a name that no
engine carries comes first. In a verify mode other than `apply-offline`, a run
with no key on the command line takes each `--sign-type` as a selection of its
engine.

A verify mode makes one verifier for each engine of the run, and each engine
must have a valid signature. A user who names a key of an engine expects a valid
signature of that engine. A run with no key, no `--remote`, and no `--sign-type`
is an exception: it skips each engine that finds no signature, if another engine
finds one. The verify modes are `sign --verify`, `summary --verify`,
`static-delta verify`, and `static-delta apply-offline` with a key source. A run
with no engine is refused. A verify mode of `sign` and `summary` refuses
`--gpg-homedir`, which names the home directory of a gpg signing key. The key
sources are:

- A key on the command line: the engines of the keys alone, and no key
  directory. The command refuses a `--keys-dir` in this run. `sign` also refuses
  `--keys-dir` in a signing run, and `summary` refuses it in each mode other
  than `--verify`. Each gpg `--keys-file` must name a regular file, as the last
  ed25519 or spki `--keys-file` must. `GpgVerifier::from_keyring_files` skips a
  keyring path that names no file, so the command checks each path before the
  load.
- No key and no `--remote`: each engine with a trusted key in the system key
  directories and each `--keys-dir`, and the gpg engine if the GPG system trust
  holds a certificate. Each `--keys-dir` adds one directory. The two
  `static-delta` verify modes have no gpg engine. With no `--sign-type`, the
  user names no engine, so the host decides which engines the run finds. An
  engine that finds no signature prints nothing, and does not fail the run, if
  another engine finds a signature. Each engine that finds a signature must have
  a valid one, and a run where no engine finds a signature fails. An engine that
  does not load still refuses the run. A keyring of the GPG system trust that
  cannot be read refuses a run that looks for the gpg engine. A broken trust
  store is an error of the host, and the command does not hide it. A
  `--sign-type` that selects the other engines does not read the GPG system
  trust. A `--sign-type` that selects the gpg engine alone reads no
  `--keys-dir`.
- `--remote`: the engines that the config of the remote turns on, as a pull
  reads them, with the keys of the remote alone. `RemoteKeys` of the `ostrya`
  crate reads them. The command reads no global GPG trusted directory and no
  system key directory for `--remote`. A `--sign-type` with no key selects its
  engine, and `RemoteKeys` then reads the keys of the selected engines alone. An
  engine that the run does not check cannot refuse the run.

`ostrya sign` has no `-d/--delete`. The `-d` of the `ostree` command signs, and
the port has no `gpg-sign` command, so no command of the port removes a
signature. The library keeps `Repo::delete_signatures`.

These alternatives were rejected:

- The last `--sign-type` for each key, as the `ostree` command does. A command
  line with keys of two engines could not sign or verify with both.
- The first or the last `--sign-type` for the keys before the first one. The
  rule of the nearest `--sign-type` before a key has no exception.
- A `--sign-type` after the last key that applies to that key. The tool signs
  `--sign=K --sign-type=spki` with spki, so the port refuses the form rather
  than sign K with ed25519.
- One valid signature of any engine in a verify mode, as the sign-api axis of a
  pull accepts. `--remote` keeps the rule of each engine too.
- A valid signature of each engine that a run with no key finds. A key in
  `/etc/ostree` or a keyring of the GPG system trust then fails each verify of
  an object that has no signature of that engine. `static-delta apply-offline`
  takes no `--sign-type` with no key, so the user cannot select one engine
  there.
- A `--keys-dir` that replaces the default key directories, as the `ostree`
  command does. The key directories of the port are one set, and a revoked key
  of one directory applies to each directory.
- A `--keys-dir` that a verify with a key on the command line or a signing run
  of `sign` ignores, as the `ostree` command does. A user who gives a key
  directory then gets no message when the run reads no key from it.
- A verify that reads the `*.gpg` files of `--gpg-homedir` as keyrings, as `show
  --gpg-homedir` does. The GnuPG home directory of a signer is then a trust
  source of the verify, and the verify trusts each key in it with no statement
  of trust from the user.
- A gpg `--keys-file` that names no file and that the command skips, as the
  library skips an optional keyring. A typo then verifies with an empty trusted
  set, and no message names the path.
- The refusal in `GpgVerifier::from_keyring_files`. The keyring paths of a
  remote and of the system trust name files that can be absent.
- The global GPG trusted set and the system key store for `--remote`. These sets
  do not belong to the remote.
- A `sign -d` that removes a signature. The tool has no such mode on `sign`.

## TLS stack

The fetcher uses `rustls` 0.23 with `rustls-graviola` 0.4 as the crypto
provider. The provider is Rust together with formally verified assembly from
s2n-bignum, so the build needs no C compiler and no `cc` build dependency. The
provider supports x86_64 and aarch64 alone. A build for another target needs a
different provider in `crates/ostrya-fetch/src/tls.rs`.

`rustls-native-certs` reads the trust store of the host. `webpki-roots` was
rejected: its license, CDLA-Permissive-2.0, is not on the permissive list.

`h2` puts `tokio` and `tokio-util` into the graph under the `smol` backend too.
The fetcher uses only their I/O traits and codec framing, and drives no tokio
runtime.

## The HTTP adapters

The adapters between `hyper` and `futures-io` keep `forbid(unsafe_code)`. They
fill the read cursor of `hyper` through its safe `put_slice`. This costs one
copy for each read, because a read into the uninitialized buffer needs `unsafe`
code.

The request body is a `Body` type of the fetcher, so `http-body-util` is not a
dependency. The `basic` authorization header is encoded by
`ostrya-core::base64`, so no base64 crate is a dependency.

## SOCKS5 proxies

The fetcher reaches an origin through a `socks5://` or a `socks5h://` proxy.
With `socks5://`, the fetcher resolves the host name of the origin and sends an
address. With `socks5h://`, it sends the host name of the origin, and the proxy
resolves it. An origin host that is an IP literal goes as an address under both
schemes. The default port is 1080, and a message names the proxy by its URL
without the userinfo and without the port 1080. The connection to the origin
carries origin-form requests, as a direct connection does. So its pool key is
the origin, and no proxy flag is set.

The client offers "no authentication" alone if the URL has no userinfo. With
userinfo, it also offers the user name and password method of RFC 1929. GSSAPI
is not offered. The userinfo takes the percent-decode of an `http://` proxy, and
each field must be UTF-8 and 1 to 255 bytes after the decode. `Fetcher::new`
refuses other userinfo with `Error::Unsupported`. A host name longer than 255
bytes, or with a `%`, fails the hop as definitive before the client connects to
the proxy. These checks apply under both schemes, before the resolve. The client
ignores the value of the `RSV` byte.

Under `socks5://`, the fetcher asks the proxy to connect to each resolved
address in turn, in the order that `ostrya_rt::TcpStream::connect` tries them.
`ostrya_rt::resolve` gives this order. Each address gets a new connection to the
proxy, because a refused `CONNECT` ends the connection. The first address that
the proxy connects wins. A definitive failure ends the loop, because each later
address gets the same answer. A failed connect to the proxy also ends the loop,
with the retryable message of a proxy connect failure and no count of addresses.
If the proxy refuses each address, the message is "connect to HOST:PORT through
the proxy P failed at ADDR, the last of N addresses: REASON". A failed resolve,
or a resolve that gives no address, is retryable and names the origin host.

One `connect_timeout` covers the resolve, the whole address loop, the TLS
handshake, and the HTTP handshake, as it covers a `CONNECT` tunnel. An attempt
that stalls can use the full timeout, and then no later address is tried. The
`Proxy` rustdoc states this limit.

The failure classes follow the rule of an HTTP proxy, where 407 is definitive
and each other refusal is retryable. A proxy that accepts no offered method, or
that refuses the user name and the password, is definitive. Each reply code
other than `00` is retryable. This includes `02` (not allowed by ruleset), `07`
(command not supported), and `08` (address type not supported), which a retry
can get again. The length check of a host name is different: the client makes it
itself, before it sends the request, so no proxy answer is involved.

`socks4://` and `socks4a://` stay refused, which is a divergence from the tool
that `cli-surface.md` records with its source.

Four alternatives were rejected:

- A SOCKS crate. The client side of RFC 1928 and RFC 1929 is
  `crates/ostrya-fetch/src/socks.rs`: 418 lines without its tests, of which 303
  are code lines that are not blank and not comments. `tunnel()`, the `CONNECT`
  exchange of an HTTP proxy, is 106 lines with its doc comment, of which 89 are
  code lines. A crate adds packages to `Cargo.lock`.
- `socks4` and `socks4a`. They have no IPv6 and no password, and each is a
  second protocol to test.
- "No authentication" alone. A proxy URL with userinfo then needs a refusal, and
  a proxy that needs a password cannot serve the port.
- The first resolved address alone. A name with IPv6 and IPv4 addresses then
  fails through a proxy that cannot reach the first family, while a direct
  connection reaches the origin.

## Request signing in the fetcher

`ostrya_fetch::RequestSigner` is a hook that adds headers to each attempt. The
fetcher calls it after it takes the connection, for each retry, each round, and
each redirect hop at the origin that the route names. A hop at another origin
gets no signature. A signer is a credential: the fetcher refuses it beside
basic-auth credentials, a bearer token, or an `Authorization` header, and toward
a cleartext mirror without the permission of the caller. The same refusal
applies to these credentials on a fetch or an upload: the request fails before
admission, and the signer is not called. Each header value of the signer is
marked sensitive, so an HTTP/2 connection never adds it to its header
compression table.

A presigned query for each target was rejected, for three reasons:

- A signature with a date must be fresh when the request leaves. A retry after a
  backoff, or a request that waits for a connection, needs a new date. The hook
  signs each attempt.
- The signature stays in a credential header, which the fetcher marks sensitive
  and keeps from other origins. A presigned signature is part of the URL, and
  each error message of the fetcher prints the URL.
- A signed `PUT` with the signature in its headers signs the hash of the body.

The signer gets a body given whole as a slice of the request body, with no copy.
A body of `UploadBody::bytes` reaches the signer as `SignPayload::Bytes`, and
the signer hashes it on the task of the request, on each call. A body of
`UploadBody::bytes_with_sha256` carries the SHA-256 that the caller computed. It
reaches the signer as `SignPayload::Sha256`, with the slice and the digest, so
the signer hashes no byte of it. The upload gives the same digest to the signer
of each attempt, each retry, and each redirect hop, and a copy of the body keeps
the digest. The fetcher does not check the digest, and it does not hash a body
itself: `ostrya-fetch` has no SHA-256 code. A streamed body reaches the signer
as `SignPayload::Streamed`, with no bytes.

## SigV4 and the AWS credentials

`ostrya_remote::s3::SigV4` is the AWS Signature Version 4 code, written in the
tree over `sha2` and the `hmac` crate 0.13.0. The algorithm is a fixed sequence
of hashes and string joins, and the AWS documentation gives worked examples with
full inputs and outputs. The unit tests check the signer against these examples.
`hmac` 0.13.0 is in the graph through `pbkdf2`, under `pkcs8` of `ostrya-fetch`,
so the feature adds no package to the graph. Two alternatives were rejected:

- HMAC-SHA256 written in the tree too, over `sha2`. It adds no manifest entry,
  but it is cryptographic code that the RustCrypto crate `hmac` already
  supplies, and that crate is in the graph.
- A SigV4 crate, for example `aws-sigv4` or `rusty-s3`. Each one brings packages
  that are not in `Cargo.lock`, and `rusty-s3` makes presigned URLs alone, which
  "Request signing in the fetcher" rejects.

`ostrya_remote::s3::resolve` reads static key pairs alone: the environment
variables, then the shared credentials file, then the shared config file, with
an optional session token. A profile section that names another source
(`role_arn`, `source_profile`, `credential_process`, `web_identity_token_file`,
or a key that starts with `sso_`) is refused with an error that names the file,
the section, and the key. The chain does not skip to the next source, so the
port never signs with an identity other than the one that the profile names. If
the environment gives the key pair, these keys are not read. The full chain of
the AWS SDKs, with STS, IMDSv2, and the container endpoint, was rejected: it is
a large part of the work, and each source needs a test server of its own.

A profile that the caller names skips the key pair, the region, and the endpoint
of the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ENDPOINT_URL_S3`,
and `AWS_ENDPOINT_URL`). The chain reads the shared files for that profile
alone. Without this rule, a named profile `prod` with `AWS_ENDPOINT_URL` set for
a test server sends requests that the key of `prod` signs to the test server,
and `AWS_ACCESS_KEY_ID` wins over the named profile. A profile from
`AWS_PROFILE`, or the profile `default`, keeps the order of the AWS
documentation, where the keys of the environment win. The order of the AWS
documentation in all cases was rejected for these two reasons.

When no source gives a region, the region is `us-east-1`. SigV4 puts the region
into the scope of each signature, so each request carries a region. A server
that does not check the region then needs an endpoint alone. A server that
checks its own region, and an AWS bucket outside `us-east-1`, needs a region
from the caller, the environment, or the config file. The region changes no byte
of the repository, only the signature. A default that applies only with an
endpoint of the caller was rejected.

## Error responses of a fetch

`ostrya_fetch::FetchRequest::max_error_body` asks a fetch to keep the
unsuccessful response that it reports. `Error::HttpStatus` then carries an
`ErrorResponse` with the headers of that response, and its body if the whole
body is within the cap. A fetch that does not set the field reads no error body,
as before. The bucket client of S3 needs the field: the code and the message of
an S3 error, and the region of a bucket, are in the body and in the headers of
the error response.

- A fetch reads the body of a failure only if the failure order can make it the
  reported failure. So it reads at most two bodies, one retryable and one
  definitive, and keeps the body of the failure that it reports.
- The read has one progress window from the arrival of the response head. A body
  over the cap, a coded body, a stalled body, and a body that fails in transit
  give the headers alone. The fetch keeps no part of a body.
- The declared length of a body is a claim of the server, so the read reserves
  at most 64 KiB before the body arrives. The capacity of a kept body never
  passes the cap. A cap of `u64::MAX` and a response that declares 1 PiB then
  cost no allocation of 1 PiB.
- The read never changes the retry class of a status, and the kept bytes do not
  count in the received counters.
- `ostrya::Error::HttpStatus` does not carry the response. Its conversion from
  the fetch error drops it, so the error type of the library keeps its shape.
- `Error::HttpStatus` of `ostrya-fetch` has no `#[non_exhaustive]`. A caller
  outside the crate can build each variant, and a pattern names the new field or
  ends in `..`.

These alternatives were rejected:

- `UploadMethod::Get`, a `GET` through `Fetcher::upload`, which gives each final
  status with its headers and a capped body. The bucket client then owns the
  retries of its `GET` requests, and a streamed object loses the refetch of a
  failed body and the low-speed rule of a fetch. The maintainer chose the change
  of the fetch.
- A `Fetched::Status` variant, which makes each caller of `fetch` match an
  unsuccessful status as a success.
- A new `Error` variant for a status with a response. Each caller that matches
  `Error::HttpStatus` then also matches the new variant.
- A per-request switch of redirect following. `max_redirects` of the fetcher
  already gives each redirect as a status at the limit of zero.
- A truncated prefix of a body over the cap. The caller cannot tell a truncated
  XML document from a malformed one.

An upload gives each final status as an `Uploaded`. An answer other than 2xx
whose body declares a coding, or a `Content-Length` over `max_response`, keeps
its status and its headers, and the upload withholds the body:
`Uploaded::body_withheld` returns `true`, and the body reads as empty. A 2xx
answer with such a body fails the upload with `Error::UploadInterrupted`. So a
definitive refusal, for example a 403 behind a proxy that compresses it, keeps
its status, and the bucket client of S3 does not send it again as an interrupted
upload. An interrupted upload in place of the status was rejected: the caller
loses the status, and repeats a request that the server refused.

## The absent-file rule of a pull

One predicate, `ostrya_remote::session::is_absent_status`, states that the HTTP
statuses 403, 404, and 410 mark an optional file of a pull absent. Two functions
call it:

- `fetch_optional` of `PullSession`, for `summary.sig`, `summary`, and the ref
  listing.
- `fetch_optional` of the HTTP source of `ostrya`, for each optional read of a
  pull: a ref file, the delta index, a superblock by name, a `.commitmeta`, a
  parent under `depth`, the root of a run of attachments, and the commit of a
  commit operand in the probe of a collection pull.

A remote can keep files from a client and answer 403 for a file that it does not
hold. S3 does so for a caller with no `s3:ListBucket`, and `ostrya serve` does
so for a client that it refuses. A remote can answer 410 for a file that it
removed. The `ostree` command reads a 403 and a 410 for each optional file as an
absent file, also for the commit of a parent under `--depth`
(`conformance/cli-behavior.md`, "Other statuses for a file of a pull").

These rules apply to the other files and statuses:

- `config` is the exception: 404 alone marks it absent. The `ostree` command
  stops the pull at a 403 for `config`. The pull reads `[core] collection-id`
  and `indexed-deltas` from `config`, and a 403 read as no `config` can put an
  `@ID:NAME` ref at the wrong place. `RemoteSource::read_config` reads `config`
  by this rule, also from a remote with no summary.
- A required object gives an error for each status. A 404 gives
  `Error::ObjectNotFound`. A 403 and a 410 give `Error::HttpStatus`, so the
  message names the status and the URL. `fetch_found` and
  `RemoteSource::read_found` read a dirtree, a dirmeta, and the commit of a
  target with 404 alone.
- 401 and each other status are errors.
- A policy that needs a file fails when the file is absent, with the message of
  an absent file. For example, `gpg-verify-summary=true` and a 403 for
  `summary.sig` give `summary verification is enabled, but no summary.sig is
  published`.
- An absent root of a run of attachments that no other source holds gives
  `Error::InvalidRelations`.
- The ref file keeps the rule. The `ostree` command stops the pull at a 404, a
  403, and a 410 for a ref file alike. The port reads each of them as an absent
  ref file, and the pull then fails with `Error::RefNotFound`.

`ostrya serve` answers 403 to a client that it refuses, also for `config`. So
`Repo::pull` gives such a client one of two errors:

- `Error::HttpStatus` 403 at `config`, with no summary policy.
- `Error::Signature` with the text `summary verification is enabled, but no
  summary is published`, under `gpg-verify-summary=true` or
  `sign-verify-summary=true`. The pull checks the summary before it reads
  `config`. A pull whose operands each name a commit reads no summary, and gives
  `Error::HttpStatus` 403.

The collection probe, `remote refs`, and `remote summary` read the ref listing,
`summary.sig`, and `summary` of such a remote as absent files. The probe reads
the remote as a candidate with no ref, and gives no event. A commit operand that
a remote answers with 403 or 410 goes to the next remote with no event.

The rule has a cost. A file that the remote holds, and that the client cannot
read, reads as absent. The pull then continues without that file if no policy
needs it. For example, a `.commitmeta` that the remote refuses gives a commit
with no detached metadata, under a policy that verifies no commit. A 403 that
comes from a change during a pull has the same effect:

- Over `s3://`, the signed fetcher keeps no body of an error response, so it
  reads a 403 with each S3 code as an absent optional file. Examples are
  `InvalidAccessKeyId` when the access key is removed during the pull, and
  `RequestTimeTooSkewed` when the clock of the host drifts.
- `ostrya serve` verifies a client certificate that a trusted proxy forwards at
  each request. If the certificate expires during a pull, each later request
  gets 403.

A parent under `depth` that gets such an answer ends the chain, and a
`.commitmeta` that gets such an answer is not stored. The pull then succeeds if
no policy needs the file.

These alternatives were rejected:

- A 403 that stays an error. A pull from a bucket repository with `s3:GetObject`
  alone, and an HTTP pull of a bucket repository under an anonymous policy, then
  stop at the first absent optional file. The `ostree` command reads these
  answers as absent files.
- A bucket client that reads each 403 as an absent key, whatever its S3 code. A
  wrong key gets a 403 with the code `SignatureDoesNotMatch` or
  `InvalidAccessKeyId` for each key. Under a summary policy, the pull then gives
  the message of a missing summary, and the message does not name the S3 code.
  `Bucket::get_for_pull` reads a 403 with the code `AccessDenied` alone as an
  absent key.

## The S3 bucket client

`ostrya_remote::s3::Bucket` is the client of a bucket repository, in the module
`s3` of `ostrya-remote`, under the feature `s3`. `ostrya-remote` holds the
transports of push and pull and the type `Endpoint`, so the client side of S3
goes there with the signer and the credential chain. A new published crate
`ostrya-s3` was rejected: it needs a `README.md`, a place in the release
sequence, and the same dependencies.

The XML bodies of the S3 responses are read with the crate `quick-xml` 0.42.0,
with no feature. The reader of the port refuses a `DOCTYPE`, accepts the five
predefined entities and the character references of XML 1.0, and refuses each
other reference. It refuses a body with an open element at its end, a second
root, or an element deeper than 32 levels, and it reads at most 4 MiB of UTF-8.
Two alternatives were rejected:

- The crate `xml` 1.4.0. It reads the definitions of internal entities and
  expands them, up to 1,000,000 bytes for each expansion. Its time is quadratic
  in the depth of the elements: 40,000 levels took 831 ms, and a body of 4 MiB
  of nested elements took more than 5 minutes. In a test program, it cost
  151,312 bytes of a stripped release binary, and `quick-xml` cost 45,528 bytes.
  On a listing of 4 MiB, `quick-xml` took 22 ms and `xml` took 122 ms.
- A reader written in the tree. `quick-xml` gives each event and each reference
  to the caller, so the rules of the port are a short walker over the events. A
  tokenizer of its own adds the code of the lexical rules of XML, which the
  crate already has.

The fetch, the stream, and the lists of the client are fetches with
`max_error_body` of 4 MiB, and the fetcher of the client follows no redirect. So
the client sees the `x-amz-bucket-region` header and the S3 `Error` document of
each unsuccessful response. A region other than the region of the signature,
from the header or from the `Region` element, gives `Error::S3Region`, which
names both regions. A redirect of S3 to another region is never followed,
because a hop to another origin carries no signature. The retries of a `GET` are
the retries of the fetcher. The client sends a `PUT` and a `DELETE` again
itself, after an interrupted upload and after a 408, 429, or 5xx, because an
upload is never repeated by the fetcher. `UploadBody::try_clone` gives the
second request the bytes of the first one with no copy.

A 404 is an absent key only if its body arrived whole and holds the code
`NoSuchKey` or no S3 code. A 404 with `NoSuchBucket` is an error, so a missing
bucket never reads as an empty repository. A 404 whose body did not arrive, for
example a body that stalls or fails in transit, can come from a missing bucket
too, so it is an error with no code. The absent-key rule runs before the region
check: a server that does not check the region of the signature, and names
another region in the header of a 404, still gives an absent key. A region check
on 301, 307, 400, and 403 alone was rejected, because S3 can name the region of
a bucket with another status.

`Bucket::get_for_pull` reads a key by the rule of a pull: an answer that
`Bucket::get` reads as an absent key, and a 403 whose body arrived whole and
holds the code `AccessDenied`. The pull reads `summary.sig` and `summary` with
it ("The absent-file rule of a pull"). The absent-key rule runs before the
region check here too, so a 403 `AccessDenied` that names another region is an
absent key. A 403 with another code, for example `SignatureDoesNotMatch` or
`InvalidAccessKeyId`, is an error.

`Bucket::get_strict` reads a key by a strict rule: a 404 is an absent key only
if its body arrived whole and holds the code `NoSuchKey`. The reachability walk
over a bucket repository reads each commit and each dirtree with it. A false
absent key hides a subtree from the walk, and each object of that subtree then
reads as unreachable. So in the walk, a 404 with an empty body, or with a body
that is not an S3 `Error` document, for example a page of a proxy, is an error.
The fsck of a bucket repository reads each object with the strict rule too:
`Bucket::get_strict` for a metadata object and `Bucket::get_stream_strict` for a
`.filez`. A false absent key there gives a false finding, and with the repair a
marker on a commit whose tree is whole. `get_stream_strict` shares the code of
`get_stream`, as `get_strict` shares the code of `get`. The other readers of a
bucket keep the rule above.

`Bucket::exists` and `Bucket::exists_strict` check that a key holds an object,
by the rule of `get` and by the rule of `get_strict`. A check is a `GET` with
`Range: bytes=0-0` and a size cap of one byte. A 206 and a 200 are an object. A
416 is an object too, because a server gives it for an object of zero bytes. No
object of a bucket repository has zero bytes, so the rule costs nothing. The
client reads a body that declares a length of at most one byte to its end, so
the connection goes back to the pool. A failure of the body after the status
does not change the answer, because the status decides, and the drop of the body
closes the connection. The client does not read a body with no declared length,
and the drop of the body closes its connection. A read of such a body was
rejected: a server that sends no byte and stalls holds the check, and one of the
`max_outstanding` places of the caller, until the progress timeout. A server
that ignores the range answers 200 with the whole object. The fetcher then
refuses a declared length over one byte with `FetchTooLarge`, and the check
takes that refusal as an object. The fetcher reads a declared body of at most 64
KiB to its end, so the connection goes back to the pool. It closes the
connection of a larger body, or of a body with no declared length. The fetcher
takes a 206 as a body only for a request with a `Range` header. A 206 to another
request is `Error::HttpStatus`, because it holds a part of the object that the
caller did not ask for. The SigV4 signature does not cover the `Range` header,
so the signer signs a check as it signs each other `GET`.

A `HEAD` was rejected. The response to a `HEAD` has no body, so a 404 to a
`HEAD` holds no S3 code, and the strict rule cannot tell `NoSuchKey` from
`NoSuchBucket` or from a page of a proxy. A `GET` with no range was rejected.
For a large object, the server starts to send the body, and the drop of the
stream closes the connection. So many checks open many connections, and each one
uses bandwidth. `rclone serve s3` 1.75.1 answers a check with 200,
`Content-Range: bytes 0-0/<size>`, and one byte. `rclone serve s3` 1.76.0 and
SeaweedFS 4.36 answer it with 206 and one byte.

A conditional `PUT` (`If-None-Match: *`) gives `PutIfAbsent::Created` only when
a request of the call got a 2xx. A request whose outcome is not known, then a
412 or a failed request, makes the client read the key and compare its SHA-256
with the SHA-256 of the body. The same bytes give `PutIfAbsent::Refused` after a
412 and `PutIfAbsent::Matches` after a failed request, other bytes give
`PutIfAbsent::Present`, and an absent key after a failed request sends the
request again. `Matches` and `Refused` state that the key holds the bytes of the
body, and no answer names the writer. So a writer lock that sends its own body
again tells a 2xx of its own request from bytes that the key held before the
call. `Refused` also states that the server answered 412, so the server honors
the header, and a writer lock that probes the header does not read a 412 after a
503 `SlowDown` as an unknown outcome. `rclone serve s3` 1.75.1 does not honor
`If-None-Match: *`: a second conditional `PUT` writes over the object. `rclone
serve s3` 1.76.0 honors it, and gives 412.

The compare reads the object as a stream in chunks of 64 KiB, and holds no copy
of the object. A response that declares a length other than the length of the
body holds other bytes, and the client reads none of it. For a body of more than
1 MiB, the client computes the SHA-256 of the body on the blocking pool of the
runtime, once before the first request. The signer of each request and the
compare use that digest. For a body of 1 MiB or less, the signer hashes the body
on the task of each request, and the compare computes the digest on the blocking
pool at the first compare.

A conditional `DELETE` (`If-Match` with an `ETag`) gives
`DeleteIfMatch::Deleted` for a 2xx, and `DeleteIfMatch::NotMatched` for a 412 or
an absent key to the first request. SeaweedFS 4.36 answers 412 also for an
absent key, so a 412 after a request with an unknown outcome can answer a delete
of this call. The client then checks the key with `Bucket::exists`, which asks
for the first byte of the object alone: an absent key gives `Deleted`, and an
object gives `NotMatched`. `rclone serve s3` 1.75.1 does not honor `If-Match`,
and deletes the object whatever its `ETag` is. `rclone serve s3` 1.76.0 honors
it, and answers 204 for an absent key.

Each page of a list must move forward, or the list fails. Each key and common
prefix of a page of `ListObjectsV2` comes after each one of the earlier pages,
in the byte order of UTF-8. S3 can give a truncated page with no key and no
common prefix, for example over many delete markers of a versioned bucket. The
client follows such a page if its continuation token is new since the last page
with a key or a common prefix. The client keeps the tokens of that run in a set,
and a page with a key or a common prefix clears the set. A run of more than 1000
truncated pages with no key and no common prefix fails the list. So a server
that gives the same page again, or empty pages with new tokens and no end, fails
the list. A cap on the number of all pages was rejected: a repository has no
fixed upper limit of keys. The cap on a run of empty pages bounds the set and
the time of a list, and it does not limit the number of keys.

For `ListMultipartUploads`, the `NextKeyMarker` of each truncated page does not
come before the key marker of the page before it, in the byte order of UTF-8.
While the key marker stays the same, the `NextUploadIdMarker` is one that no
earlier page gave for that key marker. The set of these upload id markers clears
when the key marker moves forward. S3 sorts the uploads of one key by the time
of their start, and not by the upload id, so the upload id markers of one key
have no order. A rule that the pair of the markers increases was rejected: it
refuses a key with more than one page of incomplete multipart uploads.

The request path of a key encodes each byte outside `A-Z a-z 0-9 - . _ ~ /` as
`%XX`, which is the canonical URI of SigV4. So a `+` of a delta key goes as
`%2B`, and the signature does not depend on how a server reads a raw `+` of a
path. A listing asks for the encoding type `url`, and the client decodes `%XX`
and reads a `+` as a space, as S3 and `rclone serve s3` 1.75.1 write a space in
that encoding. `rclone serve s3` 1.76.0 writes a space as `%20`.

The deletion of a key is one `DELETE` for each key. `DeleteObjects` (`POST
?delete`) was rejected: AWS requires a `Content-MD5` or a checksum header on it,
and the first one needs the crate `md-5` in a manifest.

`Bucket::put_stream` writes an object from a reader. A body of at most one part
goes in one `PUT`, and a longer body goes in a multipart upload. The call holds
one part buffer, and the parts of one object go one after the other. The first
buffer starts at 8 KiB and doubles up to the part size, so a small object takes
a small buffer. After a full part, the call reads one byte more, so a body of
exactly one part goes in one `PUT`.

After each part, the call takes the buffer back with `UploadBody::into_vec` of
`ostrya-fetch`, and reads the next part into it with no fill of zeros. The
retries of a part share its buffer, so the buffer comes back after the last
request of the part. If the fetcher still holds the bytes, the next part takes a
new buffer with the capacity of one part. Its length doubles from 8 KiB while
the bytes arrive, so a short last part does not fill a whole part with zeros.

`s3::part_size` gives the part size of an object of `N` bytes: the larger of 8
MiB and `(2N + 1 MiB) / 10,000`, rounded up to a whole MiB. A `.filez` of a file
with `N` bytes of content is smaller than `2N + 1 MiB`, so 10,000 parts hold it.
The part size is 8 MiB up to 41,942,515,712 bytes. A part size over 5 GiB, the
S3 limit of a part, gives `Error::LimitExceeded`. No value is clamped. A body
that is longer than 10,000 parts aborts the upload and gives
`Error::LimitExceeded`.

`put_stream` refuses a part size below 5 MiB or above 5 GiB. No test hook gives
smaller parts. `rclone serve s3` 1.76.0 does not enforce the 5 MiB minimum, but
SeaweedFS 4.36 refuses a small part at the completion with 400 `EntityTooSmall`.
The multipart tests use parts of 5 MiB.

The retries of a multipart upload differ for each request:

- The `POST` that starts the upload and each part are sent again after an
  interrupted request and after a 408, 429, or 5xx, as a `PUT` is. A part goes
  again with the same bytes.
- The `POST` that starts the upload is also sent again after a 2xx whose body
  did not arrive. Such an answer is an interrupted request, because the client
  does not get the upload id. An interrupted start can leave an upload that the
  client does not know. Such an upload holds storage until an abort or a
  lifecycle rule of the bucket removes it, and this is accepted.
- The `POST` that completes the upload is also sent again after a 2xx whose body
  cannot be read, and after a 200 whose body is an S3 `Error` document. The AWS
  API reference states that a completion can fail after the head of a 200.
- An answer to a part with no `ETag` fails the upload, because the completion
  cannot name the part.

The client takes an upload id and an `ETag` of a part of at most 1 KiB each. A
longer upload id fails the start, and the client sends no part. A longer `ETag`
fails the upload as a missing `ETag` does, and the client aborts the upload. So
the list of the `ETag` values holds at most 10,000 values of 1 KiB, and the
completion document has a limit.

The outcome of a completion is unknown after an interrupted request, after a
408, 429, or 5xx, and after a 2xx that cannot be used. A gateway or a load
balancer can give a 408, 429, or 5xx after the server completed the upload. A
later request can then get a 404 with the code `NoSuchUpload`, because the
earlier request completed the upload: `rclone serve s3` 1.75.1 gives this answer
to a second completion, and `rclone serve s3` 1.76.0 and SeaweedFS 4.36 give 200
with the same `ETag`. After such a 404, the client reads the key, and accepts
the object if the declared `Content-Length` equals the number of bytes of the
parts. It reads no byte of the object. A compare of the bytes was rejected,
because it reads the whole object again and the client holds one part alone. The
completion has the default timeout of the fetcher.

The check compares the length alone. It is sound for a key whose name sets its
content, such as a content-addressed object or a static delta. For a key whose
content changes, an older object of the same length passes the check. The check
runs for each key, and this limit is accepted. An absent object and an object of
another length give `Error::Transport`, whose message states that the completion
got 404 `NoSuchUpload` and what the key holds. A failed read of the key gives
the error of `Bucket::get_stream`.

After each failure that comes after the start of an upload, the client sends one
`DELETE KEY?uploadId=ID` and ignores its outcome, so the error of the failure is
the error of the call. If the last answer to a request of the upload is a 404
`NoSuchUpload`, the server holds no such upload, and the client sends no abort.
This is the case after the check of the key that follows such an answer to a
completion. A dropped future sends no abort. `Bucket::abort_upload` takes a 404
`NoSuchUpload` as success: after a refused completion, `rclone serve s3` 1.75.1
removes the upload and gives 404 `NoSuchUpload` to each later request of it, but
`ListMultipartUploads` still gives the upload. `rclone serve s3` 1.76.0 and
SeaweedFS 4.36 keep the upload after a refused completion.

`Bucket::abort_upload` refuses an empty upload id with `Error::InvalidInput`,
and sends no request. `rclone serve s3` 1.76.0 reads `DELETE KEY?uploadId=` with
an empty value as a `DeleteObject`: it gave 204 and removed the object.

The answer that starts an upload has the root `InitiateMultipartUploadResult` in
the AWS API reference and on SeaweedFS 4.36, and `InitiateMultipartUpload` with
no namespace on `rclone serve s3` 1.75.1 and 1.76.0. The reader takes both
roots, and refuses an absent or empty `UploadId`. An `ETag` of the completion
result that is empty or white space alone reads as absent, so the `ETag` header
of the answer applies.

The completion document gives the `ETag` of each part as the answer to the part
gave it, with its quotes, and with `&`, `<`, and `>` escaped. Both servers take
an `ETag` with quotes, with no quotes, and with `&quot;`.

The `ETag` that `put_stream` returns is not compared with the `ETag` of a later
read. For an object of several parts, the completion gives `"<MD5 of the MD5
values of the parts>-N"` on `rclone serve s3` 1.75.1 and on SeaweedFS 4.36. A
later read on `rclone serve s3` 1.75.1 gives the MD5 of the whole object, and
SeaweedFS 4.36 keeps the value with `-N`. On `rclone serve s3` 1.76.0, the
completion and a later read give the MD5 of the whole object.

The bucket client hashes a body of more than 1 MiB once, on the blocking pool of
the runtime, before the first request of the body. The rule applies to each part
of a multipart upload, to the body of `put`, `put_if_absent`, and a `put_stream`
of one part, and to the document that completes an upload. The body moves to the
pool and back with no copy, so the buffer of a part comes back for the next
part. The client gives the digest with `UploadBody::bytes_with_sha256`, so the
signer gets `SignPayload::Sha256`, and each retry of the body signs the same
digest. The compare of `put_if_absent` uses that digest too. The signer hashes a
body of 1 MiB or less on the task of each request, as `SignPayload::Bytes`. The
SHA-256 of 8 MiB takes about 4.8 ms on the dev host, so 1 MiB takes about 0.6
ms.

`Endpoint` of `ostrya-remote` has `#[non_exhaustive]`, and the variant
`Endpoint::S3` is behind the feature `s3`. Cargo features are additive, so
without the attribute a crate that matches each variant compiles alone and fails
when another crate of the same build turns `s3` on. A variant with no feature
gate was rejected: `S3Endpoint` and the types that it holds then compile in each
build. The push session constructors refuse `Endpoint::S3`.
`PullSession::connect` opens an HTTP pull session to it, with the fetcher
options of `S3Endpoint::pull_options`. `Endpoint::parse` refuses an `s3://`
address, because the endpoint needs credentials that the parse does not read.

## The S3 pull

`resolve_pull` gives `Endpoint::S3` for an `s3://` address, and the variant is
the mark of a pull from a bucket repository. `Endpoint::Http` with a signer was
rejected: such an endpoint has no mark of S3, and the pull needs the mark for
two rules. The pull reads the root files through the bucket client, and
`Repo::pull_collection` reads no ref listing from the remote.

The fetcher of the pull has the one mirror of the repository URL, the SigV4
signer, and `max_redirects` set to 0. A redirect to another origin carries no
signature, so a redirect of S3 to the region of the bucket fails at the other
origin. With no redirect, the pull fails at the first answer, and the bucket
client names the region.

The pull sends the path of each request in the canonical form of SigV4. The
modified base64 of a delta name holds `+`, and SigV4 signs a `+` of a path as
`%2B`. With a raw `+` on the wire, the signature depends on how the server reads
a raw `+` of a path. `RequestSigner` of `ostrya-fetch` has the provided method
`request_path`. The fetcher gives it the path of each `Target::Path` and
`Target::PathQuery`, and sends the path that it returns. A fetcher with no
signer does not call it, and the default method returns the path unchanged. So
such a fetcher sends the path as the caller writes it. `SigV4` returns the
canonical path. It refuses a path that holds an escaped `/`, or an escaped `.`
that makes a `.` or a `..` segment, because the decoded path names another key.
A `Target::Url` goes as written, and `SigV4` refuses a request whose path is not
in the canonical form. So no signature covers a path other than the path on the
wire.

This refusal has a known cost. AWS accepts a path with a raw `$`, an escape with
lowercase hex digits, or `%7E`, but `SigV4` refuses such a path in a
`Target::Url`, in the `Location` of a redirect to the same origin, and in the
base path of a mirror. No path of the port gets there: the S3 options set
`max_redirects` to 0, and each URL target of the bucket client comes from
`encode_path`.

Three alternatives were rejected:

- A new field of `FetcherOptions` that sets the form of the path. A caller that
  builds `FetcherOptions` with a struct literal and no `..` then fails to
  compile.
- The encoding of the delta paths in the delta source of the pull that the
  bucket client gives. The pull without a bucket client, `PullSession::connect`
  with `Endpoint::S3`, then sends a raw `+`.
- The encoding of the delta paths in each HTTP pull. That changes the bytes that
  a plain HTTP pull sends, and such a pull has no signature to match.

`summary.sig` and `summary` go through `s3::Bucket::get_for_pull`, `config` goes
through `s3::Bucket::get`, and the objects, the deltas, and the ref files go
through the signed fetcher of the pull. A fetch keeps no body of an error
response, so through the fetcher a wrong secret key is a bare 403, and a 404 of
an absent bucket reads as a repository with no summary. The bucket client reads
the S3 error document. Thus a wrong secret key gives `Error::S3` with the code
`SignatureDoesNotMatch`, a bucket of another region gives `Error::S3Region`, and
404 `NoSuchBucket` is an error. `ostrya::Error::Remote` carries each of them.
`s3::Bucket::from_fetcher` opens the bucket client over a clone of the fetcher
of the pull, so the pull builds one fetcher: one read of the trust store and one
connection pool. A second fetcher from `s3::Bucket::new` was rejected: it reads
the trust store again and opens its own connections. The bucket client names
each request by its URL under the bucket URL, so it reads the keys of the
repository through the fetcher whose mirror is the repository URL. The source of
the pull gives the bucket client the byte counters of the pull through
`s3::Bucket::counted`. So these reads count in the live progress of the pull
until the count starts again, as the reads of the root files over HTTP do, and
`PullStats::bytes_transferred` does not include them. These alternatives were
rejected:

- `s3::Bucket::with_fetcher`, which takes the counted fetcher of the pull. A
  client from `s3::Bucket::new` sends its request paths under the one mirror of
  its fetcher, the bucket URL. Over the fetcher of the pull, whose mirror is the
  repository URL, such a client adds the key prefix two times, unless the call
  forces a base URL.
- An `S3Endpoint` in the connection of the pull, so that the source opens the
  bucket client over its counted fetcher. That needs more code in three files.

The bucket client asks for `summary.sig` first and for `summary` next. If the
fetcher admits two requests at once, the bucket client keeps the two requests in
flight together, as the stream source does. So a pull of an `s3://` remote, and
a collection probe of it under a summary policy, wait for one round trip for the
two files in place of two. A pull over HTTP with no bucket client keeps the
order of the `ostree` command: `summary.sig`, and then `summary`.

A pull from a bucket repository needs the permission `s3:GetObject` alone on the
bucket. Without `s3:ListBucket`, AWS answers the read of an absent key with 403
`AccessDenied` in place of 404. The pull reads such an answer as an absent file
("The absent-file rule of a pull"):

- `s3::Bucket::get_for_pull` reads a 403 with the code `AccessDenied` for
  `summary.sig` and `summary` as an absent key. A 403 with another code is an
  error, so a wrong key fails at the first read with its S3 code.
- `config` goes through `s3::Bucket::get`, so a 403 for `config` is an error.
- The signed fetcher reads a 403 for each other optional file as an absent file.
  A fetch keeps no body there, so the S3 code has no effect.

The same 403 `AccessDenied` comes for a present key that the credentials cannot
read. The pull reads such a key as absent, and continues without it if no policy
needs it. Credentials that S3 accepts and that cannot read the bucket, for
example credentials with no read permission or of another account, get 403
`AccessDenied` for each key. `Repo::pull` then fails at `config` with
`Error::Remote`, or with the `Error::Signature` of an absent summary under a
summary policy. `remote summary` and `remote refs` report a remote with no
summary, and a collection pull skips the remote as a bucket repository with no
summary.

A session that a caller opens with `PullSession::connect` and `Endpoint::S3` has
no bucket client. It reads a 403 for `summary.sig` and `summary` as absent,
whatever its S3 code. So a wrong key fails at `config` with
`Error::HttpStatus` 403. Under a summary policy, it fails before `config`, with
`Error::Signature` and the text `summary verification is enabled, but no summary
is published`.

`EndpointOverrides` gets four fields with no feature gate: `s3_region`,
`s3_endpoint`, `s3_addressing`, and `s3_profile`, each an `Option<String>`. A
build without the feature `s3` has the same struct, so a caller that builds it
compiles with and without the feature. `s3_addressing` is text, because the type
`s3::Addressing` is behind the feature. The pull reads it with
`Addressing::from_name` and refuses another value by the name `s3-addressing`.
The keys of the same names follow the same rule. A field of the caller wins over
its key, and `s3::resolve` gives each other source.

An S3 field or an S3 key with an address that is not S3 is refused. An `s3://`
address in the key `url` is refused, in each build, as an ssh address there is
refused: the `ostree` command also reads `url`. An `s3://` address in `url` for
a remote that the port alone reads, with a note in the documentation, was
rejected: the config has no mark of such a remote, and the `ostree` command
refuses the remote at each pull and each `remote refs` with `error: Invalid URI
scheme in s3://BUCKET/PREFIX`.

`resolve_pull` refuses an `http://` S3 endpoint without
`allow_cleartext_credentials`, because the signature is a credential. The check
comes after the resolution, because the endpoint can come from the environment
or from a profile. The rule applies to an S3 endpoint alone, and the resolution
of a pull from an HTTP address does not change.

`Repo::pull_collection` reads the refs of a remote at an `s3://` address from
the summary of its bucket repository alone. No server answers `_ostrya/refs/v1`
for a bucket repository, so the pull does not send that request, and
`Repo::pull` does not send it either. The probe reads `summary` through the
bucket client. Under a summary policy it also reads `summary.sig`: it asks for
`summary.sig` first, and if the fetcher admits two requests at once, the two
requests are in flight together. So an absent bucket and a wrong secret key skip
the remote with the S3 code. The pull from a selected bucket repository reads
its `config` through the same client. A bucket repository with no `summary`
fails the probe, and the pull skips it with an event. A bucket repository with
no summary that lists no ref was rejected: the remote then gives no sign of the
reason that it serves no ref.

A list of the ref keys of the bucket, as a source of the collection refs, was
rejected. The summary is the one signed source of the refs of a bucket
repository, so a remote under a summary policy reads it in each case. `ostrya
remote refs` reads the summary too. A probe from a list costs a `ListObjectsV2`
of `refs/`, a read of each ref file, and a read of each commit for its
timestamp. A check of the summary against the ref files of the bucket was
rejected for the same cost. So a ref file that names a newer commit than the
summary has no effect: the pull takes the commit of the summary, as `Repo::pull`
takes it for a ref that the summary lists. The pull does not compare the
`collection-id` of the bucket `config` with `ostree.summary.collection-id`: the
summary alone states the collection of each ref, as for an HTTP remote.

A listing request to S3, with a 404 read as no listing, was rejected. S3 answers
the read of an absent key with 403 when the credentials have no `s3:ListBucket`,
and the request costs one round trip at each probe for no answer.

The check of the length of each requested name against the limits of a ref
listing request applies also when each remote is a bucket repository. The check
reads the arguments alone, before the resolution of the remotes, so one rule
applies to each pull of collection refs.

## The writer lock of a bucket repository

S3 has no transaction over more than one object, so two writers on one bucket
repository race in two ways. Two pushes, or a push and an update of the summary,
each read the refs and each write a summary that does not hold the ref of the
other. A prune removes an object that no ref reaches, and at the same time a
push finds the object in its listing, does not upload it, and writes a ref that
reaches it. Each writer therefore holds a writer lock, one object at
`extensions/ostrya/lock`, which it writes with `If-None-Match: *` and removes at
the end. A read takes no lock. `docs/en/format/extensions/s3-bucket.md`, "The
writer lock", gives the body and the requests. `ostrya::bucket` holds the lock,
and `BucketRepo` is in `ostrya`, because the push, the fsck, and the prune of a
bucket repository need the parsers and the summary builder of the crate.

Two alternatives were rejected:

- Conditional writes on the ref files and the summary, and a documented rule
  that a prune runs when no push runs. Conditional writes do not stop the race
  of a prune and a push.
- A lock with a lease: an expiry time in the lock, which the holder writes again
  during a long run, and a take of an expired lock with `If-Match`. It adds a
  dependency on the clocks of the hosts, and a run that stops writing the lock
  in time loses it during a change.

The lock has no lease. A lock that a crashed writer leaves stays until a break
of the lock removes it.

The `id` of a run is the SHA-256 of the host name, the process id, the time in
nanoseconds, and a counter of the process, in lowercase hex. The id needs no
random source: `getrandom` is authorized for `ostrya-server` alone. On Linux,
the host name comes from `/proc/sys/kernel/hostname`. On macOS, it comes from
the node name that `uname` gives, through the feature `system` of `rustix`. Only
a macOS build turns on this feature. A Linux build does not turn it on: on
Linux, the file gives the same value as `uname`, with no change to a feature of
a dependency.

Before a request to the lock key, the writer probes that the server honors
`If-None-Match`, on the key `extensions/ostrya/lock-probe`. It sends the fixed
body `ostrya lock probe\n` with `If-None-Match: *`, and sends it again if the
first request wrote the key. A 412 to either request shows that the server
honors the header. A server that writes the second request gives no exclusion,
and the writer fails with `Error::BucketNoExclusion` before a request to the
lock key, so a lock that the key holds does not change. The library has no
option that lets a writer run on such a server. `rclone serve s3` 1.75.1 ignores
the header, so no writer runs on it. `rclone serve s3` 1.76.0 and SeaweedFS 4.36
honor the header. The tests of a writer run on `rclone serve s3` 1.76.0, on
SeaweedFS 4.36, and on a stand-in server in the test process. The tests of the
refusal run on the stand-in server, with a setting that makes it ignore the
header. An option that lets a writer run with no exclusion was rejected, and so
was a test proxy in front of `rclone serve s3` 1.75.1 that gives the headers
their meaning.

A second probe request with an unknown outcome, whose read finds the probe body,
fails the take before a request to the lock key, and the operator runs the
operation again. `PutIfAbsent::Present` counts as a 412. It also comes from a
read after an interrupted request that finds other bytes, and only a program
other than the port writes other bytes to the probe key. The probe runs on each
take. A cache of an earlier result was rejected: the server in front of a bucket
can change between runs, and the probe costs one `PUT` on a bucket that holds
the key.

Three alternatives of the probe were rejected:

- A probe after the take: a second `PUT` of the lock body to the lock key. On a
  server that ignores the header, the take writes over the live lock of another
  writer, and the removal after the failed probe deletes the key. The other
  writer then stops in the middle of its run, at its next check, with
  `Error::BucketLockLost`.
- A delete of the probe key after the probe. A delete between the two requests
  of the probe of another writer lets the second request of that writer write
  the key, and that writer fails with `Error::BucketNoExclusion` on a server
  that honors the header. So no writer deletes the key.
- A body for each run, for example with the id of the run. After a request with
  an unknown outcome, put-if-absent reads the key and compares its bytes with
  the body, and other bytes give `PutIfAbsent::Present`, which the probe counts
  as a 412. With the same bytes from each writer, the probe of another writer on
  a server that ignores the header cannot give other bytes and a false 412. Such
  a body also leaves the data of a host in a key that no writer deletes.

The release and the break read the lock and its `ETag`, and send `DELETE` with
`If-Match` and that `ETag`. The writer does not probe for `If-Match`: on a
server that ignores the header, the conditional delete is a delete with no
condition. A break removes only the lock that it read. A 412 to the delete of a
break fails the take with `Error::BucketLocked`, which names the new holder. If
the read after the 412 finds no lock, its holder removed it, and the break goes
on to the take. A delete with no condition on a break was rejected: it can
remove the lock of another writer that broke the lock after the read. So a break
whose `GET` gives no `ETag` fails, and deletes no lock.

A release whose `DELETE` removed the lock, but whose answer did not arrive,
sends the `DELETE` again. If another writer took the lock between the two
requests, the release fails with `Error::BucketLockLost`, although it was
complete. The documentation of the release states this case. A third outcome of
`Bucket::delete_if_match` for it was rejected: another writer holds the lock at
the end of the release, as the error states.

A lock body that the port cannot read is the lock of an unknown writer: a take
fails with `Error::BucketLocked`, a check fails with `Error::BucketLockLost`,
and a break removes the lock. An error that stops each writer and the break was
rejected, because the operator then deletes the object by hand.

A take that gets 412 and then reads no lock fails with `Error::BucketLocked`
with no holder, and makes no second attempt. A release that finds another `id`
or no lock fails with `Error::BucketLockLost`. The writes of the run were done
under its last check, and the error tells the operator that another writer ran.
A success with a flag was rejected.

`ostrya::Error` has the variants `BucketLocked`, `BucketLockLost`, and
`BucketNoExclusion` behind the feature `s3`, so a caller tells a refusal of the
lock from other errors. `BucketRepo::lock`, `BucketRepo::lock_holder`,
`WriterLock`, `LockHolder`, `LockOperation`, and `BucketRepo::list_objects` are
public, so another tool on the bucket client keeps the exclusion.
`BucketRepo::open` sends no request. An init and a push take the lock before
they read `config`.

`BucketRepo::list_objects` sends one list of each of the 256 fan-out prefixes.
The lists are futures of one set that the call polls, with no spawned task. At
most `max_outstanding` lists are in the set at a time, the admission limit of
the fetcher. A list of a prefix with more than one page holds the keys of its
earlier pages while it waits for the next page. With 256 lists in the set, the
fetcher admits page 1 of each prefix before page 2 of any, so almost each key of
the repository is in memory before the first list ends. A set that holds the 256
lists at one time was rejected for this reason.

## The S3 push

`Repo::push_to_bucket` writes commits to a bucket repository with no session,
and `Repo::push` with `Endpoint::S3` calls it. It gives `BucketPushOutcome`: the
`PushOutcome` and the holder of a lock that `break_lock` deleted. `Repo::push`
drops the holder. A field in `PushOutcome` was rejected: the type is in
`ostrya-remote`, it has no `#[non_exhaustive]`, and a session push has no writer
lock.

`RepoPushOptions` gets `break_lock` and the hidden `part_size`, with no feature
gate, as `EndpointOverrides` gets its S3 fields. A gate behind the feature `s3`
was rejected: a caller that builds the struct then compiles in one feature set
alone. A push over ssh or HTTP refuses each of the two fields. `part_size` lets
a test send an object in parts of 5 MiB. `Bucket::put_stream` still refuses a
part below 5 MiB, because SeaweedFS 4.36 refuses it at the completion.

The push runs all local checks of a session push before it takes the writer
lock, so a local refusal takes no lock and sends no request. The fast-forward
check needs the refs of the bucket, so it comes after the lock.

Each `DST` of a push names its own namespace by the rule of the receive push
("The namespace of each pushed ref"), with the `config` of the bucket in the
role of the server. One push can write refs of more than one namespace. The
binding of a commit checks, and selects no namespace. A bucket has no server and
no client group, so the flag `RepoPushOptions::disable_verify_bindings` alone
skips the ref-binding check of a push to a bucket. No flag skips the check of
the collection binding. A bucket repository can have a `[core] collection-id`,
and it is then the primary server of that collection. It can also mirror other
collections under `refs/mirrors/ID/`. A bucket repository with no collection id
and with the refs of `refs/heads/` alone was rejected: a bucket repository must
serve as the primary server of a collection and as a mirror of several
collections. The summary holds `ostree.summary.collection-id` and
`ostree.summary.collection-map` from the builder of the local summary, and no
`ostree-metadata` anchor commit.

`BucketRepo::init` writes the `config`, with an optional collection id, under
the writer lock with the operation `init`. It refuses a bucket that holds a
`config`, so the collection id of a bucket repository never changes. A push to a
bucket with no `config` is refused. A push that writes the `config` of a new
bucket was rejected: the collection id is then set by the first push, with no
step of its own.

A bucket repository follows the rule of "The own collection id": the push writes
the refs of the own collection under `refs/heads/`, and no writer writes
`refs/mirrors/ID/` of the own collection id. The push and the summary update
skip the keys of that directory, the prune reads them as roots, and the fsck
gives each of them a note.

A push reads the ref files of the ref directories of its namespaces alone:
`refs/heads/` for the local refs and the refs of the own collection, and
`refs/mirrors/ID/` for each other collection of a `DST`. It reads each such
directory one time. The check that each ref names a commit that the bucket holds
or that the push uploads, and the check of the directory prefixes, cover these
ref directories alone. A key or a ref file of another namespace that breaks a
rule does not refuse the push, and the fsck of a bucket repository checks it. A
read of all refs of the bucket at each push was rejected: the cost of the push
then grows with the refs of each namespace, also of the namespaces that the push
does not write, and only a summary write needs all refs.

A push refuses an update whose new ref set holds, in one ref directory, a name
that is a directory of another name. A bucket has no directories, so the two
keys can both exist, but a local repository cannot hold the two refs, and a pull
into one fails.

After a failure before the ref writes, the push releases its lock and returns
the first error. An error of that release is dropped: the lock stays, and the
next writer names it. After `Error::BucketLockLost` and `Error::BucketLocked`,
the push releases no lock, because the lock is the lock of another writer.

When one upload fails, the push starts no new upload, waits for the uploads in
flight, and returns the first error. Each failed `put_stream` aborts its own
multipart upload. A drop of the uploads in flight was rejected: a dropped
`put_stream` sends no abort, so it leaves open multipart uploads that hold
storage.

The push uploads a `.commitmeta` when the listing does not hold it, when its
size in the listing differs, or when a read of it gives other bytes. So a second
push with no change uploads no object. A `.commitmeta` that holds
`ostrya.related` alone uploads nothing under `[ex-ostrya]
keep-detached-related=false` of the bucket, and the bucket keeps its copy, as a
pull under the same switch keeps the copy of the destination. An upload of an
empty file and a delete of the bucket copy were rejected: each one removes
metadata other than `ostrya.related`. An upload of each `.commitmeta` of each
source commit at each run was rejected: a second push with no change then
uploads the `.commitmeta` of each source commit.

The push writes no summary. The update of the summary of a bucket repository is
always explicit, as in a local `archive` repository with no
`auto-update-summary`. A push leaves a `summary` and a `summary.sig` of the
bucket as they are, so they can list old refs. With no summary verification, a
pull of a named ref reads the ref file when the summary does not list the ref.
Under the summary verification, the pull refuses such a ref with
`Error::RefNotFound`. The writer still reads `tombstone-commits` and
`indexed-deltas` with the `config`, so a value that is not a boolean refuses the
push before its first upload.

The push uploads no static delta. A delta comes into a bucket repository from
another writer, for example as a copy of a delta directory of a local `archive`
repository, and a summary update lists each delta with a superblock. An upload
of the deltas of the local repository that end at a pushed commit, in the
`archive` mode alone, was rejected: the deltas of the bucket then follow the
content and the mode of the local repository, so two pushes of one commit from
two repositories leave different deltas in the bucket.

A summary write on each push, signed by the signers of a field `summary_signers`
of `RepoPushOptions`, with a refusal of a push with no signer to a bucket
repository with a `summary.sig`, is rejected. With it, each push needs the
signing keys of the summary, and reads the commit of each ref and each
superblock of the bucket. One rule, the explicit update, writes the summary.
`RepoPushOptions` has no field for the signers of a summary.
`BucketRepo::update_summary` is the explicit update ("The summary update of a
bucket repository").

The push walks no tree of a commit that the listing of the bucket holds, unless
the commit has a partial-commit marker under `state/`. Each writer uploads a
commit object after each object of its tree, so a commit object in the bucket
has its whole tree in the bucket, or a marker that the repair of the fsck wrote,
and the fsck checks this rule. A walk of each source commit, as a push over a
session does, was rejected: a push with no change then reads each dirtree of its
commits and uploads nothing. The push lists `state/` only if the listing holds
an offered commit, walks the tree of each offered commit with a marker, uploads
the objects that the listing lacks, and deletes the marker after a check of the
lock and before the ref writes. The commit object of such a commit does not go
up again. A tree push lists no `state/`: the tree of its parent does not change.

The holder of a lock that `break_lock` deleted is in `BucketPushOutcome` and in
the result of `BucketRepo::init` on success alone. A push or an init that breaks
the lock and then fails returns its error with no holder. A holder in the error
was rejected: it changes the error type of each writer for one case, and a
caller can read the holder with `BucketRepo::lock_holder` before it breaks the
lock.

`PushProgress` gets the public methods `set_phase`, `start_phase`, `add_upload`,
`object_uploaded`, and `add_content`, so a client that uploads with no session
counts into the handle of the caller. The progress bar of the `ostrya` command
reads the same handle with no change. A progress type of its own for the bucket
push was rejected for this reason.

`PushProgress::start_phase` sets a phase and calls the hook, also when the
handle holds that phase before the call. A tree scan calls it with `Scanning`
before its walk, and `Repo::push_to_bucket` calls it with `Scanning` after its
local checks. A tree push to a bucket repository gets its call from its tree
scan. A `set_phase` call at the start of the scan and of the bucket push was
rejected: a new handle holds `Scanning`, so the call gives the hook no call. The
first hook call then comes after the walk, with `Hashing` or `Uploading`, and a
client that writes one line at each hook call writes nothing during a long scan.
`set_phase` and the phase changes of a session share one rule: a repeated phase
gives the hook no call. A rule that calls the hook at each call that sets a
phase was rejected: `PushSession::send` sets `Uploading` before it sends its
objects, and a session can make more than one `send` call, so the hook gets
calls with no change. A handle that starts in no phase was rejected. It needs a
new `PushPhase` variant, and it changes `PushPhase::default()` and
`PushProgressSnapshot::default()`. Each `match` of a client over `PushPhase`
then gets a phase that is new to it.

A push builds each `.filez` at the `[archive] zlib-level` of the `config` of the
bucket. The level of the local repository was rejected: two pushes of one commit
from two repositories then upload other bytes for one object, and the bucket has
no level of its own. A `.filez` of a local `archive` repository still goes up as
it is stored, at the level of that repository, because a build again costs a
deflate of each file. The push of commits still refuses a compression.
`BucketRepo::init` takes the level as an argument, and writes the group
`[archive]` with it. With no level, the `config` has no `[archive]` group, and a
writer takes the level 6, as a local repository does.

`BucketRepo::push_tree` writes a local directory to a bucket repository as one
new commit. It takes `TreePushOptions` of `ostrya-remote` and a new
`BucketWriteOptions` with `break_lock` and the hidden `part_size`, and it gives
`BucketPushOutcome` with the new commit in `PushOutcome::commit`. The struct is
`#[non_exhaustive]`, so a later writer option is additive. Two fields in
`TreePushOptions` were rejected: the struct is in `ostrya-remote` and has no
`#[non_exhaustive]`, and a session push has no writer lock.

The bucket has no server, so the client makes the commit, with the commit
builder of the receive side of a session tree push. The two writers share one
crate-private function, so the same inputs give the same bytes.
`ostrya_remote::scan_tree` runs the checks of the options of a session tree push
and the scan, and gives the model of the tree and the checked fields of the
commit. It also checks the depth of each metadata value, which a session push
checks after the session opens. A copy of the checks in `ostrya` was rejected:
the two writers then refuse different options. The size limits of the two
writers are different: a session push refuses a `Commit` frame over the
`max-frame` of the server, 1 MiB for an ostrya server, and a bucket push has no
frame and refuses a commit object over `MAX_METADATA_SIZE`.

The tree push takes the writer lock with the operation `push`. A new operation
for the tree push was rejected: the operation tells the operator which writer
holds the lock, and the two pushes make the same kind of change. The parent is
the tip of the branch that the push reads under the lock, so each tree push is a
fast-forward. With `orphan` on a branch that exists, the new commit replaces the
tip with no check. A right of the client, as the `d` of a server, was rejected:
a bucket has no client groups, and the writer of a bucket can write each ref.

A tree push to a bucket refuses tags. A tag of a server commit needs a check
that the tag is absent and a write of two refs, and the push of commits creates
no tag either. The anchor ref `ostree-metadata` in `refs/heads/` of a bucket
with a collection id is refused, as a server refuses it.

A tree push signs no commit. A signer in the options was rejected for this
release: the signing engines are in `ostrya`, and a session tree push signs on
the server. To sign the commit, a user pulls it into a local repository, signs
it there, and pushes it with `Repo::push_to_bucket`, which then uploads the
`.commitmeta` alone. `docs/roadmap.md` records the gap.

The tree push reads each file again as a stream, hashes its header and its
payload, and fails at the end of the payload if the checksum is not the checksum
of the scan. The bucket client reads one byte past each full part before it
sends the part, so the last part never goes up, and a failed multipart upload is
aborted. So a file that changed after the scan leaves no object of it in the
bucket. A check by a server, as in a session push, does not exist for a bucket.

## The `ostrya` command and bucket repositories

`ostrya-cli` turns on the feature `s3` of `ostrya` in its default set, so the
shipped binary reads and writes bucket repositories. The feature is off by
default in `ostrya-remote` and in `ostrya`, so a build of the library that reads
no bucket compiles no SigV4 signer and no XML reader. The feature off in all
crates was rejected: the shipped binary then refuses each `s3://` address. The
feature gates the S3 options, `--break-lock`, `remote init`, `remote fsck`,
`remote prune`, and `remote summary -u`, as the features `push`, `serve`, and
`send` gate their commands. A build without the feature refuses an `s3://`
address with the message of the library, which names the feature.

The init of a bucket repository is `ostrya remote init NAME|ADDRESS`, with
`--collection-id`, `--break-lock`, the S3 options, and
`--allow-cleartext-credentials`. A group `repo` with a command `repo init-s3`
was rejected: `remote` already holds the commands that act on a remote, and the
init needs no local repository. With an address, the command opens no
repository. With a remote name, it reads the remote from the config of the
repository.

`endpoint::resolve_bucket` gives the endpoint of each writer of a bucket
repository other than a push. For a remote name, the address is `push-url` when
it is `s3://`, else `pull-url` when it is `s3://`, and else the remote is
refused. The key `url` is never read. The function makes the refusals of a push
to an `s3://` address: `tls-permissive=true`, `push-token-file`, `push-user`,
and the ssh fields. A resolver for each writer was rejected, because each writer
takes the same address and the same refusals.

`endpoint::pull_address_is_s3` tells if the pull address of a remote, `--url`,
else `pull-url`, else `url`, is `s3://`, an HTTP, an ssh, or a valid `file://`
address, or an address that the address rules refuse, with no file and no
environment. The command refuses `--allow-cleartext-credentials` and the four
`--s3-*` options of `pull`, `remote refs`, and `remote summary` when the address
is an HTTP, an ssh, or a valid `file://` address, with the name of the option.
For an address that the address rules refuse, the command passes the options on,
and the resolver states its refusal. A refusal of the options for such an
address was rejected: its message hides the real refusal, for example an `s3://`
address in `url` or a remote that the config does not describe.
`Repo::remote_fetch_summary_with` takes the overrides of the caller, so `remote
refs` and `remote summary` take the S3 options. `Repo::remote_fetch_summary`
stays, with the default overrides. For `push`, the command reads the push
address of the remote, `push-url`, else `url`, and refuses `--break-lock` and
the `--s3-*` options for an HTTP or an ssh destination with the name of the
option. A refusal by the library, which names the remote key, was rejected for
these options, because the key names do not tell the user which option to
remove.

`ostrya push` calls `Repo::push_to_bucket` for an S3 endpoint, because
`Repo::push` drops the holder of a broken lock. The holder goes to standard
error in one line, `warning: removed the writer lock of HOLDER`, after a push or
an init that succeeds. `--break-lock` conflicts with `--onto`.

`ostrya remote add NAME s3://...` writes `pull-url` and `push-url` after the
branches, and writes no `url`, also in a build without the feature `s3`. The
command does not parse the address. A pull or a push refuses a bad address when
it uses the remote. `remote show-url` and `remote list -u` then fail for the
remote, because it has no `url`.

`endpoint::address_kind` gives the kind of an address from its text alone, and
calls no parser. The first rule that applies gives the kind: `Local` if the
first five bytes are `file:` in ASCII letters of either case, `S3` if the
address starts with `s3://`, `Ssh` if it starts with `ssh://` or holds no `://`,
and `Http` for each other address. An empty address is `Ssh`. The pull readers
of `endpoint` and `ostrya remote add` call it. The push readers keep their own
`s3://` test. The key `url` refuses each `Ssh` value with the message of an ssh
address, also a value that the ssh parser refuses, for example `/srv/repo`. A
test of `url` that calls the ssh parser was rejected: with it, a value that the
parser refuses goes to the fetcher, and the fetcher refuses it as an HTTP
address. A `file:` address takes the form rules of a local repository in each
key, so `file:/x` is refused with `does not start with file://`. `ostrya remote
add NAME ADDRESS` writes an `Ssh` address to `pull-url` and `push-url` after the
branches, and writes no `url`, as for an `s3://` address. The `ostree` command
reads `url`, and reads no ssh address.

`resolve_push` reads the environment and the shared AWS files before the library
refuses `--tag` and `--compress` for an S3 destination. When `push-branches`
gives the refs of a push with no refspec, the command refuses `--tag` before the
resolution and reads no AWS file. When `push-branches` selects no ref,
`RepoPushOptions::check` refuses `--compress` with no AWS read. A copy of the
rules of these options in the command before the resolution was rejected: it
copies a rule of the library, and the read of the files sends no request.

A push to a bucket repository shows no progress bar while it lists the bucket
and walks the commits, because the bar of `push` shows nothing in the phase
`Scanning`. A bar of its own for the listing was rejected for this release.

`ostrya push-tree` takes an `s3://` destination, and calls
`BucketRepo::push_tree`. It takes the S3 options and `--break-lock`, and refuses
them for an HTTP or an ssh destination, with the rule and the message of `push`.
The command prints the new commit, as for a session tree push, and the holder of
a broken lock on standard error. The timestamp of the commit is `--timestamp`,
else `SOURCE_DATE_EPOCH`, else the clock of the host, which the library reads.
`--compress=LEVEL` sets the level of the `.filez` objects of the push in place
of the level of the bucket. `ostrya remote init` takes `--zlib-level LEVEL`,
which `clap` checks for 1 to 9 before any request.

The tests of the S3 options run against the stand-in of
`crates/ostrya/tests/common/s3.rs`, which keeps the `Authorization` header of
each request, so a test of `--s3-region` and of `--s3-profile` needs no rclone.
CI installs `rclone` and sets `OSTRYA_REQUIRE_S3`, and a CI step builds
`ostrya-cli` without the feature `s3` and runs
`crates/ostrya-cli/tests/s3_absent.rs`.

## The fsck of a bucket repository

The fsck of a bucket repository is `BucketRepo::fsck` and the command `ostrya
remote fsck NAME|ADDRESS`. The group `remote` holds the commands that act on a
remote, and the init of a bucket repository is there. Two other commands were
rejected: `ostrya fsck` with an `s3://` value of `--repo`, which gives `--repo`
a second meaning, and most of whose options have no meaning for a bucket, and a
new group `ostrya bucket`.

A key under `refs/mirrors/ID/` of the own collection id gets a `ref` note, and
the fsck reads no such ref file, as "The own collection id" states.

The fsck reads and checks each object that a commit reaches, as the local fsck
does. Its cost is the download of these objects. An option that checks the
metadata objects alone, and the presence and the size of each content object
from the listing, was rejected: it does not find a `.filez` whose bytes changed.

The repair, `delete`, writes a partial-commit marker
`state/<checksum>.commitpartial` for each commit that reaches a missing or a bad
object of a tree, and then deletes each bad object. It deletes no commit because
of a bad object of its tree. The push walks the tree of an offered commit with a
marker, uploads the objects that the bucket lacks, and deletes the marker, so a
push of the ref repairs the commit with no option. The key
`state/<checksum>.commitpartial` is the path of the marker of a local
repository, and a copy of the bucket directory opened as a local repository sees
the commit as partial. These alternatives were rejected:

- No repair of a commit that a ref names. The commit stays broken until a
  deletion of its ref, which no command of the port makes.
- A delete of each commit that reaches a bad object, also a commit that a ref
  names. Each push to the namespace of the ref is then refused, because a ref
  names a commit that the bucket does not hold, and so is the update of the
  summary, until a push of the ref.
- A delete of each such commit that no ref names, and a marker on each ref
  target. It deletes commits of the history, and the local fsck deletes no
  commit: it marks each commit that reaches a missing or a deleted object.
- An option of the push that walks the tree of each offered commit that the
  bucket holds. It needs a manual step, and each such push reads each dirtree of
  its commits.

A commit object whose own bytes are bad goes, also when a ref names it. No
reader can use it: a pull and the build of a summary both check its checksum. A
push of the ref uploads it again, because the listing does not hold it. A commit
whose object goes gets no marker. The report names each ref of such a commit,
because until the push of the ref, each push to its namespace is refused.

The repair also deletes the marker of each commit whose tree the run finds
whole, and a run without the repair gives a note for such a marker. The push
deletes the marker of an offered commit alone, and the offer stops at the tip of
the ref in the bucket. So with no such delete, the marker of a commit of the
history stays after a push repaired its tree.

A repair that fails after its first change gives
`Error::BucketRepairIncomplete`. The error holds the report, with each marker
and each delete that completed, and states that the repair must run again before
a push. The marker goes up before the delete of the bad objects, so a failure
between the two leaves a marker on a commit whose bad objects are still in the
bucket, and a push of that commit uploads no object that the listing holds and
deletes the marker. The push does not change for this state. Two changes of the
push were rejected: an upload of each tree object of a marked commit that the
local repository holds, and a read and a check of each listed tree object of a
marked commit before the delete of the marker. Each costs each push of a marked
commit the upload or the download of its whole tree, for a state that only a
failed repair leaves.

The repair needs a valid `config`. A run with `delete` reads `config` before it
takes the lock, and an absent or a bad `config` refuses the repair: the run then
checks the bucket, writes no key, and takes no lock. A wrong address thus never
loses an object. A push refuses a bucket with no `config` in the same way.

The summary of a bucket repository changes only with an explicit update, and a
push writes none. So a summary that differs from the ref files or the deltas is
a note, and an absent summary is a note when the run verifies no signature. A
summary that a pull trusts and that leads the pull to an absent object is an
error: a summary ref whose commit is absent, a summary delta whose superblock is
absent or has another digest, a summary that does not parse, and a signature
that does not verify. A summary that differs is an error in no case, because
each fsck after a push then fails until an update of the summary.

`BucketFsckOptions::summary_keys` takes the summary keys as `TrustedKeys`, and
`PullTrust::summary_keys` gives the summary keys of a remote. `ostrya remote
fsck NAME` reads the remote with the commit checks off, so it reads no commit
keyring. A field of the type `PullTrust` was rejected: the fsck verifies no
commit, and the type holds the commit keys too. The options have no progress
field. With `#[non_exhaustive]`, a later field is additive.

A finding names the commits that reach its object. The walk keeps no list of the
files of a dirtree, so when a finding names an object of a tree, a second pass
reads each dirtree one more time. It gives each dirtree a 32-bit number, keeps
each edge from a dirtree to its parent as two numbers in one sorted list, and
keeps the dirtrees that hold each bad object. The cost is one more `GET` for
each dirtree, and only with such a finding. A list of parents for each dirtree
in a map was rejected: it costs one heap allocation for each dirtree.

The summary of a bucket gives the delta map that a pull reads. With a summary in
the bucket, a delta map of the bucket that the run cannot build is a `summary`
error: a superblock key whose directory names do not decode as a delta, or a
superblock larger than its cap. The summary builder fails on the same keys. The
run reads the superblocks of the deltas that the summary advertises alone, and
takes the names of the other deltas from the list of `deltas/`.

A run without the repair takes no lock, and the listing of the 256 fan-out
prefixes is no snapshot, so a push or a prune during the run can give a false
`missing` finding. Before the run records a `missing` finding for an object that
the listing does not hold, it reads the object again. An object that the bucket
holds now gives a note. Else the run reads each commit of the finding again, and
a finding whose commits are all gone is dropped. The read is a check of
`Bucket::exists_strict`, which asks for the first byte of the object alone, so
its connection serves the next read. A `HEAD` cannot apply the strict rule, and
the key rule refuses a list with the key as its prefix.

The hash and the parse of a metadata object larger than 1 MiB, and the parse of
a summary, run on the blocking pool, as the parse of a commit and of a summary
of a pull does. The reads of the other slots go on in the meantime.

A body of a `.filez` that fails in transit is read again once from its start,
and a second failure fails the run. A failure of the run on the first failure
was rejected: the fsck reads the whole bucket, and one failed connection then
stops the run.

`ostrya remote fsck` prints the counts and the result line on standard output,
and one line for each finding on standard error, as `ostrya fsck` does. A note
starts with `note: `. A report with an error exits 1, and a report with notes
alone exits 0.

## The prune of a bucket repository

The prune of a bucket repository is `BucketRepo::prune` and the command `ostrya
remote prune NAME|ADDRESS`, for the reasons of the fsck: the group `remote`
holds the commands that act on a remote. `ostrya prune` with an `s3://` value of
`--repo`, and a new group `ostrya bucket`, were rejected.

The walk is the walk of the local prune, `traverse::walk_reachable_gc`, over a
source of metadata objects that the local repository and the bucket both give.
So the bucket prune has the roots and the bounds of `Repo::prune` with no copy,
and the tests of the local prune gate the walk. The bucket prune follows the
field 2 edge of the walk and does not follow the `ostrya.related` edge ("Related
commits"). With `refs_only` or `keep_younger_than`, it deletes a supplement that
the local prune keeps. In each case, it deletes the `.commitmeta` of a
supplement that the listing does not hold, which the local prune keeps. A walk
for the bucket alone, with a copy of the rules of the bounds, was rejected: a
later change to one copy can miss the other.

The roots include the refs under `refs/mirrors/ID/` of the own collection id, as
in the local prune ("The own collection id").

The walk reads the commits one at a time, and walks the tree of a commit before
it reads the next commit. It reads the dirtrees of one tree with the `Slots`
driver of the pull, at most `max_reads` of the source at a time. The local
repository gives one, so the local walk reads one object at a time. A bucket
repository gives `max_outstanding`. With a limit of one, the walk reads the
dirtrees in depth-first order, and starts each read after the read before it
ends. If more than one read fails, the first read that fails in time gives the
error, and the walk drops the other reads in flight, as the bucket fsck does.
These alternatives were rejected:

- A prefetch in the source of the bucket prune of each commit and each dirtree
  of the listing. It reads objects that no root reaches, and holds them in
  memory.
- A batch of the subdirectories of one dirtree. A dirtree with few
  subdirectories does not use the limit.
- A batch across the frontier, with each read of a batch done before the next
  batch starts. Each batch waits for its slowest read.

`BucketRepo::prune` takes the `PruneOptions` of the local prune and a
`BucketPruneOptions` with `break_lock`. It takes `refs_only`, `depth`,
`keep_younger_than`, and `no_prune`, and refuses each other option that is not
at its default, before a request, with `Error::InvalidInput` that names the
first such field in the order of the fields. A type of options for the bucket
alone was rejected: the four options have the meaning of the local prune, and a
later option of the local prune that the bucket takes then needs no new field.
`delete_commit` and `static_deltas_only` need a tombstone, `only_branch`,
`retain_branch_depth`, and `weak_ref_filter` read names of the local ref space,
`commit_only` leaves objects with no commit, and `traverse_parent` reads the
metadata of each commit. These stay for a later version.

The result is `BucketPruneReport`: the `PruneStats` of the local prune, whose
`deleted_refs` is always empty and whose `warnings` hold the defective field 2
entries, and the deleted deltas, the deleted markers, the aborted uploads, and
the holder of a broken lock. With `no_prune`, the lists name what a run deletes.
A `PruneStats` alone was rejected, because the command prints the deltas, the
markers, and the uploads, and the holder of a broken lock needs a place on
success.

When the roots are not on the refs alone, each commit of the listing is a root,
so each root, the ref targets and the commits of the summary included, keeps no
parent. An attachment is then a root that keeps no parent too. Each commit of
the listing is already a root, so a parent bound adds no commit of the listing
to the kept set. The kept objects of the listing are the same as in the local
prune, with one exception, apart from the supplements. The walk does not reach a
parent commit that the listing does not hold, so the prune deletes the
`.commitmeta` of that commit. The local prune keeps it when its bound reaches
that parent. Such a `.commitmeta` has no commit object in the bucket, and a push
of that commit uploads it again. So the prune treats it as an object that no
root reaches. The bound of the local prune for these roots was rejected: it
keeps these objects, and it adds no object of the listing to the kept set. With
`refs_only` or `keep_younger_than`, the walk takes the bounds of the local
prune. An attachment, also an attachment of a commit of the summary, is a root
under the bound of the run, as in the local prune. A commit of the summary that
a ref also names is a root under the bound of the ref alone. The walk keeps the
parent and the timestamp of each commit that it reads, so it reads each commit
one time in each mode, with one exception. With `keep_younger_than`, the walk
reads a commit a second time when the time bound rejected the commit as a parent
and the walk then reaches the commit as a root, for example as an attachment.

The walk reads an object that the listing does not hold as absent, with no
request. The run holds the writer lock, so no writer adds an object during the
run. Each read takes at most the size of the object in the listing, and the run
checks the SHA-256 of each commit and dirtree that it reads. A bad object fails
the run before its first delete, with a message that names `ostrya remote fsck
--delete`. A walk with no check was rejected: a dirtree with other bytes names
other children, and the prune then deletes objects that a commit of the bucket
reaches. `BucketRepo::traverse_reachable`, which is not a stable API, keeps its
reads with no listing and no check.

The commits that the summary names, in field 0 and in the collection map, are
roots with no parent. The prune writes no summary, so the summary that a pull
reads after a prune can still name the commits of refs that moved before the
prune. With these roots, such a pull finds its commits. A summary that does not
parse fails the run before its first delete. A prune that ignores the summary
was rejected, because it can break a pull that trusts the summary until an
update of the summary. The deltas that the summary names get no such rule: a
delta whose target commit goes, goes too, as in the local prune. The summary
then names an absent delta until an update of the summary, and the fsck reports
it as a `summary` error.

A run with `no_prune` takes the writer lock too, so its counts describe a state
that no writer changes during the run. Thus a dry run needs the permissions of a
writer. The prune refuses `break_lock` together with `no_prune`, with
`Error::InvalidInput`, before a request. Thus a dry run never removes the lock
of another writer. A removed lock makes that writer fail at its next check of
the lock. `ostrya remote prune` refuses `--break-lock` with `--no-prune` in the
option parser. A refusal in the option parser alone was rejected: a library
caller can set both options. A dry run that takes no lock, as the fsck with no
repair, was rejected: its counts then describe a state that a concurrent push
can change.

The prune refuses a `config` that sets `[core] tombstone-commits=true`, because
it writes no tombstone. A run that ignores the key was rejected: it deletes
commits with no tombstone, which the repository policy asks for. The refusal
comes before the lock.

The prune deletes a delta directory whose target commit is absent also when it
has no superblock, and deletes the superblock first when it has one. A run that
stops between the two deletes then leaves a directory with no superblock, and
the next run deletes it. A key under `deltas/` that fails
`ostrya_remote::s3::is_repository_key` stays, as a stray key. The key rule is
exported for this check, so the prune and the bucket client take one rule.
`delta-indexes/` does not change, as in the local prune.

The run checks the lock before each step that has a change to make, and after
each 1000 deletes or aborts of a step. The steps are the commits with the
`.commitmeta` of absent commits, the other objects, the static deltas with the
markers, and the aborts. One check for each delete was rejected: it doubles the
requests of a run. The check gives no exclusion of its own, as "The writer lock
of a bucket repository" states.

Each delete is one `DELETE` of one key, in parallel under the admission limit of
the fetcher. `DeleteObjects` was rejected: AWS needs a `Content-MD5` or a
checksum header on it, and the first needs a crate.

A failed run gives the error of the failure, and releases the lock unless the
lock was lost or held by another writer. An error that holds the deletes that
completed, as the error of the fsck repair holds its report, was rejected: the
deletes of a prune leave a bucket repository that a reader can use, and a run
again completes the prune. A lost lock at the release is an error, as for a
push.

## The summary update of a bucket repository

The summary update of a bucket repository is `BucketRepo::update_summary` and
the mode `-u` of `ostrya remote summary NAME|ADDRESS`. `-u`/`--update` is the
option name of `ostrya summary`, and `ostree remote summary` has no `-u`. The
maintainer rejected a new subcommand `remote update-summary`, which leaves the
surface of `remote summary` of the `ostree` command as it is, and selected the
option name of `ostrya summary`. With an address, the command opens no
repository. Without `-u`, `remote summary` keeps its behavior and takes a remote
name alone.

`BucketRepo::update_summary` takes a `BucketSummaryOptions` with the summary
signers, `last_modified`, and `break_lock`, and gives a `BucketSummaryReport`:
the number of refs of field 0 and of the collection map, the number of deltas,
the name of the engine of each signer in the order of the signatures, the
`last-modified` value that it wrote, and the holder of a broken lock. The
options struct has a hand-written `Debug` that names the engines of the signers,
as `DeltaOptions` does.

The update reads the `config` before it takes the lock, as the prune does, so a
bucket repository with no `config` refuses the update with no lock `PUT`. It
reads the refs under the lock. An update with no signer probes `summary.sig`
under the lock, at the same time as the read of the refs. An update with a
signer sends no probe: the refusal below is the one reader of the probe, and it
applies to an update with no signer alone. A probe in each update was rejected:
it costs one request for no use.

The update reads the commit objects of the refs and the superblocks at the same
time. Each of the two reads at most `max_outstanding` keys at a time, and the
fetcher holds the requests in flight to `max_outstanding`. A failure of a commit
read takes precedence over a failure of a superblock read in the error that the
update gives.

Each read of a superblock takes the strict rule of an absent key, as the fsck
does. A superblock gone with an answer 404 `NoSuchKey` is left out of
`ostree.static-deltas`, as the local scan leaves out a superblock that went
away. The lenient rule was rejected: with it, a 404 that is not an absent key
leaves a superblock that the bucket holds out of the map, and the update writes
a summary that does not name the delta.

A bucket repository that holds a `summary.sig` refuses an update with no signer,
and no option turns the refusal off. The refusal changes nothing in the bucket
but the probe key of the writer lock. A signed bucket repository is a signed
bucket repository by the presence of the key `summary.sig` alone. The probe is a
check of `Bucket::exists_strict`. It takes the strict rule of an absent key, so
only an answer 404 `NoSuchKey` is an absent key, and it asks for the first byte
of the key alone. A probe with the lenient rule was rejected: with it, a 404
that is not an absent key lets an update with no signer go on, and its summary
then has no signature that covers it. A read of the body was rejected: the body
can be as large as the cap of a summary, 64 MiB. The update never deletes
`summary.sig`. The local writer removes the old signature file before it writes
the summary. A delete in the bucket was rejected: a reader of a bucket sees each
write at once, so a delete first gives a window in which the bucket repository
has no `summary.sig`. An opt-out of the refusal was rejected: the update does
not delete `summary.sig`, so an update with no signer leaves an old signature
that does not cover the new summary, and each reader that verifies the summary
then refuses it.

The update writes `summary` and then `summary.sig`. S3 has no write of two keys
in one operation, so a reader that verifies the summary refuses it between the
two writes. An update with a signer gives `Error::BucketSummaryIncomplete` when
it can leave a pair that does not match: the write of `summary.sig` fails after
the server accepted the write of `summary`, or the write of `summary` fails with
an unknown outcome. An unknown outcome is a failure of the HTTP client or a last
answer 408, 429, or 5xx, by the retry rule of the bucket client. A failure of
the HTTP client before the request was sent counts too, because it can end the
retries after an interrupted request. The error holds the report of the update,
with the holder of a broken lock, and the failure of the write. Its message
states the state of the pair and names `ostrya remote summary -u` with the same
signers. The update tries to release the lock, and drops an error of that
release. A refusal of the write of `summary`, for example an answer 403, keeps
the error of the bucket client, and so does an update with no signer. A refusal
of the first request of that write changes nothing. A refusal of a request that
the bucket client sent again can leave the new summary with the old
`summary.sig`, because an earlier request can have written `summary`. A process
that stops between the two writes gives no error. The fsck with the summary keys
reports such a pair as an error on `summary.sig`, and its detail states that a
summary update with the signers writes a matching pair. For an absent
`summary.sig`, the detail states that a summary update with the signers writes a
`summary.sig`. The repair of the fsck does not change for these findings,
because only a signer can write a matching pair. These alternatives were
rejected:

- A write of `summary.sig` first: the window is the same, with the order of the
  two keys reversed.
- A read of the old summary before the write, and a write of it again after a
  failure: the read takes up to 64 MiB, and the second write can fail too.
- More attempts of the write of `summary.sig` in the update, after the retries
  of the bucket client: a 403 does not change with a new attempt.
- A probe of `summary.sig` in an update with a signer, to state in the error if
  the bucket holds an old `summary.sig`: the probe costs one more request for a
  detail of the text.
- `Error::BucketSummaryIncomplete` for a refusal of the write of `summary` after
  a request that the bucket client sent again: the bucket client returns the
  last answer alone. A result that tells the update of an earlier interrupted
  request, or of an earlier answer 408, 429, or 5xx, changes the public error
  API of `ostrya-remote`. The trigger is rare, and the fsck with the summary
  keys finds the pair that it leaves.

The update reads each commit of a ref with one `GET`, at most the cap of a
metadata object, and checks its SHA-256 against its name. It sends no list of
`objects/`. A listing of the 256 fan-out prefixes was rejected: it costs 256
requests or more for each update, and the read of the commit finds an absent
commit too. The hash and the parse of a commit object larger than 1 MiB run on
the blocking pool, as in the prune. The summary builder lost its input of a
local repository and of a listing: the push writes no summary, so no caller gave
them.

The update writes `ostree.summary.tombstone-commits` from the `config`, as the
local summary does, and refuses no value of it. A ref whose commit has a
partial-commit marker is in the summary, and the update reads no key under
`state/`: the marker tells a push to upload the missing objects, and the commit
object is in the bucket. A bucket repository with no ref gets a summary with an
empty field 0, as a local repository with no ref does.

A ref name that is a directory of another ref name of the same directory, as `a`
is of `a/b`, refuses the update with the check of the push. The refusal changes
nothing in the bucket but the probe key of the writer lock. A local repository
cannot hold both refs: `refs/heads/a` is a file, and `refs/heads/a/b` needs a
directory at the same path.

`ostrya remote summary -u` prints nothing on standard output on success, as
`ostrya summary -u` prints nothing. A lock that `--break-lock` removed gives one
`warning: removed the writer lock of HOLDER` line on standard error, as for the
other writers. The command takes `--gpg-sign`, `--gpg-homedir`, `--sign`,
`--sign-type`, `--keys-file`, `--break-lock`, and `--last-modified`, and each
one needs `-u`. `-u` conflicts with `--raw`, `--list-metadata-keys`, and
`--print-metadata-key`. The command builds the signers with the code of `ostrya
summary -u`, in the same order and with the same checks. Two refusals name the
options of `remote summary -u`, which has no KEY-ID operand: `--keys-file` under
the gpg engine, and a key file with no key. The command does not carry these
options of `ostrya summary`:

- `-m`/`--add-metadata`: the summary of a bucket repository holds the keys of
  the builder alone, so the update and a local update of a copy write the same
  bytes.
- `-c`/`--client-groups`: a bucket repository has no auth items.
- `--metadata-commit-timestamp`: the update writes no anchor commit.
- the positional KEY-ID: the operand of `remote summary` is the remote or the
  address.
- `--keys-dir`: it serves a verify alone.

## The `ostree` command and a bucket repository

A bucket repository has the layout of a static `archive` repository, so the
`ostree` command pulls it over HTTP, and the port writes nothing for it. The URL
is `https://BUCKET.s3.REGION.amazonaws.com/PREFIX`, or the URL of the endpoint
in path style, `ENDPOINT/BUCKET/PREFIX`. The `ostree` command sends no
signature, so the bucket policy gives anonymous `s3:GetObject` on the keys that
the `ostree` command reads: `PREFIX/config`, `PREFIX/summary`,
`PREFIX/summary.sig`, `PREFIX/objects/*`, `PREFIX/refs/*`, `PREFIX/deltas/*`,
and `PREFIX/delta-indexes/*`. The writer lock under `PREFIX/extensions/` holds
the host name and the pid of the writer, and the `ostree` command reads no key
under `PREFIX/extensions/`, so the policy gives no key there. An anonymous
`s3:GetObject` on `PREFIX/*` with a Deny statement on `PREFIX/extensions/*` for
each principal was rejected: the Deny also refuses the signed `GET` of the lock
by a writer of the port.

S3 answers a read of an absent key with 403 when the caller has no
`s3:ListBucket`. The `ostree` command reads a 403 for `summary.sig`, `summary`,
a delta index, a superblock, and a `.commitmeta` as an absent file, and a 403
for `config` after a summary fails the pull (`conformance/cli-behavior.md`, "A
403 for an optional file"). The init writes `config`, so an anonymous policy
with `s3:GetObject` alone serves a pull of the `ostree` command. A rule that
also gives anonymous `s3:ListBucket` was not taken, because no read of the
`ostree` command needs it.

The port pulls a bucket repository from its `s3://` address with signed
requests. An anonymous S3 pull of the port is not in this release. The HTTP pull
of the port reads a bucket repository under the anonymous policy as the `ostree`
command does: a 403 for an optional file marks the file absent, and a 403 for
`config` stops the pull ("The absent-file rule of a pull").

The tests that check a bucket repository with the `ostree` command run `ostree
fsck` on a dump of the bucket, which the S3 client of the port writes to a
directory. SeaweedFS and the stand-in server keep no tree of files of a bucket
on disk. The `ostree` command pulls from the S3 port of SeaweedFS with the
identity `anonymous` and the action `Read`. The read-only port of the filer was
not taken, because the S3 port serves the same reads. Under this identity, the
S3 port answers an unsigned `GET` of an absent key with 404 `NoSuchKey`, and an
unsigned list with 403 `AccessDenied`. AWS answers the same `GET` with 403 under
the anonymous policy, so the tests cover the reads of the `ostree` command after
a 403 on the stand-in alone, which answers 403 for the keys of a test. The
compare of the findings of the bucket fsck with the findings of `ostree fsck -a`
runs on a dump of the stand-in, which makes each corruption with no write
through S3.

## The client access of `ostrya serve`

- The reader of the PROXY protocol, v1 and v2, is written in the tree, with no
  crate. The CIDR match of `trusted-proxy` and of a `net:` item is
  `std::net::IpAddr` and a prefix length, with no crate.
- A forwarded certificate in base64 DER is decoded by `ostrya::base64`, so no
  base64 crate is a dependency.
- The server keeps each verified forwarded certificate in a cache. One
  verification costs 23 to 52 µs of CPU, and each request from a proxy carries
  the certificate, each object `GET` included.

## The protocol versions

Protocol version 1 changed in place for the client groups, the server commit,
and the collection selectors of the ref listing. No deployment ran version 1
when these changes came, so the version number did not change.

Version 1 also changed in place for the namespace of each ref of a push ("The
namespace of each pushed ref"). `Hello` and `HelloReply` have no `collection`
key, and the name of each ref carries its namespace. Few nodes run the receive
endpoint, and the operator updates them at one time, so the port keeps no second
form of `Hello`.

## The one-way stream in the command

`ostrya send --one-way` writes a one-way stream to standard output, and `ostrya
receive --one-way` reads it into a repository. A host script deploys commits
into the repository of a new VM with these two commands, and the host and the
guest do not talk in two directions. The stream travels in a file, in a pipe, or
on a channel that gives no end of input, for example virtio-serial or vsock.

The rules of the two commands:

- The receive needs a repository that exists. The guest script runs `ostrya init
  --mode=MODE` first. No rule applies to an empty repository.
- The receive reads standard input, or the file of `--input`. The CLI opens FILE
  with `std::fs::File::open` and reads it through `ostrya_rt::FileReader`, as it
  reads a tar file. FILE can be a regular file, a character device, or a FIFO,
  and the open of a FIFO waits for a writer. `-` is a file with that name. The
  option opens no socket: a vsock socket reaches standard input through a relay,
  for example a systemd socket unit with `Accept=yes`. A FILE that does not open
  gives `error: FILE: REASON` and exit 1. A directory gets no check of its own:
  the first read fails before the transaction opens.
- The receive opens the repository, then builds the keys of the trust group,
  then opens its input. A bad trust group thus ends the command before the open
  of a FIFO waits for a writer.
- The ref rules are the default rules of `StreamPolicy` and the options. A plain
  ref takes a fast-forward update. `--allow-remote=REMOTE`, which repeats, adds
  the rule `REMOTE:**`, and `--allow-remote='*'` adds `*:**`.
  `--allow-collection=ID`, which repeats, adds the rule `@ID:**`. `ID` is a
  literal collection id, as in an item of a client group ("The access items of
  each namespace"), so no value names each collection. A ref of a collection
  other than the collection id of the repository takes no default rule, as a
  remote ref takes none. The command line has no pattern syntax. The stream
  cannot carry a delete, so the receive has no `--allow-delete`.
- `send --one-way --disable-verify-bindings` skips the ref-binding check of the
  send, through `ExportStreamOptions`. `receive --one-way
  --disable-verify-bindings` skips the ref-binding check of the receive, through
  `StreamPolicy`. A stream from a send with the option is refused by a receive
  without it. Neither option skips the check of the collection binding.
- The commands make no update that is not a fast-forward. The send has no
  `--force`, and the receive has no `--allow-non-fast-forward`.
- Each update of the send expects any state of the ref. With an update that
  expects the ref absent, a second send of a ref fails with `ref-mismatch`, also
  for a fast-forward. With any state, the receiver applies the fast-forward
  check, and a send of the commit that the ref holds passes and changes nothing.
  The send has no option that expects the ref absent.
- The stream carries no parent commit. The history check of the receive stops at
  the first commit that neither side holds, so a send of a commit whose parent
  the guest does not hold gets `non-fast-forward`. Such a send is not a
  supported use, and the receive has no path of its own for it.
- `--trust=NAME` names a trust group of the receiving repository, through
  `TrustedKeys::from_trust_group`. Each new commit must pass its keys. An
  attachment gets no verification of its own, because field 2 of the signed
  commit holds the checksum of each attachment.
- Privileged content is refused by default, as in the library.
  `--allow-privileged` sets `StreamPolicy::allow_privileged`.
- The send takes `SRC[:DST]` refspecs with the parse and the rules of `ostrya
  push`, through `Repo::export_updates` ("The ref syntax"). A `DST` can be
  `@ID:NAME`. `--remote=REMOTE` writes each DST as `REMOTE:DST`, and refuses an
  `@ID:` `DST`, because a remote ref has no collection. The delete form `:DST`
  is refused, `:@ID:NAME` included.
- The send cannot know the collection id of the receiver. Before the first byte,
  it refuses a commit with no collection binding and a commit bound to `Y` on a
  `DST` `@X:NAME`, with `Y` other than `X`. It refuses a commit with no binding
  on each `@X:` `DST`, also when `X` is the collection id of the receiver. The
  receiver checks the collection binding of a plain `DST`, and of a remote ref
  against its own collection id. A receiver with no collection id does not check
  the collection binding of these refs.
- `send --remote=REMOTE` and `receive --allow-remote=REMOTE` check REMOTE with
  `ostrya::valid_remote_name`, the rule of `remote add`. `--allow-remote` also
  takes `*`. The option parser checks each value before the repository opens.
- `--one-way` conflicts with `--client` on both commands. The one-way commands
  read no client group, no server group, no key group, and no `LOGNAME`. The
  receive reads the trust group of `--trust` alone.
- `send --one-way` and each option of `send` that needs `--one-way` exist only
  in a build with the features `send` and `push` of `ostrya-cli`. The feature
  `send` does not turn on `ostrya/push`. Each of these options carries the same
  `cfg`, because a `requires` or a `conflicts_with` cannot name an argument that
  the build leaves out.
- The output follows `ostrya receive` and `ostrya send`. The send writes the
  stream alone to standard output. The receive writes nothing to standard output
  and one `warning: STEP: MESSAGE` line for each warning of the report. A
  failure writes one `error:` line and exits 1. Neither command writes more
  under `--verbose`.
- The receive has no time limit. On a channel with no end of input, it waits for
  the host and holds the shared repository lock, unless the config sets `[core]
  locking=false`. The man page tells the user to run the command under
  `timeout(1)`.
- On virtio-serial, a receive that starts before the host side of the port
  connects can see an end of input at once and fail. The man page states this.
  It is not probed.

The stop at `Commit`:

- A channel with no end of input needs `--stop-at-commit`. With it, the receive
  commits at the `Commit` frame and checks no byte after it. The wire format is
  the same with and without the option. Bytes that the buffer holds after the
  frame are discarded with no check, so the result does not depend on the timing
  of the channel.
- The reader of the CLI can read ahead of the library call. Under the smol
  backend, a pool thread of `FileReader` reads the channel after the `Commit`
  frame, and the bytes that it reads are lost to a later reader. The process
  exits when the receive ends, under each backend. So the docs state that the
  receive checks no byte after `Commit`, and do not state that the process reads
  no byte after it. The CLI puts no other buffer around the input: under the
  tokio backend, the drop of the runtime waits for a read in flight.
- The library gives the stop as the method
  `Repo::receive_stream_to_commit(input, policy)`, which shares the body of
  `Repo::receive_stream`. The signature of `Repo::receive_stream` and the fields
  of `StreamPolicy` do not hold the stop.

Two alternatives for the stop were rejected:

- A field of `StreamPolicy`. A public field breaks each struct literal of a
  caller with no `..Default::default()`. The fields of the policy state what the
  receiver accepts, and the stop states how the input of the channel ends, which
  the caller knows at the call. With a field, a caller that reads a file and a
  port with the same rules needs two policy values, and `StreamPolicy` is not
  `Clone`.
- A parameter of `receive_stream`. It breaks each call, and gives nothing that
  the method does not give.

## Related commits

A commit names its related commits in two fixed fields, both of type `a(say)`.
`en/format/extensions/related-commits.md`, "Related commits", states the format
and the rules.

- Field 2 of the commit object holds the attachments: the runtime needs of the
  commit, for example the UKI, the kernel, the initrd, or a container. The
  detached metadata key `ostrya.related` holds the supplements: for example an
  intermediate layer, an artifact, or a package set. The two fields are fixed:
  no config key and no option of a call selects them. Thus a reader finds the
  related commits with no repository config, and the check of a write is the
  same in each repository.
- The words "attachment" and "supplement" name the nature of each field. An
  attachment is an entry of field 2: it is inside the commit, and the commit
  checksum covers it. A supplement is an entry of `ostrya.related`: it is
  outside the commit, and it can be added after the commit. Words that name a
  purpose of a field were rejected: "provenance", "build source", "build input",
  "input", and "lineage". "annotation" was rejected because the word suggests
  plain text. "note" was rejected because the docs use the word in other senses.
- A write accepts an attachment that has attachments of its own. The writes are
  the commit write, `Transaction::check_attachments`, the composefs rewrite, and
  the apply and the offline apply of a static delta. The check of these writes
  is shallow. Each attachment must be complete: the transaction stages it, or
  the repository holds it with no partial marker. The write reads no attachment
  of an attachment. Each write checks the level below it, so the full set of
  attachments of a complete commit is complete. The check accepts an attachment
  whose own field 2 holds a defective entry. It refuses an attachment whose
  field 2 does not decode. Field 2 cannot make a cycle at any depth, because the
  commit checksum covers field 2. Two commits can name one attachment. The depth
  has no limit. An attachment can also have a parent and supplements. A rule of
  one level, in which an attachment names no attachment, was rejected. It blocks
  the expected use Rootfs -> Container -> Container Details. It also gives no
  protection against a cycle, because none can occur.
- A local pull takes the full set of attachments of each commit that it walks.
  The media export and the media import make local pulls, so the rule applies to
  them too. The pull reads field 2 of each attachment that it reads, and takes
  the attachments that this field names. It continues one level at a time, until
  a level has no new attachment. It reads each commit object one time, also if
  two commits name it, and it reads no tree in this walk. For an attachment that
  the repository holds complete, the walk reads field 2 from the commit object
  of the repository, and the next level takes each attachment that it names. The
  walk decodes field 2 alone, and checks no other field of that commit. The pull
  copies nothing of that attachment: no object and no `.commitmeta`. An
  attachment below it that is absent is taken, and one that is partial is
  completed. A defective entry in that field 2 fails the pull with
  `Error::InvalidRelations`. The reason for the walk: a repository that the
  `ostree` command wrote can hold an attachment complete with its own
  attachments absent, because the tool follows no attachment in a pull. The rule
  applies to each name of the pull, a plain ref included, to the pull of a local
  candidate of `Repo::pull_collection`, and to the media import and the media
  export. Each attachment has depth 0, no ref, and no signature check, at each
  level. The walk ends before the transaction opens. An attachment that neither
  a source nor the repository holds fails the pull, at each level, also below an
  attachment held complete. The error names the commit that first names the
  attachment. The walk also refuses an attachment that the first source that
  holds it marks partial, with the same form of error. A partial copy in the
  repository is the copy that the pull completes. After the transaction opens,
  and before the pull writes a marker, the pull checks again each attachment
  that the walk found complete in the repository. Another process can make such
  an attachment partial or absent between the walk and the open. If one is no
  longer complete, the pull fails and writes no object, no marker, and no ref.
  If the commit object of such an attachment is absent when the walk reads its
  field 2, the walk fails with the same error. A walk that reads nothing below
  an attachment held complete was rejected: the write rule makes the attachments
  of a commit complete only in a repository that the port alone wrote, so such a
  walk leaves a repository of the tool without the attachments below that
  attachment.
- A pull from a remote takes the full set of attachments of each commit that it
  reads. The rule applies to the pull over HTTP, over ssh, and from a bucket, to
  a pull through a session, and to a pull of collection refs. All of them share
  one engine. After the runs of the targets and of the chains of static deltas,
  the pull runs one delta search and one run for each level of attachments. A
  level holds the attachments that the commits of the level above name and that
  no run of the pull reached. The pull stops when a level has no new attachment.
  The record of the attachments adds each attachment one time, so a diamond
  fetches the shared attachment one time. The run of a level reads field 2 of
  each attachment from the commit that it stages, so the next level needs no
  request of its own. For an attachment that the repository holds complete, the
  run reads field 2 from the commit object of the repository, and the next level
  takes each attachment that it names. The run reads no tree of that attachment,
  requests no `.commitmeta` of it, and sends no request for it. The pull reads
  each commit at most one time, through the set of commits that its runs
  reached. An attachment below it that is absent is fetched, and one that is
  partial is completed. A defective entry in that field 2 fails the pull with
  `Error::InvalidRelations`. The reason for the walk: a repository that the
  `ostree` command wrote can hold an attachment complete with its own
  attachments absent, because the tool follows no attachment in a pull. Each
  attachment has depth 0, no ref, and no signature check, at each level. An
  attachment that neither the repository, a localcache repository, nor the
  remote holds fails the pull, at each level. The error has the form of the
  local pull. It names a commit that names the attachment: of the commits of the
  lowest level that name it, the commit with the lowest checksum, with the first
  entry of that commit that names the attachment. The targets, the parents, and
  the commits of the chains of static deltas are level 0. The pull gives the
  error when the run of the level ends, and of several such attachments it names
  the attachment with the lowest checksum. So the error does not change with the
  order in which the fetches end, which the network sets. To name the commit
  that first names the attachment, as the local pull does, was rejected: in a
  pull from a remote, that commit is the commit whose fetch ends first. The pull
  reads no `.commitpartial` marker of the remote, and a bucket pull reads no
  `state/` file. An attachment that the remote holds partial fails the pull on
  the first object that the remote does not hold. A run that reads nothing below
  an attachment held complete was rejected: the write rule makes the attachments
  of a commit complete only in a repository that the port alone wrote, so such a
  run leaves a repository of the tool without the attachments below that
  attachment.
- The commit write of `ostrya commit` checks each attachment one time.
  `Transaction::check_attachments` checks the attachments before the command
  reads the tree, and gives a `CheckedAttachments` that borrows the transaction.
  `Transaction::write_commit_checked` takes it and writes the sorted entries
  with no second check. It refuses a `CheckedAttachments` of another
  transaction. A process outside the transaction can make an attachment partial
  or absent after the check: an fsck, which takes no repository lock, or a prune
  in a repository with `[core] locking=false`. The write does not refuse such an
  attachment, and an fsck reports it. The same window is open after the write
  until the transaction publishes. Two alternatives were rejected. A public
  write with no check was rejected: each user of the library can then write a
  field 2 that is not sorted or not checked. A record of the checked lists in
  the transaction was rejected: it is state that the caller does not see.
- `ostrya commit --inherit-relateds=REV` copies field 2 of the commit REV, and
  `--related`, `--replace-related`, and `--drop-related` edit the copy. The
  command applies the edits before it takes the repository lock, and gives the
  result to `Transaction::check_attachments`. The library has no call for the
  edits: a caller reads field 2 with `Repo::read_commit_relations` and edits the
  list. The rules:
  - Each name has at most one edit, so the order of the options has no effect.
    An addition of a name that REV has is refused, also with the equal checksum.
    A replacement and a removal need a name that REV has.
  - A REV with two attachments of one name is refused, also when an option names
    it. An edit that repairs such a commit was rejected: the operator can write
    the full list with `--related`.
  - The check covers the attachments of the new commit alone, so an operator can
    drop an attachment that the repository does not hold. A check of each
    attachment of REV was rejected, because it blocks this drop. REV can be
    partial, because the command reads its commit object and its detached
    metadata alone.
  - The attachment `composefs` of REV is the image of the tree of REV. A mount
    does not compare an attachment with the tree of the commit, so a copy next
    to a different tree mounts the tree of REV with no error. The command
    refuses such a REV unless `--generate-composefs`, `--replace-related`, or
    `--drop-related` states what occurs with the attachment. Three alternatives
    were rejected: a copy with a sentence in the help text, a removal with no
    message, and a compare of the two trees, which refuses only after the
    ingest.
  - An absent REV is refused. An empty list in its place was rejected, because a
    wrong name then drops each attachment with no message.
- `ostrya commit --skip-if-unchanged` compares the tree and field 2 with the
  parent of the new commit. The commit of `--inherit-relateds` takes no part in
  the compare. The rules:
  - The compare always covers field 2. A run with no attachment option over a
    parent that has attachments writes a commit with none. A compare only when
    an attachment option is present was rejected, because it hides the removal
    of the attachments.
  - The compare is a compare of sets, so a field 2 of another writer that is not
    sorted can be equal. A field 2 with a duplicate name or a checksum that is
    not 32 bytes is never equal, and the run writes a commit. An error in this
    case was rejected, because a new commit repairs the branch.
  - The command reads field 2 from the commit object of the parent alone. A
    supplement of the parent is not an attachment, and a defective
    `ostrya.related` of the parent does not fail the run.
  - `Transaction::check_attachments` runs before the compare, so a given or an
    inherited attachment that is absent or partial is refused also when nothing
    changed. A check after the compare was rejected, because a bad attachment
    then fails only after the ingest.
  - With `--generate-composefs`, the command builds the image for the compare
    only when the trees are equal, and the write takes the same image. A build
    before each compare was rejected, because `--bootable` then refuses a tree
    with no kernel only after the build.
  - The compare is in `ostrya-cli`. The library has no call for it: a caller
    reads `Commit::related`.
- A local prune roots on the commits that field 2 and `ostrya.related` of each
  reached commit name. The walk treats each such commit as a root of its own, at
  the global bound of the run.
- The prune reads field 2 of each commit that it reaches, an attachment
  included. So it keeps the commits that a nested attachment names, with no
  warning. The full set of attachments of each kept commit stays in the
  repository.
- Supplements are recursive in the local prune: the prune reads `ostrya.related`
  of each commit that it reaches, a supplement included. `Repo::add_supplement`
  can make a cycle. The walk reads the fields of each commit one time, so a
  cycle ends the walk.
- A related entry that names a commit that the repository does not hold gives no
  error, and the walk reads nothing below it. The prune keeps the name of that
  commit, as it keeps the name of an absent parent within the bound. So it keeps
  the `.commitmeta` of that commit if the store holds it.
- A prune that reads a defective related value gives a warning and continues.
  The warning names the commit, the field, and the reason. The defective value
  or entry roots nothing, and the other entries of the field root as usual.
  `PruneStats::warnings` carries the warnings, and `ostrya prune` writes each
  one to standard error and exits 0. A nested attachment is not defective.
- The local prune parses a `.commitmeta` only if its bytes hold the key
  `ostrya.related` and its terminating NUL. In a serialized `a{sv}` dict, the
  key of each entry is a NUL-terminated string at contiguous bytes. So a file
  without these bytes has no supplements. The prune parses no such file, so such
  a file that does not parse gives no error. A file that holds these bytes gets
  the full parse. If it does not parse, it fails the prune before the prune
  deletes an object. These bytes in a value of another entry only cause the full
  parse. Three alternatives were rejected. A full parse of each `.commitmeta`
  was rejected. With it, the prune decodes the signature dict of each signed
  commit, and one defective file with no supplements stops each prune. A lookup
  of the one key with no parse of the other values was rejected. It accepts a
  file whose other values do not parse. Its errors also differ from the errors
  of the other readers of detached metadata. A warning for a file that holds the
  key and does not parse was rejected. With the warning, the prune continues and
  deletes supplements that nobody can read.
- The bucket prune roots on field 2 alone. It reads field 2 from the bytes of
  each commit object that it reads, so the field gives no extra request. It
  reads no `.commitmeta`, so a supplement in a bucket repository stays only if a
  ref or another root keeps it. The bucket prune gives the warning of a
  defective field 2 entry in `BucketPruneReport`, and `ostrya remote prune`
  writes each one to standard error. A bucket prune that also reads the
  `.commitmeta` of each commit that it reaches was rejected: it sends one more
  `GET` for each such commit.
- A pull from a remote and a local pull take the full set of attachments of each
  commit that they read, the parents that their depth takes included, as the two
  bullets above state. Field 2 is in the signed commit, so the pull is complete
  with no option. Field 2 also binds each attachment to its checksum in a commit
  that the signature policy covers, so the pull checks no signature of an
  attachment. An attachment that is also a target, a parent that the depth
  takes, or a commit of a chain of static deltas gets the check of that role.
  The pull requests and copies no `.commitmeta` of an attachment that the
  repository holds complete. The pull takes each attachment at depth 0, with no
  parent: an attachment is a runtime need of the commit, and its history is not.
  A prune of the destination accepts the missing parents, as after a pull with a
  small depth. An attachment gets no ref. A commit-only pull and a pull with
  subpaths take no attachment. An attachment that neither the repository, a
  localcache repository, nor the remote (the source of a local pull) holds fails
  the pull, and the pull moves no ref. A local pull finds each such failure
  before its transaction opens. Two alternatives were rejected. A pull that
  follows each attachment at the depth of the pull was rejected: it takes the
  history of each attachment, which no commit needs. A pull that checks the
  signatures of each attachment was rejected: field 2 is in the signed commit,
  so the attachment is bound by its checksum, and a signature on the attachment
  adds no trust.
- A pull looks for a static delta of each attachment of its own. After the pull
  reads the commits that name the attachments, it looks for a delta of each
  attachment that it does not hold complete. The `from` is the entry of the same
  name in field 2 of the commit that the local ref of a target names before the
  pull, the paired entry, so an update of an attachment goes from the attachment
  that the client runs. The pull takes the first paired entry that it holds
  complete, in the order of the targets, and takes the from-scratch delta only
  if it holds no paired entry complete. A pull from a remote looks for the
  deltas of each level of attachments after the run of the level above. An
  attachment X of a later level that an attachment D of the level above names
  takes its paired entry from the `from` of the delta of D: the entry with the
  name of X in D, in field 2 of that `from`. The pairs follow the order of the
  attachments of the level above, and a D with no `from` gives X no pair. So an
  update of the chain Rootfs -> Container -> Container Details goes from the
  details that the client runs. The requirement of static deltas applies to each
  attachment. With a list of static deltas, the pull takes one entry of the list
  to the attachment. The search checks no signature of the superblock: the parse
  compares the checksum of the commit that the superblock carries with the
  checksum in field 2. Three alternatives were rejected. A change to the delta
  format, so that the delta of a target also carries its attachments, was
  rejected: the tool writes and reads the format, and a delta of each attachment
  keeps it. No paired entry for an attachment of a later level was rejected: a
  remote with no summary then gives the from-scratch delta, which sends the
  whole tree of the attachment on each update, also when the client holds the
  previous version complete. A search that verifies the superblock of the delta
  of an attachment under the policy of the pull was rejected: the superblock
  gives the attachment commit, and field 2 of the signed commit names that
  commit by its checksum, so a signature on the superblock adds no trust.
- A pull from a remote requests the superblock of the delta of each attachment
  one time. The search writes each superblock to one temp file after the digest
  check, and the commit that it carries after the parse. A failed check fails
  the pull, so the file holds checked bytes. The pull keeps on the heap the
  fallbacks, the number of parts, and the ranges in the file of each delta. The
  step of the commit reads the commit from the file and takes the fallbacks.
  Just before the parts of a delta, a load step parses the superblock again from
  the file, and the run drops the parse after the last part. The application of
  the parts loads the jobs of at most two attachments at a time, the cap of the
  part fetches. Each level of attachments has a file of its own, and the pull
  removes it after the run of the level and before the search of the next level.
  So `tmp/` holds at most one such file at a time. The next level reads field 2
  from the commits that the run staged, and reads no record of the removed file.
  The search of each level reads the parse of the `ostree.static-deltas` map of
  the summary, or the list of static deltas, so the pull keeps it in memory
  until the run of the last level ends. The file has the limit of the record
  file of a chain, 1 GiB, and a level whose superblocks and commits of
  attachments pass it fails the pull, with one text at each level. After a
  search fails, the pull starts no further search. Four alternatives were
  rejected. One file for the whole pull, with one limit over all levels, was
  rejected: it keeps the records of each level after its run, although no later
  level reads them, and it fails a level that fits the limit alone. To request
  the superblock again at the start of its parts was rejected: it doubles the
  transfer of each superblock, and with no summary no digest checks that the
  second copy is the checked copy. A failure then also comes late in the
  transaction. To keep each parsed delta until the run ends was rejected: field
  2 of the commits that the remote serves sets the number of attachments, which
  has no cap, so the heap cost of the parsed deltas then has no limit. To keep
  the commit of each delta on the heap until the step of the commit was rejected
  for the same reason: the steps of the commits come after the search, so the
  heap then holds the commits of all the attachments.
- A push (`Repo::push`, `Repo::push_over_stream`, and `Repo::push_to_bucket`)
  sends the full set of attachments of each commit that it offers, at depth 0
  and with no ref, at each level. The push reads field 2 of each attachment that
  it reads, and takes the attachments that this field names. It continues one
  level at a time, until a level has no new attachment. It reads the commit
  objects alone, and no tree, and it reads each commit one time, also if two
  commits name it. The push reads the full set from the local repository before
  the negotiation of the commits. The one commit `Have` offers the full set, and
  the push walks the trees of the commits that the server lacks alone. An
  attachment in the full set that the local repository does not hold or marks
  partial refuses the push, also below an attachment that the server holds. The
  error names the commit that first names the attachment. By the write rule
  above, this occurs in a damaged repository, or in a repository that the
  `ostree` command wrote. A defective entry of field 2 of an attachment refuses
  the push, and the error names that attachment. The push finds each refusal
  before the first upload. With a depth, the push resolves each attachment
  before it writes a byte. With no depth, the history of the offer ends at the
  server tip, which the push knows only after `HelloReply`, or under the writer
  lock of a bucket. So the push resolves the attachments of the source commits
  first, and the attachments of the offered history commits after the cut. It
  checks the format of field 2 of each commit of its walk, from the bytes that
  it already read. One `Have` for each level was rejected. It reads field 2 of
  the commits that the server lacks alone, and the protocol allows it, but it
  adds one round trip for each level. It also makes a second path next to the
  export, which has no negotiation and must read the full set. Two more
  alternatives were rejected. To leave each check to the receiver was rejected:
  a push to a bucket repository has no receiver, and the client can refuse
  before it sends an object. To resolve the attachments of the whole local
  history with no depth was rejected: the push then reads the attachments of
  commits that it does not send. The one-way export (`Repo::export_stream`)
  sends the full set of attachments of each new commit by the same rules, and
  reads it on the same path. It does no negotiation, so it sends an attachment
  that the receiver holds, and it finds each refusal before it writes the first
  byte. A receiver that holds an attachment with a partial-commit marker refuses
  the stream, also though the stream carries the whole tree of the attachment.
  The sender completes such an attachment with an update that takes it as a new
  commit.
- A server commit of `Repo::push_onto` and `Repo::push_onto_over_stream` keeps
  field 2 of the local commit. The client sends the full set of attachments of
  the local commit as a mirror push does, at depth 0 and with no ref, and it
  sends the `.commitmeta` of each attachment that the server lacks. The server
  merges that dict with no signature, under `[ex-ostrya] keep-detached-related`.
  The client resolves the full set under the repository lock before the session
  opens, and refuses an attachment that the local repository does not hold or
  marks partial with `Error::InvalidRelations`. The first `Have` round offers
  the tree of the server commit and the commit of each attachment. A second
  round offers the objects of the trees of the attachments that the server
  lacks, which the first round did not offer. It runs only if there is such an
  object. The client sends no supplement and no `.commitmeta` of the local
  commit. A server commit has no commit object of the client, and the server
  signs it with its own keys. The client also refuses two entries of field 2 of
  the local commit with one name, or entries out of order by name, because the
  server sorts field 2 and refuses two entries with one name. Field 2 goes in a
  new member `a(say)` of the `server-commit` value, before the options dict. A
  key in the options dict was rejected: a server of 0.16.0 ignores a key that it
  does not know, so it writes a commit with an empty field 2, which has other
  bytes than the client asked for. With the new member, a server of 0.16.0
  refuses a server commit of 0.17.0 with `protocol`. This was accepted because
  0.17.0 was not released when the member changed. `ostrya push-tree` has no
  local commit, so its server commit has an empty field 2, and it takes no
  option that names attachments.
- The receiver of a push session and of a one-way stream checks the attachments
  of each commit that it stages, the staged parents of a new commit included. It
  also checks a new commit that it holds with a partial-commit marker, because
  the session completes the tree of that commit and removes its marker. For the
  same reason, an attachment that is a new commit counts as complete. Each other
  attachment must be staged or held complete. An attachment can have attachments
  of its own. A staged attachment is a staged commit, so the receiver checks its
  attachments too, at each depth. For an attachment that the receiver holds
  complete, it reads field 2 from the commit object, and checks each attachment
  that this field names by the same rules, one level at a time, until a level is
  empty. A new commit that the receiver holds complete gets the same check: its
  field 2 comes from the commit object that the session reads for the update.
  The walk reads the commit objects alone, each one time, and reads no tree. An
  attachment below them that the session did not stage and that the receiver
  does not hold is `missing-objects`, together with the absent attachments of
  the other levels. An entry below a held attachment that names a staged commit
  or a new commit passes, and the walk does not read that commit: the entries of
  its field 2 are in the first level. The receiver refuses with `internal` a
  held attachment or a held new commit with no partial-commit marker whose field
  2 does not decode, or holds an entry with an empty name or with a checksum
  that is not 32 bytes. An attachment check that reads nothing below a commit
  held complete was rejected: a repository that the `ostree` command wrote can
  hold a commit complete with its own attachments absent. The receiver checks no
  signature of an attachment and adds no server signature to it. An attachment
  that is also a new commit gets the check and the signatures of its own updates
  alone. The checksum of an attachment is in field 2 of a commit of the session.
  A new commit is that commit, or binds it through the parent checksums of its
  history, and the signature rules cover the new commit. The receiver checks
  that the bytes of each object hash to the checksum that names it. An
  attachment that only a staged commit outside each history names is bound to no
  new commit, and no ref update of the session reaches it. A staged parent gets
  no check and no signature, also when a field 2 names it. The receiver merges
  the incoming dict of a staged attachment into the stored dict, as for each
  other staged commit. A later pull can take the attachment as a target, and
  that pull needs the signatures. So under `verify`, a client can store a dict
  with signatures that no key trusts on a staged attachment. The server drops a
  detached metadata dict for a commit that it holds, that the session did not
  stage, and that no update names, if field 2 of a commit of the session names
  that commit. Field 2 of a held attachment below the session can also name it.
  A session that stages R of the chain R -> C -> D can carry the dict of D to a
  receiver that holds C and D. Field 2 of R names C alone, and field 2 of C
  names D. So if a dict stays unnamed after the commits of the session, the
  server reads field 2 of the held attachments, one level at a time, until each
  dict is named or a level is empty. It reads the commit objects alone, each one
  time. The server writes and merges nothing from the dict. The one-way export
  sends such a dict, because it does no negotiation. A refusal of the dict was
  rejected: it refuses each second export of an attachment with a `.commitmeta`
  to one receiver. A merge of the dict was rejected: the server held the
  attachment and its dict before the session, and no rule of the session covers
  a change to them. A dict for each other commit that the session did not stage
  and that no update names stays `protocol`. A `Commit` message that lists the
  attachments of the push was rejected. The attachments are in the signed
  commits, so a list in the message adds a second source that can disagree with
  them. A receiver that checks the signatures of a staged attachment and signs
  it, under the rules of the updates that name it, was rejected: a new commit
  binds each attachment of its history by its checksum, so a signature on the
  attachment adds no trust.
- The fsck (`Repo::fsck` and `ostrya fsck`) reports each attachment of a commit
  that it checks that is absent, partial, or defective, in
  `FsckReport::attachment_errors`. The run reads field 2 from the read of its
  object walk, and classifies each entry against the state after its own
  findings: an attachment that the run deletes is absent, and an attachment
  whose tree the run finds incomplete is partial. An attachment can have
  attachments of its own. The run also classifies an attachment as partial if
  the attachment has an absent or a partial finding of its own, and repeats this
  classification until no finding changes. In R -> C -> D with D absent, one run
  gives `Absent` on the entry D of C and `Partial` on the entry C of R. Each
  finding names the attachment one level below, and the finding on that
  attachment names the next level. The rule reads only the data and the findings
  that the run already holds. A `Defective` finding does not make the commit
  above it partial: the checksum of the attachment covers its field 2, so a pull
  gives the same entry again. Under `mark_partial` and `mark_attachments`, the
  run marks the commit of an absent or a partial attachment as partial. The
  marks reach each commit above a broken attachment, so a later pull of the top
  commit repairs the full set. A pull cannot repair a defective entry, so it
  gets no marker. A new finding kind that names the bottom commit was rejected:
  `FsckAttachmentErrorKind` is not `#[non_exhaustive]`, so a new variant breaks
  each exhaustive `match`, a diamond can reach more than one bottom commit, and
  the kind needs a new text and a new path in the bucket fsck. One level for
  each run was rejected: a chain of depth n then needs n runs before a pull of
  the top commit repairs it. `mark_attachments` is a separate switch, because a
  caller can accept a commit whose attachments are absent and still need the
  marks of absent objects. A pull walks the tree of a commit only when the
  commit is marked partial. One enum in place of `mark_partial` was rejected: it
  removes the field `mark_partial`, so it breaks each caller that sets the
  field, also a caller that starts from `..FsckOptions::new()`. The field
  `mark_attachments` breaks only a caller that builds the struct with a full
  literal. Public marker functions were rejected: the marks are on disk before
  `Repo::fsck` returns, so a caller cannot filter the findings first. The marks
  of this check do not change the other findings of the run. The bucket fsck
  gives the same findings as `attachment` findings, reads an attachment as
  partial if the bucket holds its partial-commit marker, applies the same rule
  to an attachment with an absent or a partial finding of its own, and writes no
  key for them in a repair. A run with the repair classifies each entry against
  the markers and the commit objects after the repair, as the local run does, so
  its findings describe the bucket that the run leaves. A run with no lock reads
  each absent attachment again, as it reads a missing object again. If the read
  makes an `Absent` finding a note, the run drops each `Partial` finding that an
  attachment below it gives, when no `Absent` or `Partial` attachment error
  stays on that attachment, and repeats until it drops no finding. It uses the
  findings alone and sends no new request. The tool reports no finding for field
  2 and exits 0, so the exit status of `ostrya fsck` over such a repository is a
  divergence. To pass a commit whose attachment is absent was rejected: the
  commit is not complete, and each other operation of the port refuses it. To
  mark the commit of a defective entry was rejected: a pull of the commit gives
  the same entry.
- No transfer follows a supplement. A pull, a push, and the one-way stream move
  `ostrya.related` as any other detached metadata key, under the switch of the
  destination, and fetch no commit that it names. A build cache needs the refs
  of its sources, and not only the commits. A distributed build cache mirrors
  the refs of its supplements with the existing pull and push.
- `[ex-ostrya] keep-detached-related=false` makes each transfer into the
  repository drop `ostrya.related`: a pull, a pull-local, a receive, and a push
  to a bucket. The repository that stores the dict reads its own switch, and a
  push to a bucket reads the `config` of the bucket. A distribution repository
  sets `false`, so the supplements of a builder do not go to the clients. A
  local write ignores the switch: a commit write and the add API always store
  the key, because the owner of the repository writes the value. A pull, also a
  pull-local and a pull through a static delta, and a push to a bucket replace
  the whole stored `.commitmeta` with the dict that the switch leaves, so a
  stored value stays only if that dict is empty. A receive merges the incoming
  dict into the stored dict, so a stored value stays. An option of the sender
  was rejected: the rule belongs to the repository that stores the dict, and a
  sender that does not set the option stores the key against the rule of the
  destination.
- The switch is the one rule that drops a detached metadata key in a transfer.
  `[ex-ostrya] detached-metadata-exclude`, a list of keys to drop, was removed
  with no alias and no refusal. The config reader ignores an unknown key, so a
  config that sets it gets no filter and no message. `DetachedMetadataFilter`
  and each option field that took it were removed too: `PullOptions`,
  `RepoPushOptions`, `ExportStreamOptions`, `ReceivePolicy`, and `StreamPolicy`
  carry no filter. The one key that a distribution repository must not keep is
  `ostrya.related`, and the destination reads its own switch, so the sender
  needs no option. A list of keys to drop lets a fault span two configs: if an
  upstream drops a key and a downstream roots on that key, the downstream prune
  deletes the commits that the key kept, and no call reports it.
- A config key that names more metadata keys with commit checksums was rejected.
  A reader then needs the repository config to find the related commits, and one
  dict is valid in one repository and not valid in another. If an upstream drops
  a key from the detached metadata and a downstream roots on that key, the
  downstream prune deletes the commits that the key kept, and no call reports
  it.

## The weak refs of a prune

`PruneOptions::weak_ref_filter` holds one callback for the refs of each space.
The callback gets a `Ref` and the commit of the ref, and returns `true` for a
strong ref:

- `Ref::Local` for a ref under `refs/heads`, with its name.
- `Ref::Remote` for a ref under `refs/remotes`, with the remote and the name.
- `Ref::Collection` for a ref under `refs/mirrors`, with the collection id and
  the name. The id is never the `[core] collection-id` of the repository, so
  each `Ref` that the callback gets is canonical ("The ref syntax").

The rules of the classification:

- A local ref or a remote ref gets a `Ref` when its listed name maps back to the
  file that the listing read. A mirror ref gets a `Ref` when the part of its
  path before the first `/` passes `is_collection_id` and is at most 255 bytes,
  and the rest passes the ref-name rule. Each other ref is strong and never
  reaches the callback. The classification reads no file: the ref listing of the
  run already reads `refs/mirrors`.
- A ref under `refs/mirrors/ID/` of the `[core] collection-id` of the repository
  is a strong ref with no name. The classification reads the own id from the
  config that the handle read at the open. The ref roots the walk, never reaches
  the callback, and takes the bound of a ref that no list names: the global
  bound, or no bound under a non-empty `only_branch`. No value of `only_branch`
  or `retain_branch_depth` selects it, and the run never deletes it. "The own
  collection id" states the rule.
- `only_branch` and `retain_branch_depth` hold `Ref` values. The run maps a
  value `@OWN:NAME` of the own id to the local ref `NAME`, and selects a ref by
  a value equal to its `Ref`. A ref that gets no `Ref` takes the bound of a ref
  that no list names. Each run, the `static_deltas_only` run too, reads each
  `only_branch` value from the ref store with `Repo::resolve_ref_tip` before it
  takes the lock. The run does not read a value as a full checksum, as an
  abbreviated checksum, or with a `^` suffix. A value that no ref has as its
  name, for example a checksum, fails the prune with `Error::RefNotFound`. A
  value that fails the ref-name rule, for example `main^`, fails the prune with
  `Error::InvalidRefspec`. After a refusal the run removes nothing. A ref that
  the ref listing does not give, for example through a symlink that the port
  does not write, selects nothing.
- A weak collection ref follows the rule of each weak ref. It survives when the
  walk reaches its commit over a `parent` edge, an attachment in field 2, or a
  supplement in `ostrya.related`. A strong ref on the same commit keeps it too.
- `PruneStats::deleted_refs` names each deleted weak ref as a `Ref`. It is
  sorted with `sort`, by the derived order of `Ref`: the local refs first, the
  remote refs next, and the collection refs last, each by its parts in byte
  order. Under `no_prune`, the list names what a run deletes, and the run
  deletes nothing.
- One helper deletes the weak refs of each space.
  `delete_matching_refs_blocking` takes a key and a closure that gives the path
  of each key. One blocking hop and one set of `fsync` calls cover the refs
  under `refs/heads`, `refs/remotes`, and `refs/mirrors`, with one
  compare-and-delete guard.
- The ref listing of the prune follows no symlink: a symlink at `refs` or at
  `refs/heads`, `refs/remotes`, or `refs/mirrors` fails the listing with
  `Error::InvalidFormat` before the run deletes anything, also in a `no_prune`
  dry run. Before the first unlink, the helper reads the type of each ref to
  delete one time with `openat2`, `RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS`.
  A ref whose path passes through an alias, for example after a symlink is put
  above it during the run, fails the prune with `Error::RefNotWritable`, reason
  `passes through an alias`. The ref deletion comes before the commit deletion
  and the sweep, so the run then deletes no ref and no object. A `no_prune` dry
  run runs the same check and fails with the same error, and it deletes nothing.
  The open has no fallback. On a kernel without `openat2`, the prune fails.
- An emptied `refs/mirrors/ID/` directory stays, as an emptied directory under
  `refs/heads` does.
- The `ostrya` command builds the filter from the key `[ex-ostrya]
  gc-weak-references`, which `RepoConfig::gc_weak_references` reads as a
  `ReceiveSelector`. The filter marks each ref that the selector selects weak,
  with the `[core] collection-id` of the repository as the own id. `Repo::prune`
  reads no config key for the filter, so a library caller keeps full control of
  it. `ostrya prune` applies the key when the roots are the refs alone:
  `--refs-only`, `--only-branch`, `--retain-branch-depth`, or
  `--keep-younger-than`. In these runs it also sets `refs_only`, which changes
  no root. Each run reads and checks the key, so a bad value refuses each prune
  before it deletes anything. `RepoConfig::gc_weak_references` refuses a value
  with no pattern without `!`, so an empty value and a list of exclusions alone
  are bad values. `ostrya remote prune` does not read the key, because the prune
  of a bucket refuses a weak ref filter.
- `PruneOptions` and `PruneStats` have no `#[non_exhaustive]`. With the
  attribute, no other crate can use `..PruneOptions::default()`, and the
  `ostrya` command uses it. A new field in either struct takes a minor version
  before 1.0.

These alternatives were rejected:

- A flat string with a prefix for each space, for example `mirrors:ID/NAME`.
  Each callback must parse the string again to find the space, the id, and the
  name. A substring test still matches refs of more than one space. A remote ref
  `REMOTE:NAME` in such a string carries two `:` separators.
- A second filter field for the collection refs. A caller that applies one rule
  to each space then writes the rule two times. The `Ref` gives the same split
  in one callback.
- A location type of the prune alone. The API then has two types for one ref,
  and a caller converts between them. Each public API that names one ref takes a
  `Ref` ("The ref syntax").
- A mirror ref of the own collection id as a `Local` ref. `Ref::Local` names
  `refs/heads/NAME`, and the mirror ref is a different file. Both files can
  exist and name two commits, so the callback gets one `Ref` for two refs.
- A mirror ref of the own collection id as a weak `Collection` ref. The readers
  of the port ignore such a ref, so a caller has no use for it, and a filter
  that marks each ref weak then deletes a ref that the port did not write. A
  strong ref keeps the commit, and the operator removes the ref by hand.
- A list of refspecs for the local and the remote refs, and a second list for
  the collection refs. No refspec maps below `refs/mirrors`, and the form
  `ID:NAME` reads as the refspec of a remote named `ID`. One list of `Ref`
  values names the refs of each space.
- A selection by the listed name of a ref, with the path `ID/NAME` for a mirror
  ref. The name `ID/NAME` is also a valid local ref name, so one value selects
  two refs.
- A read of `[ex-ostrya] gc-weak-references` in `Repo::prune`. A library caller
  then cannot give a filter of its own that the key does not change.
- An empty value or a list of exclusions alone that selects each ref that no
  exclusion matches, as `pull-branches` and `push-branches` read it. An empty
  value then marks weak each ref that gets a `Ref`. Only the mirror refs of the
  own collection and the refs that get no `Ref` stay strong. `prune --refs-only`
  then deletes each weak ref whose commit the walk does not reach, and each
  object that no root reaches.
- The key in a plain `ostrya prune`, with `refs_only` set. Each commit in the
  store then stops being a root, so the key changes which objects a plain prune
  keeps.
- A resolve of each `only_branch` value as a revision, as `Repo::resolve_rev`
  does. A hex branch name, for example `cafe`, then goes to the
  abbreviated-checksum lookup first. If two commits start with `cafe`, the prune
  fails with `Error::AmbiguousRefspec`, and the ref `cafe` is never read. A
  value that resolves only as a revision, for example `main^` or a checksum,
  selects no branch, so the run accepts a value that has no effect.

## The unbound collection pull

`CollectionPullOptions::allow_unbound` is one `bool` switch of
`Repo::pull_collection`. The default is `false`. The rules:

- With `true`, a tip passes the collection-binding check when the commit
  metadata has no `ostree.collection-binding` key. The switch applies to this
  case alone.
- A tip whose binding names another collection fails with either value. A tip
  whose binding value is not a string fails with either value.
- The switch does not change the ref binding check, the check of the listed
  timestamp, or the timestamp check. A tip with no binding of either kind
  passes. A tip whose ref binding does not hold the ref fails.
- `Repo::pull_collection` refuses `PullFlags::DISABLE_VERIFY_BINDINGS` with
  either value.
- The `ostrya` command does not set the switch.

The switch is for content-addressed refs that carry no binding. A binding in the
commit object gives one content a different commit for each collection id.
Without a binding, one commit serves each collection that names the content.

These alternatives were rejected:

- A collection pull that takes `PullFlags::DISABLE_VERIFY_BINDINGS`. The flag
  also turns off the ref binding check, and the collection pull keeps that
  check.
- A check of the content of the commit against the name of its ref, in addition
  to the ref binding check. The pull has no rule that maps a name to content.
  The caller checks the content after the pull.
- A binding value that is not a string, read as an absent key. A malformed
  binding is a binding. The presence test of the ref binding check refuses a
  value of the same shape.

## The origin of a pull

The origin of a pull is the place that the pull reads: a local repository, an
HTTP address, an ssh address, or an `s3://` address. One crate-internal
resolver, `resolve_origin`, gives the origin of a remote. It runs
`local_pull_path`, and gives the path of a local repository for a `file:`
address. For each other address, it runs `resolve_pull`, and gives the endpoint.
`Repo::pull`, `Repo::remote_fetch_summary_with`, and the candidates of
`Repo::pull_collection` call this resolver. The rules:

- `resolve_pull` refuses a valid `file://` address with `Error::Pull` before it
  reads a file, because a local repository has no endpoint. The message names
  the remote, does not show the address, and states that `Repo::pull` reads it.
- `endpoint::pull_address_kind` gives `AddressKind::Local` for a valid `file://`
  address, and `endpoint::pull_address_is_s3` gives `Some(false)`. `ostrya pull`
  reads the kind before the pull, and selects the statistics line and the
  progress line with it.
- `Repo::remote_fetch_summary_with` opens the local repository in the strict
  open mode of `Repo::open_at_strict`, and reads `summary.sig` and then
  `summary` at its root through the file system, with the cap of the summary.
  The open reads `config` and opens `objects`, and reads no remotes directory of
  the source. So a malformed `.conf` file in a remotes directory that the config
  of the source names fails nothing, and the config of the source cannot make
  the open read another directory. An absent file is `None`. So `ostrya remote
  refs` and `ostrya remote summary` read a remote at a `file://` address. The
  call does not check the signature, as over HTTP.
- The candidates of `Repo::pull_collection` take the same resolver, so a
  `file://` candidate is a local candidate ("The local candidate of a collection
  pull").
- `Repo::pull` reads a local repository with the local import of
  `Repo::pull_local`, as the next list states.

`Repo::pull` of a remote at a `file://` address:

- The pull refuses a push field and each field of another transport in
  `PullOptions::overrides` before it opens the source. Then it reads the trust
  of the remote with `PullTrust::for_pull`, as for an endpoint, and opens the
  source in the strict open mode. The source can have each repository mode.
- The names take the rules of a pull over HTTP: ref names, `@ID:NAME`,
  `NAME@CHECKSUM`, and `CHECKSUM`. With no name, the pull reads `branches` and
  `pull-branches`, or each ref of the summary under `MIRROR`. So `ostrya pull
  REMOTE NAME` takes the same names over `file://` and over HTTP.
- The name resolution is the logic of the HTTP pull. It reads a ref file through
  a reader with two forms: the ref files that a remote serves, and the ref store
  of the source, which the ref read of `Repo` reads. That read follows an alias.
  The local import reads `summary` of the source at most one time, and parses it
  at most one time. It reads `summary` unless each name is a commit operand. It
  reads `summary.sig` only if the source has a `summary`, and then only if the
  trust checks the summary or a `MIRROR` pull of every ref that writes refs
  copies the files. It checks the files under the trust before the parse. The
  collection id and `indexed-deltas` of the source come from its config.
- The ref read is the ref read of a pull, which the next list states.
- The pull writes the refs of a pull over HTTP of the same remote:
  `refs/remotes/REMOTE/REF`, or the collection ref of `@ID:NAME`. Under
  `MIRROR`, the place has no remote name. A `MIRROR` pull of every ref that
  writes refs copies `summary` and `summary.sig` of the source, with the method
  that the HTTP pull calls.
- The binding checks are the checks of a pull over HTTP. The collection-binding
  check of a `CHECKSUM` operand reads the key `collection-id` of the remote
  section, and not the `[core] collection-id` of the source. The timestamp check
  of the options applies.
- If the trust checks the signatures of the commits or of the summary, the pull
  adds `PullFlags::UNTRUSTED`, as a local candidate of a collection pull does. A
  summary policy alone turns the flag on.
- The import, the static delta rules, the `localcache_repos` rules, and the
  counts are those of `Repo::pull_local`. The pull reads no
  `PullOptions::progress` and no `max_outstanding_fetches`. `ostrya pull` prints
  the statistics line of `pull-local` with each count, zero included, and the
  line of a fetch under `--require-static-deltas`, as the tool does.
- With `PullOptions::subpaths`, the local import walks each tree with the
  `Subpaths` and the `Scope` of the HTTP walk. It imports the commit, its
  `.commitmeta`, the root dirtree and dirmeta, the dirtree and the dirmeta of
  each directory on the path to each subpath, and each object below each
  subpath. It imports no other object. It walks a dirtree that two subpath
  positions reach under the union of their scopes, as the HTTP walk does. It
  follows no attachment, counts each object as an imported object, and writes
  and removes the `.commitpartial` markers with the rule of the remote pull. For
  each case of `conformance/cli-behavior.md`, "The subpath over `file://`", the
  `ostree` command imports the same objects and writes the same markers. A
  dirtree that two subpath positions reach under different scopes, in one commit
  or in two commits of the chain, is a difference. The `ostree` command walks
  such a dirtree one time: for `--subpath=/x/ --subpath=/y/x`, where `/x` and
  `/y/x` have the same content, it imports no file of `x`, and the port imports
  the file (`conformance/cli-surface.md`, "P2", `pull`).
- A subpath pull reads a static delta only under `require_static_deltas`, as
  `Repo::pull_local` does. The `ostree` command also reads no delta for
  `--subpath` over `file://` without `--require-static-deltas`.
- `Repo::pull_local` refuses a subpath, because the `pull-local` command of the
  `ostree` tool has no `--subpath`.

Each pull reads the commit of a named ref with one rule. The rule applies to
`Repo::pull` over HTTP, ssh, `s3://`, and `file://`, and to `Repo::pull_local`:

- The ref read is summary first. With a summary, the commit of a named ref comes
  from the summary, also when the ref file names a newer commit, as the `ostree`
  command reads it.
- With the summary verification on (`gpg-verify-summary` or
  `sign-verify-summary`, from the remote or from the options), the checked
  summary is the list of the refs of the source. A ref that it does not list
  fails the pull with `Error::RefNotFound`, and the pull reads no ref file. This
  holds for a name of `branches` and for `@ID:NAME` too. A source with no
  `summary` or no `summary.sig` fails the check.
- With the summary verification off, a ref that the summary does not list, and
  each ref of a source with no summary, comes from the ref file.
- A commit operand reads no summary and no ref file.

`Repo::pull_collection` keeps the probe rules of its candidates ("The local
candidate of a collection pull").

`Repo::pull_local` reads its names with the same rule:

- A plain name is a ref name. The pull refuses `REMOTE:NAME`, a `^` suffix, and
  a name outside the ref-name rule with `Error::InvalidRefspec` and the name as
  given. The refusal comes before the pull reads the source, also when the pull
  writes no ref. An abbreviated checksum is a ref name. `REMOTE:NAME@CHECKSUM`
  stays a commit operand.
- `@ID:NAME` reads field 0 of the summary if the summary states the collection
  id `ID`, else the collection map of the summary, else the ref file:
  `refs/heads/NAME` if the collection id of the source is `ID`, else
  `refs/mirrors/ID/NAME`. The collection id of the source is its `[core]
  collection-id`, else the `ostree.summary.collection-id` of the summary.
- With no name, the pull takes each ref under `refs/heads` of the source, and
  reads the commit of each one by the rule. The pull gets the names from the
  entries of `refs/heads`, and opens no ref file to get a name. So under the
  summary verification, the pull reads no ref file.
- The ref read follows an alias. A ref file that is larger than 4096 bytes, a
  symlink on the path of a ref file, an entry that is not a regular file, and an
  alias that breaks the alias rule fail the pull with an error that names the
  path under the repository. A ref file that is not UTF-8 or that holds no
  checksum fails the pull with an error that does not name the path. A ref path
  that passes through a file holds no ref.
- The pull reads and parses `summary` unless each name is a commit operand, also
  with the summary verification off. A `summary` that is a symlink, a FIFO,
  larger than 64 MiB, or malformed fails the pull.

These alternatives were rejected:

- A read of the ref file for a ref that a checked summary does not list. No
  signature covers the ref file, so the pull then takes a commit that the policy
  does not check.
- The revision forms of `Repo::resolve_rev` for a name of `Repo::pull_local`:
  `REMOTE:NAME`, a `^` suffix, and an abbreviated checksum. A summary cannot
  list them, and the `ostree` command refuses `REMOTE:NAME` and the `^` suffix.
- An `Endpoint::Local` variant in the public `Endpoint`. A local repository has
  no session, and each consumer of `Endpoint` then needs an arm that refuses it.
- A test of the address in each caller. The rule then has a copy in each caller.
- A `file://` scheme in the HTTP client. "The local candidate of a collection
  pull" states the reason.
- A resolution of the names of a `file://` pull before the local import, with
  the targets as its input. The summary of the source is then read and checked
  in one function and parsed in another, and the copy of a mirror pull needs the
  bytes in a third.
- The `[core] collection-id` of the source for the collection-binding check of a
  `CHECKSUM` operand, as the `ostree` command reads it. The check then differs
  from the check over HTTP for the same remote section.
- The open of the source with `Repo::open`. The open reads the remotes directory
  of the source, which the fetch of the summary and the local candidate do not
  read.

## The local candidate of a collection pull

`Repo::pull_collection` takes a remote whose `pull-url`, or else `url`, is a
`file://` address as a local candidate. The rules:

- The address is `file://` followed by an absolute path, taken as written. A
  host part (`localhost` too), an empty path, and `%`, `?`, or `#` in the path
  are config errors, which stop the pull before its first request.
- The probe opens the repository at the path in the strict open mode of
  `Repo::open_at_strict`, and reads the refs of the collection with the rule of
  `Repo::list_collection_refs_in`. The open reads no remotes directory of the
  source, as for the fetch of a summary ("The origin of a pull"). The timestamp
  of each ref is the timestamp of the commit that the probe pins. Under a
  summary policy, the probe reads the refs and their timestamps from the
  verified summary of the source, as over HTTP.
- `Repo::list_collection_refs_in` reads under one `ReadAccess`: an anonymous
  client under the implicit client groups of the collection id of the
  repository. Each repository handle builds this access one time, at its first
  use, and the clones of the handle share it. The summary write and the S3 push
  read under the same value of the handle. The access gives the rule of the
  target of an alias: a target under `refs/remotes/`, or under a directory of
  `refs/mirrors/` whose name fails the collection-id rule, gives no ref. It also
  gives the rule of the collection id of the repository and the shape of the
  walk.
- The pull from the candidate is the local pull of `Repo::pull_local`, at the
  commits of the probe, with the trust of the remote, the binding rules of the
  collection pull, and the timestamp check of the options. It reads each tip
  commit from the source, and checks it against the listed timestamp of the
  probe, as over HTTP. Under a summary policy, it takes the `summary` that the
  probe read and checked under the trust of the remote, as the pull from a
  remote candidate does. It reads the `summary` and the `summary.sig` of the
  source one time.
- The probe keeps no commit bytes for the pull. Under a summary policy, it keeps
  the bytes of the checked summary for the pull. Without a summary policy, it
  reads each tip commit for its timestamp, and drops the bytes before it reads
  the next commit. A commit is named by its hash. In a source that does not
  change, a second read of a tip gives the same bytes. The check of the listed
  timestamp finds a tip commit whose timestamp changed between the probe and the
  pull. Under `PullFlags::UNTRUSTED`, the pull hashes the read of each tip
  commit before the checks, and a tip commit that does not hash to its name
  fails the pull with `Error::ChecksumMismatch` before the check of the listed
  timestamp. The second read of each tip commit without a summary policy is the
  cost of this design.
- The client groups of the source do not apply. The file permissions are the
  access.
- Each error of the open and of the probe skips the candidate.
- The probe of each candidate, local or remote, skips a listed ref whose name
  fails the ref-name rule, for example `refs/heads/origin:main` under the
  collection id of the source. The other refs of the candidate stay in the
  selection. The probe reads no timestamp and no commit of a skipped ref.
  `CollectionPullEvent::RefSkipped` reports each skipped ref, to
  `CollectionPullOptions::on_event` of the pull and to the event callback of
  `Repo::remote_list_collection_refs_with`. `ostrya pull --collection` prints it
  as a warning.
- `Repo::remote_list_collection_refs_with` lists the refs of one remote through
  the same probe as the pull, and drops the timestamps. So without a summary
  policy, the listing of a local candidate reads each tip commit for its
  timestamp. A tip commit that the source does not hold then fails the listing.
  `Repo::build_ref_listing`, the listing of `ostrya serve` and `ostrya send`,
  fails the same way.
- A caller field of another transport is refused before the first request.
- With `PullOptions::subpaths`, the pull from the candidate imports the objects
  of the subpaths, follows no attachment, and keeps the markers, as `Repo::pull`
  from a `file://` address does ("The origin of a pull").
- The fetch of a summary reads a `file://` remote through the file system too,
  and `Repo::pull` reads it through the same local import. "The origin of a
  pull" states the rules.
- If the trust of the remote checks the signatures of the commits or of the
  summary, the pull from the candidate runs as under `PullFlags::UNTRUSTED`. It
  hashes each commit that it reads for the checks and each dirtree that it reads
  for the walk of the tree before it uses the bytes, and it hashes each object
  that it imports. A signature covers the commit, or the summary the checksum of
  the commit. The commit names its root dirtree, and each dirtree names the
  objects below it, so the hashes bind each imported object to the verified
  commit. Otherwise the flags of the caller apply.
- `CollectionPullStats::local` holds the counts of the pulls from local
  candidates, and `CollectionPullStats::stats` the counts of all pulls. When the
  pull fetched objects, and the local candidates imported objects and fetched
  nothing, `ostrya pull --collection` prints two lines: the statistics line of a
  fetch, and then the statistics line of `pull-local` with the counts of the
  local candidates. The content written of the first line excludes the part of
  the local candidates, so the two figures add up to the total. Each line has a
  form that the tool prints, and the import counts of the local candidates stay
  in the output. A local candidate that reads static deltas counts as a fetch,
  so its counts stay in the one line of a fetch.

The local pull already reads a source repository through the file system, with
hardlinks where the file systems permit them. So the collection pull sends a
local candidate there, and the HTTP client stays a client of `http` and `https`
alone.

These alternatives were rejected:

- A `file://` scheme in the HTTP client, for each pull. It is a second reader of
  a local repository, apart from the local pull, with the request and retry
  rules of a fetch that do not apply to a file.
- A decode of `%` escapes and a host of `localhost`, as RFC 8089 permits. The
  port does not link a URL parser in `ostrya`, and a parser written for this one
  form carries its own edge cases. A path as written, with a refusal of each
  other form, has no such edge case.
- The client groups of the source as the access of a local candidate. The groups
  govern `ostrya serve` and `ostrya send`. A process that reads the files of the
  source reads them with or without the groups.
- A second read of the ref files of the source at the pull. The probe pins a
  commit for each ref, so the selection and the pull agree. Without a summary
  policy, the probe reads each timestamp from the commit that it pins. Under a
  summary policy, the timestamps come from the verified summary, and the pull
  checks each commit against them.
- The flags of the caller alone for a candidate whose remote checks signatures.
  A signature proves the commit, and nothing proves the objects of its tree. A
  source on removable media can keep a signed commit and replace the bytes of an
  object under its name, and the pull then imports that object.
- A hash of each object of each local candidate. A builder on the same host that
  checks no signature then reads each object one more time. The link still saves
  the write and the disk space. The read removes most of the time that the link
  saves.
- A second read of each tip commit at the pull, without the check of the listed
  timestamp. The pull then can take a commit whose timestamp is not the
  timestamp of the selection.
- Kept bytes of each tip commit, from the probe to the pull, with a cap for each
  candidate. The kept bytes of all candidates stay in memory until the selection
  ends, so the peak grows with the number of candidates. The pull then needs
  rules of its own for a kept tip: no check of the listed timestamp, and a hash
  of the kept bytes before the hash of the import.
- A second read and check of the `summary` and the `summary.sig` at the pull of
  a local candidate. The pull then reads both files and checks the signature two
  times, and the second read can see a summary that the probe did not see. The
  pull from a remote candidate takes the summary of its probe, and the pull from
  a local candidate takes it the same way.
- One statistics line of a fetch with the sums, when the pull fetched objects
  and also imported objects from a local candidate. The line of a fetch has no
  import counts, so the output then drops the counts of the local candidates.
- One statistics line for each selected candidate. The tool never prints this
  form.
- The import counts inside the statistics line of a fetch. The tool never prints
  this form.
- A listing with no access: the crate-internal `select_refs` with an
  `Option<&ReadAccess>`, and `None` from `Repo::list_collection_refs_in`. The
  rule of the target of an alias, the rule of the collection id of the
  repository, and the shape of the walk are in the read access. A path with no
  access needs a copy of these rules.
- A listing of one remote that reads no tip commit and gives each ref with its
  listed commit. A missing tip commit does not fail such a listing. The pull and
  the listing then need two probes with different rules. The listing of `ostrya
  serve` reads each commit, and a missing commit fails the whole listing too.
- A skip of a ref whose name fails the ref-name rule with no event, as the `-c`
  listing of the `ostree` command does. The user then gets no sign that a ref of
  the source is not in the pull.
- The refusal of the whole candidate for one listed name that fails the ref-name
  rule. One ref file that the user cannot pull then hides each other ref of the
  candidate.

## The ref syntax

A ref has three text forms. A revision adds zero or more `^` to each form.

- `NAME` is the local ref `refs/heads/NAME`.
- `REMOTE:NAME` is the remote ref `refs/remotes/REMOTE/NAME`.
- `@ID:NAME` is the collection ref `refs/mirrors/ID/NAME`, or `refs/heads/NAME`
  when `ID` is the own collection id ("The own collection id").

`@OWN:NAME` and `NAME` name the same ref. The ref-name rule refuses `@`, so the
third form gives a new meaning to no refspec. Error text names a collection ref
as `@ID:NAME`. `refs -c --create=ID:REF` and the listing form `(ID, REF)` of
`refs -c` keep the meaning of the `ostree` command.

The library has one typed ref, `ostrya_core::Ref`, with the cases `Local`,
`Remote`, and `Collection`. The rules:

- The constructors do not check the value. `Ref::validate` checks it, and the
  ref store checks it before it reads or writes a file. `FromStr` reads the
  three forms and checks the result. `Display` gives the same text back. A
  failure is `ParseRefError`, which holds the text. The `ostrya` crate maps it
  to `Error::InvalidRefspec` with the same text.
- The ref store has one method for each operation, and it takes `&Ref`:
  `Transaction::set_ref`, `Transaction::set_ref_expecting`,
  `Repo::set_ref_immediate`, `UpdateGuard::read_ref`, `UpdateGuard::set_ref`,
  and `Repo::resolve_ref_tip`. `resolve_ref_tip` gives `None` for an absent ref.
  A ref path that names a directory, or that passes through a file, holds no
  ref, so it also gives `None`. A caller that needs an error gives
  `Error::RefNotFound` with the text of the ref. `Repo::resolve_rev` reads a
  revision, and it fails with `Error::Io` for such a path.
- A value from a caller can be `@OWN:NAME`, and the ref store maps it to the
  local ref. A value that the library gives is canonical: a ref of the own id is
  `Local`.
- An operand that can hold a revision or a commit operand stays text:
  `Repo::resolve_rev`, `PullOptions::refs`, and the refspecs of a push.
  `resolve_rev` reads `@ID:NAME[^...]`.
- `Repo::pull_local` reads each name of `PullOptions::refs` as a ref name `NAME`
  or `@ID:NAME`, or as a commit operand, and reads the commit of a ref by the
  ref read of a pull ("The origin of a pull"). It refuses each other name,
  `REMOTE:NAME` and a `^` suffix included, before it reads the source. It writes
  the ref of an `@ID:NAME` name as the collection ref of `ID` by the rule of the
  own id, and the ref of each other name at the place that `PullOptions::remote`
  names. Without `no_ref_writes`, the tip commit of each `@ID:NAME` name must
  hold the `ostree.collection-binding` `ID`, also when `ID` is the own id of the
  destination, and `DISABLE_VERIFY_BINDINGS` does not skip the check. The
  ref-binding check reads the part after `@ID:`. Delta discovery reads the
  `from` commit at the ref that the name gives in the destination, with and
  without `no_ref_writes`. Under `no_ref_writes`, a name that gives no valid ref
  takes no `from` commit from a ref. `PullOptions` has no collection id field.
  `Repo::pull_local` also takes the commit operands `CHECKSUM`, `NAME@CHECKSUM`,
  `REMOTE:NAME@CHECKSUM`, and `@ID:NAME@CHECKSUM`, and reads no ref of the
  source for them ("Commit operands of a pull").
- `Repo::pull` and `Repo::pull_with_session` read each name of
  `PullOptions::refs` as `NAME`, as `@ID:NAME`, or as a commit operand, and
  refuse each other form before the first request ("The collection refs of a
  named remote", "Commit operands of a pull").
- Each name field of the push protocol holds the text of a ref: `NAME` or
  `@ID:NAME`, and in a one-way stream also `REMOTE:NAME`. The receive path reads
  each name with the parser of `Ref` ("The namespace of each pushed ref").
- A push refspec is `SRC[:DST]`. `SRC` is a revision, and `DST` is the last ref
  of the refspec. The parser splits the refspec at each `:` into fields. If the
  field before the last field starts with `@`, the last ref is `@ID:NAME`, which
  is two fields. Else the last ref is the last field. If the last ref is the
  whole refspec, the refspec has a `SRC` alone, and the `DST` is the text of
  `SRC`. Else `SRC` is the text before the `:` that comes before the last ref,
  and an empty `SRC` is a delete. No part of a ref other than a collection id
  starts with `@`, so the rule never guesses. A refspec with no `@` gives the
  parts of a split at the last `:`. Examples:
  - `main`: `SRC` `main`, `DST` `main`;
  - `origin:main`: `SRC` `origin`, `DST` `main`;
  - `R:main:dst`: `SRC` `R:main`, `DST` `dst`;
  - `@X:a`: `SRC` `@X:a`, `DST` `@X:a`;
  - `main:@X:a`: `SRC` `main`, `DST` `@X:a`;
  - `R:main:@X:a`: `SRC` `R:main`, `DST` `@X:a`;
  - `@X:a:b`: `SRC` `@X:a`, `DST` `b`;
  - `@X:a:@Y:b`: `SRC` `@X:a`, `DST` `@Y:b`;
  - `@X:main^:b`: `SRC` `@X:main^`, `DST` `b`;
  - `:@X:a`: a delete of `@X:a`;
  - `a:@X`: `SRC` `a`, `DST` `@X`, which the ref-name rule refuses.
- One parser splits each refspec: `Repo::push`, `Repo::export_updates`, and the
  push to a bucket. The delete check of `export_updates` and of the push to a
  bucket calls it, so each finds the delete `:@X:a`. `export_updates` with a
  `remote` refuses an `@ID:` `DST`, because a remote ref has no collection.
- `RepoPushOptions::tags`, `TreePushOptions::onto` and `tags`, and
  `PushOntoOptions::onto` and `tags` take `Ref` values. A push refuses a
  `Remote` value. `bind_refs` of `TreePushOptions` and of `PushOntoOptions`
  stays text, because `ostree.ref-binding` holds names alone.
- `PruneOptions::only_branch` and `retain_branch_depth` take `Ref` values, and
  `PruneStats::deleted_refs` gives them ("The weak refs of a prune").
- The CLI reads `@ID:NAME` in each ref operand of `commit`, `refs`, `prune`,
  `pull-local`, `push`, `push-tree`, and `send --one-way`. `commit -b` and
  `--tag` take `@ID:NAME`. The refs of one commit are in one namespace after the
  own-id mapping: the local refs, with a `REMOTE:NAME` branch, or the refs of
  one collection. The command refuses refs of two namespaces before the
  repository lock. `ostree.collection-binding` holds the id of the namespace, or
  the own id for the local namespace, and `ostree.ref-binding` holds the name
  part of each `@ID:NAME` value. A `--tag` that is a remote ref is refused.
- `refs --create` and `refs --delete` take `@ID:NAME` without `-c`. A `PREFIX`
  `@X:` matches each ref of X, as `REMOTE:` matches each ref of a remote, and
  `@X:PREFIX` matches by the rule of a plain `PREFIX`. A listing prints each
  such ref as `@X:NAME`. `@OWN:PREFIX` is `PREFIX` if `PREFIX` is a local ref
  name, and `@OWN:` matches each local ref. The command refuses each other
  `@OWN:REST`, for example `@OWN:origin:main`, as the refspec rule refuses
  `@X:origin:main`. `-A` refuses a collection ref of another id as `NEWREF`, as
  the target of an alias, and as a `PREFIX`. `refs --delete` refuses `@X:` and
  `@OWN:` with an empty rest if the prefix matches a ref, as it refuses a
  whole-remote `PREFIX`.
- `prune --only-branch` and `--retain-branch-depth` take `@ID:NAME`. The command
  passes each value as a `Ref`, and `Repo::prune` reads each `only_branch` value
  from the ref store before it takes the lock. A value that no ref has as its
  name, for example a checksum, fails the command, the `--static-deltas-only`
  run too. A value that is not a ref, for example `main^`, becomes the local ref
  of the text. `--only-branch` refuses such a value with
  `Error::InvalidRefspec`. For `--retain-branch-depth`, such a value selects
  nothing.

These alternatives were rejected:

- A typed value for each operand. `PullOptions::refs` holds the operand text of
  each pull and of the command line, the commit operands included, so `Vec<Ref>`
  needs a second field. A typed push refspec moves the parser of the refspec
  into each caller.
- A typed value only for a collection ref, beside a refspec `&str` for a local
  or a remote ref. The API then has two names for one ref, for example a refspec
  setter for `main` and a collection ref setter for the local ref `main`.
- Text for the tags of a push and the branch of a server commit, for one form
  with `RepoPushOptions::refspecs`. A tag and a branch hold no revision, and the
  typed value gives the same text on the wire.

## Revision chains

A revision chain selects a commit through the attachments of other commits. Its
text is a revision, then zero or more entries, with `#` before each entry. The
prose of each document writes "revision chain", because "chain" alone is the
chain of static deltas in the format reference and in the pull code. The path of
a revision chain is the base commit and the commit of each entry.

```text
LOCAL = REV *( "#" ENTRY )
REV   = a revision of Repo::resolve_rev: CHECKSUM, an abbreviated checksum,
        NAME, REMOTE:NAME, or @ID:NAME, then zero or more "^"
PULL  = HEAD *( "#" ENTRY )
HEAD  = a pull operand: NAME | "@" ID ":" NAME | CHECKSUM
        | NAME "@" CHECKSUM | "@" ID ":" NAME "@" CHECKSUM
        | REMOTE ":" NAME "@" CHECKSUM (Repo::pull_local alone)
ENTRY = a name that passes is_ref_name
```

The rules:

- The text splits at the first `#`. The part before it keeps its grammar. Each
  later `#` starts one entry. A pin `@CHECKSUM` is a part of the head of a pull
  operand, so it comes before the first `#`. A local revision takes no pin, and
  `main@CHECKSUM#x` gives `Error::InvalidRefspec` with the whole text. Each base
  that the parse refuses gives `Error::InvalidRefspec` with the whole text, as a
  revision with no `#` gives it.
- `#` starts an entry because no ref name, remote name, or collection id holds
  `#`. The character `@` already pins a pull operand to a checksum, and an entry
  can have the name of a checksum. With `@` before each entry, the parser must
  guess if a field of 64 hex characters is a pin or an entry.
- The parse reads the whole text before I/O. It refuses an empty entry (`main#`,
  `main##x`), a `^` after an entry (`main#x^`), and an entry that fails
  `is_ref_name`. A `/` in an entry is a part of its name. An entry of 64 hex
  characters is a name.
- `ostrya::rev_chain::RevChain` holds the base and the entries as separate
  parts. `RevChainBase` gives the kind of the base: a revision of `resolve_rev`,
  a `Ref` that the resolution reads from the ref store alone, or a `Checksum`.
  `RevChain::from_ref` makes a revision chain with a ref base, so an updater can
  name a ref with a hex name and get no checksum, no abbreviation, and no
  ancestry. The text of such a revision chain parses to another base, so the
  text form round-trips for a parsed revision chain alone.
- The resolution walks field 2 of each commit of the path. It matches the name
  of an entry byte for byte, with no glob and no prefix. It does not read a
  supplement in the key `ostrya.related` of the detached metadata, because the
  checksum of the commit does not cover the detached metadata. It checks the
  format of each entry of field 2 of each commit before the final commit, and
  does not check field 2 of the final commit.
- If the requested name occurs two or more times in a commit of the path, the
  resolution fails with `Error::RevChainDuplicateEntry`, which names the commit
  and the entry. Such a name selects no single commit. Two entries of another
  name cause no error.
- If no attachment has the name, the resolution fails with
  `Error::RevChainEntryNotFound`. The error names the step, the commit, the
  entry, and the stored names of the attachments of the commit. The message
  lists the first 32 names, then the number of the other names. The error keeps
  each name.
- A stored name that fails `is_ref_name`, for example `a=b`, is not a valid
  entry, so a revision chain cannot select it. The commit write of Ostrya
  accepts such a name. `ostrya show --print-related` prints its checksum, and
  the operator uses the checksum.
- `Repo::resolve_rev_chain` is metadata resolution: each commit object of the
  path must be present, and a commit can be partial. Its state is in the result.
  `Repo::resolve_rev_chain_strict` also gives `Error::PartialCommit` for a base
  commit or a commit of an entry with a `.commitpartial` marker. Both read each
  commit object of the path one time and check each marker. They read no
  detached metadata and no tree, verify no checksum, write no file, and take no
  lock.
- `Repo::resolve_rev` reads LOCAL with metadata resolution, and gives the final
  commit. A revision with no `#` resolves by the rules of a revision. A revision
  chain loads each commit of its path, also a base checksum. The internal
  `resolve_rev_kind` reads no revision chain, because the resolver of a revision
  chain resolves its base with it, and the two calls must not call each other.
- The parameter `allow_noent` of `resolve_rev` applies to the base ref alone. An
  absent base ref gives no result and no error. A missing entry, a duplicate
  entry, and an absent commit of the path give an error.
  `MutableTree::from_commit` maps the absent result to `Error::RefNotFound` with
  the whole text of the revision.
- Each command that resolves a revision with `resolve_rev`, and `mount.ostrya`,
  takes a revision chain. A commit before the final commit can be partial, as
  for `^`, and each command applies its own rules to the final commit.
  `ostrya rev-parse A 'A#x' 'A#x#y'` prints the path. The result of the resolver
  holds no commit object, so `show`, `checkout`, `log`, and `ls` read the final
  commit again.
- `push --onto REV` takes a revision chain, because it resolves REV with
  `resolve_rev`. The final commit must be complete. The SRC of a refspec of
  `push` and `send` takes no revision chain: a SRC that is a ref is also the
  default DST, and a ref name cannot hold `#`.
- `ostrya diff REV` with one operand resolves REV to a commit C, and compares
  the parent of C with C. An operand with the spelling of a directory keeps its
  text, and the command appends `^` to it.
- `refs --create=NEWREF` refuses a NEWREF with `#` with `Invalid refspec
  NEWREF`, before the existence check, also with `-A` and `-c`. The message
  names NEWREF without its trailing `^` characters, as the `ostree` command
  does. The existence check resolves NEWREF as a revision, so it reads `#` as
  the start of an entry.
- For an error of a revision chain, the `ostrya` command prints the `Display`
  text of the library error. A missing base ref and a walk past a root commit
  keep the words of the `ostree` command.
- `Repo::pull`, `Repo::pull_with_report`, and `Repo::pull_with_session` read
  PULL. A pull of a revision chain operand with `PullFlags::COMMIT_ONLY`
  (`pull --commit-metadata-only`) is a discovery: it fetches the commit objects
  of the path alone. A pull without `COMMIT_ONLY` is a completion: it fetches
  the commit objects of the path, and then the final commit complete, with its
  full set of attachments. The completion of an earlier discovery at the same
  base is the operand `REF@CHECKSUM#ENTRY...` or `CHECKSUM#ENTRY...`, which
  reads no ref of the remote. If the remote does not hold an object of such a
  pinned path, the pull fails and moves no ref. An operand with no entry is the
  operand of a pull with no revision chain. The pull checks the head before the
  entries. A refused head gives `Error::InvalidRefspec` with the whole operand.
  A `depth` other than 0 and a `subpaths` list that is not empty give
  `Error::InvalidInput`. The order of the refusals is: the subpath syntax, the
  depth, the remote, the list of static deltas, the operand parse, the depth of
  a revision chain, the subpaths of a revision chain, and the checks of a commit
  operand. The delta rule of a commit operand under `require_static_deltas` does
  not apply to a revision chain operand, also with a `CHECKSUM` head, and the
  timestamp rule applies.
- The base commit is a tip. It gets its `.commitmeta` and each check of a tip:
  the signatures, the ref binding, the collection binding, and the timestamp.
  The pull writes the ref of the head at the base commit. A step is fetched by
  the checksum in field 2 of the commit before it. The pull hashes it, parses
  it, and checks the format of its field 2, also for the final commit. It checks
  no signature, no binding, and no timestamp of a step, because a step reached
  by a signed checksum has no binding to the ref of the base. A step whose
  commit is also the base of another operand, or the target of an operand with
  no entry, gets the checks of a tip in the run of the targets. For the base and
  each commit before the final commit, the pull requests no sibling commit, no
  tree, no content object, and no static delta, unless the pull takes the commit
  complete for another operand.
- The pull decides for each commit if the commit becomes complete. The base and
  each commit before the final commit stay commit objects alone, with their
  markers, unless the pull takes the commit complete for another operand. A
  commit that the repository holds complete before the pull stays complete. The
  final commit and its full set of attachments become complete, and lose their
  markers. A discovery keeps the marker of each commit of the path.
  `PullReport::chains` gives the state of each commit after the pull.
- A completion takes the final commit of each path in the runs of the
  attachments, after the walk of the paths. A final commit that a level reaches
  as a recursive attachment of a commit that the pull takes complete is an
  attachment of that level, and takes the static delta of that attachment. When
  the levels drain, the final commits that no level reached go through one more
  run of the plan. That run takes the tree of each final commit by the static
  delta rule below or as loose objects, and checks no signature: the callback
  checks the final step. The levels then go on with the attachments of these
  final commits, by the rules of an attachment of a full pull, static deltas
  included. The runs of the attachments come first, so that a final commit that
  is also an attachment keeps the delta of that attachment. A final commit that
  the repository holds complete needs no tree, and the runs of the attachments
  take the attachments that its field 2 names.
- The base and each commit before the final commit take no static delta. A delta
  delivers each tree and each content object of its target, and these commits
  stay commit objects alone. Such a commit is held partial, so it is never the
  `from` of a delta. Under `COMMIT_ONLY`, no commit of the path takes a delta.
- The old final commit of a path is the final commit of the same entries below
  the commit that the local ref of the head names before the pull. This ref is
  the ref that the pull writes for the head. The walk reads field 2 of each
  commit, partial commits included, before the run of the final commits, and
  reads no other object. A head with no ref (`CHECKSUM#ENTRY...`), an absent
  ref, a ref that names the base commit, a missing entry, a duplicate entry
  name, an absent commit, and a malformed field 2 give no old path. An I/O error
  and a ref-file error fail the pull. A pull with `no_ref_writes` walks the ref
  that it does not write. A discovery moves the ref to the new base, so a
  completion after it walks from the new base and finds the new final commit,
  which is no old final commit.
- The search of the final commit is the search of an attachment: the delta
  `<old>-<to>` if the old final commit is held complete, then `<c>-<to>` for
  each commit `c` held complete. The final commit never takes the delta from
  scratch. With no old final commit held complete, the search runs with no
  `from`, unless no summary, no delta index, and no list advertise deltas,
  because a request by name then fetches the delta from scratch. With two
  operands of one final commit, the first operand whose old final commit is held
  complete gives the `from`. The pull checks no signature of the superblock, as
  for the delta of an attachment. The temp file of the search keeps the
  superblock and no copy of the commit that it carries, because the run of the
  final commit takes the commit that the walk of the path staged.
- The attachments of the final commit pair below its old final commit, also when
  the old final commit is held partial. A paired entry must be held complete to
  be a `from`.
- Under `require_static_deltas`, the rule applies to the final commit and its
  attachments alone. The pull raises `Error::Pull` in the run of the final
  commits, after the levels of the attachments, if the final commit has no
  delta. A from-scratch delta that the pull declines counts as none for a final
  commit with no old final commit held complete. With the old final commit held
  complete, that delta counts as found, and the final commit comes as loose
  objects, as for an attachment. The error names the operand as given and the
  final commit. If no summary, no delta index, and no list advertise deltas, a
  final commit with no old final commit held complete fails before the search
  for the deltas of the other final commits, so the pull requests no superblock.
  If more than one final commit has no delta, the error names the operand of one
  of them.
- A commit of a path that is also a commit that the pull takes complete becomes
  complete: a target of an operand with no entry, the final commit of a path,
  and a recursive attachment of such a commit. So `main` with `main#a` is a full
  pull of `main`. A commit that is also the target of an operand with no entry
  gets the checks of a tip and its tree in the run of the targets, before the
  callback gets the step, and can come by the static delta of a target. The pull
  completes each other such commit from the commit object that it took for the
  path, with no second request of the commit object, no signature check, and no
  new marker.
- The run of the targets takes the base commit of a path that no operand with no
  entry names as a commit object alone, and looks for no static delta of it. The
  checksum of the base decides: two heads that name one commit, where one of
  them has no entry, take the commit complete.
- Under `PullFlags::MIRROR`, a revision chain operand writes the mirrored ref at
  the base commit, and the base commit stays partial, as for a mirror pull with
  `COMMIT_ONLY`.
- A source that holds the base and each commit before the final commit partial
  serves them as steps. The final commit and its attachments must be complete in
  the source, or the pull fails, as for a partial attachment in the source. A
  repository after a completion is no full source for its partial commits: a
  push, a media export, and a full pull from it fail for such a commit, as for
  each partial commit.
- The fsck passes a commit that a pull keeps partial, and fails a commit that a
  fsck marked. The marker tells the two apart: a pull writes an empty file, and
  the fsck writes the byte `f`. Only an empty regular file is the marker of a
  pull. Each other entry at the name counts as the marker of the fsck, so an
  entry that no writer makes does not hide damage. A pull that was interrupted
  leaves the same empty marker, so the fsck passes it too, as the `ostree`
  command does. `FsckReport::commits_partial` counts each skipped commit, and
  `FsckReport::commits_partial_fsck` counts those with the marker of the fsck.
  The error of `ostrya fsck` names the second count, which is the number of
  commits that need a repair.
- The first writer of a marker wins. A pull over a commit that the fsck marked
  keeps the byte, and a pull that completes the commit removes the marker. The
  fsck skips a commit with a marker, so it writes no byte for a commit with the
  marker of a pull.
- The fsck puts its marker in place in one step, from a temp file that holds the
  byte. A create at the name with a write after it leaves an empty marker when
  the write fails, for example on a full disk, and the next fsck reads an empty
  marker as the marker of a pull. The temp file has a name in `tmp/`. An
  anonymous file needs a link through `/proc/self/fd`, and in a rescue chroot
  with no `/proc` the fsck then ends with the error of the link and gives no
  finding. The fsck syncs `state/` one time after the markers of the commits
  that miss an object, before the first unlink of an object, and one time after
  the markers of the commits with a broken attachment. So N markers cost at most
  N+2 syncs.
- A complete commit whose attachment has the marker of a pull keeps the
  `Partial` attachment finding of the fsck, because a complete commit has its
  full set of attachments.
- Two pulls that mark one commit share its marker. So a pull that failed removes
  the markers of absent commits only when it is alone: after its transaction
  ends, it makes one attempt to take the repository lock exclusive, with no
  wait, and holds the lock for the check of the commits and the removal. Each
  pull holds the lock shared from before its first marker to its last ref write,
  so no other pull is then between the write of a marker and the publish of its
  commit. If the attempt does not get the lock, or gives an error, the markers
  stay. The marker of an absent commit has no effect, and the next prune removes
  it. Under `[core] locking=false`, the pull removes the markers with no
  protection, as a prune does.
- A pull from a remote reads the state of a commit again in the job that writes
  its marker, just before the create, and writes no marker for a commit that the
  repository holds complete. Between the first check of a commit and the write
  of its marker, the pull waits for the network and runs `on_step`, and another
  pull can complete the commit in that time. A small window stays between the
  second read and the create. If another pull completes the commit in it, the
  complete commit is marked partial, and a later full pull removes the marker.
- The pull requests nothing for a step that the repository holds complete, and
  writes no marker for it. A step that the repository holds partial gets a new
  request of its `.commitmeta`. A step that is also a requested tip, or that the
  transaction of the pull staged before the step, costs no request of its own:
  the pull reads its bytes from the staging directory or from the repository,
  and does not mark or stage it again. A step from a localcache repository costs
  no commit request. A step that the remote does not hold gives
  `Error::ObjectNotFound`.
- The walk sends the request of the `.commitmeta` and the request of the commit
  object of a step together, also over HTTP and to a bucket. The steps of a path
  run one after the other, because field 2 of a commit names the next one, so
  each step costs one round trip in place of two. The server can get the two
  requests in either order. A fetcher that admits one request at a time sends
  the `.commitmeta` first. The base commit and each commit of a pull with no
  revision chain keep the order of the `ostree` command over HTTP: the
  `.commitmeta`, and the commit object after its answer.
- The walk holds the detached metadata of one step at a time for `on_step` if
  the pull has one path. With two or more paths, it keeps the detached metadata
  of each step until it ends, because a later path can reach the same commit and
  its call gets the same copy. The cap of one file is 128 MiB, and the sum has
  no cap.
- Operands whose heads are the same text are one base: the pull fetches the base
  one time, writes its ref one time, and walks the path of each operand, one
  after the other, in the order of the operands. The operands `<C>#...` and
  `<C>@<C>#...` also share one base. Two operands with other heads that write
  one ref fail with `Error::Pull`, which names the first operand of each head as
  given.
- `PullOptions::on_step` is `Option<Box<dyn FnMut(&PullStep<'_>) ->
  Result<(), Box<dyn Error + Send + Sync>> + Send + Sync>>`. `Sync` keeps
  `PullOptions` `Send + Sync`, so each pull future stays `Send`. `PullOptions`
  is not `Clone`, and has a `Debug` that shows the callback as `<callback>`. The
  callback is synchronous and runs on the task of the pull. It runs one time for
  each step of each operand, also for the final commit and for a step that the
  repository holds, after the hash, the parse, and the check of field 2, and
  before the marker and the stage of the commit. The base gets no call.
  `PullStep` gives the operand, the index and the name of the entry, the commit,
  the bytes of the commit object, and the detached metadata, parsed only for the
  callback. The detached metadata is the copy as served. For a step that is also
  a requested tip, or that the pull staged before the step, it is the staged
  copy, and for another step that the repository holds complete, the copy of the
  repository. A refusal gives `Error::RevChainStepRefused` with the error of the
  callback as its source, and the pull publishes no object and no ref.
  `Repo::pull_collection` lends the callback to the run of each remote.
- `PullReport::chains` gives the path of each revision chain operand, keyed by
  the operand text, in the order of the operands. The base of a named head is
  the ref that the pull writes, also under `no_ref_writes`, and the base of a
  `CHECKSUM` head is the checksum. The state of each commit is its state after
  the pull. `PullStats` does not change. A caller of `Repo::pull` or
  `Repo::pull_with_session` reads the path with `Repo::resolve_rev_chain` on the
  written ref or on the hold ref after the pull.
- `PullOptions::hold_ref` is an `Option<Ref>`: the hold ref. `Repo::pull`,
  `Repo::pull_with_report`, and `Repo::pull_with_session` write it at the base
  commit of their one operand, in the transaction of the pull, with the refs of
  the operand. The pull writes it also under `no_ref_writes` and under `MIRROR`.
  The hold ref can be a local ref, a remote ref, or a collection ref, as for
  `Transaction::set_ref`. The base commit of an operand with no entry is the
  commit of the operand, also for a `CHECKSUM` operand. The `ostrya` command has
  no option for the hold ref: the tracking ref that `ostrya pull` writes at the
  base commit keeps the path.
- A pull with a hold ref takes one operand. The count is the length of `refs`,
  so a name that occurs two times is two operands. The checks come after the
  refusals of a revision chain operand and before the checks of a commit
  operand, in `Repo::pull` and in `Repo::pull_with_session`. A hold ref that
  fails `Ref::validate` gives `Error::InvalidRefspec` with the text of the ref,
  and then a count other than one gives `Error::InvalidInput`. With an empty
  `refs`, `Repo::pull` refuses the count before it reads the `branches` of the
  remote, and `Repo::pull_with_session` refuses the empty list first.
- The pull makes no early check of a hold ref whose path is an alias or
  conflicts with the path of the ref of the operand. The commit of the
  transaction refuses such a ref with `Error::RefNotWritable`. The published
  objects stay, and the pull writes no ref.
- The hold ref is a root of each prune, also with `refs_only`. The walk of the
  prune follows field 2 of a partial commit, and accepts an absent object below
  a partial commit, so the prune keeps each commit of the path and each object
  below the final commit. A prune whose `weak_ref_filter` marks the hold ref
  weak is the exception: a weak ref is not a root, and if no strong ref reaches
  the base commit, the prune deletes the hold ref and removes each object of the
  path that no strong ref reaches. The transaction of the pull holds the
  repository lock from its open to its last ref write, and a prune holds that
  lock exclusive. So a prune in another handle or another process waits for the
  pull, and then reads the hold ref. A pull that fails before the commit of its
  transaction writes no hold ref. The prune, the transaction, and the ref store
  need no change for the hold ref.
- `PullReport::changed_refs` lists the hold ref when the pull changes it, also
  under `no_ref_writes`. A hold ref that is the ref of the operand is one ref,
  and the list holds it one time. The base of a path in `PullReport::chains`
  stays the ref of the operand. The caller takes the path from the report, and a
  new handle reads the path from the hold ref with the resolver.
- The pull reads the state of each partial commit of `PullReport::chains` again
  after the removal of its markers, because another pull can complete a commit
  of the path at the same time.
- The hold ref is a ref of the repository, with three effects until the caller
  deletes it. `fsck --verify-bindings` fails for a local or a remote hold ref if
  the base commit has an `ostree.ref-binding` that does not hold the name. For a
  collection hold ref of another collection, it fails if the base commit has an
  `ostree.collection-binding` that is not the id of the ref. A base commit with
  no such key passes the check. `summary -u` lists a local and a collection hold
  ref, and the commit of such a ref can be partial. A pull of `CHECKSUM#ENTRY`
  with no hold ref writes no ref, so no ref keeps its path. The caller deletes
  the hold ref after the handoff.
- `Repo::pull_collection` reads a revision chain operand and a hold ref. The
  head of the operand has the forms of a collection operand: `REF`, `@ID:REF`,
  `REF@CHECKSUM`, `@ID:REF@CHECKSUM`, and `CHECKSUM`. The order of the refusals
  is: the collection id, the list of remotes, the subpaths, the depth, the
  options that a collection pull refuses, the heads, the entries, the depth and
  the subpaths of a revision chain, and the hold ref. The pull checks the
  entries after the names of all heads, so a refused head of a later operand
  comes before a refused entry of an earlier operand. `REF#E` and `@ID:REF#E`
  are one operand, and the report keys the path by the first of the two texts.
- The candidate of a revision chain operand is the candidate of its head: the
  selected candidate for `REF`, and the first candidate that serves the commit
  for `REF@CHECKSUM` and `CHECKSUM`. The pull of that candidate walks the path
  and completes the final commit, with the engine of a remote or the engine of a
  local pull for a `file://` candidate. The objects of the path come from that
  candidate, or from a localcache repository. If that candidate does not hold a
  commit of the path, the pull fails with `Error::ObjectNotFound`. The pull asks
  no other candidate for the commit. A caller that wants the path of a candidate
  with an older commit of the ref names the commit: `@ID:REF@CHECKSUM#ENTRY...`.
- The pull of each candidate has its own transaction. A failure of a later
  candidate keeps the objects and the refs that an earlier candidate published,
  as for a collection pull with no revision chain. The hold ref goes into the
  transaction of the candidate of the one operand.
- `CollectionPullStats::chains` gives the path of each revision chain operand,
  in the order of the operands, with the name of the remote that served it. The
  base of the path of a named head is the collection ref of the head, or the
  local ref if the collection id of the repository is the id of the pull. The
  base of the path of a `CHECKSUM` head is the commit. If more than one
  candidate ran, the pull reads the states of the commits of each path again
  after the last run, because a later candidate can complete a commit that an
  earlier path holds partial.
- `Repo::pull_local`, `Repo::pull_local_with_report`, and `Repo::pull` of a
  remote at a `file://` address read PULL in the local engine. The head of
  `pull_local` keeps the grammar of a local name, so it also takes
  `REMOTE:NAME@CHECKSUM`, which writes the ref `REMOTE:NAME`, and the old path
  walks from that ref. A pull of a remote at a `file://` address reads the head
  by the rules of a remote. The discovery, the completion, the markers, the
  report, the hold ref, and the static delta rule are those of a pull from a
  remote. The local engine differs in these points:
  - The order of the refusals is: the subpaths, the depth, the remote, the list
    of static deltas, the related rule, the operand parse, the depth of a
    revision chain, the hold ref, the refs that two heads write, and the delta
    rule of a whole `CHECKSUM` operand.
  - The base commit of each operand gets the checks of a tip in the walk of the
    targets. With a revision chain operand, a failed signature check of a tip
    fails the pull before the walk of the paths. A pull with no revision chain
    operand keeps the deferred order, so a defect of the attachments comes
    before a failed signature check.
  - The pull walks each path before its transaction opens. Each call of
    `on_step` comes before each marker, stage, and import, also for a step whose
    commit is a requested tip. A refusal then writes no marker.
  - The walk reads the commit object of a step from this repository if it holds
    it, and else from the first source that holds it. The pull hashes the bytes
    of a step from a source, also without `UNTRUSTED`, and stages those bytes.
    So the stored commit is the commit that the callback got.
  - The callback gets the `.commitmeta` of the first source that holds one. The
    pull keeps the length and the SHA-256 of that copy, and fails the import if
    the copy of the source changed, with the message "the .commitmeta of commit
    C changed after the pull read it". For a step that this repository holds
    complete, the callback gets the copy of this repository, which the pull
    keeps. A step that is also a requested tip, the base of another operand or
    the target of an operand with no entry, is the exception: the import of the
    tip stores the copy of the source, so the callback gets that copy under the
    same guard, as the remote engine gives the staged copy. If the signature
    check of the tip read another copy, the pull fails with the same message.
  - A source can hold the base commit and each commit between partial. Without
    `COMMIT_ONLY`, the first source that holds the final commit must hold it
    complete, unless this repository holds it complete. Else the walk fails with
    `Error::InvalidRelations` and the partial reason, which names the commit
    before the final commit and the entry, before the call for the final step.
  - Under `require_static_deltas`, the pull searches the deltas in the remote
    order: the attachments of the walk of the targets, then the final commits,
    then the attachments of the final commits. The attachments that a final
    commit names pair below the old final commit. A deeper attachment of a final
    commit pairs with no commit, as each deeper attachment of a local pull.
- `Repo::import_media` takes its refs as `MediaImportOptions::refs`, a
  `Vec<RevChain>`. The base of each revision chain is a ref: a `Ref` base, or a
  parsed name with no `^`. The import refuses a base that is a commit checksum,
  a parsed base of 1 to 63 lowercase hex characters, a base with `^`, and a
  remote ref, with `Error::InvalidRefspec` and the text of the revision chain. A
  parsed base of hex characters is an abbreviated checksum for
  `Repo::resolve_rev`, so the import does not read it as a ref name. A caller
  names such a ref with `RevChain::from_ref`. The import checks the operands in
  one pass, in order, before the media finder runs: the base, the collection id
  of the repository for a name with no id, and the two forms of one ref.
  `NAME#x` and `@OWN:NAME#y` are two forms of one ref, and the import refuses
  them as it refuses `NAME` and `@OWN:NAME`.
- The import makes one pull for each ref. The revision chains of one ref share
  the pull, and the pull walks each path. The pull takes the commit of the ref
  complete if an operand with no entry names the ref, if a prefix selects it, or
  if the import has no operand. Else it takes the paths alone.
- A ref is unchanged when its current ref names the commit of the media, and the
  repository holds each commit that the import takes complete. For a ref that
  the import takes complete, that commit is the commit of the media, and the
  import reads its `.commitpartial` marker alone. For each revision chain with
  entries, it is the final commit: the import resolves the path in the
  repository from the commit of the media, and the final commit must have the
  state `Normal`. A resolution that fails runs the pull, and the pull reports
  the error. If one operand of a ref is not satisfied, the one pull of the ref
  runs with each operand of the ref. The import reads no trust for an unchanged
  ref, and `MediaImportOptions::on_step` gets no call for it.
- A ref whose pull runs is in `MediaImportReport::written`, also when the ref
  already names the commit of the media. A failed pull puts the ref in
  `MediaImportReport::refused`, and the import continues with the next ref, as
  for a ref with no entry.
- `MediaImportReport::chains` holds one `MediaImportChain` for each revision
  chain with entries of a written ref and of an unchanged ref: the `RevChain` of
  the caller and its `ResolvedRevChain`. The base of the path is the collection
  ref `@ID:NAME`, also for the collection id of the repository. For an unchanged
  ref, the path comes from the resolution in the repository. The base is
  `@ID:NAME` also for an unchanged ref whose current ref is
  `refs/remotes/R/NAME`. The repository then has no ref `@ID:NAME`, and the
  revision chain `R:NAME#ENTRY...` names the path. `MediaImportReport` and
  `MediaImportChain` are `#[non_exhaustive]`.
- The import has no hold ref and no mode for the commit objects alone. The pull
  of a ref writes the collection ref at the base commit, and that ref keeps the
  path. For an unchanged ref, the current ref keeps the path.
- `ostrya media import` splits an operand at its first `#`, and parses the text
  before it as a ref. So a name of hex characters, such as `a`, is a ref name
  with and with no entry. The command prints the line of the ref with the base
  commit, as for an operand with no entry.

These alternatives were rejected:

- `@` before each entry, with a rule that reads a field of 64 hex characters as
  a pin. A checksum-shaped entry then needs a second rule, and the parser
  guesses.
- A refusal of `#` in `push --onto`. The option resolves its revision with
  `resolve_rev`, as each other command does.
- A refusal of a revision chain in the one-operand form of `diff`. The text
  `REV^` is not valid for a revision chain, so the command resolves the operand
  first.
- The resolution of NEWREF before the check of its name for `refs --create`. A
  NEWREF with `#` then gives the result of a revision chain, an existing ref or
  an error of the revision chain, in place of the refusal of the name.
- New commands `resolve-chain` and `pull-chain`, and new options
  `--metadata-only` and `--trace`. A revision chain is a form of an operand, so
  it needs no command and no option of its own.
- A strict mode or an option for a duplicate name, and a rule that takes the
  first entry of a duplicate name. A duplicate name selects no single commit, so
  each resolution refuses it.
- A callback of the type `FnMut + Send` with no `Sync`. `PullOptions` then is
  not `Sync`, and a pull future that holds `&PullOptions` is not `Send`.
- A callback in an `Arc<dyn Fn + Send + Sync>` field, and new pull functions
  with a callback parameter. The field of `PullOptions` reaches each pull
  function, and a `FnMut` lets the caller keep state with no lock.
- A report from `Repo::pull_with_session`, and a new function
  `pull_with_session_report`. The caller reads the path from the written ref
  with the resolver.
- A refusal of two revision chain operands in one pull. Operands with one head
  share the base, and the pull walks each path.
- A refusal of a revision chain operand without `COMMIT_ONLY`. The completion is
  the purpose of a selective pull: the consumer needs the final commit complete,
  and the commits before it as commit objects alone.
- One rule for the whole pull, under which each commit of a pull becomes
  complete or none does. A pull with a revision chain operand and an operand
  with no entry then cannot complete the commit of the operand with no entry and
  keep the base of the revision chain partial.
- A second request of a path commit that the pull completes. The pull holds the
  commit object, so the request costs time and gives no new byte.
- A completion that ignores `require_static_deltas`. The final commit can come
  by a static delta, and the option sets that the pull takes no loose objects of
  a missing commit.
- A revision chain operand that never takes a static delta. A completion that
  follows the updates of one attachment then fetches each new final commit as
  loose objects, also when the remote serves a delta from the old final commit.
- A final commit that comes as loose objects with no old final commit held
  complete. A completion after a discovery and a `CHECKSUM#ENTRY...` head then
  never take a delta, also when the repository holds another commit complete
  that a delta of the remote starts from.
- A walk of the old path from the parent of the base commit. The parent is not
  the commit that this repository held, and a parent that the repository does
  not hold gives no old path.
- A new field of `PullOptions` that gives the old final commit as a hint. The
  search of `<c>-<to>` finds the delta from each commit held complete, so the
  field adds an option with no new result.
- A pin store under `extensions/ostrya/` that keeps the path of a revision
  chain. A ref is a root of each prune, so the hold ref keeps the path with no
  new file and no new rule of the prune.
- A limit of the hold ref to local refs. Each kind of ref is a root of a prune,
  and the caller selects the place of its refs.
- A refusal of a hold ref with an operand that has no entry. The base commit of
  such an operand is its commit, so the hold ref has the same meaning.
- A count of the distinct names of `refs`. The count of the list as the caller
  gives it needs no rule for a name that occurs two times.
- A list of changed refs without the hold ref under `no_ref_writes`. The list
  then does not hold a ref that the pull wrote.
- The hold ref as the base of a path in `PullReport::chains`. The base stays the
  ref of the operand for each pull, and the caller has the hold ref.
- A check of the path of the hold ref before the first request. The commit of
  the transaction checks each queued ref path under the update lock.
- A refusal of a revision chain operand and of a hold ref in a local pull. A
  source repository on the same host, or on removable media, serves the path as
  a remote does, and a host that pulls from a local mirror needs the same
  selective pull.
- A local pull that keeps the deferred signature failure until after the walk of
  the paths. The callback then gets the steps of a base that failed the policy.
- A failed signature check before the attachment walk for each local pull. This
  changes the order of the errors of a pull with no revision chain operand.
- A walk of the paths of a local pull in its transaction, as the remote engine
  does. The markers are then written before a refusal, and the search of the
  delta of a final commit moves into the transaction.
- A refusal of `REMOTE:NAME@CHECKSUM#ENTRY` in a local pull. The head keeps the
  grammar of the names of the pull, as for each other pull.
- An import of a step through the import path of a local pull, which hashes
  under `UNTRUSTED` alone. The stored commit can then differ from the bytes that
  the callback approved.
- No guard on the `.commitmeta` that the callback got. The stored copy can then
  differ from the copy that the callback approved.
- A refusal of a partial final commit in a source after the walk, or at the
  import of its tree. The callback then gets a final step that the pull refuses
  later.
- One search of the deltas of all attachments of a local pull. The error of a
  final commit with no delta then comes after the errors of all attachments.
- A pairing of each level of the attachments below a final commit in the local
  engine. The local engine pairs no deeper level of the attachments of other
  commits either.
- A request of a missing path commit to a second candidate of a collection pull.
  Each candidate serves its own history of the attachments, so a commit of
  another candidate can make a path that no single source holds, and the keys of
  the selected candidate do not apply to that source.
- A probe of a collection pull that reads the path of each revision chain from
  each candidate before the selection. The selection reads the commit of the ref
  alone, as for an operand with no entry, and the probe would cost one request
  for each step and each candidate.
- One transaction for all candidates of a collection pull with a revision chain
  operand. A collection pull with no revision chain keeps a transaction for each
  candidate, and one rule applies to both.
- A second field of `MediaImportOptions` for the revision chains, beside a
  `refs` field of `Ref` values. One ref then has two places, and the order of
  the operands is lost.
- `MediaImportOptions::refs` as a `Vec<String>` that the import parses. The
  caller holds typed refs, and a text gives no way to name a ref whose name is a
  run of hex characters.
- A removal of the markers of a failed pull with no lock. The removal then takes
  the marker that another pull wrote for the same commit, and that pull
  publishes a commit with no tree and no marker, which each reader takes as
  complete.
- A wait for the exclusive lock in the removal of the markers. The error of the
  pull then comes after the end of each other transaction, and a caller that
  holds a transaction open waits for its own hold.
- No removal of the markers of a failed pull. A pull that fails alone, which is
  the usual case, then leaves files in `state/` until the next prune.
- A removal of a marker after its create, when the commit is then complete. The
  marker can be the one that another partial pull needs.
- A cap on the sum of the detached metadata that the walk keeps for `on_step`.
  It adds a refusal that depends on the number of the operands.
- A pull that replaces the marker of the fsck with an empty one. The record of
  the damage is then lost before a pull repairs it.
- A third variant of `CommitState` for a commit that a pull keeps partial. The
  objects of both kinds can be missing, so each reader of the state treats them
  alike, and only the fsck needs the difference.
- The rule of the `ostree` command for the marker, which reads the first byte. A
  marker with another byte, a directory, and a symlink to an empty file then
  pass, and no writer makes such an entry.
- A media import that pulls each ref whatever the repository holds. The import
  then reads the trust and copies the commit for each ref on each run.
- One pull for each operand. Two revision chains of one ref then write the ref
  two times, and the second pull reads the markers that the first pull wrote.
- A call of `on_step` for the steps of an unchanged ref. The import pulls no
  commit of such a ref, and a refusal then has no pull to fail.
- A text of the operand as the key of a path in the report, as
  `PullReport::chains` has. The caller gives `RevChain` values, so the report
  gives the same values back.
- Lists of written and unchanged revision chains in place of the refs. The unit
  of the import is the ref, and one ref can have several revision chains.
- An `Err` return of `import_media` for a revision chain whose pull fails. A
  failed ref with no entry does not stop the import, and one rule applies to
  both.

## The own collection id

The `[core] collection-id` of a repository is its local namespace. The refs of
that id are the local refs, under `refs/heads/`. The rules:

- Each writer of the collection ref `@ID:NAME` of the own id writes
  `refs/heads/NAME`: `Transaction::set_ref`, `Transaction::set_ref_expecting`,
  `Repo::set_ref_immediate`, `UpdateGuard::set_ref`, `refs -c --create`, `refs
  --create`, `commit`, `Repo::pull_collection`, `Repo::pull_local` and
  `Repo::pull` with an `@ID:NAME` name, the receive path, and the S3 push. The
  same writers remove `refs/heads/NAME` for a removal, and so does
  `Repo::remove_refs_immediate`. No writer creates `refs/mirrors/ID/` of the own
  id. `ostree refs --collections --create=ID:NAME` writes `refs/heads/NAME` for
  the own id too (observed).
- The readers ignore `refs/mirrors/ID/` of the own id: `Repo::resolve_ref_tip`,
  `Repo::resolve_rev`, `UpdateGuard::read_ref`, `Repo::list_collection_refs`,
  `Repo::list_collection_refs_in`, the ref listing, the summary, and the archive
  view: `ReadAccess::can_read_path` refuses each path under that directory.
  Delta discovery, the search for the delta of an attachment, and
  `TimestampCheck::CurrentRef` read `refs/heads/NAME`. `Repo::list_mirror_refs`
  lists the directory, and the fsck and the prune read it.
- The collection ref listing, `Repo::list_collection_refs` and `refs -c`, lists
  no ref of a remote whose `collection-id` is the own id. The rows of the own id
  come from `refs/heads/` alone. So `refs -c --delete OWN` does not map a ref of
  a remote to a local ref of the same name. The `-c` listing of the `ostree`
  command lists the refs of such a remote under the own id (observed). This is a
  divergence, recorded in `docs/conformance/cli-surface.md`.
- `Repo::pull_local` reads each `@ID:NAME` name of the source with the rule of
  `Repo::resolve_ref_tip`: `refs/heads/NAME` when the source has the collection
  id `ID`, and `refs/mirrors/ID/NAME` otherwise. The probe of a local candidate
  reads the source with `Repo::list_collection_refs_in`, which has the same
  rule.
- Such a directory comes from outside the port: a hand edit, the `ostree`
  command, or a repository that took the own id after a pull of that collection.
  The summary of the `ostree` command reads the directory, and its field 0 gives
  the mirror ref in place of the ref of `refs/heads/` of the same name
  (observed). The `-c` listing of the `ostree` command lists the refs of the
  directory (observed). Both are divergences, recorded in
  `docs/conformance/cli-surface.md`.
- `Repo::fsck` lists each such ref in `FsckReport::own_mirror_refs`, which
  `FsckReport::is_ok` does not read. `ostrya fsck` prints one line on standard
  output for each such ref and exits 0. The `ostree` command prints no line and
  exits 0 (observed). Phase 2 still checks the commit of each such ref, because
  the prune keeps it: a missing commit is an error, and a binding mismatch under
  `--verify-bindings` stops the run. The back-ref check of phase 3 reads no such
  ref.
- `Repo::prune` holds each such ref as a strong ref with no name, as "The weak
  refs of a prune" states. The run keeps its commit and never deletes it.
- A bucket repository follows the same rule. The S3 push lists and reads no key
  under `refs/mirrors/ID/` of the own id. The summary update skips each such key
  with no check and no read. The bucket prune reads these keys as roots by the
  rules of each other ref key, so a malformed key fails the prune before a
  delete. The bucket fsck gives each such key a `ref` note and reads no such ref
  file.
- The port has no migration step and no repair code. The collection namespaces
  are not in production, so no repository of the port holds such a directory.
  The operator removes such a ref by hand.

These alternatives were rejected:

- The mirror ref wins: a pull writes `refs/mirrors/ID/NAME` when that file holds
  a ref, and each reader reads it before `refs/heads/NAME`. Each reader and each
  writer then needs one shared rule for a `stat` of the mirror path and its
  errors. A push writes `refs/heads/NAME`, so after a push the readers still
  give the commit of the mirror ref.
- A repair step that moves `refs/mirrors/ID/NAME` to `refs/heads/NAME`. The step
  overwrites a local ref that the user wrote, and no repository of the port
  holds the directory.
- An fsck error for such a ref. The ref breaks no object, the prune keeps its
  commit, and the `ostree` command exits 0 for the same state.

## The collection refs of a named remote

A pull from a named remote takes collection refs beside plain refs. The rules:

- `Repo::pull`, `Repo::pull_with_session`, and `ostrya pull REMOTE` read each
  name as `NAME` or `@ID:NAME`, with or without a commit ("Commit operands of a
  pull"). One pull takes both forms, and the refs of more than one collection.
  Before the first request, the pull refuses `REMOTE:NAME`, a `^` suffix, and a
  name that fails the rule of `Ref`, with `Error::InvalidRefspec`. The
  `branches` key of a remote holds plain names alone.
- The pull resolves `@ID:NAME` from the summary first: field 0 when the summary
  states the collection id `ID`, and else the entry of `ID` in the collection
  map. With no summary verification, it then reads one ref file for a ref that
  the summary does not list: `refs/heads/NAME` when the collection id of the
  remote is `ID`, and else `refs/mirrors/ID/NAME`. Under the summary
  verification, the pull reads no ref file, and such a ref fails the pull with
  `Error::RefNotFound` ("The origin of a pull"). The collection id of the remote
  is the `[core] collection-id` of the `config` of the remote. When the remote
  serves no config, or the config has no `collection-id`, it is the
  `ostree.summary.collection-id` of the summary. The server keeps the refs of
  its own id under `refs/heads/` ("The own collection id"), and its summary
  lists them in field 0. The config id wins because `ostrya serve` and `ostrya
  send` take it as the own id of the repository: they serve no file under
  `refs/mirrors/OWN/`, and the summary that they make states it. The config thus
  states which refs are under `refs/heads/`.
- The pull writes `@ID:NAME` by the own-id rule of the client: to
  `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when `ID` is the own id. The
  remote name gives the place of a plain name alone.
- Unless the pull writes no ref, the tip of `@ID:NAME` must hold the
  `ostree.collection-binding` `ID`, as in `Repo::pull_local`.
  `DISABLE_VERIFY_BINDINGS` skips the ref-binding check alone, which reads
  `NAME`.
- `Repo::pull` reads a remote at a `file://` address with these rules, as "The
  origin of a pull" states. A pull of collection refs from a local repository is
  also `Repo::pull_local`, or `pull --collection` with a local candidate.

These alternatives were rejected:

- A ref listing request for the collection refs. The summary and the ref file
  give each ref, as for a plain name, so a pull from a named remote needs no
  other request kind.
- A read of `refs/mirrors/ID/NAME` for each id. A server keeps the refs of its
  own id under `refs/heads/`, so the pull would not find them when the remote
  serves no summary.
- A read of `refs/heads/NAME` when the config id or the summary id is `ID`. When
  the config states another id `X`, `refs/heads/NAME` holds a ref of `X`, and
  the binding check refuses its tip.

## The collection of a mirror pull

A mirror pull writes the refs of a remote in their collections, as the `ostree`
command does (`conformance/cli-behavior.md`, "The pulled ref under the own
collection id"). The rules:

- The `ostree.summary.collection-id` of the summary of the remote gives the
  collection of a plain name and of each ref of field 0. A plain `NAME` is then
  `@ID:NAME`, and the pull writes it by the own-id rule of the client. With no
  summary, or with a summary that states no collection id, the pull writes
  `refs/heads/NAME`.
- An `@ID:NAME` name keeps its collection.
- A mirror pull of every ref also takes the refs of the collection map.
- The tip of each ref that the pull writes as `@ID:NAME` must hold the
  collection binding `ID`. This is the check of an `@ID:NAME` operand. The
  `ostree` command checks against another value, the `[core] collection-id` of
  the source or the remote key `collection-id`, and with neither it checks
  nothing. The check against the collection of the written ref makes sure that
  each collection ref that the pull writes holds a commit bound to that
  collection.
- Two different names that write one ref file stop the pull. Two such names can
  read different refs of the remote, so the pull does not select one. The check
  needs the collection of the summary, so it runs after the read of the summary
  and of the `config`, and before the first read of a ref file or an object. A
  name that occurs two times counts one time. A pull of named refs that writes
  no ref (`no_ref_writes`) does not make this check.

These alternatives were rejected:

- The remote key `collection-id` as the collection of a plain name. The `ostree`
  command reads the collection from the summary, and does not read the key for
  this purpose. A key with another value would write the refs in another
  collection than the tool writes. A pull from a remote with no such key would
  write no collection ref.
- The check of two names that write one ref file before the first request.
  Without the summary, the pull does not know the collection of a plain name.

## Commit operands of a pull

A pull can name the commit that it fetches. An operand that names a commit by
its checksum is a commit operand. The `ostree` command takes the forms
`CHECKSUM` and `REF@CHECKSUM` in `pull` (`conformance/cli-behavior.md`, "Pull of
a commit by its checksum"). The rules of `Repo::pull` and
`Repo::pull_with_session`:

- Forms. `CHECKSUM` fetches the commit and writes no ref. `REF@CHECKSUM` fetches
  the commit, checks it against `REF`, and writes `REF` to it.
  `@ID:REF@CHECKSUM` does the same for the collection ref `@ID:REF`.
- Grammar. The operand is `[@ID:]REF@CHECKSUM` or `CHECKSUM`. The pull splits at
  the last `@` after position 0, as the tool does. The ref-name rule, the
  remote-name rule, and the collection-id rule refuse `@`, so an `@` at position
  0 starts `@ID:`, and the last `@` after it can only start the checksum.
  `CHECKSUM` is exactly 64 lowercase hex characters. An abbreviated checksum, an
  uppercase checksum, an empty checksum, and a character after the checksum give
  `Error::InvalidRefspec` with the operand as given, before the first request.
  So does a `REF` part that the pull refuses with no commit: an empty `REF`,
  `REMOTE:REF`, and a `^` suffix. An operand of 64 hex characters with an
  uppercase character is a ref name, because the ref-name rule accepts it. The
  ref-name rule also accepts 64 lowercase hex characters, so `<H>@<C>` writes
  the ref `<H>`. A target has no ref only if its name is the hex form of its own
  commit: `<H>` beside `<H>@<C>` fetches the commit H with no ref, and writes
  the ref `<H>` to the commit C with the checks of `REF@CHECKSUM`. The operands
  `<C>` and `<C>@<C>` name one target, and the operand that writes a ref wins:
  the pull writes the ref `<C>` and makes the checks of `REF@CHECKSUM`.
- Text. `PullOptions::refs` holds each operand as text, as the command line
  gives it. `ostrya::commit_operand` makes the text of `REF@CHECKSUM` from a
  `Ref` and a `Checksum`. The text of `CHECKSUM` is the hex form of the
  checksum.
- Resolution. The pull does not look up a commit operand in the summary or in a
  ref file of the remote. `REF` need not be a ref of the remote. `depth`,
  `COMMIT_ONLY`, `subpaths`, the attachment rules, and the commit signature
  checks apply to the commit as to the tip of a ref.
- Ref write. `REF@CHECKSUM` and `@ID:REF@CHECKSUM` write the ref that `REF` and
  `@ID:REF` write. Under `MIRROR`, a plain `REF@CHECKSUM` writes
  `refs/heads/REF`, whatever collection id the summary states, as the tool does.
  `CHECKSUM` writes no ref, and `no_ref_writes` writes no ref.
- Ref binding. The `ostree.ref-binding` of the commit of `REF@CHECKSUM` must
  hold `REF`, and a commit with no binding key passes. `DISABLE_VERIFY_BINDINGS`
  turns the check off. `CHECKSUM` gets no ref-binding check.
- Collection binding. For `@ID:REF@CHECKSUM`, the `ostree.collection-binding` of
  the commit must be `ID`. For `REF@CHECKSUM`, it must be the `[core]
  collection-id` of the client, and in a client with no collection id the commit
  must have no `ostree.collection-binding` key. So each ref that the pull writes
  holds a commit of the collection of that ref, as for `@ID:REF`.
  `DISABLE_VERIFY_BINDINGS` does not turn these checks off, and `no_ref_writes`
  turns them off. For `CHECKSUM` in `Repo::pull`, the binding must be the key
  `collection-id` of the `[remote "NAME"]` section of the client, if the section
  states the key, also under `no_ref_writes`. The pull reads the key for a
  `CHECKSUM` operand alone, before it connects, so a value with a malformed
  escape sequence fails such a pull with `Error::Core` and no request. With no
  key, and in `Repo::pull_with_session`, which reads no remote section, the pull
  makes no check. A commit that is bound to a collection thus needs
  `@ID:REF@CHECKSUM` or `CHECKSUM` in a client with no collection id.
- Timestamp. `TimestampCheck::CurrentRef` compares the commit of `REF@CHECKSUM`
  with the commit of the ref that the pull writes. With no check, the pull moves
  the ref back. `TimestampCheck::Rev` compares the commit of `CHECKSUM` with the
  given commit. `CurrentRef` with a `CHECKSUM` operand is `Error::InvalidInput`
  before the first request, because the operand has no ref.
- Two operands for one ref. Two operands that write one ref path stop the pull
  with `Error::Pull("the refs A and B write one ref PATH")`, which states the
  operands as given. Examples are `main@<C1>` beside `main@<C2>`, and `main`
  beside `main@<C>`. The same text two times is one operand. Under `MIRROR` with
  a summary that states `ID`, `main` writes `refs/mirrors/ID/main` and
  `main@<C>` writes `refs/heads/main`, so the pull takes both. `CHECKSUM` writes
  no ref and has no part in the check. Under `no_ref_writes`, the pull makes no
  such check for each operand form, and fetches each commit.
- Summary. A pull whose operands are all commit operands sends no request for
  `summary` or `summary.sig`, and `gpg-verify-summary` and `sign-verify-summary`
  do not apply to it. The checksum is the anchor of the operand, and the commit
  signature checks apply. A pull with at least one other operand reads and
  verifies the summary, and a commit operand takes no ref from it.
- Delta search. Two targets that name one commit make one search for its delta:
  the pull reads the delta index of a commit one time, and requests one
  superblock by name one time for each source commit.
- Static deltas of `REF@CHECKSUM`. The source commit of the delta is the commit
  of the ref that the pull writes, as for `REF`. A pull that read no summary
  requests the delta index of the commit if the `config` of the remote states
  `[core] indexed-deltas=true`. A remote with no `config`, a `config` with no
  such key, and a value that is not a boolean give one superblock request by
  name: the delta from the commit of the ref, else the from-scratch delta. Under
  `require_static_deltas`, the pull fails with the "none found" error if the
  delta that it requests is absent. The error of a remote with no summary does
  not apply to a pull whose operands are all commit operands.
- Static deltas of `CHECKSUM`. The pull requests no delta for the commit, also
  with a `static_deltas` list, and fetches its objects loose. Under
  `require_static_deltas`, the pull refuses a `CHECKSUM` that the client does
  not hold complete, with `Error::Pull` before the first request, unless
  `disable_static_deltas` or `COMMIT_ONLY` is set. The attachments of the commit
  keep the delta search of each attachment.

`Repo::pull_collection` takes the same three forms, where `ID` is the collection
of the call. The rules above apply to it, with these rules in place of the rules
of the same name:

- Candidate. The pull asks the candidates in the given order for the commit
  object of each commit operand, and takes the first candidate that serves it. A
  candidate that does not serve the object gives way to the next candidate with
  no event. Another failure of the request skips the candidate with an event,
  together with the refs that it lists. A commit that no candidate serves fails
  the pull before the first pull from a candidate. The newest listed timestamp
  selects the candidate of a ref, and a commit operand has no listed timestamp,
  so the order of the candidates selects.
- Two requests for one commit. The probe requests the commit object, checks its
  hash, reads its timestamp, and drops the bytes. The pull from the candidate
  requests the commit again, unless the client holds it. A commit object can be
  as large as the cap of a metadata object, and the probe keeps no such bytes
  across the candidates.
- Collection binding. The `ostree.collection-binding` of the commit of each
  commit operand must be the `ID` of the call, as for each ref of the call, also
  under `no_ref_writes`. `CollectionPullOptions::allow_unbound` passes a commit
  with no binding key.
- Two operands for one ref. `main@<C>` and `@ID:main@<C>` are one operand. Two
  operands that give one ref name with two commits, and `main` beside
  `main@<C>`, stop the pull with the same `Error::Pull` form before the first
  request. The path is `refs/mirrors/ID/main`, or `refs/heads/main` in a client
  whose collection id is `ID`.
- Listed timestamp. The check of the listed timestamp applies to a commit only
  if it is the commit that the candidate listed for the ref. So under
  `no_ref_writes`, `main` beside `main@<C>` fetches both commits.
- Summary. If each operand of the call is a commit operand, the pull reads no
  ref listing, no `summary`, and no `summary.sig` of a candidate, and the probe
  stops at the candidate that serves the last commit. If one operand is not a
  commit operand, each candidate keeps the summary rules of a ref, also a
  candidate that gives commits of commit operands alone. A local candidate takes
  the summary rule and the delta rule of `Repo::pull_local` below.
- Result. `CollectionPullStats::refs` holds an entry for `REF@CHECKSUM`, with
  the timestamp of the commit that the probe read. `CHECKSUM` has no entry.

`Repo::pull_local` takes the three forms and `REMOTE:NAME@CHECKSUM`. The rules
of `Repo::pull` apply to it, with these rules in place of the rules of the same
name:

- Forms. `REF` is `NAME`, `REMOTE:NAME`, or `@ID:NAME`, and the parser of `Ref`
  must read it. `REMOTE:NAME@CHECKSUM` writes `refs/remotes/REMOTE/NAME`. With
  `PullOptions::remote`, the ref to write is `REMOTE:NAME` under `refs/remotes`
  of that remote, and the ref-name rule refuses the `:`. So the operand gives no
  valid ref, and the pull refuses it with `Error::InvalidRefspec`, unless
  `no_ref_writes` is set. Under `no_ref_writes`, the pull takes it, and it takes
  no `from` commit of a delta from a ref. Each other name is a ref name `NAME`
  or `@ID:NAME` ("The origin of a pull"). So an abbreviated checksum is a ref
  name, and `REMOTE:NAME` and a `^` suffix are refused. The pull checks each
  operand before it reads the source, also under `no_ref_writes`.
- Resolution. The pull reads no ref of the source for a commit operand. A commit
  that the source does not hold fails the pull with `Error::ObjectNotFound`. A
  pull that reads static deltas checks that the source holds the commit of each
  target before it looks for a delta, so the same error applies under
  `require_static_deltas` and with a `static_deltas` list.
- Ref binding. The check of `REMOTE:NAME@CHECKSUM` reads the whole
  `REMOTE:NAME`, as for a plain `REMOTE:NAME`.
- Collection binding. `NAME@CHECKSUM` and `REMOTE:NAME@CHECKSUM` take the rule
  of `REF@CHECKSUM` against the `[core] collection-id` of the client. `CHECKSUM`
  gets no collection-binding check, with or without `PullOptions::remote`.
- Timestamp. The local pull makes no timestamp check. So
  `TimestampCheck::CurrentRef` with a `CHECKSUM` operand passes.
- Two operands for one ref. The pull makes the check before it reads the source.
  `main@<C>` beside `@OWN:main@<C>` with no `PullOptions::remote` writes one
  ref, and the pull refuses it.
- Summary. If each operand is a commit operand, the pull reads no `summary` and
  no `summary.sig` of the source, and the summary policy of the remote section
  does not apply.
- Static deltas. Under `require_static_deltas`, such a pull reads the delta
  index of each target if the `config` of the source states `[core]
  indexed-deltas=true`, and else reads one superblock by name: the delta from
  the commit of the ref, else the from-scratch delta. The error of a source with
  no summary does not apply to it. The pull refuses a `CHECKSUM` that the client
  does not hold complete before it reads the source, unless
  `disable_static_deltas` or `COMMIT_ONLY` is set.

These alternatives were rejected:

- The last operand for a ref wins, as in the tool. The pull then fetches one of
  two commits that the caller named, with no message.
- A read of the summary where the `config` of the remote does not state
  `indexed-deltas=true`, as the tool does. A bad summary then fails a pull that
  takes nothing from the summary.
- A delta for `CHECKSUM`, as the tool requests. The operand has no ref, so no
  commit of the client is the source of a delta. A caller that names the commit
  of a ref gets the delta with `REF@CHECKSUM`.
- The collection check of `REF@CHECKSUM` against the key `collection-id` of the
  remote, as the tool does. The pull then writes a ref of the client with a
  commit of another collection.
- The collection check of `CHECKSUM` in `Repo::pull_local` against the `[core]
  collection-id` of the source, as `ostree pull-local` does. The operand writes
  no ref, so no ref of the client must hold a commit of a given collection.
- A structured operand type in `PullOptions::refs`. The field holds the operand
  text of each pull and of the command line.

## The mirrored collections of a remote

The remote key `mirrored-collection-ids` lists the collections that a remote
serves from `refs/mirrors/ID/`, which its summary lists in
`ostree.summary.collection-map`. The rules:

- `pull --collection=ID` takes as a candidate each remote whose `collection-id`
  is `ID` or whose `mirrored-collection-ids` holds `ID`, in the order of the
  config. The command fails when no remote has `ID` in either key. The probe of
  a candidate does not change: it reads the collection map when the summary or
  the listing states another own id.
- The key does not need `collection-id`. Each id passes the collection-id rule.
  The key refuses the `collection-id` of the same remote and an empty list. An
  id that occurs again counts one time. `CollectionIdList` is the value of the
  key, and `RemoteSectionExt::mirrored_collection_ids` of a remote section also
  refuses the `collection-id` of the remote.
- `remote add --mirrored-collection-id=ID` can occur more than once. The command
  writes the ids in the order of the command line, and applies the same rules to
  the final value of the key, from the option or from `--set`.
- `pull --collection` reads both keys of each remote, so a bad value in any
  remote fails the command. A pull that names the remote reads neither key.

## The access items of each namespace

One client group holds the allow items and the deny items of each namespace
(`ostrya-config(1)`, "Access modes and patterns"). The rules:

- An allow item is `[MODES:]PATTERN` or `[MODES:]@ID:PATTERN`, and a deny item
  is `PATTERN` or `@ID:PATTERN`. `ID` is a literal collection id. No form names
  more than one id. `@OWN:PATTERN` is the same as `PATTERN`.
- The config has at most one group for each auth item. The server selects the
  group of the item, and the group gives the session policies: `verify`,
  `allow-unsigned`, `sign`, `allow-privileged`, and `disable-verify-bindings`. A
  session reads the items of the namespace of each ref. The items of two
  namespaces never combine.
- A group opens a push session when an allow item of any namespace has `w`, `c`,
  `t`, or `d`. The check of each ref of `Hello` refuses a ref with no `r` in its
  namespace.
- The claims of a namespace replace the items of the group for that namespace
  alone. A certificate with claims for `org.x` alone keeps the local rights of
  the group.
- A claim has the one kind `ref`. The text after `ostrya:ref:` is an allow item,
  or `!` and a deny item. `MODES` comes before `@ID:`, and `!` comes before
  `@ID:`. One parser reads the items of a group and the body of a claim, so the
  two grammars stay the same. A URI with the scheme `ostrya` and another kind is
  no claim, so the server refuses each request of the certificate with 403.
- A group cannot set both `tls-accept-claim=true` and `summary=true`, and each
  auth item has one group. Thus a TLS client whose group takes claims gets no
  summary, also for the local refs. A remote with `gpg-verify-summary` or
  `sign-verify-summary` reads the refs from the summary alone, so that client
  pulls no ref through such a remote.
- The implicit group `anonymous` of a config with no client group reads each
  local ref and each ref of each collection. No item names each collection, so
  the rights of each other collection are a part of the implicit group alone.
  The access digest gives them the namespace line `namespace=*`, so the digest
  of the implicit group keeps its text.

These alternatives were rejected:

- A claim form for each namespace kind: `ostrya:ref:` for the local refs and
  `ostrya:collection:ID:` for a collection, with no `@` in a claim. The claims
  then have a grammar that the items of a group do not have.
- Both claim spellings, `ostrya:ref:[MODES:]@ID:PATTERN` and
  `ostrya:collection:ID:[MODES:]PATTERN`. Two spellings of one claim need two
  parsers and two sets of tests, and give a CA two ways to state one right.

## The namespace of each pushed ref

The push protocol carries the namespace of each ref in its name
(`en/format/extensions/push-session.md`, "Hello and HelloReply"). A user pushes
local refs and the refs of more than one collection in one push. The rules:

- Each name field holds the text of a ref ("The ref syntax"): `NAME` or
  `@ID:NAME`, and in a one-way stream also `REMOTE:NAME`. The name fields are
  `Hello.refs`, the names of `HelloReply`, `Commit`, and `CommitReply`, and the
  branch and the tags of a server commit. The GVariant types are the same for
  each form. `Hello` and `HelloReply` have no `collection` key. `HelloReply`
  keeps `collection-id`, so the client checks the bindings of each ref before it
  sends an object.
- The server parses each name and maps `@OWN:NAME`, where `OWN` is its
  collection id, to the local ref `NAME`. The names of `HelloReply` and of
  `CommitReply` repeat the text that the client sent.
- The server refuses two names of one ref in one `Hello` with `protocol`, before
  it sends `HelloReply`: one name two times, or `NAME` with `@OWN:NAME`. The
  server knows its own collection id at `Hello`, so the client sends no object
  for a push that fails.
- The binding of a commit checks the namespace, and never selects it. A plain
  `DST` is a local ref of the server. A commit bound to `X` on a plain `DST` is
  refused unless `X` is the collection id of the server. The user writes
  `main:@X:main`, or `@X:main` when the source is the collection ref `@X:main`
  of the local repository.
- A commit with no `ostree.collection-binding` goes to the local refs alone. An
  update of `@X:NAME`, where `X` is not the collection id of the server, with
  such a commit is refused. No key and no flag turns this rule off. A collection
  pull refuses a commit with no binding unless the caller allows it, so such a
  ref fails the pull of its collection. A user binds a commit with `ostrya
  commit -b @X:NAME`, or pushes it with `push --onto @X:NAME`, where the server
  binds the commit.
- The ref-binding check compares the name part of each `DST` and of each tag
  with the `ostree.ref-binding` list of its commit: `stable` for `@X:stable`. A
  commit with no key passes the check of a `DST`. An empty list holds no name,
  so it is refused, as a pull refuses it. The client and the server apply the
  check, also to a one-way stream and to a push to a bucket. The client also
  refuses a tag whose commit has no key.
- The client group key `disable-verify-bindings` (`ostrya-config(1)`, "Client
  keys") makes the server skip the ref-binding check for the ref updates and the
  tags of a session of the group. `ReceivePolicy` and `StreamPolicy` carry the
  same flag. `ostrya push --disable-verify-bindings` and `RepoPushOptions` skip
  the check of the client, and the server then applies the key of the group. A
  bucket has no server check, so the flag alone skips the check of a push to a
  bucket. `send --one-way` and `receive --one-way` take the option for their
  side of the stream. The check of the collection binding stays on under each
  key and each flag. When a push under the key or a flag writes a ref whose
  commit does not hold its name, a pull of the ref fails without
  `--disable-verify-bindings`, also a pull by the `ostree` command.
- The server checks the access of each ref in its namespace. The refusal of
  `ostree-metadata` applies to each local ref, `@OWN:ostree-metadata` included.
- `push --collection=ID`, `push --onto`, and `push-tree` take one rule:
  `--collection=ID` adds `@ID:` to each plain `DST` and to each plain tag or
  branch. An `@ID:` operand stays, and an `@Y:` operand, with `Y` other than
  `ID`, is refused before the session. A `DST` that defaults from an `@Y:` `SRC`
  is an `@Y:` `DST`. `--bind-ref` takes a plain name, and `--collection` does
  not change it.
- The branch and the tags of a server commit are in one namespace, after the
  mapping of the own collection id of the server. A commit made in a namespace
  stays bound to it, and each tag of the commit is in that namespace. The client
  checks this after `HelloReply`, before it sends an object, and the server
  checks it again. The server needs `c` on the branch, and `t` or `w` on each
  tag, each in its namespace. It writes `ostree.collection-binding` with the id
  of the namespace, and no key for the local refs of a server with no collection
  id. It writes `ostree.ref-binding` with the name parts of the branch and the
  tags and each bound name, and drops the binding keys of the client. `push
  --onto` does not check the bindings of the local commit, and `push-tree` and
  `push --onto` read no `disable-verify-bindings`.
- A one-way stream takes `@ID:NAME` names and `@ID:` patterns. A ref of a
  collection takes no default rule, so it needs a pattern rule that matches it.
  A remote ref keeps the check of its collection binding against the collection
  id of the receiver.
- The push to a bucket takes the namespace of each `DST` with the `config` of
  the bucket in the role of the server ("The S3 push").
- The hooks and the receive report take types of `ostrya` with typed names:
  `ReceiveRefUpdate` and `ReceiveRefOutcome` hold `name: Ref`, and
  `ReceiveServerCommit` holds `branch: Ref` and `tags: Vec<Ref>`, with
  `bind_refs` as text. Each name is canonical: a ref of the own collection id of
  the server is `Local`, so `main` and `@OWN:main` give a hook the same value.
  The server builds these values once, after the checks of the `Commit`.
  `ReceiveReport` holds no namespace of the session. The protocol types of
  `ostrya-remote` are the same for each form, and the client keeps `PushOutcome`
  with the protocol `RefOutcome`, which holds the text that the client sent.
- `ReceiveService::commit` gives the host the `ReceiveReport` and the protocol
  `RefOutcome` list. The host builds `CommitReply` from that list, so the reply
  repeats the text of the client. The selector of `receive_selected` takes no
  namespace, because a session has none.

These alternatives were rejected:

- A namespace for each session, named by a key of `Hello`. A push of the refs of
  two collections then needs two sessions, and the binding of a commit has to
  select the namespace when the user gives none.
- A refusal of each `@ID:` operand under `--collection`, also of an operand of
  the same id. The three push commands then take two rules for one option.
- The protocol `ServerCommit` for the hook, with the typed names as a second
  argument. The host gets each name two times, and the two must agree.
- The protocol types alone for the hooks and the report. Each host then parses
  the names and reads the own collection id of the server to compare `main` with
  `@OWN:main`.

## The refs of a push with no refspec

The key `push-branches` of a `[remote "NAME"]` section is a list of ref
patterns, which the key type `remote::PushBranches` reads as a
`ReceiveSelector`. The rules:

- The `ostrya push` command reads the key when the command line gives no
  refspec. A refspec on the command line has precedence, so a bad value does not
  block it. `--onto` and an address do not read the key, and a refspec is then
  still required.
- `Repo::push` reads no config key for its refs. The command fills
  `RepoPushOptions::refspecs` from the key.
- The command lists the local refs and the refs under `refs/mirrors/ID/` with
  `Repo::list_refs_where`, and keeps each ref that the selector selects, with
  the `[core] collection-id` of the repository as the own id. The listing skips
  the own id and each id that is not valid, and it does not read their
  directories. It applies the selector to the name of a ref before it reads the
  ref file, so it reads only the selected ref files. An alias that names a
  directory and that the selector does not select is never read, and an
  exclusion `!NAME` keeps it out of the push. A selected alias that names a
  directory and that the filter of `--collection` keeps fails the push with `i/o
  error: Is a directory (os error 21)` at exit 1, before the connection. An
  alias that the filter drops is never read.
- With `--collection=X`, the listing keeps only the selected refs that the push
  writes to the collection X: each local ref, which goes to `@X:NAME`, and each
  ref of `refs/mirrors/X/`. It drops each other selected ref with no message.
  Refspecs on the command line keep the refusal of a destination of another
  collection.
- The filter decides on the ref that the listing reads. A ref name that ostrya
  does not write is outside this rule. An example is a file under `refs/heads`
  that is made outside ostrya, with a name that starts with `@` or holds `:`.
  The push takes its refspec text as the command line does, and can refuse the
  whole push.
- Each kept ref goes to the push as the refspec `CHECKSUM:NAME` or
  `CHECKSUM:@ID:NAME`, with the commit that the listing read: the local refs by
  name, and then the collection refs by id and name. The push then takes the
  refspecs as refspecs of the command line. An alias is a match like each other
  ref. A refusal of one match by the server fails the whole push. Under
  `--collection=X`, a selected local ref `NAME` and a selected ref `@X:NAME`
  name one destination, and the push refuses them with `the destination
  '@X:NAME' is named twice` at exit 1, before the connection.
- With no match, also when the filter of `--collection` keeps no ref, the
  command writes a line to standard error, writes nothing to standard output,
  exits 0, and opens no connection. The ref listing and this check come after
  the checks of `--collection` and of the S3 options, and before the push
  address resolves.
- Before the exit with no match, the command makes each refusal of the push that
  reads no file, with the library rules. `check_push` makes the refusals of
  `resolve_push` up to the first file read: the config checks, the options of
  the other transport, the HTTP options up to the key `proxy`, the token and ssh
  options of an `s3://` address, and the addressing style. Then it makes each
  refusal of `PushSession::prepare` that reads no file, with
  `PushSession::check`. For an ssh address, that is an empty ssh command or
  receive command, and a bad `OSTRYA_SSH_COMMAND`. For an HTTP address, that is
  the push address as the one mirror, and each refusal of `Fetcher::new` before
  its TLS setup, through `ostrya_fetch::check_options`: a low-speed rule with a
  zero, a bad mirror URL, a credential header to an `http://` address, a bad
  header, and a bad proxy URL of the key `proxy` or of the proxy variables of
  the environment. `Fetcher::new` and `PushSession::prepare` make these refusals
  through the same code, so the order and the text are those of a push of a
  refspec, and the environment is read once. For an `s3://` address, it refuses
  a malformed address, as `S3Endpoint::resolve` does before it reads a file.
  `RepoPushOptions::check` then refuses the options of the other kind of push, a
  depth below -1, a bad collection id, and a bad tag name. A refusal exits 1
  with the error that a push of a refspec gives. The checks that read a file
  stay after the exit, so the command reads no token file, no TLS file, no
  shared AWS file, and no trust store. The refusal of an `http://` S3 endpoint
  with no `allow-cleartext-credentials` is one of them, because the endpoint can
  come from the shared AWS files. The refusal of a proxy URL for an `s3://`
  address is one of them too: the HTTP client of the bucket makes it, and the
  push builds that client after it reads the shared AWS files. For an HTTP push,
  the refusals of the HTTP client that need the token stay after the exit too:
  the token syntax, and an `Authorization` header beside the token.
- The command refuses `--tag` when it reads the key, with `--tag needs a
  refspec, and [remote "NAME"] push-branches gives none` at exit 1. The refusal
  comes after the checks of `--collection` and of the S3 options, and before the
  ref listing and the connection. It does not depend on the local refs. A tag
  needs one source commit, and the selection gives no commit, one commit, or
  more than one.

These alternatives were rejected:

- A read of `push-branches` in `Repo::push`. A library caller then cannot give a
  list of refs that the key does not change.
- A refspec of the name alone. The push resolves the name again, and a revision
  of lowercase hex characters reads as an abbreviated checksum first. A ref such
  as `cafe` then resolves to a commit whose checksum starts with `cafe`, and the
  push fails because a checksum source needs a destination.
- A listing of the remote refs that are collection refs. The key selects the
  refs of the local repository. A ref under `refs/remotes/` is the copy of a ref
  that a pull from another remote wrote.
- A tag at the one commit of the selection. The result then depends on the local
  refs: the same command creates the tag or fails when a local ref moves.
- A push with no match that drops `--tag` and exits 0. The push then does not
  create a ref that the user requested, and the exit status reports success.
- A clap `requires` rule between `--tag` and the refspecs. The refusal then
  writes the usage text of clap, and its text does not name the key. The rule
  also refuses `--tag` with no refspec when the remote has no key, and that push
  then does not get `REFSPEC must be specified`.
- A tag at each matched commit. This reads `--tag` with a meaning of its own,
  and writes refs that the user did not request.
- Under `--collection`, a refusal of a selected ref of another collection that
  names the key. A selector such as `**;@Y:**` then cannot serve a push to one
  collection, and the user must keep a second remote section.
- Under `--collection`, no read of the key, so that a refspec is required. The
  key then does not apply to a push to a collection.
- A line on standard error for each dropped ref. A dropped ref is a ref of
  another collection, which the push to X cannot write, and the line adds only
  noise.
- A filter by the local namespace: the local refs only when X is the own
  collection id. A push of local refs to `@X:NAME` is valid for each X, as with
  refspecs on the command line.
- An error for an alias that names a directory and that the selector does not
  select, recorded as a known limit. The exclusion `!NAME` then cannot keep a
  damaged alias out of the push.
- A read of each ref that skips the error `EISDIR`. The push then reads ref
  files that it does not send, and a selected alias that names a directory goes
  out of the push with no message.
- A skip of a selected alias that names a directory. The push then does not send
  a ref that the user selected, and it exits 0.
- A check of each listed name that skips or refuses a name that does not parse
  back to the ref that the listing read. Only an edit outside ostrya makes such
  a name, and ostrya adds no gate for that edit.
- A listing method that takes `&ReceiveSelector`. A predicate also takes the
  `--collection` filter, and the method does not depend on the selector type.
- A listing method that is hidden from the documentation. The method is a
  general listing of the library, and a library caller can use it.
- The alias rule of the archive view, which `select_refs` and
  `list_collection_refs_in` apply. The listing follows an alias through the file
  system, as `list_refs` does, so a ref that `list_refs` reads has the same
  commit in the push.
- With no match, an exit after `resolve_push`. The resolution reads the token
  file, the PEM files, and the shared AWS files, and a push with no match to an
  `s3://` address with no key pair then fails.
- With no match, a private flag of the resolver that stops it before the first
  file read. The flag goes through the S3 resolution, which the pull also uses.
- With no match, a copy of the rules in the command, or a clap range on
  `--depth`. Both copy rules of the library. A clap error exits 2, and a range
  does not cover the transport checks.
- Exit 1 with no match. A selection with no ref is a valid result of a pattern
  list, for example on a host that holds no ref of the list yet.

## The refs of a pull with no ref

The key `pull-branches` of a `[remote "NAME"]` section is a list of ref
patterns, which the key type `remote::PullBranches` reads as a
`ReceiveSelector`. The rules:

- `Repo::pull` reads the key when `PullOptions::refs` is empty and `MIRROR` is
  not set. Under the same conditions, it parses the key directly after the
  option checks and before it resolves the endpoint. A malformed value thus
  stops the pull before it reads a PEM file, an AWS file, or a keyring, and
  before it connects. Directly after `pull-branches`, it parses `branches` and
  checks each name of that key with the ref-name rule. So a malformed value of
  either key stops the pull at the same step. If both keys are malformed, the
  error of `pull-branches` comes first. The selector matches the refs of the
  summary, and the summary is available inside the pull alone. The pull matches
  the refs after it reads the summary and the `config` of the remote, and before
  it reads a ref file or an object.
- `Repo::pull_with_session` has no remote section, so it reads neither key and
  refuses an empty ref list. A `--collection` pull reads neither key.
- A ref on the command line has precedence over both keys. Without one, the pull
  takes each ref of `branches` and each ref of the summary that `pull-branches`
  selects. The refs of `branches` come first, in the order of the key, and then
  the matches, in the order of the summary. A pull with one of the two keys
  alone takes the refs of that key.
- A ref of field 0 of the summary is the ref `NAME`, and a ref of the entry of
  `ID` in `ostree.summary.collection-map` is the ref `@ID:NAME`. The own id of
  the match is the `ostree.summary.collection-id` of the summary, or none if the
  summary states none. So `@ID:NAME` of that id matches a ref of field 0. A
  pattern `REMOTE:NAME` matches no ref of the summary.
- A match of field 0 is written to `refs/remotes/NAME/REF`, as a ref of
  `branches` is, also when an `@ID:NAME` pattern selected it. A match of the
  collection map is the target `@ID:NAME`, and the pull writes it and checks its
  tip as a requested `@ID:NAME` ref.
- A name `REF` of `branches` and a match `REF` of field 0 are one target,
  `refs/remotes/NAME/REF`, also when an `@ID:REF` pattern selected the match.
  The pull takes the target one time. With no summary verification, a name of
  `branches` that the summary does not list falls back to `refs/heads/REF` of
  the remote, and a miss fails the pull with `Error::RefNotFound`. Under the
  summary verification, such a name fails the pull with `Error::RefNotFound`,
  and the pull reads no ref file ("The origin of a pull").
- Only the matches go through the ref-name rule. A bad name of a ref that the
  key does not select does not fail the pull.
- A remote with no summary fails the pull with `[remote "NAME"] pull-branches
  selects refs of the summary, but the remote repository does not have a
  summary`, also when `branches` holds refs. A list that selects no ref of the
  summary gives the refs of `branches` alone. If `branches` holds no ref, the
  pull fails with `no ref of the summary matches [remote "NAME"] pull-branches`.
  Both errors are `Error::Pull`, and the pull writes no object and no ref.

These alternatives were rejected:

- A read of `pull-branches` in the `ostrya pull` command. The command then
  fetches the summary one time to select the refs, and the pull fetches it
  again.
- A parse of `pull-branches` at the match alone. A connection error, a TLS
  error, or a summary-signature error then hides a malformed value.
- A parse of `branches` after the checks of the summary. A connection error, a
  TLS error, or a summary-signature error then hides a malformed value.
- A match of the written names, `REMOTE:NAME`. The key selects refs of the
  remote, and the summary lists them with no remote part.
- A list of the matches as names for the path that reads `branches`. That path
  reads each name as a plain ref, so it refuses a match `@ID:NAME` of the
  collection map. It also looks up each match in the summary a second time.
- Precedence of `pull-branches` over `branches`, with no merge. A ref of
  `branches` that the list does not select is then not pulled, and a list that
  selects no ref fails the pull while `branches` holds refs. Both keys are
  defaults of a pull with no ref, so the pull takes the refs of both.

## The ref check of a transaction commit

`Transaction::commit` writes the queued refs one by one, each with a temp file
and a rename. A write that fails stops the commit. So the commit checks the
whole queue against the ref store before the first write. The rules:

- The check runs under the update lock, in the trip to the blocking pool that
  writes the detached metadata and the refs. It runs before the detached
  metadata and before the first ref write. `commit_under` runs the same check.
  The receive path reads each ref path under the update lock before it queues
  its writes. Its compare of the expectations, its policy checks, the
  fast-forward walk, the parent of a server commit, and its reply need the
  current commit. It sends each refusal as a wire error before it publishes an
  object. The commit check then reads each queued path again with one `lstat`.
- The check reads each queued path of `Transaction::set_ref` with one `lstat`:
  one `openat2` of the path with `O_PATH|O_NOFOLLOW` and one `statx` on the
  descriptor. A queued write or removal fails with `Error::RefNotWritable` if
  its path names an alias, names a directory, passes through a file or an alias,
  or names a special file: a FIFO, a socket, or a device file.
- A queued removal whose path passes through a file passes when an earlier
  removal of the same queue removes a path above it at any level, for example
  `a` for `a/b/c`. The unlink of `a` leaves `a/b/c` absent. The earlier removal
  can be an entry of `set_ref` or of `set_ref_expecting`. The other order, a
  removal of `a/b` and then of `a`, fails. A conditional removal does not take
  this exception. A path that names a directory or a special file, or that
  passes through an alias, stays refused.
- Two queued entries where the path of one names a directory of the path of the
  other fail with `Error::RefNotWritable`, if one of the two is a write.
  Examples are a write of `a` and a write of `a/b`, or a removal of `a` and a
  write of `a/b`. The error names the outer ref. Two removals pass this rule.
- The check reads the ref store as it is before the first write. It opens each
  queued path with `openat2`, `RESOLVE_BENEATH`, and `RESOLVE_NO_SYMLINKS`, and
  with `O_NOFOLLOW` for the last component. So it follows no symlink at any
  component above the ref, from the repository root down, `refs` and
  `refs/heads` included. A queued write or removal whose path has a symlink
  above the ref fails with `Error::RefNotWritable`, reason `passes through an
  alias`. This applies to a dangling alias, to an alias to a directory, and to
  an alias to a ref file. Examples are a write of `old/x`, where `old` is an
  alias that points to no ref, and a write of `x`, then a write of `al/y`, where
  `al` is an alias of `x`. A removal of `x`, then a removal of `al/b`, where
  `al` is an alias of the ref file `x`, also fails before the first write. A ref
  file or a special file above the ref keeps the reason `passes through a file`.
  The open has no fallback. On a kernel without `openat2`, the check fails.
- The reason: a write that resolves its path through an alias to a directory
  writes its ref file in that directory, under a ref name that the caller did
  not give. A write through a dangling alias fails at the write, after the
  commit writes earlier refs.
- The writes follow no symlink either. The creation of the parent directories
  opens and makes each component relative to its parent with no symlink
  followed. The rename and the unlink are relative to the directory of the ref,
  which opens with no symlink followed. The check under the update lock gives
  the reasons of a refusal. A writer outside the update lock, for example an
  edit from outside the port or a writer of a repository whose `[core] locking`
  is false, can put a symlink above a ref path after the check. The write then
  fails with `Error::InvalidFormat`, and never goes through that symlink.
- The reads follow no symlink above the path: the resolve, `rev-parse`, and the
  ref listings fail with `Error::InvalidFormat` for a path below a symlink. They
  read an alias at the last component by the alias rule
  (`en/format/object-store-layout.md`, "Ref files").
- A queued write or removal whose path names an alias fails with
  `Error::RefNotWritable`, reason `names an alias`. This applies to an entry of
  `set_ref` and to an entry of `set_ref_expecting`. `Repo::set_ref_immediate`
  and `UpdateGuard::set_ref` refuse a write or a removal over an alias with the
  same error, under the update lock, before the rename or the unlink. The
  receive path refuses an alias in the same way. The reason: a write through the
  alias replaces the link with a ref file, and the target of the alias keeps its
  old commit, with no error.
- `Repo::set_ref_immediate` and `UpdateGuard::set_ref` refuse a write or a
  removal below an alias with `Error::RefNotWritable`, reason `passes through an
  alias`, under the update lock, before the rename or the unlink.
  `Repo::set_ref_alias_immediate` and `UpdateGuard::set_ref_alias` refuse a new
  alias below an alias with the same error. They also refuse a new alias whose
  target is an alias, or is the new alias itself, with the reason `targets an
  alias`, and a new alias whose target is below an alias, with the reason
  `passes through an alias`. `Repo::prune` refuses a weak ref to delete below an
  alias with the same error, before it deletes a ref ("The weak refs of a
  prune"). The receive path refuses a path below an alias with `ref-denied`.
- `Repo::remove_ref_alias_immediate(alias)` and
  `UpdateGuard::remove_ref_alias(alias)` remove an alias. They unlink the link,
  and the target ref stays. An absent path is success, as for the removal of an
  absent ref. A path that names a ref file fails with `Error::RefNotWritable`,
  reason `names a ref file`. A path that names a directory or a special file, or
  that passes through a file or an alias, fails with `Error::RefNotWritable` and
  the reason of the read. In the CLI, only `refs -A --delete` removes an alias.
- The four alias calls take a `Ref` for the alias, and the two write calls take
  a `Ref` for the target, as `Repo::set_ref_immediate` does. Each call maps a
  ref to its path with the `[core] collection-id` that the open of the handle
  read: a local ref to `refs/heads/NAME`, a remote ref to `refs/remotes/R/NAME`,
  and a collection ref to `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` for
  the own id. So an alias and its target can be any two valid refs, in one
  namespace or in two. An error names a ref by the text of its canonical form,
  as `set_ref_immediate` does. The write calls keep the alias rule. The readers
  apply their own rules to the target: for example, the summary leaves out an
  alias to a ref under `refs/remotes/`. The reason: a caller keeps aliases of
  mirror refs in the directory of their collection, for example a set of default
  names for a pool of refs. It writes these aliases, and it removes an alias
  whose target is gone.
- `Repo::list_ref_aliases` walks `refs/heads`, `refs/remotes`, and
  `refs/mirrors`. It does not read the directory of the own collection id,
  because the summaries ignore that directory. `RefAlias` holds the alias as a
  `Ref` (`name`), the ref that the link body names (`target`), and the body as
  stored (`body`). `target` is `None` when the body leaves `refs/`, names a path
  that no `Ref` maps to, names a path under the directory of the own id, or
  names a ref that fails `Ref::validate`. So a resolve of `target` never fails
  with `Error::InvalidRefspec`, and a caller finds a broken alias with a resolve
  of `target`. The listing does not check the name, as it gives each link that
  is on disk: a name that fails the ref-name rule, and a directory of
  `refs/mirrors/` whose name fails the collection-id rule, are in the listing.
  The remove calls refuse such a name, so the caller removes such a link by
  hand. The listing is sorted by the text of the name, so the local and the
  remote aliases keep the order of their refspecs. `RefAlias` is not
  `#[non_exhaustive]`, because its three fields are fixed. Rejected: a `target`
  with no check, as `name` has, because a resolve of it can then fail; and a
  listing that leaves out a link whose name fails a rule, as the summary listing
  leaves out such a directory, because the caller then does not find that link.
- The `ostrya` command does not write or list an alias under `refs/mirrors/`.
  `refs -A`, `refs -A --delete`, and the alias guard of `refs --delete` read the
  local and the remote aliases of the listing alone, so their output is the
  same. `refs -A --create` refuses a collection ref. `refs -A` and `refs
  --delete` with no `-c` read `refs/mirrors/` through the listing, so they fail
  on a damaged `refs/mirrors/`: a symlink at `refs/mirrors` or directly under
  it, a directory that cannot be read and that is not the directory of the
  `[core] collection-id`, or a link body over the cap of a ref read. This is a
  refusal of a damaged repository. Rejected: a second public listing with no
  `refs/mirrors/` for the CLI, because it adds a public call for one caller.
- `Repo::remove_refs_immediate(refs)` removes a set of refs outside a
  transaction. It takes the update lock one time for the set. Under the lock, it
  applies the check of `Transaction::set_ref` to the whole set before the first
  unlink, so a path that names an alias, names a directory, passes through a
  file or an alias, or names a special file stops the removal before the first
  ref goes. It uses no staging directory and does not use `tmp/`. An absent ref
  is success, and the parent directories stay. `refs --delete PREFIX` without
  `-A` and `refs --delete @<id>:PREFIX` remove the refs of each prefix with one
  call, and `refs -c --delete` removes the refs of all ids with one call. So an
  alias that a prefix or the `-c` deletion selects stops it before it removes a
  ref.
- A refused commit leaves the published objects, and writes no detached metadata
  and no ref. `gc` removes the objects.
- An I/O error between two ref writes, for example on a full disk, leaves the
  refs written before it. There is no rollback.

`Transaction::set_ref_expecting(r, expected, new)` queues a conditional write.
`expected = None` expects that no file stands at the path of the ref. `Some(c)`
expects a ref file that names `c`. `new = None` removes the ref. The rules of a
conditional write:

- The check above compares each conditional entry with the ref store, in queue
  order with the other entries. The first failure stops the commit.
- The compare reads the ref store as it is before the first write. This is also
  true when an earlier entry of the same queue writes the same ref.
- A ref that does not have the state `expected` fails with `Error::RefMismatch`.
  The error holds the name of the ref, the expected state, and the state in the
  store.
- A conditional entry whose path names a directory or passes through a file or
  an alias fails with `Error::RefNotWritable`, also for `expected = None`.
  `Repo::resolve_ref_tip` gives `None` for a path that passes through a file, so
  a caller that gives back that `None` as `expected` gets this error. For a path
  that names a directory, `Repo::resolve_ref_tip` fails with `Error::NotARef`,
  and for a path below an alias with `Error::InvalidFormat`.
- A conditional entry whose ref file does not parse fails with the error of the
  parse, because the compare needs the content.
- An entry of `set_ref` costs one `lstat`: one `openat2` with
  `O_PATH|O_NOFOLLOW` and one `statx`. A conditional entry costs one `lstat` and
  one `openat2` of the ref file with `O_NOFOLLOW` and one `statx`, with a read
  of at most 4096 bytes and a parse. A ref file larger than 4096 bytes fails the
  check with `Error::InvalidFormat`.
- `commit_under` runs the same compare. The receive path queues entries of
  `set_ref` alone. It compares each update with the current commit that it reads
  under the update lock, so it sends a mismatch as a wire error before it
  publishes an object.
- The server commit of a receive queues each tag with `set_ref`, and the branch
  too if the branch moves. `publish` can also queue the anchor ref
  `ostree-metadata` with `set_ref`. The server commit reads these refs and the
  tip of the anchor ref after it takes the update lock. `publish` runs
  `commit_under` under the same hold of the lock. A receive with no server
  commit also runs `commit_under` under the update lock that its caller holds.
  These ref writers of the port take the update lock, also under `[core]
  locking=false`: `Transaction::commit`, `Repo::set_ref_immediate`,
  `Repo::remove_refs_immediate`, `Repo::set_ref_alias_immediate`,
  `Repo::remove_ref_alias_immediate`, and each write of an `UpdateGuard`. So
  none of them can change a ref between the read and the commit. For these
  writers, a compare of `set_ref_expecting` finds the state that the read found,
  so it adds no check.
- `Repo::prune` takes no update lock, and it holds the repository lock
  exclusive. The server commit holds the repository lock shared. A two-way
  receive refuses a repository with `[core] locking=false`, and a one-way stream
  carries no server commit. So a prune does not run between the read and the
  commit. Other writers take no update lock, so they can change a ref after the
  read. These are the `ostree` command, a hand edit of a ref file, and a prune
  whose handle reads `[core] locking=false` after a change of the config. Each
  handle reads the config once at the open, so the server can still hold a
  handle that read `true`. Such a change can also come after the compare of a
  conditional write, so `set_ref_expecting` does not close that window.

`ostrya commit --tag` gives one text for a set of entries: `--tag specified but
ref NAME already exists`, at exit 1. At the path of the tag, the set holds a
ref, an alias (also a dangling one), a directory, and a special file. Above the
path, the set holds a ref file, a special file, and a symbolic link, also a
symbolic link at `refs`, `refs/heads`, `refs/mirrors`, or `refs/mirrors/ID`. The
command gives this text at the two checks before the publish, which call
`Repo::ref_path_has_entry`, and at the transaction commit. Each tag is queued
with `set_ref_expecting` and `expected = None`. At the transaction commit,
`Error::RefMismatch` is a ref at the path. `Error::RefNotWritable` is each other
entry of the set. For a symbolic link above the path, its reason is `passes
through an alias`.

These alternatives were rejected:

- A rollback of the written refs after a failed write. The rollback is a second
  set of writes that can fail too, and a reader can see the refs between the two
  sets.
- A skip of the refused ref, with the other refs written. The caller then gets a
  part of a set that it queued as one, which is the failure that the check
  prevents.
- A check in `set_ref`, or before the commit takes the update lock. Another
  writer can change the ref store between the check and the writes.
- A check that replays the queue on a model of the ref store, so that each entry
  sees the result of the entries before it. The model must apply each write and
  each removal in queue order, as a second copy of the rules of the ref store.
  The `lstat` of each path reads the store itself.
- A parse of the content of each ref file in the check. A write over a ref file
  whose content does not parse then fails, and the write replaces that file in
  each other case.
- A write over an alias that replaces the link with a ref file, as the `ostree`
  command does. The target of the alias then keeps its old commit, and the
  caller gets no error.
- One `Transaction` for each set of `Repo::remove_refs_immediate`. A transaction
  creates a staging directory, can scan `tmp/`, and parses `tmp-expiry-secs` and
  the `min-free-space-*` keys. It can fail with `ENOSPC` on a full disk, where a
  removal frees space.
- A wider check in the CLI before it removes the refs of a prefix one by one
  with `Repo::set_ref_immediate`. The CLI holds no lock between the check and
  the unlinks, so another writer can put an alias in place after the check.
- The text of `Error::RefNotWritable` from the library for `commit --tag` at the
  transaction commit alone. An entry of the set then gets two texts: the text of
  the CLI before the publish and the text of the library after it.
- A text for each cause of a `commit --tag` refusal, for example one text for an
  alias and one text for a directory. The CLI then holds a copy of the reason
  texts of the ref store.

## The summary update of a command

The `ostrya` command decides when a command writes the summaries again under
`[core] auto-update-summary`. The ref writers of the library,
`Transaction::commit`, `Repo::pull`, `Repo::pull_local`, `set_ref_immediate`,
and `Repo::import_media`, do not read the key. A library caller thus keeps
control of the summary write, as "The weak refs of a prune" states for the
prune.

`Repo::regenerate_summaries_if_configured` reads the key alone. It does not read
`commit-update-summary`, which the `ostree` command reads as an alias of the
key. The reason: each key of the config has one key type, which reads that one
key, and a value that the port computes from more than one key is a method of
`RepoConfig`. The port gives `auto-update-summary` no such method, so
`commit-update-summary` has no key type and no effect. With the key false or
absent, the call returns `None` and writes nothing. With the key true, it builds
the keys of each key group that `sign-summary` of `[ex-ostrya server]` names,
and builds no other key group. The GPG keys sign first, and the order comes from
one function, which the summary write of `ostrya receive` also calls. Then it
writes the root summary and the summary of each auth item with
`SummaryOptions::default()`. In a repository with a collection id, it writes no
new `ostree-metadata` anchor commit, as the `ostree` command does under the same
key (`conformance/cli-behavior.md`, `commit`, "The summary update"). `ostrya
commit` calls it after a run that writes a tag or a branch that is not a remote
ref. A run that writes no such ref does not read the key.

`ostrya pull` and `ostrya pull-local` call it after a run that creates or moves
a ref that is not a remote ref. The changed refs come from
`Repo::pull_with_report`, `Repo::pull_local_with_report`, and
`CollectionPullStats::changed_refs`. The list costs a read of each old ref under
the update lock. With the key false or absent, a pull with no `--collection`
calls `Repo::pull` or `Repo::pull_local`, which make no list. These rules apply
to a pull:

- A change of remote refs alone writes no summary, so `pull REMOTE REF` and
  `pull-local --remote` write none. The reason: a summary lists no remote ref,
  so a remote ref that changes does not change the summary.
- `pull --mirror` with no ref keeps the `summary` and the `summary.sig` that it
  copies from the remote, and does not read the key. The reason: the copy
  already lists the refs that the pull wrote, and a `summary.sig` that the pull
  copies from the remote stays valid for it. If the remote has no `summary.sig`,
  the pull copies `summary` alone, and the old local `summary.sig` stays. This
  `summary.sig` holds the signatures of an earlier summary. With the key unset,
  the `ostree` command also keeps it (`conformance/cli-behavior.md`, "Ref list
  and mirror pulls").

`ostrya refs --create` and `ostrya refs --delete` call it after a run that
writes or removes a ref that is not a remote ref. An alias under `refs/heads/`
or `refs/mirrors/` is such a ref. These rules apply to `refs`:

- `--create` calls it after the ref write, and does not compare the old value.
  So `--force` to the commit that NEWREF already names writes the summary. The
  reason: the `ostree` command writes the summary for `--force` to the same
  commit (`conformance/cli-behavior.md`, `refs`, "The summary update").
- `--delete` calls it one time, after the last prefix that runs. The reason: one
  run writes one summary, also when many prefixes remove refs.
- If a prefix fails after an earlier prefix removed such a ref, the command
  prints the error, writes the summary, and then exits 1. The reason: the refs
  that the earlier prefixes removed stay removed, so a summary that still lists
  them names refs that do not exist.
- A write or a removal of remote refs alone writes no summary, by the rule of a
  pull.

`ostrya media import` calls it after a run that writes a ref. Each ref that the
import writes is under `refs/heads/` or `refs/mirrors/`, so a summary lists it.
These rules apply to `media import`:

- The command calls it one time, after the last pull, the output lines, and the
  `error:` lines of the refused refs. The reason: one run writes one summary,
  also when the run pulls many refs.
- If the command refuses a ref and writes another ref, it writes the summary,
  and then exits 1. The reason: the refs that the run wrote stay, so a summary
  that the run does not write again lists their old commits.

One rule applies to the one-way stream:

- `ostrya receive --one-way` writes no summary, also when the key is true. The
  reason: the command reads no server group and no key group, so `sign-summary`
  does not apply to it.

Six alternatives were rejected:

- The ref writers of the library read the key and write the summary. A library
  caller that writes many refs in a sequence then writes the summary one time
  for each write, and cannot hold the write until the last ref.
- The function writes a new anchor commit, as `Repo::regenerate_summaries` does.
  Each commit then adds an `ostree-metadata` commit to the chain, and the
  repository differs from the repository that the `ostree` command writes for
  the same commands.
- `pull --mirror` with no ref writes its own summary after the copy, as the
  `ostree` command does (`conformance/cli-behavior.md`, "The summary update of a
  pull"). The summary of the port then replaces the copy, and the `summary.sig`
  of the remote does not stay.
- `refs --delete` writes the summary after each prefix. A run with many prefixes
  then writes the summary many times.
- A `refs --delete` that fails writes no summary. The summary then lists the
  refs that the earlier prefixes removed.
- The port reads the alias `commit-update-summary`, as the `ostree` command
  does. The value then comes from two keys, so it needs a method of `RepoConfig`
  in place of the key type of `auto-update-summary`. The config has no derived
  setting type, and the summary update reads the one key ("Typed config keys").

## The pull scheduler

`crates/ostrya/src/pull/drive.rs` is a poll core of the port. `FuturesUnordered`
was rejected: `futures-lite` has no unordered join, and `futures-util` is not in
the graph.

## The expression engine of `--tar-pathname-filter`

`commit --tar-pathname-filter` compiles its expression with PCRE2, the library
that the `ostree` command compiles it with. This follows rule 2 of `CLAUDE.md`,
"CLI compatibility is functional, not literal". Two other engines were rejected
on measurements:

- A backtracking matcher written in the tree. A review found three constructs
  that it read differently from PCRE, and three paths with no bound on the work.
- The `regex` crate. It read the POSIX class names as ASCII, and `$` as the end
  of the text. Thus one command line wrote two different commits.

## `#[non_exhaustive]` on the public types

The attribute marks a type that a caller matches over and does not build, when
the port owns its set of members and expects the set to grow.

- `ostrya::Error` has the attribute. Its variants are the error vocabulary of
  the port, and a new failure mode adds a variant.
- `TrustRoots` has the attribute. The port owns the set of trust settings.
- `ostrya_fetch::UploadMethod` and `ostrya_fetch::SignPayload` have the
  attribute. The fetcher owns the set of upload methods and the set of body
  forms that a signer gets.
- `ostrya_remote::s3::Origin` and `ostrya_remote::s3::Resolved` have the
  attribute. The port owns the set of sources of an S3 setting, and the set of
  resolved settings grows with the S3 support.
- `ostrya_remote::transport::Endpoint` has the attribute, and `Endpoint::S3` is
  behind the feature `s3`. A match outside `ostrya-remote` needs a wildcard arm,
  so the build compiles with and without the feature. "The S3 bucket client"
  states the reason.
- `ostrya_remote::s3::S3Endpoint`, `Object`, `PutIfAbsent`, `DeleteIfMatch`,
  `Listing`, `Listed`, and `Upload` have the attribute, and so do the variants
  `ostrya_remote::Error::S3` and `ostrya_remote::Error::S3Region`. The bucket
  client builds them, and the set of fields grows with the S3 support. A caller
  builds an `S3Endpoint` with `S3Endpoint::new` and sets its fields.
- `ostrya::bucket::LockOperation`, `LockHolder`, `ObjectListing`,
  `BucketPushOutcome`, `BucketFsckReport`, `BucketFinding`, `BucketFindingKind`,
  `BucketPruneReport`, and `BucketSummaryReport` have the attribute. The port
  builds them, and a later version can add an operation, a field, or a kind of
  finding.
- `ostrya::OciConfig` has the attribute. `OciConfig::parse` builds it, and a
  later version can add a field.
- `ostrya::OciConfigDefect` has the attribute. `Repo::read_oci_config` builds
  it, and a later version can add a defect.
- The option structs of the `ostrya` crate do not have the attribute:
  `PruneOptions`, `PullOptions`, `TarExportOptions`, `TarImportOptions` and the
  others. The attribute stops a struct expression outside the defining crate,
  `..Default::default()` included. Thus a new field in one of these option
  structs is a breaking change, and it takes a minor version before 1.0. The
  option structs of the bucket writers, `BucketWriteOptions`,
  `BucketFsckOptions`, `BucketPruneOptions`, and `BucketSummaryOptions`, have
  the attribute. A caller starts from `Default::default()` and sets the fields,
  so a later field is additive.
- `ostrya_server::ServeOptions` and `ostrya_mount::MountOptions` have the
  attribute. A caller starts from `Default::default()` and sets the fields.
- `ostrya_core::config::Lookup` does not have the attribute. Its four sources
  are the full set of sources of a value in effect.
  `ostrya_core::config::ValueError` is a struct with private fields, and a new
  kind of refusal does not change its form.
- `ostrya_core::config::ConfigError` has the attribute. A later version can add
  a kind of config error.
- `ostrya_core::RepoMode` does not have the attribute. An exhaustive `match`
  over the enum makes each site answer for a new repository mode. A new variant
  is a breaking change, and it takes a minor version before 1.0.
- `ostrya_gvariant::Type` and `ostrya_gvariant::Value` do not have the
  attribute. The GVariant serialization specification closes the type alphabet,
  and the two enums name all of it. An exhaustive `match` over either enum is
  the gate that makes each site answer for a new type character. A new variant
  in either enum takes a major version.
