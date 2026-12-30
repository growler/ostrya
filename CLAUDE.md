# ostrya

Project instructions. These layer on top of the global agent guide; where they
conflict, these win.

## What this project is

Ostrya (the botanical genus of the ironwood tree) is a from-scratch, pure-Rust,
async, clean-room reimplementation of ostree
(libostree) as a library. The primary motivation is an async-safe library that
supports multiple concurrent transactions within a single process, which the
reference tool does not allow. It is not a drop-in replacement for the `ostree`
tool. The `ostrya` command carries a set of commands that are functionally
compatible with the tool (see "CLI compatibility is functional, not literal"),
and the project's own CLI-behavior conformance suite runs against it. The
upstream shell test suite ships as part of libostree's LGPL source and is never
read, run, or vendored (see
"Licensing and clean-room discipline"). The `ostree` tool is treated
as a black box: its observed behavior and the public documentation are the only
inputs.

## CLI compatibility is functional, not literal

The CLI aims at functional compatibility. A command Ostrya carries takes the
tool's option names and values, does the same work, and writes the same bytes
into the repository. The commit checksum is the oracle wherever one exists.

Character-for-character compatibility is not a goal, and time must not be spent
pursuing it. Outside the scope, and recorded as a divergence rather than
removed:

- the wording, the punctuation, and the character offsets of a diagnostic;
- the exit path a refusal takes, so long as Ostrya exits non-zero and writes
  no object and no ref;
- the dialect an option's value is read in, where the tool reads it through a C
  library Ostrya does not link, together with that library's limits;
- the order of lines the tool emits from a hash container.

Byte-exact fidelity is required of the repository and never of the terminal.

Two rules follow, and they decide the design of any option Ostrya cannot
reproduce exactly:

1. Refuse rather than reinterpret. Where Ostrya cannot carry a value, it
   refuses it and exits non-zero. Accepting a value under a meaning that
   Ostrya defines writes different bytes, which is the failure this project
   exists to avoid.
2. Do not hand-roll a parser or an engine to imitate a C library. Take an
   authorized crate and record where its dialect parts from the tool's. A
   from-scratch implementation of somebody else's dialect carries the bugs of
   both. `docs/conformance/cli-surface.md`, "Scope of CLI compatibility",
   states this in full.

## Licensing and clean-room discipline

The library is licensed MIT. The reference implementation (libostree) is LGPL,
so its source code must not be read, copied, translated, or consulted while
working on this project. Deriving MIT-licensed code from LGPL source would
violate the license.

The only permitted sources of design information are:

- the public ostree documentation at https://ostreedev.github.io/ostree/, and
- the observed behavior of the `ostree` tool run as a black box -- its command
  output and the bytes it writes on disk.

The on-disk format this project reproduces is an interoperability interface:
field layouts, byte orders, sort orders, and checksum algorithms are facts
recovered by inspecting the objects and output the `ostree` tool produces, not
by reading its source. When a design doc states such a fact, it must be
verifiable by running the tool and examining its output; it must never cite,
quote, or paraphrase the LGPL source.

If a detail cannot be obtained from the public documentation or by observing the
tool, re-derive it by observation -- do not look it up in the source. Do not add
the libostree source, its headers, or the C tree as a build dependency, a
reference, or reading material.

## Goals

1. Rust-native. `liblzma` is the one C library the library links, for xz in
   static deltas. The `lzma-static` feature builds it from source and links it
   statically, requiring no C runtime of its own beyond the libc `std` already
   links. The feature is off by default, and a build without it links the
   system liblzma. `ostrya-cli` carries `lzma-static` in its default set, so
   the shipped `ostrya` binary needs no runtime liblzma. PCRE2 links on the
   same static terms in the `ostrya-cli` binary alone, where it compiles the
   `commit --tar-pathname-filter` expression the tool also compiles with
   PCRE2; that crate sets `publish = false`, so no published crate links it,
   and CI holds the rule that no other manifest may name `pcre2`. Nothing
   else links C. A macOS build of the workspace and a Windows build of the
   portable crates also link system libraries of the operating system (see
   "Exception: system libraries of macOS and Windows").
   `rustix` handles the syscalls a portable async file API cannot express
   (fd-relative opens and metadata, xattrs, statx, FICLONE reflink, O_TMPFILE +
   linkat, `fcntl` record locks); streaming file I/O goes through the runtime's 
   async file.
2. Async, with a feature-gated runtime backend behind the internal
   `ostrya-rt` crate: `smol` by default, `tokio` optional. Only `ostrya-rt`
   knows the backend.
3. Multiple concurrent transactions within a single process.
4. Capable of an external conformance gate matching the scope of ostree's own
   test suite, authored from scratch from black-box observation, never by
   running or vendoring the upstream suite. The scope is the library format,
   the format primitives, and the CLI. Admin and sysroot are optional.
5. Extensions: GPG commit signing through the system GnuPG binaries (no
   gpgme linkage), GPG signature verification and key management in the
   process over the `pgp` crate (rPGP), which is permissively licensed and
   links no C library, composefs/EROFS export, tar import/export, AWS S3
   push/pull, ssh git-style push/pull, and a launcher that runs a commit as a
   container with Podman or systemd-nspawn.
6. Two repository modes of Ostrya alone, as optional add-ons.
   `bare-user-shared` is for development only: a group of users share one
   repository. `bare-user-private` is the host repository of a host that
   mounts its deployments with composefs: each content object has the inode
   mode 0400.

Faithful on disk means byte-for-byte identical format, checksums, and
algorithms. The API is redesigned to be idiomatic Rust rather than mirroring the
C GObject surface.

## Advisory exceptions

RUSTSEC-2023-0071 against `rsa` 0.9.10, the Marvin timing attack, has no
patched version in the 0.9 series and holds a written exception. The
advisory covers RSA private-key operations, and lists `rsa` 0.10.0 as
patched. The spki engine signs with `rsa` 0.10.0. `rsa` 0.9.10 stays in
the graph through `pgp` 0.20.0, under the feature `gpg` of `ostrya-sign`.
Ostrya uses `pgp` to verify signatures and to read keyrings, with public
keys alone, and the advisory does not apply to these operations. GPG
private keys stay with GnuPG and its agent. The exception is removed when
the tree takes a release of `pgp` that takes `rsa` 0.10 or later.

RUSTSEC-2024-0447 against `pgp` is patched at 0.14.1. The tree takes 0.20.0,
so the advisory is closed for the version in the graph.

## Exception: system libraries of macOS and Windows

A macOS build of the workspace and a Windows build of the portable crates link
system libraries of the operating system:

- On macOS, `ostrya-fetch` reads the trust store of the operating system
  through `rustls-native-certs`. `security-framework`,
  `security-framework-sys`, `core-foundation`, and `core-foundation-sys` link
  Security.framework and CoreFoundation. The `libc` crate names `iconv` in a
  link attribute on Apple targets, so each binary that links `libc` links
  `/usr/lib/libiconv.2.dylib`. No code of Ostrya uses it.
  `crates/ostrya-cli/build.rs` passes `-Wl,-dead_strip_dylibs` to the link of
  the `ostrya` binary, so that binary links `libSystem.B.dylib`,
  Security.framework, and CoreFoundation.framework alone. The test binaries
  and each binary of a caller that links the library keep `libiconv`.
  `getrandom` 0.4.3 reads `getentropy` of `libSystem` and adds no system
  library.
- On Windows, `ostrya-rt` reaches `windows-sys` under both runtime backends:
  through `async-io`, `polling`, and `rustix` under `smol`, and through `mio`,
  `socket2`, and `tokio` under `tokio`. `ostrya-fetch` adds `schannel`, which
  `rustls-native-certs` uses to read the trust store, and `getrandom`, which
  `graviola` reaches. `windows-sys` gets its link attributes from
  `windows-link`, which emits them in the `raw-dylib` form. These crates link
  `ws2_32`, `crypt32`, and other system libraries. `getrandom` links
  `bcryptprimitives` in the `raw-dylib` form itself. `ostrya-sign` reaches
  `getrandom` 0.2.17 through `pgp` alone, under the feature `gpg`, and that
  version links `bcrypt` and `advapi32` with `#[link]` attributes. With
  the feature `spki`, `ostrya-sign` reaches `getrandom` 0.4.3 through
  `crypto-bigint` and `crypto-common`, which `p256`, `p384`, `rsa`,
  `ml-dsa`, and `slh-dsa` take. `getrandom` 0.4.3 links `advapi32` with `#[link]` only on a target
  of the vendor `win7` or under the cfg
  `getrandom_backend = "windows_legacy"`.

These libraries are part of the operating system. The build compiles no C
source for them, and Ostrya ships no copy of them. No crate in the list
declares a `links` key, so the CI no-C guard passes them. A Linux build links
none of them.

The exception covers these system libraries on macOS and Windows alone. Any
other system library needs the confirmation of the maintainer before it
enters the graph.

## Authoritative design docs

The design lives in `docs/` and is the source of truth. Keep it in sync with the
code in the same change that alters behavior.

The documentation site is https://growler.github.io/ostrya/. docbake builds it
from the parent document `docs/en/index.md`, and
`.github/workflows/docs.yml` publishes it on a push of a `v*` tag. The format
reference, `docs/roadmap.md`, and `CONTRIBUTING.md` are pages of the site.
`docs/decisions.md`, `docs/dependencies.md`, the files of `docs/conformance/`,
and `CLAUDE.md` are internal documents, and the site does not include them.

- The user guide and the library guide -- the tasks and the explanations for
  the operator and for the developer who calls the library. "Requirement:
  guide pages follow the behavior" names their files.
- `docs/en/format/index.md` and the chapter files in `docs/en/format/` --
  the byte-exact on-disk format. The correctness gate for each plan task. The
  part "Ostrya extensions" is `docs/en/format/extensions/index.md` and the
  chapter files in `docs/en/format/extensions/`. It specifies the formats and
  the protocols of Ostrya alone. Examples are the push and pull protocols,
  the endpoints of `ostrya serve`, and the credential files. Each config key
  is in `ostrya-config(1)`.
- `docs/conformance/cli-behavior.md` -- the observed CLI behavior of the
  `ostree` command. It records the tree that a checkout writes, the tar
  options, the request order of a pull, and the `--fsync` vocabulary. It also
  records the output, the error text, and the exit status of each command in
  its section "CLI output formats".
- `docs/conformance/cli-surface.md` -- the CLI surface that the conformance
  matrix needs, and each difference between the `ostree` command and
  Ostrya.
- `docs/decisions.md` -- the design decisions and the alternatives that were
  rejected, with the reason for each.
- `docs/dependencies.md` -- the record of each external crate that has a
  written authorization: its use, its features, its graph, its licenses, and
  its size.
- `docs/roadmap.md` -- the work that is not done: planned features, gaps in
  the commands and the library, open decisions, and gaps in the tests.
- `CONTRIBUTING.md` -- the golden fixtures and the test gates.
- The rustdoc of each crate -- the public Rust API. The design principles
  of the API are in `crates/ostrya/README.md`, "Design".

The `spec:` values of the conformance records name headings of these
documents. `ostrya-conformance check` reports a value that names no heading,
so a change to a heading changes those values in the same commit.

## Requirement: package README files follow the crate docs

Each published crate has a `README.md` in its crate directory, and its
manifest sets `readme = "README.md"`. crates.io shows this file on the page of
the crate. `ostrya-cli` takes the workspace `README.md`.

The package `README.md` is a Markdown copy of the crate-level doc in
`src/lib.rs`. A change to one of the two changes the other in the same commit.
The copy differs from the crate-level doc in these points:

- The file starts with a `# <crate name>` heading, then the Ostrya sentence.
- A line before the first section links to the API documentation of the
  crate on docs.rs.
- Each heading is one level lower.
- Each intra-doc link is a code span with no link.
- An example has no hidden `# ` lines, and its code block is marked `rust`.
- The `README.md` of `ostrya` ends with a section "Design", which states
  the design principles of the API and its relation to the C API. This
  section is in the `README.md` alone.

A new published crate gets its `README.md` in the same form.

## Requirement: man pages follow the repository layout and config

Two man pages of the `ostrya` command describe the repository itself:

- `ostrya-repo(5)` describes the layout: the modes, the objects, each file
  and directory of a repository, the permissions, the served files, and the
  files outside the repository that Ostrya reads. Its body is
  `crates/ostrya-cli/man/extra/ostrya-repo.5.roff`.
- `ostrya-config(1)` lists each key of the `config` file, ostree keys and
  Ostrya extensions, and the receive policy groups. The list is in
  `crates/ostrya-cli/man/extra/ostrya-config.1.roff`.

A change to the layout or to the config keys changes these pages in the same
commit. Examples are a new file or directory in a repository, a new mode, a
new key or group, a new default, and a new refused value. Write the pages
again after the change:

```sh
OSTRYA_BLESS_MAN=1 cargo test -p ostrya-cli --bin ostrya man_pages
```

The test writes each page in two forms: the roff page in
`crates/ostrya-cli/man/` and the Markdown page of the site in
`docs/en/man/`.

A change to the options, the checks, or the paths of `ostrya-container` changes
its page `ostrya-container(1)` in the same commit. The sections before SPEC, such
as SYNOPSIS, ARGUMENTS, and OPTIONS, come from the help text of the program. The
other text is in `crates/ostrya-container/man/extra/ostrya-container.1.roff`.
Write the page again after the change:

```sh
OSTRYA_BLESS_MAN=1 cargo test -p ostrya-container man_page
```

## Requirement: guide pages follow the behavior

The user guide and the library guide are pages of the site that describe the
behavior of the command and of the library:

- The user guide is `docs/en/user-guide.md` and the pages in
  `docs/en/intro/`, `docs/en/repository/`, `docs/en/config/`,
  `docs/en/guide/`, and `docs/en/transfer/`.
- The library guide is the pages in `docs/en/library/`.

A change to behavior changes each guide page that describes the behavior, in
the same commit. Examples are a new option or key that a task uses, a new
default, a new refused value, a change to the output that an example shows,
and a change to the public API that an example calls. A command and its
output in an example come from a run against the tree after the change.

Each Rust block of the library guide is a doctest of `ostrya-guide`. After the
change, run the doctests and check the site:

```sh
cargo test --doc -p ostrya-guide
docbake check -f html -i docs/en/index.md -b .
docbake build -f site -i docs/en/index.md -o target/site -b .
```

Each command must complete with no error and no warning.

## Requirement: repository file access goes through `repo_fs`

The module `repo_fs` of `ostrya` is `crates/ostrya/src/repo_fs.rs` and the
files in `crates/ostrya/src/repo_fs/`. It holds the primitives for the
low-level file operations on a repository, on the paths that a config names,
and on the remotes directory. Each primitive applies the same rules for
symlinks, FIFOs, file types, size caps, errors, modes, and sync.

All access to the repository content must go through the API of `repo_fs`.
This applies to each file operation of non-test code on a path in scope. No
other module calls `rustix::fs` or `std::fs` for such a path. `ostrya-cli` and `ostrya-sign` get the content of such a file from
`ostrya`. Do not add a site that does not use the module.

The paths in scope are:

- the paths inside a repository, and the files of a source repository that
  a local pull reads;
- the paths that a config names, the remotes directory, and the files in it.

These paths and crates are outside the scope:

- the target tree of a checkout, and the source tree of a commit or an
  ingest;
- the files that a caller names by a path or a descriptor;
- `gpg-homedir` of `[ex-ostrya key]`;
- the mount scan of `media/find.rs`;
- the repository resolution of the `ostrya` command: `find_repo` and
  `is_system_repo` in `crates/ostrya-cli/src/main.rs`;
- the worker of `ostrya-mountd`: its opens of the repository root and of
  `objects`, which it gives to `open_tree` as the sources of a mount, and
  its mount checks on these descriptors (`fstatfs`, the mount id of
  `statx`, and `fstat`);
- the shared library `ostrya_mountd_shared` of `ostrya-mountd`: its open of
  the repository root with `sys::open_dir`, which it gives to
  `Repo::open_at_strict`;
- the launcher `ostrya-container`, a separate binary: its `fstat` of the
  descriptor from `Repo::objects_dir()`, which identifies the object store,
  and its `canonicalize` of the repository path, which it sends to the mount
  daemon;
- `ostrya-conformance`, a black-box harness that does not link `ostrya`.

Each change to `repo_fs` needs the explicit confirmation of the maintainer
before the edit. This rule applies to each change to the files of the
module: a new primitive, a change to a signature or a behavior, a fix, a
test, a comment, and the removal of a primitive. It also applies to a change
that a plan lists.

Keep the changes to `repo_fs` to the absolute minimum. A caller adapts to the
API of the module. The module does not change to fit one caller. Before you
propose a change, try to do the work with the primitives that exist. When
you propose a change, state:

- the change and the files that it touches;
- the caller that needs it, and why the primitives that exist cannot do the
  work;
- the effect of the change on the rules of the module.

## Requirement: confirm every dependency before adding

Before adding any crate to any `Cargo.toml` -- a regular dependency, a
dev-dependency, a build-dependency, or a feature flag that pulls one in -- stop
and get explicit confirmation from the maintainer first. Do not run `cargo add`
or edit a manifest's dependency list until confirmed.

When proposing a dependency, state:

- the crate name and the version to pin;
- exactly what it is used for and where;
- that it is pure Rust with no C or `*-sys` linkage, and the same for its
  transitive dependencies as far as is knowable. Do not propose a crate that
  links a C library, unless that library is statically linked and requires no C
  runtime of its own beyond the libc `std` already links (as `liblzma` does
  under the `lzma-static` feature);
- that its license and the licenses of its transitive dependencies are all
  permissive (see "Requirement: permissive licenses only");
- any lighter alternative considered, including hand-rolling.

This keeps the dependency surface small and preserves the no-C-linkage
guarantee. The already-agreed foundation crates are listed in
`docs/decisions.md`, "Foundation crates"; adding even those to a specific manifest still warrants a
confirming note.

At the start of each plan task, before writing any code, list the crates that
the task is expected to need and discuss them with the maintainer. Coding for a
task begins only once its dependency set is agreed.

### Authorized crates

Each crate in this list has a written authorization, for the crates of the
workspace and the features that its entry names. `docs/dependencies.md` holds
the record of each one: its use in detail, its licenses, its graph, and its
size. Read the record before you change the version, the features, or the use
of a crate in the list. A change to one of them changes the record in the same
commit. A new authorization adds an entry here and a record there.

- `pgp` 0.20.0 -- in `ostrya-sign` alone, behind the feature `gpg`.
  `default-features = false` is mandatory, and no feature is turned on. The
  `default` feature stays off, because it pulls a license outside the
  permissive list and can reach the C library `bzip2`. The `asm` feature stays
  off.
- `url` 2.5.9 -- in `ostrya-fetch` alone, for the one `Url::join` call that
  resolves the `Location` of a redirect. It takes the default feature set.
- `pkcs8` 0.11.0 -- in `ostrya-fetch`, to decrypt a client key in `src/tls.rs`
  alone, with `default-features = false` and the features `encryption` and
  `pem`. The features `3des`, `des-insecure`, `sha1-insecure`, `getrandom`, and
  `std` stay off. Also in `ostrya-sign`, behind the feature `spki`, with
  `default-features = false` and no feature. `der` 0.8.3 (`alloc`, `oid`, and
  `zeroize`) and `spki` 0.8.1 (no feature) enter the same manifest behind the
  same feature, with `default-features = false`.
- `rsa` 0.10.0 -- in `ostrya-sign` alone, behind the feature `spki`.
  `default-features = false` is mandatory, with the features `encoding`,
  `pkcs1v15`, and `getrandom`. The features `std`, `hazmat`, `pkcs5`, and
  `serde` stay off. The engine does not use the key decoders of the crate.
- `p384` 0.14.0 -- in `ostrya-sign` alone, behind the feature `spki`.
  `default-features = false` is mandatory, with the features `ecdsa`, `pkcs8`,
  `precomputed-tables`, and `std`. The features `pem` and `ecdh` stay off.
- The feature `pkcs8` of `ed25519-dalek` 3.0.0 -- in `ostrya-sign` alone,
  behind the feature `spki`. The crate keeps `default-features = false` with
  the features `alloc` and `zeroize`. The feature `legacy_compatibility` stays
  off, because it accepts an `S` that is not reduced, which the `ostree`
  command refuses. The features `pem`, `batch`, `digest`, `fast`, `hazmat`,
  `rand_core`, and `serde` stay off.
- `ml-dsa` 0.1.2 -- in `ostrya-sign` alone, behind the feature `spki`.
  `default-features = false` is mandatory, with the features `alloc`,
  `getrandom`, `pkcs8`, and `zeroize`. The engine never calls
  `ExpandedSigningKey::from_expanded`, which can panic on a malformed key, and
  does not use the PKCS#8 decoder of the crate, which does not wipe the seed.
- `slh-dsa` 0.2.0 -- in `ostrya-sign` alone, behind the feature `spki`.
  `default-features = false` is mandatory, with the feature `zeroize` alone.
  The engine does not format a `SigningKey`, because its `Debug` output has the
  secret parts.
- `getrandom` 0.4.3 -- in `ostrya-server` alone, for the one `getrandom::fill`
  call of a session id. No feature is turned on.
- `indicatif` 0.18.6 -- in `ostrya-cli` alone. `default-features = false` is
  mandatory, with the feature `unicode-width` alone. The features `wasmbind`
  and `rayon` stay off, because each one reaches a crate that declares a
  `links` key.
- `terminal_size` 0.4.4 -- in `ostrya-cli` alone, through the `wrap_help`
  feature of `clap`. No crate of the workspace names it directly.
- `x509-cert` 0.3.1 -- in `ostrya-server`, and in `ostrya-sign` behind the
  feature `x509`. In both, `default-features = false` is mandatory, and no
  feature is turned on.
- `rustls-webpki` 0.103.17 -- in `ostrya-sign` alone, behind the feature
  `x509`. `default-features = false` is mandatory, with the feature `alloc`
  alone. The features `std`, `ring`, `aws-lc-rs`, `aws-lc-rs-fips`, and
  `aws-lc-rs-unstable` stay off. `sha2` 0.11 enters the same manifest behind
  the feature `spki`, with `default-features = false` and the feature `oid`.
- `rustls-pki-types` 1.16.0 -- in `ostrya-sign` alone, behind the feature
  `x509`. `default-features = false` is mandatory, with the feature `alloc`
  alone. The features `std` and `web` stay off.
- `hmac` 0.13.0 -- in `ostrya-remote` alone, behind the feature `s3`. No
  feature is turned on. `sha2` 0.11 enters the same manifest behind the same
  feature, with `default-features = false` and no feature.
- `quick-xml` 0.42.0 -- in `ostrya-remote` alone, behind the feature `s3`.
  `default-features = false` is mandatory, and no feature is turned on. The
  caller refuses a `DOCTYPE`, each entity that is not predefined, and a body
  whose elements are deeper than 32 levels.
- `serde` 1.0.230 and `serde_json` 1.0.154 -- in `ostrya`, behind the
  feature `oci`, for the parser of an OCI image configuration. Both take the
  default feature set, and `serde` also takes the feature `derive`. No type
  of the two crates enters the public API. Also `serde_json` alone in
  `ostrya-container`, with the default feature set, for the JSON arrays of the
  launcher option `--entrypoint` and of the Podman option `--entrypoint`.

## Requirement: permissive licenses only

The library and everything it links -- every crate in the dependency graph,
across all workspace crates and every feature combination -- must be under a
permissive license. This keeps the MIT library free of copyleft obligations
for downstream consumers.

Permissive licenses are: MIT, Apache-2.0 (including the
`Apache-2.0 WITH LLVM-exception` variant), the BSD family (0BSD, BSD-1-Clause,
BSD-2-Clause, BSD-3-Clause), ISC, Zlib, Unlicense, BSL-1.0, and Unicode-3.0. A
crate whose SPDX expression offers a choice (for example `MIT OR Apache-2.0` or
`MIT OR Apache-2.0 OR LGPL-2.1-or-later`) qualifies when at least one option is
permissive.

Copyleft and weak-copyleft licenses are prohibited: GPL, LGPL, AGPL, MPL, EUPL,
CDDL, CeCILL, and any license with comparable reciprocal terms. A crate offered
only under such a license must not enter the graph, not even behind an optional
feature.

This is verifiable with `cargo metadata`: the `license` field of every package
in `cargo metadata --format-version 1 --all-features` must be permissive by the
rule above. Any crate with a null or empty `license` field must be inspected
by hand before it is accepted.

## Working conventions

- Byte-exact format fidelity is non-negotiable. Verify against golden fixtures
  produced by running the `ostree` tool as a black box, and cross-check both
  directions: the tool reads what Ostrya writes, and Ostrya reads what the
  tool writes.
- Work in plan tasks. Each task is small and is reviewed and approved before
  the next begins.
- Each library crate and each binary except `ostrya-sys` sets
  `#![forbid(unsafe_code)]` at its root. `ostrya-sys` holds all `unsafe` code
  of the library crates. Its root sets `#![deny(unsafe_code)]`, each module
  that needs `unsafe` code has a scoped `#![allow(unsafe_code)]`, and each
  `unsafe` block has a `SAFETY` comment. Two tests hold `unsafe` code:
  - the allocation-counting test harness
    (`crates/ostrya-gvariant/tests/alloc.rs`), whose `GlobalAlloc`
    implementation cannot be expressed in safe Rust. It uses
    `#![deny(unsafe_code)]` with a scoped `#[allow(unsafe_code)]` on the
    single `impl`;
  - `crates/ostrya/tests/commit_source_date_epoch.rs`, which calls
    `std::env::set_var`.

  Do not add `unsafe` code in another place.
- Never load an unconstrained file blob into memory. Every operation on file
  content -- hashing, compression, storing, checkout, transfer -- is strictly
  async and streaming, processing bounded-size chunks regardless of object
  size. Whole-buffer handling is reserved for metadata objects, whose size the
  format caps.
- The core public types -- `Repo`, `Transaction`, `FileObject`, and the file
  content readers and writers -- must be `Send + Sync`, so they can be shared
  across tasks and threads. Pin this with compile-time assertions in tests as
  each type lands.

## Release sequence

A push of a `v*` tag runs `.github/workflows/release.yml`. The workflow
builds the macOS arm64 archive of `ostrya` and the Ubuntu 24.04 amd64
packages `ostrya`, `ostrya-mountd`, and `ostrya-container`. When the two builds
pass, it publishes the workspace to crates.io and makes the GitHub release of
the tag. The notes of the release are the section of the version in
`CHANGELOG.md`. Then it writes `Formula/ostrya.rb` of `growler/homebrew-tap`
with the secret `HOMEBREW_TAP_KEY`. The workflow depends on no CI job, and
`cargo publish --workspace` cannot roll back. All steps below are local. Do
not push the tag and do not run `cargo publish` without the dry-run flag
until the maintainer asks for that step in words.

1. Set the new version in `[workspace.package] version` and in the path
   versions of `[workspace.dependencies]` in the root `Cargo.toml`. Set
   the same version in the line "This site describes Ostrya version
   <version>." of `docs/en/index.md`.
2. Run `cargo update --workspace`, so that `Cargo.lock` has the new version
   of each member.
3. Write the man pages of the `ostrya` command, of `ostrya-mountd`, and of
   `ostrya-container` again:

   ```sh
   OSTRYA_BLESS_MAN=1 cargo test -p ostrya-cli --bin ostrya man_pages
   OSTRYA_BLESS_MAN=1 cargo test -p ostrya-mountd man_page
   OSTRYA_BLESS_MAN=1 cargo test -p ostrya-container man_page
   ```

   Read the diff of `crates/ostrya-cli/man/`, of `crates/ostrya-mountd/man/`,
   of `crates/ostrya-container/man/`, and of `docs/en/man/`. Each change must
   come from a change to the help text or to a file in
   `crates/ostrya-cli/man/extra/`, `crates/ostrya-mountd/man/extra/`, or
   `crates/ostrya-container/man/extra/`.
4. Add an entry for the new version at the top of
   `crates/ostrya-cli/debian/changelog`, of
   `crates/ostrya-mountd/debian/changelog`, and of
   `crates/ostrya-container/debian/changelog`. Each Debian package takes its
   version from its entry, so each release needs one in each file, and its
   version is the workspace version. Use the form of the entries in the
   file: the line `<source> (<version>) unstable; urgency=medium`, where
   `<source>` is `ostrya`, `ostrya-mountd`, or `ostrya-container`, one `*`
   item for each change to the program or its package, and the line of the
   maintainer with the date in the `date -R` format. If the program and its
   package do not change, the one item is `New upstream release.`
5. Add a section `## [<version>] - <date>` at the top of the release list
   of `CHANGELOG.md`, in the form of the section before it. The date is the
   date of the release commit in the `YYYY-MM-DD` format. The section has a
   part `### Library` for the published crates and a part `### CLI` for the
   `ostrya` command, `ostrya-mountd`, `ostrya-container`, and their packages.
   List each change since the release before it. Start an item with
   `Breaking:` if code or config that uses the release before it needs a
   change. Each change to the public Rust API that breaks a caller has such an
   item. Start an item with `Fix:` if it corrects a defect.
6. Lock `build.les` and `test.les` again for amd64 and arm64. A lock records
   the content of the source tree, so each change to the tree needs new
   locks.

   ```sh
   for les in build.les test.les; do
     for arch in amd64 arm64; do debles lock "$les" --arch "$arch"; done
   done
   ```

7. Run the gates of `.github/workflows/ci.yml`. Run the tests with
   `OSTRYA_REQUIRE_MULTIGROUP=1 OSTRYA_REQUIRE_GNUPG=1 OSTRYA_REQUIRE_S3=1
   OSTRYA_REQUIRE_USERNS=1`, as CI does. Then run the suites that need a host
   with root, Podman, or `systemd-nspawn`. The commands and the requirements
   are in `CONTRIBUTING.md`, "Tests":

   - as root: the mount tests with `OSTRYA_REQUIRE_MOUNT=1`, `podman_root` with
     `OSTRYA_REQUIRE_PODMAN=1`, and `nspawn` with `OSTRYA_REQUIRE_NSPAWN=1`.
     The CI job "Linux / tests as root" runs the same suites. A pass of the
     job on the release commit replaces this run. The job runs on a push to
     `main` and on a pull request, so its result comes after step 8. To use it
     in place of the run, read its result for the release commit before the push
     of the tag;
   - as a user who is not root, on a development host: `podman_namespaces` and
     `podman_rootless` with `OSTRYA_REQUIRE_PODMAN=1`. No CI job requires these
     two.
8. Commit as `chore(release): bump the workspace version to <version>`. The
   commit includes the man pages of step 3, the changelog entries of step 4,
   the section of `CHANGELOG.md` of step 5, and the four lock files of step
   6.
9. Run `cargo publish --workspace --dry-run --locked`. This uploads nothing.
   It refuses an uncommitted tracked file, so it comes after the commit. Fix
   a failure with `git commit --amend`.
10. Make a signed tag: `git tag -s -m 'ostrya <version>' v<version>`.

## New release initialization

A new release cycle starts after the release commit of the release before
it. The cycle start sets the next version in the tree, so each change of the
cycle builds and is packaged as the next version. All steps are local.

1. Set the new version in `[workspace.package] version` and in the path
   versions of `[workspace.dependencies]` in the root `Cargo.toml`.
2. Run `cargo update --workspace`, so that `Cargo.lock` has the new version
   of each member.
3. Add an entry for the new version at the top of
   `crates/ostrya-cli/debian/changelog`, of
   `crates/ostrya-mountd/debian/changelog`, and of
   `crates/ostrya-container/debian/changelog`. The first line is
   `<source> (<version>) UNRELEASED; urgency=medium`, where `<source>` is
   `ostrya`, `ostrya-mountd`, or `ostrya-container`. The one item is
   `New upstream release.` The last line is the line of the maintainer with
   the date in the `date -R` format.
4. Add a section `## [<version>] - unreleased` at the top of the release
   list of `CHANGELOG.md`, with an empty part `### Library` and an empty part
   `### CLI`.
5. Lock `build.les` and `test.les` again for amd64 and arm64:

   ```sh
   for les in build.les test.les; do
     for arch in amd64 arm64; do debles lock "$les" --arch "$arch"; done
   done
   ```

6. Commit as `chore(release): new release started`. The commit includes
   `Cargo.toml`, `Cargo.lock`, the three Debian changelogs, `CHANGELOG.md`,
   and the four lock files.

The steps of "Release sequence" then complete these entries: the Debian
entries get the items of the release and the distribution `unstable`, and
the `CHANGELOG.md` section gets its items and the date of the release.
