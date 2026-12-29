# Changelog

This file lists the changes in each release of the Ostrya workspace, newest
first.

- Library: the published crates (`ostrya`, `ostrya-core`, `ostrya-gvariant`,
  `ostrya-composefs`, `ostrya-rt`, `ostrya-sign`, `ostrya-fetch`, `ostrya-remote`,
  `ostrya-sys`, `ostrya-mount`, `ostrya-server`).
- CLI: the `ostrya` command, the `ostrya-mountd` daemon, the `ostrya-container`
  launcher, their man pages, and their packages.

An item that starts with `Breaking:` needs a change in code or config that uses
the release before it. An item that starts with `Fix:` corrects a defect.

## [0.23.0] - unreleased

### Library

- `ostrya` has the feature `oci`, which is off by default. `OciConfig::parse`
  reads and checks the JSON text of an OCI image configuration, and gives the
  fields that start a container. `MAX_OCI_CONFIG_SIZE` is the size limit of the
  text, and `OCI_CONFIG_RELATION` is the attachment name `oci/config`.
  `Transaction::write_oci_config_commit` checks the text and stages the commit
  that holds it as the file `oci.json`. The same text gives the same commit in
  each repository mode. `Repo::read_oci_config` reads and checks the
  configuration that the attachment `oci/config` of a commit names, in each
  repository mode. `Error` has the variants `InvalidOciConfig` and
  `InvalidOciConfigCommit`, and `OciConfigDefect` names the defect of the commit
  that holds the configuration.
- Fix: In an `archive` repository with size generation, a completed write of an
  OCI config commit or a composefs image commit adds no entry to the
  `ostree.sizes` of another commit of the transaction. The defect needed a call
  of `Transaction::begin_tree_source` and a tree that has an object of the
  generated commit from a layer before the last tree source. The checksum of such
  a new commit changes. A commit that exists stays valid.
- Fix: In an `archive` repository with size generation, a committed tree that
  `Transaction::overlay_tree_to_mtree` merges as the last tree source adds each
  of its files to `ostree.sizes`. The key had no entry for a file below a
  directory that an earlier committed tree source also holds, if the caller used
  `Transaction::begin_tree_source`. The checksum of such a new commit changes. A
  commit that exists stays valid.
- `ostrya-sys` gives `unshare_mount_ns` on Linux. It gives the calling thread
  its own mount namespace, with `unshare(CLONE_NEWNS)`.
- Fix: `LoopDevice::attach` of `ostrya-sys` makes up to 100 attempts when other
  processes take the free loop device first. With the limit of 10 attempts, a
  mount of `ostrya-mount` could fail with `attach loop device: Device or resource
  busy`, for example when 28 mounts started at the same time.
- Breaking: `Helper::exchange` of `ostrya-mount` waits, after the reply
  `Mounted`, until the peer ends the connection. A program that serves this
  protocol must close its descriptor of the root and then shut down or close the
  connection after the reply. The messages and the version of the protocol do
  not change.
- Fix: An unmount directly after `Helper::mount_stored` or `Helper::mount_built`
  of `ostrya-mount` does not fail with `EBUSY` because of the daemon. The daemon
  could hold its descriptor of the root for a short time after the reply. The fix
  needs `ostrya-mountd` 0.23.0.

### CLI

- Breaking: `mount.ostrya` refuses a partial commit with the exit status 32, on
  each path and also with `-f`. The error gives the commit checksum. Pull the
  complete commit before the mount. For a revision chain, the rule applies to
  the final commit alone. An absent commit gives the error
  `resolve REV: object not found: Commit CHECKSUM` on each path.
- Fix: `ostrya-mountd` closes its descriptor of the root of the mount and then
  ends the connection after each reply. A `umount` directly after a mount could
  fail with `EBUSY`.
- Fix: An upgrade of the Debian package `ostrya-mountd` restarts
  `ostrya-mountd.socket` and `ostrya-mountd.service` if they are active. The
  upgrade could stop the units and not start them again. A removal of the package
  stops the two units also on Debian 12 and Ubuntu 24.04.
- `ostrya commit --oci-config=FILE` checks the OCI image configuration in FILE,
  writes it as an OCI config commit, and names that commit as the attachment
  `oci/config`. The default feature `oci` of `ostrya-cli` gives the option.
- `ostrya-container` is a launcher that runs the tree of a commit as a container
  on Linux. `ostrya-container podman run [PODMAN OPTIONS] --rootfs REPO:REV
  [COMMAND...]` mounts the commit read-only and starts Podman on the mount.
  `ostrya-container nspawn [NSPAWN OPTIONS] -D REPO:REV [COMMAND...]` starts
  `systemd-nspawn` on the mount, for root alone. REV can be a revision chain,
  for example `host/main#container/web`. The attachment `oci/config` gives the
  defaults of the container. Root mounts in the process of the launcher, and
  each other user asks `ostrya-mountd` for the mount of a Podman run. The new
  Debian package `ostrya-container`, from its own source package, holds the
  program and its man page. Each GitHub release holds the package for Ubuntu
  24.04 on `amd64`. See `ostrya-container(1)`.
- Fix: `ostrya commit --generate-sizes --generate-composefs` writes the
  `ostree.sizes` that the command writes without `--generate-composefs`. In an
  `archive` repository, the key could list an object of the composefs image
  commit that the tree has only from `--base`. The checksum of such a new commit
  changes. A commit that exists stays valid.
- Fix: `ostrya commit --generate-sizes` with two or more `--tree=ref=` options
  lists each file of the last source in `ostree.sizes`, as the `ostree` command
  does. In an `archive` repository, the key had no entry for a file below a
  directory that an earlier `--tree=ref=` source also holds, for example with
  one ref two times. The checksum of such a new commit changes. A commit that
  exists stays valid.

## [0.22.0] - 2026-12-22

### Library

- `ostrya` has the module `rev_chain`. `RevChain` parses a revision chain: a
  revision, then the names of attachments to follow, each after a `#`, for
  example `main#role/mp#boot/uki`. `Repo::resolve_rev_chain` follows each name
  through field 2 of the commits of the path, and gives each step and the final
  commit in a `ResolvedRevChain`. `Repo::resolve_rev_chain_strict` also refuses
  a partial commit of the path. `Error` has the variants `InvalidRevChain`,
  `RevChainEntryNotFound`, `RevChainDuplicateEntry`, and `PartialCommit`.
- `Repo::resolve_rev` reads a revision chain, and gives its final commit. A
  commit before the final commit can be partial. The parameter `allow_noent`
  applies to the base ref of a revision chain alone. `Repo::read_commit`,
  `MutableTree::from_commit`, and `PushOntoOptions::rev` take a revision chain
  too.
- `Repo::pull`, `Repo::pull_with_report`, `Repo::pull_with_session`,
  `Repo::pull_local`, `Repo::pull_local_with_report`, and
  `Repo::pull_collection` take a revision chain operand, for example
  `exampleos/stable#role/mp`, also from a `file://` remote. The pull
  fetches the commit objects of the path, checks the base commit as a tip, and
  writes the ref at the base commit. Then it fetches the final commit of the
  path complete, with its full set of attachments. The base and each commit
  before the final commit stay partial, unless the repository holds them
  complete before the pull, or another operand of the pull takes them
  complete. With `PullFlags::COMMIT_ONLY`, the
  pull fetches the commit objects of the path alone. The operands
  `REF@CHECKSUM#ENTRY...` and `CHECKSUM#ENTRY...` complete an earlier
  discovery with no read of the ref of the remote. The final commit takes a
  static delta from the final commit of the same entries below the commit
  that the local ref of the head names before the pull, or from another
  commit that the repository holds complete, and never the delta from
  scratch. Its attachments pair below that old final commit. The base and
  each commit before the final commit take no delta. Under
  `require_static_deltas`, the pull fails with `Error::Pull` if the final
  commit or one of its attachments has no delta. For the final commit, a
  delta from scratch counts as a delta only if the repository holds the old
  final commit complete, and the pull then fetches the final commit as loose
  objects. `PullReport::chains` gives the path of each revision chain
  operand. A local pull walks the path before its transaction opens, hashes
  each step that it reads from the source, and takes a source that holds the
  commits before the final commit partial. `Repo::pull_collection` takes the
  path from the candidate of the head of the operand alone.
  `Repo::import_media` takes the path of a revision chain from the media
  repository by the rules of a local pull.
- `CollectionPullStats::chains` gives the path of each revision chain operand
  of `Repo::pull_collection` as a `CollectionPullChain`, with the name of the
  remote that served it.
- `PullOptions::on_step` is a callback that gets each step of the path of a
  revision chain operand as a `PullStep`, and can refuse it. Each pull function
  that takes a revision chain operand calls it. A refused step
  gives `Error::RevChainStepRefused`.
- `PullOptions::hold_ref` names a ref that `Repo::pull`,
  `Repo::pull_with_report`, `Repo::pull_with_session`, `Repo::pull_local`,
  `Repo::pull_local_with_report`, and `Repo::pull_collection` write at the base
  commit of their one operand, in the transaction of the pull, also under
  `no_ref_writes`. The ref keeps the path of a revision chain for a prune with
  `refs_only` until the caller deletes it. A pull with a hold ref and a number
  of operands other than one gives `Error::InvalidInput`.
- Breaking: `PullOptions` is not `Clone`, because `PullOptions::on_step` holds
  a callback. Its `Debug` text shows a callback as `<callback>`.
- Breaking: `MediaImportOptions::refs` is a `Vec<RevChain>`. The base of each
  revision chain is a ref, and `RevChain::from_ref` makes the revision chain of
  a `Ref`. For a revision chain with entries, `Repo::import_media` pulls the
  commit objects of the path and the final commit complete, with its full set
  of attachments, and writes the ref at the base commit. The import refuses a
  base that is a commit checksum, an abbreviated checksum, a base with `^`, and
  a remote ref with `Error::InvalidRefspec`. `MediaImportOptions::on_step` is a
  callback that gets each step of a path as a `PullStep`, and can refuse it.
  `MediaImportOptions` is not `Clone`, and its `Debug` text shows the callback
  as `<callback>`. `MediaImportReport::chains` gives the path of each revision
  chain with entries as a `MediaImportChain`. `MediaImportReport` is
  `#[non_exhaustive]`. The import does not pull a ref whose current ref names
  the commit of the media, if the repository holds each commit that the import
  takes complete with no `.commitpartial` marker: the commit of the ref for a
  revision chain with no entry, and the final commit of the path for a revision
  chain with entries. So an import of a ref with no entry completes a commit
  that the repository holds partial, and reports the ref in
  `MediaImportReport::written`.
- Breaking: `FsckReport` is `#[non_exhaustive]` and has the field
  `commits_partial_fsck`, the number of the skipped commits whose
  `.commitpartial` marker is not the empty file that a pull writes.
  `FsckReport::is_ok` is `true` when the run has no finding and each skipped
  commit has the marker of a pull. To find that no commit is partial, compare
  `FsckReport::commits_partial` with 0.
- Fix: `Repo::fsck` writes a `.commitpartial` marker to a temp file in `tmp/`,
  and then puts it in place with its byte. A write that fails, for example on a
  full disk, leaves no empty marker. The umask does not reduce the mode 0644 of
  the marker. With `[core] fsync`, the run syncs the temp file of each marker. It
  syncs `state/` one time after the markers of the commits that miss an object,
  and one time after the markers of the commits with a broken attachment.
- Fix: a pull that fails removes no `.commitpartial` marker that another pull
  in flight needs. It removes its markers of absent commits only if it gets the
  repository lock exclusive at the first attempt. Else the markers stay, and
  `Repo::prune` removes them. A pull that fetched a commit object alone, for
  example with `PullFlags::COMMIT_ONLY` or with subpaths, could publish the
  commit with no marker, and the repository then reported it as complete.
- Fix: a pull from a remote does not mark a commit partial that another pull
  completed at the same time. The pull reads the state of the commit again just
  before it writes the `.commitpartial` marker.

### CLI

- Each operand that takes a revision takes a revision chain, for example
  `ostrya ls 'main#role/mp'`. `ostrya rev-parse A 'A#x' 'A#x#y'` prints the
  commit of each step. `push --onto` takes a revision chain, and the SRC of a
  refspec of `push` and `send` takes none. An error of a revision chain prints
  the text of the library error.
- `mount.ostrya` takes a revision chain in the REV of its spec.
- `diff REV` with one operand resolves REV to a commit, and compares the
  parent of that commit with the commit.
- `refs --create` refuses a NEWREF with `#` with `Invalid refspec NEWREF`
  before it resolves NEWREF, also with `-A` and `-c`.
- `pull REMOTE 'REF#ENTRY...'` fetches the commit objects of the path of a
  revision chain, writes the ref at the base commit, and fetches the final
  commit of the path complete, with its attachments. With
  `--commit-metadata-only`, it fetches the commit objects of the path alone.
  `rev-parse 'REMOTE:REF#ENTRY...'` prints the path after the pull. The final
  commit takes a static delta from the old final commit: the final commit of
  the same entries below the commit of the local ref before the pull. With
  `--require-static-deltas`, `pull` fails if the final commit of the path or
  one of its attachments has no static delta. For the final commit, a static
  delta from scratch counts only if the repository holds the old final commit
  complete.
- `pull-local SRC 'REF#ENTRY...'`, and `pull` from a `file://` remote, take a
  revision chain operand by the same rules. The source can hold the commits
  before the final commit partial.
- `pull --collection=ID 'REF#ENTRY...'` takes a revision chain operand. The
  pull selects the candidate of REF as for a ref, and takes the path from that
  candidate alone. `rev-parse '@ID:REF#ENTRY...'` prints the path after the
  pull.
- `media import 'REF#ENTRY...'` takes a revision chain operand, where REF is
  `NAME` or `@ID:NAME`. The command pulls the commit objects of the path and
  the final commit complete, with its attachments, and writes the ref at the
  base commit. It prints the line of the ref with the base commit. The command
  does not pull a ref whose current ref holds the commit of the media, if the
  repository holds the commit of the ref, or the final commit of the path,
  with no `.commitpartial` marker. A later import of REF with no entry
  completes each commit of REF.
- `fsck` exits 0 when it finds no error and each commit that it skips has the
  empty marker of a pull, for example of a revision chain or with
  `--commit-metadata-only`. It still prints `N partial commits not verified`. It
  exits 1 when a skipped commit has the marker of an earlier `fsck`, and `error:
  N partial commits from fsck-detected corruption` counts these commits alone.
- `commit --inherit-relateds=REV` copies the attachments of the commit REV,
  which can be a revision chain. `--related` adds an attachment to the copy,
  `--replace-related=NAME=CHECKSUM` gives an inherited attachment a new
  checksum, and `--drop-related=NAME` removes one. The command refuses a REV
  with the attachment `composefs`, unless `--generate-composefs`,
  `--replace-related`, or `--drop-related` replaces or removes it.
- `commit --related` with one name two times fails before the editor and the
  repository lock, with a new error text.
- Breaking: `commit --skip-if-unchanged` also compares the attachments with the
  parent, with the image commit of `--generate-composefs` as one of them. A run
  with no attachment option over a parent that has attachments writes a commit
  with none. A run with `--generate-composefs` over a parent with no attachment
  `composefs` writes a commit.
- `commit --skip-if-unchanged` can occur with `--related`,
  `--inherit-relateds`, `--replace-related`, and `--drop-related`.

## [0.21.0] - 2026-12-17

### Library

- Each published crate builds on macOS 15.4 or later. On macOS, the tests run
  on Apple silicon. `ostrya-mount` has no items on macOS.
- On macOS, `ostrya` keeps the durability rule of Linux with `F_FULLFSYNC`.
  Each staged file gets its own fsync, and a drive flush takes the place of
  each `syncfs`. A file system without `F_FULLFSYNC` gets a plain fsync.
- On macOS, the staging directory of a transaction is `tmp/staging-XXXXXX`,
  because macOS has no boot id.
- On macOS, a write or a removal of a ref, a remote ref, a mirror ref, an
  alias, a file of the remotes directory, or a remote keyring refuses a name
  that differs from an existing entry only in letter case or in Unicode
  normalization. A ref gives `Error::RefNotWritable`, and `Transaction::commit`
  and `Repo::remove_refs_immediate` check each ref before they change the
  first ref. A union checkout refuses such an entry with `Error::Checkout`.
- On macOS, a repository stores each static delta and each delta index under a
  lowercase-hex name, because the base64 fanout mixes letter case.
  `static_delta_relative_dir` gives the hex path. The superblock keys, the
  summary, the request paths, and the S3 keys stay base64.
- On macOS, a copy checkout and the content copy of a local pull make each file
  as an `fclonefileat` clone of the loose object when the volume can clone it.
- On macOS, the store of a symlink in `bare` and `bare-user-only` sets the
  recorded mode on the symlink, and a normal checkout sets the recorded mode of
  each symlink that it makes. A source walk records `S_IFLNK | 0o777` for a
  symlink, so a commit made on macOS has the checksum of Linux.
- On macOS, each xattr list read skips `com.apple.provenance`, and a checkout
  does not set it. A bare store of an object whose header records the name
  gives `Error::Unsupported`, and the receive endpoint refuses such an object
  with `mode-refused`.
- On macOS, `fsverity=yes` gives `Error::Unsupported` before the object write,
  and `fsverity=maybe` seals no object. A checkout with
  `process_passthrough_whiteouts` gives `Error::Unsupported`. The fs-verity
  functions of `ostrya-sys` give `ENOTSUP` on targets other than Linux.
- On macOS, the I/O errors of `ostrya` have the error kinds of Linux.
- `ostrya-sys` gives `stored_name` and `NameBuf` on macOS. They read the stored
  name of a directory entry with `getattrlistat`.
- `Repo::create` gives `Error::Unsupported`, with the path and the cause, when
  the file system does not support an operation that the write of `config`
  needs. exFAT on macOS is an example.
- A repository handle reaps `tmp/` at its first transaction start, and then at
  most every `min(tmp-expiry-secs, 300)` seconds. The clones of a handle share
  this schedule.

### CLI

- `ostrya` builds and runs on macOS 15.4 or later. On macOS, the binary links
  only `libSystem.B.dylib`, `Security.framework`, and
  `CoreFoundation.framework`. The man pages and the help text state the
  behavior on macOS.
- On macOS, `ostrya-mountd` and `mount.ostrya` write `<name>: this program runs
  on Linux alone` to standard error and exit with the status 1.
- On macOS, `checkout --process-passthrough-whiteouts` and `[core]
  fsverity=yes` are refused, and `media import` needs `--mount`.
- On macOS, `ostrya serve`, `ostrya send`, and a local pull map the base64
  path of a static delta to the hex path of the repository.
- Each GitHub release holds the archive `ostrya-darwin-arm64.tar.gz`, the
  packages `ostrya` and `ostrya-mountd` for Ubuntu 24.04 on `amd64`, and
  `SHA256SUMS`. The Homebrew formula `growler/tap/ostrya` installs the archive
  on macOS with Apple silicon.
- The Nix flake builds the package `ostrya` on `aarch64-darwin`.

## [0.20.0] - 2026-12-08

### Library

- Breaking: `RepoMode::BareSplitXattrs` of `ostrya-core`, which `ostrya`
  re-exports, is removed. `RepoMode::from_mode_str` gives `None` for
  `bare-split-xattrs`. `Repo::open` and each other open of `ostrya` refuse a
  repository whose `[core] mode` is `bare-split-xattrs` as an unknown mode:
  `Error::InvalidFormat("unknown repository mode 'bare-split-xattrs'")`.
  0.19.1 read such a repository and refused each object write into it.
- Breaking: `ObjectType::FileXattrs` (8) and `ObjectType::FileXattrsLink` (9)
  of `ostrya-core`, which `ostrya` re-exports, are removed.
  `ObjectType::from_u32` accepts 1 to 7, so a static delta or an
  `ostree.sizes` entry with the type 8 or 9 fails with
  `Error::InvalidObjectType` of `ostrya-core`.
- The documentation site <https://growler.github.io/ostrya/> holds the
  library guide, the user guide, and the byte-exact format reference. Each
  Rust example of the library guide compiles as a doctest of the unpublished
  crate `ostrya-guide`.

### CLI

- Breaking: each command of `ostrya`, and `ostrya-mountd`, refuses a
  repository whose `[core] mode` is `bare-split-xattrs`, with the error of an
  unknown mode, for example `error: opening repo: invalid format: unknown
  repository mode 'bare-split-xattrs'`. 0.19.1 opened such a repository with
  each command, and read its file objects with `fsck`, `ls`, `cat`,
  `checkout` (also `--composefs`), `export`, `serve`, `send`, and a local pull
  from it. `ostrya init --mode bare-split-xattrs` still exits 1.
  `ostrya-repo(5)`, `ostrya-config(1)`, and `ostrya-receive(1)` no longer
  describe the mode.
- `ostrya-repo(5)` names `docs/en/format/index.md` as the file of the byte
  layout of each object type.
- The documentation site holds each man page of `ostrya` and `ostrya-mountd`
  as a Markdown page. The man page tests write the roff page and the Markdown
  page from one source.

## [0.19.1] - 2026-12-05

### Library

- Fix: the update guard unit tests of `ostrya` count only the directory syncs
  of their own repository. The test helper keeps a record of each sync, keyed
  by the device and inode of the repository root, and a record stays after its
  test deletes the directory. On the ext4 CI runner, a new repository root got
  the inode of a deleted one, and
  `finish_waits_for_a_write_whose_future_was_dropped` counted the syncs of an
  earlier test. The helper removes the records of a new repository root. The
  library code does not change.

### CLI

- No changes.

## [0.19.0] - 2026-12-04

### Library

- Breaking: the minimum supported Rust version of the published crates is
  1.97.1.
- Breaking: `HashingReader::new`, `HashingWriter::new`, and
  `VerifyingReader::new` of `ostrya` take a `Sha256` of `sha2` 0.11. A caller
  that passes a hasher of `sha2` 0.10 moves to `sha2` 0.11.
- Breaking: an encrypted PKCS#8 key whose PBKDF2 or scrypt salt is longer
  than 32 bytes is refused: the client key of `ostrya-fetch` and the server
  key of `ostrya-server`. Encrypt the key again with a salt of at most 32
  bytes. The OpenSSL default salt is 16 bytes.
- An encrypted PKCS#8 key under PBES2 with AES-128-GCM or AES-256-GCM, with
  the nonce as a bare OCTET STRING, is decrypted: the client key of
  `ostrya-fetch` and the server key of `ostrya-server`.
- An encrypted PKCS#8 key is decrypted in two forms that 0.18.0 refused: a
  PBKDF2 pseudorandom function whose AlgorithmIdentifier has no parameters,
  where 0.18.0 needed NULL parameters, and scrypt with the block size r = 1
  and a cost parameter N of 2^16 or more. This applies to the client key of
  `ostrya-fetch` and the server key of `ostrya-server`.
- Fix: the RSA key type of the spki engine takes `rsa` 0.10.0, which fixes
  RUSTSEC-2023-0071, the timing attack on RSA private-key operations. `rsa`
  0.9.10 stays in the graph under the feature `gpg` of `ostrya-sign`
  (`verify-gpg` of `ostrya`), which verifies GPG signatures with public keys
  alone.
- An RSA signature of the spki engine takes about 5.5 to 7.5 times as long
  as in 0.18.0. In a release build, a signature of a 2048-bit key takes
  about 7.8 ms (0.18.0: 1.4 ms), of an 8192-bit key about 418 ms (61 ms),
  and of a 16384-bit key about 3.4 s (0.45 s). The engine keeps each prime
  at the width of the modulus, so it signs with a key whose primes have
  unequal widths, as the `ostree` command does.
- An RSA secret key of the spki engine whose private exponent is not below
  the modulus, or whose two primes are equal, is refused with a message that
  contains `the RSA key is not valid`. The `ostree` command also refuses
  to sign with a key whose private exponent is not below the modulus.
- Breaking: the spki engine refuses a malformed PKCS#8 key that 0.18.0
  accepted: a key whose `attributes` field is a primitive `[0]`, or a key
  with two `[0]` fields. The spki engine refuses a malformed X.509
  certificate that 0.18.0 accepted: a certificate whose `TBSCertificate`
  holds the `subjectUniqueID` before the `issuerUniqueID`. `ostrya-server`
  reads no subject CN and no URI SAN from such a client certificate. Encode
  the key or the certificate again.
- An Ed25519 signature of the spki engine and of the ed25519 engine takes
  about 31 us in a release build (0.18.0: about 18 us).
- A P-256 signature of the spki engine takes about 55 us in a release build
  (0.18.0: about 142 us), and a P-384 signature about 155 us (542 us).
- The messages of the X.509 path check name the subject attribute 2.5.4.42
  `GN`, where 0.18.0 wrote `GIVENNAME`. They also name some PKCS#9
  attributes, under 1.2.840.113549.1.9, that 0.18.0 wrote as a dotted OID
  with a hex value.
- The spki engine signs and verifies with ML-DSA-44, ML-DSA-65, and
  ML-DSA-87 of FIPS 204: pure ML-DSA over the data, with an empty context.
  Each signature is hedged with random bytes of the operating system, so two
  signatures of one key and one data differ. A secret key is a PKCS#8 key in
  the form `seed` or `both` of RFC 9881. `SignatureInfo::pubkey_algorithm`
  names the key types `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`.
- `SpkiSigner::with_certificates` refuses an ML-DSA key with the message
  `spki certificate: an ML-DSA key takes no X.509 signer`.
- `SpkiVerifier::from_signers` of `ostrya-sign` makes a verifier that trusts
  the public keys of spki signers, with no decode of a key DER.
  `X509ChainSigner::signer` gives the `SpkiSigner` of an X.509 chain signer.
  `SigningKey::spki` and `SigningKey::spki_x509` of `ostrya` make their
  verifiers with `from_signers`.
- The X.509 path check and the CRL check of the spki engine verify
  certificates and CRLs that an ML-DSA-44, ML-DSA-65, or ML-DSA-87 key
  signs: pure ML-DSA with an empty context, with no parameters in the
  `AlgorithmIdentifier` (RFC 9881).
- `MAX_X509_CERTIFICATE` of `ostrya-sign` is 65536 bytes (0.18.0: 16384).
  The writers and the verifier take a certificate of at most 64 KiB.
- The spki engine signs and verifies with the 12 parameter sets of SLH-DSA
  of FIPS 205, from SLH-DSA-SHA2-128s to SLH-DSA-SHAKE-256f: pure SLH-DSA
  over the data, with an empty context. Each signature is hedged with random
  bytes of the operating system. A secret key is a PKCS#8 key with the raw
  key of RFC 9909. The engine computes `PK.root` from the seeds of the key
  and refuses a key whose stored root differs.
  `SignatureInfo::pubkey_algorithm` names the key types `slh-dsa-sha2-128s`
  to `slh-dsa-shake-256f`.
- A program that takes `ostrya-sign` with the feature `spki` and builds
  with no optimization signs with a small SLH-DSA set in up to about 2
  minutes, and loads such a key in up to about 14 seconds. The rustdoc of
  `SpkiSigner` names the `profile.dev` overrides of `ostrya-sign`,
  `keccak`, and `sha2` that make such a signature take up to about 1.4
  seconds. An SLH-DSA signature needs about 400 KiB of stack in a release
  build.
- `SpkiSigner::with_certificates` refuses an SLH-DSA key with the message
  `spki certificate: an SLH-DSA key takes no X.509 signer`.
- The X.509 path check and the CRL check of the spki engine verify
  certificates and CRLs that an SLH-DSA key of one of the 12 sets signs:
  pure SLH-DSA with an empty context, with no parameters in the
  `AlgorithmIdentifier` (RFC 9909).
- The X.509 path check of an spki verifier keeps the result of each
  certificate and CRL signature check, for a signature that verifies and
  for one that does not, up to 4096 results. A clone of the verifier shares
  them. A chain with many paths to one signature verifies that signature
  one time, and the commit checks of a pull verify the signatures of one
  certificate chain one time.
- Breaking: `config::SignVerify` reads the value of `sign-verify` and
  `sign-verify-summary` as a key-file list, as the `ostree` command does. A
  `;` alone separates the engine names, `\;` is a `;` in a name, and only an
  empty name after the last `;` is dropped. A `,`, a space, and an empty
  name before the last `;` stay in the names. A pull refuses `ed25519,spki`,
  `;ed25519`, and `;` with `Error::Unsupported`, as the `ostree` command
  refuses them. A trust group refuses these values too. Write
  `ed25519;spki`.
- Fix: the xattr reads of `ostrya` give an xattr list or value of more than
  256 bytes with `rustix` 1.1.6. With 1.1.6, a read into an empty buffer
  does not give the size, so each such read failed with `ERANGE`. `ostrya`
  takes `rustix` 1.1.6 or later, and reads the size with the query
  functions of `rustix`.

### CLI

- `ostrya-config(1)` drops the warning about the time of an RSA signature
  at `secret-key-file`. The spki engine takes `rsa` 0.10.0, which fixes
  RUSTSEC-2023-0071.
- `ostrya` signs and verifies with ML-DSA keys of the spki engine. The help
  text and `ostrya-config(1)` name them.
- `--x509-chain` and `certificate-chain-file` take certificates of at most
  64 KiB. The path check of `ostrya` takes certificates of at most 64 KiB, and
  verifies ML-DSA certificate chains and CRLs. The help text and the man pages
  state the new limit.
- `ostrya` signs and verifies with SLH-DSA keys of the spki engine. The help
  text and `ostrya-config(1)` name them, and `ostrya-config(1)` states the
  signing time of the small sets. The path check of `ostrya` verifies
  SLH-DSA certificate chains and CRLs.
- Breaking: `pull`, `pull-local`, and the trust groups of `serve` and
  `receive` read `sign-verify` and `sign-verify-summary` as a list that a
  `;` alone separates, as the `ostree` command does. They refuse a value
  with a `,`, a space, or an empty name before the last `;`, for example
  `ed25519,spki`. Write `ed25519;spki`. `config get --effective` prints
  `a,b;` for the value `a,b`. `remote add` with two or more `--sign-verify`
  options writes the names joined by `,`, as the `ostree` command does, so a
  pull refuses that value. The help text of `remote add` and
  `ostrya-config(1)` state the rule.
- Fix: the reading options of `summary` and `remote summary`, and the
  metadata key options of `show`, exit 0 with nothing on standard error when
  the reader of standard output closes the pipe, as the `ostree` command
  does. They panicked at exit 101. Another write error on standard output,
  for example `ENOSPC`, prints an `error:` line and exits 1.

## [0.18.0] - 2026-12-03

### Library

- `ostrya-core` has the typed config API in the new module
  `ostrya_core::config`. A crate that depends on `ostrya-core` alone defines
  its own groups with `ostrya_core::config_group!`, implements
  `config::Value` for its own value types, and reads and edits a `KeyFile`
  through the key types. The module holds the traits `Group`, `Key`,
  `SingleKey`, `Overridable`, `Settable`, and `UserGroup`, `Value` and
  `ValueError` with the codec functions, `Lookup`, the groups `repo` for
  `[core]` and `ex_integrity` for `[ex-integrity]`, `Section`,
  `RemoteSource`, `ConfigEdit`, `SectionMut`, and the value types
  `Tristate`, `SignVerify`, `SizeSpec`, `SizeUnit`, `LockTimeout`,
  `FreeSpacePercent`, `CollectionIdValue`, `RemotesConfigPath`,
  `ConfigPath`, `KeyringPaths`, `CollectionIdList`, `ListenAddrs`,
  `PemPath`, `PositiveInt`, `UploadStreams`, `KeyGroupNames`, `DottedOid`,
  `X509Identities`, `SigningKeyType`, and `GroupRef`. `ostrya` re-exports
  each of these items in `ostrya::config`, and the macro as
  `ostrya::config_group!`. Each item of 0.17.0 keeps its path in
  `ostrya::config`. `DottedOid` and `X509Identities` are new in 0.18.0. A
  group of a library user that compiles with 0.17.0 compiles with no
  change.
- `config::ConfigView` reads the keys of a `KeyFile` through the key types,
  with no repository handle. It has no override and no remotes directory,
  so `ConfigView::lookup` gives `Lookup::File` or `Lookup::Default`.
- `config::ConfigEdit::new` gives an edit of a `KeyFile` in memory.
- `config::ConfigError` is the error of the typed reads and edits of
  `ostrya-core`, with the variants `Core`, `InvalidFormat`, and
  `InvalidInput`. `ostrya::Error` converts each variant to its variant with
  the same name and the same text. A typed read of `RepoConfig` gives the
  same variant and the same text as in 0.17.0.
- `config::Section::source` is a method of each section. A section of a
  group other than `config::remote::Group` gives `RemoteSource::Config`.
- Breaking: `config::Section::get`, `file_value`, `lookup`, and
  `refuse_unknown_keys`, `config::ConfigEdit::set` and `section_mut`, and
  `config::SectionMut::set` return `config::ConfigError` in place of
  `ostrya::Error`. The text of each error does not change. `?` converts the
  error in a function that returns `ostrya::Result`. A closure of
  `UpdateGuard::edit_config` that ends with `edit.set::<K>(value)` does not
  compile. It ends with `edit.set::<K>(value)?; Ok(())`. A `match` on the
  error of one of these calls names the variants of `ConfigError`.
- Breaking: `mirrored_collection_ids` of a remote section is a method of the
  new trait `config::RemoteSectionExt`, and `allow_unsigned` of a client
  section is a method of the new trait `config::ClientSectionExt`. A caller
  imports the trait, for example `use ostrya::config::RemoteSectionExt;`.
- An spki signature carries X.509 certificate chains and CRLs in the
  detached-metadata keys `ostrya.x509.chains` (`aaay`) and
  `ostrya.x509.crls` (`aay`) of a commit, of `summary.sig`, and of the
  signed envelope of a static delta. `X509Chain`, `X509ChainSigner`,
  `X509SpkiSigner`, `x509_crls`, and `SigningKey::spki_x509` write them. A
  writer appends a chain or a CRL only once, and refuses more than 16
  chains, 8 certificates in a chain, 16 KiB in a certificate, 16 CRLs, or
  1 MiB in a CRL. An `[ex-ostrya key]` group of type `spki` takes
  `certificate-chain-file` and `crl-file`.
- `Repo::delete_signatures` removes each chain whose leaf key verifies no
  signature that is left, and keeps the CRLs.
- `X509Trust` and `SpkiVerifier::with_x509` check the chain of an spki
  signature to a trusted anchor, with `rustls-webpki` over the signature
  algorithms of the spki engine. The leaf needs the EKU, a `keyUsage` with
  `digitalSignature`, and a matching identity. `X509Check` selects the
  check at the system time, for the admission of a pull, a local pull, a
  media import, a remote fsck, and a receive, or the check at the
  `notBefore` time of the leaf, which warns on expiry. `revoked.spki`
  applies to the leaf, the intermediates, and the anchors.
- A remote and an `[ex-ostrya trust]` group take the keys
  `verification-spki-ca-file`, `verification-spki-intermediates-file`,
  `verification-spki-crl-file`, `verification-spki-eku`,
  `verification-spki-identity`, and `verification-spki-revocation`. A
  remote with `verification-spki-identity` reads the system anchors
  `trusted.x509` and `trusted.x509.d/` with `load_x509_anchors`. A trust
  group reads no system anchor, no system CRL, and no `revoked.spki`.
- The check selects one CRL for each issuer and signer key from the config
  files, the system store, the repository cache, the `summary.sig` dict,
  and the payload, and keeps the CRL with the highest `cRLNumber` whose
  signature a trusted signer verifies. A revoked certificate fails the
  check. A pull, a local pull, a media import, an offline delta apply, and
  a receive keep the selected CRLs under `extensions/ostrya/x509-crl/`.
  `Repo::verify_commit`, `Repo::verify_summary`, and
  `Repo::verify_static_delta` read this cache.
- `Verifier::verify_metadata` gives a verifier the whole detached-metadata
  dict and the dicts of the other signed objects of the operation. Its
  default calls `Verifier::verify`. `Verifier::x509_crl_cache_dirs` is a
  provided method too. `BucketFsckOptions` gets the field
  `x509_crl_cache`, and `DeltaSuperblock::signature_dict` is public.
  `MAX_SIGNATURES_PER_ENGINE` moves to `ostrya-sign`, and `ostrya::sign`
  re-exports it.
- Breaking: `SignatureInfo` and `VerifyOutcome` of `ostrya-sign` are
  `#[non_exhaustive]`. Code outside `ostrya-sign` makes them with `Default`
  and sets the fields. `SignatureInfo` gets the fields `warnings` and
  `detail`, and `VerifyOutcome` gets the fields `crls`
  (`Vec<X509KeptCrl>`) and `warnings`.
- Breaking: `sign::verify_all` and `DeltaSuperblock::verify` take a
  `context` parameter, the dicts of the other signed objects of the
  operation.
- Each commit signature that the receive endpoint makes with a key group,
  for a pushed commit or a server commit, carries the chain and the CRLs of
  the key group. The union limit of 16 is checked before any signature.

### CLI

- `commit`, `sign`, `summary -u`, `remote summary -u`, and `static-delta
  generate` take `--x509-chain` and `--x509-crl`. A chain whose leaf key is
  not the key of an spki secret key of the run refuses the run, and the run
  writes nothing.
- `sign --verify`, `summary --verify`, `static-delta verify`, and
  `static-delta apply-offline` take `--x509-ca-file`, `--x509-identity`, and
  `--x509-eku`. They check a chain at the `notBefore` time of the leaf and
  write a warning on expiry.
- `pull`, `pull-local`, `media import`, `remote fsck`, `receive`, and
  `serve` check the chain of an spki signature at the system time, through
  the X.509 keys of the remote or of the trust group.
- `receive`, `serve`, and `receive --one-way --trust=NAME` take the X.509
  keys of a trust group. Each commit signature that they make with a key
  group carries the chain and the CRLs of the key group.
- The feature `spki` of `ostrya-cli` turns on `sign-x509` of `ostrya`.

## [0.17.0] - 2026-12-01

### Library

- Breaking: `RepoConfig` has no named getter for a key. These methods are
  removed: `fsync`, `per_object_fsync`, `locking`, `lock_timeout_secs`,
  `tmp_expiry_secs`, `tombstone_commits`, `indexed_deltas`,
  `disable_xattrs`, `parent`, `default_repo_finders`, `zlib_level`,
  `keep_detached_related`, `auto_update_summary`, and `composefs`. A caller
  reads each key with `RepoConfig::get` and the key type of its group, for
  example `config.get::<config::repo::Fsync>()`. The key types are in
  `config::repo` for `[core]`, `config::archive` for `[archive]`,
  `config::ex_integrity` for `[ex-integrity]`, and `config::ex_ostrya` for
  `[ex-ostrya]`. `config::repo::LockTimeoutSecs` gives a
  `config::LockTimeout`. `[core] parent` has no key type, and a caller reads
  it through `RepoConfig::keyfile`. `mode`, `repo_version`, `collection_id`,
  `min_free_space`, `fsverity`, and `gc_weak_references` stay.
- Breaking: the library reads `[core] auto-update-summary` alone.
  `[core] commit-update-summary` has no effect, and
  `Repo::regenerate_summaries_if_configured` and
  `ReceivePolicies::from_config` do not read it.
- Breaking: the error text of a bad value of `min-free-space-size`,
  `min-free-space-percent`, `lock-timeout-secs`, `fsverity`, `composefs`,
  or `gc-weak-references` changes. Each text names the group and the key.
- Breaking: `Repo::transaction` and `Repo::transaction_with_lock` read
  `[core] fsync`, `[core] per-object-fsync`, and `[ex-integrity] fsverity`
  when the transaction starts, and in an archive repository also
  `[archive] zlib-level`. A bad value of one of these keys fails the start
  of the transaction, also when the transaction stages no object. The
  transaction keeps the values and does not read the keys again for each
  staged object.
- `UpdateGuard::edit_config` edits `config` through the key types, under
  the config lock of the guard. Its closure gets a `ConfigEdit`. The call
  writes the file as `UpdateGuard::write_config` does, and an error of the
  closure writes nothing.
- Breaking: `config::Remote` and its re-export `ostrya::Remote` are
  removed, with each named getter and `Remote::get`. A remote is a
  `Section<'_, config::remote::Group>`, and a caller reads each key with
  `Section::get` and the key type of `config::remote`, for example
  `section.get::<config::remote::Url>()`. `Section::source` names the file
  of a remote section. A raw read goes through `RepoConfig::keyfile`. The
  keys `verification-ed25519-key`, `verification-ed25519-file`,
  `verification-spki-key`, and `verification-spki-file` have one key type
  each. The path keys give a `config::ConfigPath`, `gpgkeypath` gives a
  `config::KeyringPaths`, and `mirrored-collection-ids` gives a
  `config::CollectionIdList`.
- Breaking: `RepoConfig::remote` and `RepoConfig::remotes` are removed. A
  caller uses `RepoConfig::section::<config::remote::Group>(name)` and
  `RepoConfig::sections::<config::remote::Group>()`. `section`, `sections`,
  and `resolve` of the remote group read `config` and the `.conf` files of
  the remotes directory. A remote group with an empty name or with a name
  that holds `"` is no section: `sections` skips it, and `section` and
  `resolve` do not find it. `UpdateGuard::set_remote_key` and
  `UpdateGuard::unset_remote_key` give `Error::RemoteNotFound` for such a
  name.
- Breaking: `config::check_mirrored_collection_ids` is removed.
  `config::CollectionIdList` parses the value, and
  `Section::mirrored_collection_ids` of a remote section also refuses the
  `collection-id` of the remote.
- Breaking: the error texts of a bad value of `pull-branches`,
  `push-branches`, and `mirrored-collection-ids` change. A bad entry of
  `pull-branches` or `push-branches` gives `[remote "NAME"] KEY holds a
  malformed entry: ...`. A bad `mirrored-collection-ids` gives `[remote
  "NAME"] mirrored-collection-ids holds no collection id`, `... holds the
  invalid collection id 'ID'`, or `... holds 'ID', the collection-id of the
  remote`.
- `OpenOptions::force` and `OpenOptions::fallback` set an override of a key
  of a single group on the handle, in memory. A forced value is in effect
  whether `config` sets the key or not. A fallback value is in effect when
  `config` does not set the key. `RepoConfig::get` and `RepoConfig::lookup`
  apply the overrides, and `Lookup` names the source. `file_value`,
  `keyfile`, and each write give the file alone.
  `UpdateGuard::read_config` and `UpdateGuard::read_config_file` keep the
  overrides of the handle.
- `CreateOptions::set` writes a key into the new `config`, and
  `CreateOptions::fallback` sets a fallback value on the new handle.
  `CreateOptions::set::<config::ex_ostrya::RemotesConfigDir>` gives the
  handle the remotes directory of the key. A create with `remotes_dir` and
  that key fails with `Error::InvalidInput` and writes nothing.
- Breaking: the default of `[core] add-remotes-config-dir` is `false`.
  `UpdateGuard::add_remote` on a handle with a remotes directory writes the
  remote into `config` when `config` does not set the key. A program that
  writes into the remotes directory sets the key to `true`, or gives the
  handle `OpenOptions::fallback::<config::repo::AddRemotesConfigDir>(true)`.
- Breaking: a create refuses a `CreateOptions::collection_id` value that
  fails the collection-id rule, with `Error::InvalidInput` before it
  writes. The release before it refused an id with a line break alone.
  `collection_id` and `set::<config::repo::CollectionId>` store one value,
  and the last call wins.
- `RepoConfig::check` parses the value of each key of `[core]`,
  `[archive]`, `[ex-integrity]`, `[ex-ostrya]`, and each remote section
  that the file sets. It also applies the rules of `gc_weak_references` and
  `Section::mirrored_collection_ids`, and gives the first error. It reads
  the file values alone. `UpdateGuard::edit_config` and the writes of
  `config` do not call it.
- Breaking: `RepoConfig::check` also checks `[ex-ostrya server]`, after
  the remote sections. It refuses a key that the group does not define with
  `[ex-ostrya server] holds the unknown key 'KEY'`, and a bad value of a
  server key with the text of `ClientAccess::from_config`. It does not
  check the key groups that `sign-summary` names, or the rules between the
  server keys of `ClientAccess::check_server`.
- `config::server` holds one key type for each key of `[ex-ostrya server]`.
  Each key type implements `config::Settable`, so `CreateOptions::set`
  takes it, for example `CreateOptions::set::<config::server::Listen>`.
  `ClientAccess::from_config` reads the group through these key types. The
  new value types `config::ListenAddrs`, `config::TrustedNets`,
  `config::HeaderName`, `config::PemPath`, `config::PositiveInt`,
  `config::UploadStreams`, and `config::KeyGroupNames` hold the checked
  values, and `access::ForwardedHeader` implements `config::Value`.
- `config::ValueError::malformed_item` and
  `config::ValueError::malformed_value` give the error of a malformed list
  item and of a malformed value. A typed read gives the text `malformed
  [GROUP] KEY item 'TEXT': WHY` or `malformed [GROUP] KEY value 'TEXT':
  WHY`.
- Breaking: `RepoConfig::check` also checks each `[ex-ostrya client
  "NAME"]` group, after `[ex-ostrya server]`, in the order of the file. It
  refuses the removed key `collection`, a key that the group does not
  define with `[ex-ostrya client "NAME"] holds the unknown key 'KEY'`, and
  a bad value of a client key, with the texts of
  `ClientAccess::from_config`. It does not check the group name, the trust
  group of `verify`, the key groups of `sign`, or the rules of
  `ClientAccess::from_config` between the keys and between the groups.
- Breaking: `ClientAccess::from_config` refuses `verify=remote:NAME` of a
  client group with the text `malformed [ex-ostrya client "NAME"] verify
  value 'remote:NAME': the remote:NAME form is removed; name a trust group
  with trust:NAME`.
- `config::client` holds one key type for each key of `[ex-ostrya client
  "NAME"]`. `ClientAccess::from_config` reads the client groups through
  these key types. `Section::<config::client::Group>::allow_unsigned` gives
  the value in effect of `allow-unsigned`: the value of the file, else
  `true` without `verify` and `false` with it.
- The new value types `config::AuthItems`, `config::AllowItems`,
  `config::DenyItems`, and `config::TrustRef` hold the checked values of
  `auth`, `allow`, `deny`, and `verify`. `sign` takes
  `config::KeyGroupNames`, as `sign-summary`.
- `config::trust` holds the key types of `[ex-ostrya trust "NAME"]`: it
  re-exports the key types `GpgVerify`, `GpgKeyPath`, `SignVerify`,
  `VerificationEd25519Key`, `VerificationEd25519File`,
  `VerificationSpkiKey`, and `VerificationSpkiFile` of `config::remote`,
  each with the default of a trust group. `trust::GpgVerify` gives `false`
  for an absent key in a trust group, and `true` in a remote group.
  `TrustedKeys::from_trust_group`, the trust of a pull, and
  `ReceivePolicies::from_config` read the trust groups through these key
  types. `config::trust::Group` is the marker type of the group.
  `config::TrustRef` holds a `GroupRef` of it, and `RepoConfig::resolve`
  gives the section of the trust group.
- `Section::refuse_unknown_keys` and `RepoConfig::refuse_unknown_keys`
  refuse a key that a closed group does not define, with the text `[GROUP]
  holds the unknown key 'KEY'`. They check nothing for an open group. A
  library user calls them for a closed group of its own. They check against
  the key list of the group alone, so they give this text also for the
  removed key `collection` of a client group, for which `RepoConfig::check`
  gives the removed-key text. For a trust group, they also give the
  unknown-key text for `gpg-verify-summary`, `sign-verify-summary`, and a
  `verification-ENGINE-key` or `verification-ENGINE-file` of an engine
  other than `ed25519` and `spki`, for which `RepoConfig::check` gives the
  text of the reader of the trust groups.
- Breaking: `RepoConfig::check` also checks each `[ex-ostrya trust
  "NAME"]` group and then each `[ex-ostrya key "NAME"]` group, after the
  client groups, each in the order of the file. It refuses a key that the
  group does not define with the text of the reader of the group, and a
  bad value of a key of the group with the text of its typed read. It does
  not apply the rules of the readers between the keys of a group, and not
  the refusals of a type or an engine that the build does not have.
- `config::key` holds one key type for each key of `[ex-ostrya key
  "NAME"]`: `Type`, `SecretKeyFile`, `GpgKey`, and `GpgHomedir`.
  `SigningKey::from_key_group` and `ReceivePolicies::from_config` read the
  key groups through these key types. The new value type
  `config::SigningKeyType` holds the value of `type`: `Ed25519`, `Spki`, or
  `Gpg`, each in each build.
- Breaking: `SigningKey::from_key_group` and `ReceivePolicies::from_config`
  refuse a `type` of a key group that is not `ed25519`, `spki`, or `gpg`
  with the text `malformed [ex-ostrya key "NAME"] type value 'TYPE': the
  type is ed25519, spki, or gpg`, and the type `dummy` with `malformed
  [ex-ostrya key "NAME"] type value 'dummy': the dummy engine is not a
  signing key, its signature is its key`.
- The new value type `config::TrustGroupName` holds the value of
  `[remote "NAME"] trust`. It refuses an empty name and a name with `"` or a
  control character with the text `malformed [remote "NAME"] trust value
  'VALUE': the value names a trust group, is not empty, and holds no '"'
  and no control character`, which a pull also gives.
- The new method `KeyFile::group_name` of `ostrya-core` gives the name of a
  group as the key file holds it, or `None` for an absent group. The name
  borrows from the key file. `RepoConfig::section` finds the header of a
  section with one lookup through it.
- Fix: `Repo::pull` reads a remote whose pull address is `file://PATH` as
  the local repository at PATH. The release before it failed with
  `Error::Unsupported` from the fetcher. The pull resolves the names, writes
  the refs, and makes the binding checks and the timestamp check of a pull
  over HTTP. It imports the objects as `Repo::pull_local` does. It reads the
  keys of the remote section. If the trust checks the signatures of the
  commits or of the summary, it adds `PullFlags::UNTRUSTED`. It takes
  `PullOptions::subpaths`. It refuses each field of `PullOptions::overrides`
  that applies to another transport with `Error::InvalidInput`.
  `Repo::remote_fetch_summary` and `Repo::remote_fetch_summary_with` read
  `summary` and `summary.sig` of such a repository. The local candidate of
  `Repo::pull_collection` takes `PullOptions::subpaths`. It opens the source
  in the strict open mode, so it reads no `[ex-ostrya] remotes-config-dir`
  key and no remotes directory of the source. A source with a bad remotes
  directory no longer fails the collection pull.
  `endpoint::resolve_pull` refuses a valid `file://` address with
  `Error::Pull`, because a local repository has no endpoint.
- Fix: a pull over HTTP reads a 403 and a 410 for an optional file as an
  absent file, as it reads a 404. The release before it failed the pull with
  `Error::HttpStatus`. The optional files are `summary`, `summary.sig`, the
  ref listing, a ref file, the delta index, a superblock that the pull asks
  for by name, a `.commitmeta`, a parent under `depth`, the root of a run of
  attachments, and the commit of a commit operand in the probe of
  `Repo::pull_collection`. A 404 alone marks `config` absent. A 403 or a 410
  for `config` or for a required object gives `Error::HttpStatus`, and a 401
  stays an error. A policy that needs a file fails when the file is absent.
  A pull from an `s3://` address reads `summary` and `summary.sig` with the
  new `ostrya_remote::s3::Bucket::get_for_pull`. It reads a 404 with the S3
  code `NoSuchKey` or with no S3 code as an absent key. It also reads a 403
  with the S3 code `AccessDenied` as an absent key. The release before it
  gave `Error::Remote` for such a 403. A 410 for these two files stays an
  error. The pull reads the other optional files of a bucket repository by
  the rule of HTTP. A 403 for `config` gives `Error::Remote` with the S3
  code, for example `AccessDenied`.
  `Repo::pull_collection`, `Repo::remote_list_collection_refs`, and
  `Repo::remote_fetch_summary` read a remote that answers 403, for example
  `ostrya serve` for a client that it refuses, as a remote with no listing
  and no summary. The probe reads such a remote as a candidate with no ref,
  and gives no event.
- Fix: under `gpg-verify-summary` or `sign-verify-summary`, `Repo::pull` and
  `Repo::pull_local` read no ref file. A ref that the checked summary does
  not list fails the pull with `Error::RefNotFound`. This also applies to a
  name of `branches` and to `@ID:NAME`. The release before it read the ref
  file for such a ref, so the pull took a commit that no summary signature
  covers. This applies over HTTP, ssh, `s3://`, and `file://`. With the
  verification off, a ref that the summary does not list comes from the ref
  file.
- Breaking: `Repo::pull_local` reads each name of `PullOptions::refs` that
  is not a commit operand as a ref `NAME` or `@ID:NAME`. The release before
  it read the name with `Repo::resolve_rev`. It refuses `REMOTE:NAME` and a
  `^` suffix with `Error::InvalidRefspec` before it reads the source, also
  under `no_ref_writes`. It reads an abbreviated checksum as a ref name.
  `REMOTE:NAME@CHECKSUM` stays a commit operand. The pull reads the commit
  of a ref from the summary of the source first, also when the ref file
  names a newer commit. It reads the ref file when the source has no
  summary, or when the summary does not list the ref. It reads and checks
  `summary` unless each name is a commit operand. A `summary` that is a
  symlink, a FIFO, larger than 64 MiB, or malformed fails the pull.
- `endpoint::AddressKind` and `endpoint::address_kind` give the kind of an
  address from its text alone: `Local`, `S3`, `Ssh`, or `Http`.
  `endpoint::pull_address_kind` gives the kind of the pull address of a
  remote, and `endpoint::pull_address_is_s3` reads the address through it. A
  value of `EndpointOverrides::url`, `pull-url`, or `url` whose first five
  bytes are `file:` is a local address. So `file:/x` gets the refusal `does
  not start with file://`. The
  key `url` refuses each `Ssh` value, also a value that the ssh parser
  refuses, for example `/srv/repo`.
- `ostrya_remote::session::is_absent_status` tells if an HTTP status marks
  an optional file of a pull absent: 403, 404, or 410.
  `PullSession::fetch_summary` and `PullSession::fetch_refs` read a 403 and
  a 410 over HTTP as an absent file, and give `None`. The release before it
  gave `Error::Fetch` with the status.
- Breaking: `ostrya_remote::proto::ServerCommit` and `ReceiveServerCommit`
  have the field `related`: the attachments of the server commit, each a
  name and a commit checksum. Field 2 of the new commit holds them.
  `ReceiveHooks::before_server_commit` gets them sorted by name.
- Breaking: the value of `server-commit` in a `Commit` message has the new
  member `a(say)`, the attachments, before the options dict. Its type is
  `(sasas(ayay)ssa{sv}a(say)a{sv})`. A server of 0.16.0 refuses a server
  commit of this release with `protocol`, and a server of this release
  refuses a server commit of 0.16.0 with `protocol`. The encoder and the
  decoder refuse an attachment with an empty name with `Error::Protocol`.
- The receive accepts a server commit with attachments. The server writes
  field 2 of the client sorted by name in byte order, and refuses two
  entries with one name with `protocol`. A session with a server commit
  can stage each commit of the full set of attachments of the server
  commit, and send the detached metadata of each such commit. The server
  checks the full set by the rules of the attachments of a mirror push. It
  merges the dict of a staged attachment with no signature, under
  `[ex-ostrya] keep-detached-related`, and drops the dict of a held
  attachment. It signs the server commit alone.
- `Repo::push_onto` and `Repo::push_onto_over_stream` accept a commit with
  attachments. The server commit holds field 2 of the local commit. The
  push sends the full set of attachments as a mirror push does, at depth 0
  and with no ref. For each attachment that the server lacks, it sends the
  commit object, the objects of its tree, and the detached metadata. It
  sends no supplement of the local commit. The push refuses with
  `Error::InvalidRelations` before the session opens: an attachment that
  the local repository does not hold or marks partial, a defective entry
  of field 2, and two entries of field 2 of the local commit with one name
  or out of order by name.
- A tuple of 9 members implements `GvType`, `GvEncode`, and `GvDecode` of
  `ostrya-gvariant`, as a tuple of 2 to 8 members does.

### CLI

- `push --onto` accepts a commit with attachments. The new commit holds
  field 2 of the local commit, and the push sends each attachment of the
  full set that the server lacks, with its detached metadata.
- Breaking: `push --onto` and `push-tree` need `ostrya receive` or `ostrya
  serve` of 0.17.0 on the server. A server of 0.16.0 refuses the server
  commit with `protocol`.
- Breaking: `ostrya commit`, `refs`, `pull`, `pull-local`, and
  `media import` read `[core] auto-update-summary` alone. With
  `commit-update-summary=true` and no `auto-update-summary`, they write no
  summary. `ostrya-config(1)` lists `commit-update-summary` under "KEYS
  WITHOUT EFFECT".
- The refusal of a bad `pull-branches` or `push-branches` entry, and of a
  bad `mirrored-collection-ids` value of `pull --collection` and of `remote
  add`, has a new text. The text names the section and the key, for
  example `[remote "origin"] mirrored-collection-ids holds no collection
  id`.
- `remote list`, `remote show-url`, `remote gpg-import`, `remote refs`,
  `remote summary`, `remote gpg-list-keys`, `push`, and
  `pull --collection` do not see a remote with an empty name or with a
  name that holds `"`.
- Breaking: `remote add` writes the remote into `config`, unless
  `config` sets `[core] add-remotes-config-dir=true` or the repository is
  the system repository. With `--remotes-config-dir`, or with the key
  `[ex-ostrya] remotes-config-dir` on a repository that is not the system
  repository, the remote goes into `config`. The system repository with no
  `--remotes-config-dir` takes `true` when `config` does not set the key,
  so `remote add` on `/ostree/repo` writes into `/etc/ostree/remotes.d`.
- Fix: `init --collection-id` refuses an id that fails the collection-id rule
  with `error: Invalid collection ID <id>`, exits 1, and writes no
  repository, as the `ostree` command does.
- Breaking: `config set` and `config unset` check the edited `config`
  with `RepoConfig::check` before the write. A bad value of a key that
  ostrya defines exits 1 and writes nothing. A bad value in the file blocks
  each `config set` and `config unset`, also the `unset` of an absent key,
  except the one that repairs the key. The commands refuse these values,
  which the `ostree` command writes: a `lock-timeout-secs` or
  `tmp-expiry-secs` that is not an integer, a `tombstone-commits`,
  `indexed-deltas`, or `auto-update-summary` that is not a boolean, a
  `collection-id` that fails the collection-id rule, an `archive.zlib-level`
  that is not an integer, a bad value of a key of a remote, a
  `gc-weak-references` list with no positive entry, and an empty or `..`
  `remotes-config-dir`. `config unset core.mode` and `config unset
  core.repo_version` exit 1 and write nothing.
- `config get --effective` prints the value that ostrya uses: the parsed
  value of the file in its canonical form, or the default of the key, with
  the overrides of the repository. For example, `fsync=1` prints `true`,
  and `archive.zlib-level` prints `6` when `config` does not set it. A key
  of a remote also reads the `.conf` files of the remotes directory, and
  `ex-ostrya.remotes-config-dir` prints the remotes directory of the
  repository. A key that ostrya does not define prints the text of the
  file. `config set` and `config unset` refuse the option.
- Breaking: `config set` and `config unset` refuse an unknown key of
  `[ex-ostrya server]` and a bad value of a server key, exit 1, and write
  nothing. The `ostree` command writes them. For example, `config set
  'ex-ostrya server.zzz' 1` gives `error: invalid format: [ex-ostrya
  server] holds the unknown key 'zzz'`. Such a key or value in the file
  blocks each `config set` and `config unset`, except the one that
  repairs it. `config get --effective` of a server key that `config` does
  not set gives the text of a missing key.
- Breaking: `config set` and `config unset` refuse an unknown key of an
  `[ex-ostrya client "NAME"]` group, its removed key `collection`, and a bad
  value of a client key, exit 1, and write nothing. The `ostree` command
  writes them. For example, `config set 'ex-ostrya client "c".zzz' 1` gives
  `error: invalid format: [ex-ostrya client "c"] holds the unknown key
  'zzz'`. Such a key or value in the file blocks each `config set` and
  `config unset`, except the one that repairs it.
- `config get --effective` reads the keys of a client group. `allow` and
  `deny` print an empty line, the booleans print `false`, and
  `allow-unsigned` prints `true` without `verify` and `false` with it, when
  `config` does not set them. `auth`, `verify`, and `sign` have no default.
  A client group that `config` does not hold gives the text of a missing
  group.
- `serve`, `receive`, and `send` refuse `verify=remote:NAME` of a client
  group with a new text: `malformed [ex-ostrya client "NAME"] verify value
  'remote:NAME': the remote:NAME form is removed; name a trust group with
  trust:NAME`.
- Breaking: `config set` and `config unset` refuse an unknown key and a bad
  value of an `[ex-ostrya trust "NAME"]` group or an `[ex-ostrya key
  "NAME"]` group, and a `trust` value of a remote that is empty or holds
  `"` or a control character, exit 1, and write nothing. The `ostree`
  command writes them. For example, `config set 'ex-ostrya trust "t".zzz'
  1` gives `error: invalid format: [ex-ostrya trust "t"] holds the unknown
  key 'zzz'`, and `gpg-verify-summary` of a trust group gives the text of
  `serve` and `receive`. Such a key or value in the file blocks each
  `config set` and `config unset`, except the one that repairs it.
  `config get --effective` of such a `trust` value exits 1 with the same
  text.
- `config get --effective` reads the keys of a trust group and of a key
  group. In a trust group, `gpg-verify` and `sign-verify` print `false` and
  `gpgkeypath` prints an empty line when `config` does not set them, and
  `gpgkeypath` prints with no decode of escape sequences. The verification
  keys and each key of a key group have no default. A trust group or a key
  group that `config` does not hold gives the text of a missing group.
- `serve` and `receive` refuse a `type` of a key group that is not
  `ed25519`, `spki`, or `gpg`, and the type `dummy`, with a new text:
  `malformed [ex-ostrya key "NAME"] type value 'TYPE': REASON`. Each
  command that writes the summaries under `[core] auto-update-summary=true`
  also gives this text when `[ex-ostrya server] sign-summary` names the key
  group.
- Fix: `pull REMOTE`, `pull --url file://PATH`, `remote refs`, and `remote
  summary` read a remote at a `file://PATH` address as the local repository
  at PATH, as the `ostree` command does. The release before it failed with
  `unsupported: fetch url scheme file: only http and https are fetched`.
  `pull` takes the names, the refs, `--mirror`, the keys of the remote, and
  the checks of a pull over HTTP, and takes `--subpath`. It hashes each
  imported object under `--untrusted`. It also does so when the keys of the
  remote or the verify options check the signatures of the commits or of the
  summary. It refuses `--http-header`, `--network-retries` above 0, the
  low-speed options, the `--s3-*` options, and
  `--allow-cleartext-credentials`. It prints the statistics line of
  `pull-local`, or the line of a fetch with `--require-static-deltas`, and
  shows no progress line. `pull --collection` takes `--subpath` with a local
  candidate. It reads no remotes directory of a local candidate, so a bad
  remotes directory there does not stop the pull.
- Fix: `pull`, `pull --collection`, `remote refs`, and `remote summary` read
  a 403 or a 410 for an optional file of an HTTP remote as an absent file,
  as the `ostree` command does. An example is `summary.sig` of a bucket that
  gives no `s3:ListBucket`. A 403 or a 410 for `config` stops the pull with
  `error: http status <status> for <url>/config`. A pull of a ref whose ref
  file gets a 403 or a 410 exits 1 with `error: ref not found: REF`. A pull
  from an `s3://` address needs the permission `s3:GetObject` alone.
- Fix: `remote add NAME ADDRESS` writes an ssh address,
  `ssh://[USER@]HOST[:PORT]/PATH` or `[USER@]HOST:PATH`, to `pull-url` and
  `push-url` after the branches, and writes no `url`, as for an `s3://`
  address. The release before it wrote the address to `url`, and each pull
  of the remote then failed with `url '...' is an ssh address; the port
  reads an ssh address from pull-url alone`. A value with no `://` that does
  not start with `file:`, for example `/srv/repo`, also goes to `pull-url`
  and `push-url`. `remote show-url` and `remote list -u` refuse such a
  remote, because it has no `url`.
- Fix: under `gpg-verify-summary` or `sign-verify-summary`, from the remote
  or from the command line, `pull` and `pull-local` read no ref file. A ref
  that the checked summary does not list fails with `error: ref not found:
  REF`.
- Breaking: `pull-local SRC NAME` reads NAME as a ref name. It refuses
  `REMOTE:NAME` and a `^` suffix with `error: Invalid refspec NAME` at exit
  1. It refuses them after it opens SRC, before it reads the summary, a ref,
  or an object of SRC. It reads an abbreviated checksum as a ref name. It reads the commit of the ref from the summary of SRC first, as the
  `ostree` command does. So from a source with a stale summary, it writes
  the commit of the summary. A `summary` of SRC that is a symlink, a FIFO,
  larger than 64 MiB, or malformed fails the pull.

## [0.16.0] - 2026-11-26

### Library

- Breaking: `sign::signatures_for` returns `Result<Vec<Vec<u8>>>`. It
  refuses a dict that holds more than 64 byte strings under the key of one
  engine with `Error::Signature`, and the message is `the signature dict
  holds more than 64 signatures under '<key>'`.
  `sign::MAX_SIGNATURES_PER_ENGINE` is the limit.
- Breaking: `SigningKey::has_signed` returns `Result<bool>`. The search, and
  `Repo::has_signed_commit`, give the error of `signatures_for`.
- Breaking: `RepoMode` has the variant `BareUserPrivate`, with the mode
  string `bare-user-private`. A `match` over `RepoMode` with no wildcard arm
  needs an arm for it. The mode is an Ostrya extension: `bare-user` storage
  with the inode mode 0400 on each content object, a symlink object
  included. Metadata objects keep 0644. Each checksum is the same as in
  `bare-user`. A process that reads a content object must be the owner of
  the object or have privilege.
- Breaking: in a walk of a file system source,
  `Transaction::write_dfd_to_mtree` calls the filter of `CommitModifier`
  before it opens the entry. The `FileMeta` that the filter gets holds no
  xattrs from the disk. The walk opens an entry and reads its xattrs only
  when the filter keeps it.
- Breaking: under `CommitModifierFlags::CONSUME`, the walk does not open or
  remove an entry that the filter skips. That entry stays, and each
  directory that holds it stays, the walk root included.
- Fix: a walk of a file system source commits a tree in which the filter
  skips an entry that does not open, for example a file at mode 0000.
- `ostrya::remove_source_tree` removes a source tree after a commit. It
  holds a fixed number of descriptors, keeps the paths of its `keep` set
  with the directories that hold them, keeps a directory whose last path
  component is `.`, and refuses a symlink at the path.
- `Repo::regenerate_summaries_if_configured` writes each summary again when
  `[core] auto-update-summary` or `commit-update-summary` is true, as
  `Repo::regenerate_summaries` does. The key groups that `sign-summary` of
  `[ex-ostrya server]` names sign each summary, the GPG keys first. In a
  repository with a collection id, it writes no new `ostree-metadata`
  commit.
- `Repo::pull_with_report` and `Repo::pull_local_with_report` give a
  `PullReport`: the `PullStats` and a `RefChange` for each ref that the pull
  created or moved, remote refs included, with the old commit and the new
  commit. `CollectionPullStats::changed_refs` gives the same list.
- Each verification reads at most 64 signature blobs under the key of one
  engine and refuses more before a verifier of that engine runs, also when
  a valid signature is present: `Repo::verify_commit`,
  `Repo::verify_summary`, `Repo::verify_static_delta`,
  `DeltaSuperblock::verify`, `sign::verify_all`, the checks of a pull, and
  the receive endpoint. The receive endpoint gives `signature-required`.
- The GPG verifier refuses more than 64 signature packets in all blobs of
  one call, before it verifies a packet.
- The receive endpoint signs a commit with each server key when the client
  dict holds 64 blobs of the engine.
- A checkout of a `bare-user-private` repository copies or reflinks each
  regular file, and `CheckoutOptions::require_hardlinks` refuses a regular
  file of non-zero length. A local pull hardlinks a content object only from
  a `bare-user-private` source.
- Fix: `Repo::apply_static_delta_offline` and a pull decode the xz body of
  each static delta part with at most 128 MiB of decoder memory. A part
  whose stream states a larger dictionary fails with `Error::InvalidFormat`
  and the message `static delta: part payload needs more than 128 MiB of xz
  decoder memory`, before the decoder allocates the dictionary.
- Fix: a checkout removes the named temp file of a copy on each error path,
  and when the checkout future drops. The rustdoc of `Repo::checkout_at`,
  "Cancellation", states what a drop leaves in the destination.
- `Repo::fsck` ends the run with an `Error::Io` of the kind
  `PermissionDenied` when the read of an object fails with a permission
  error. Each read error of the operating system on the commit that a ref
  names or on a dirtree also ends the run, with the kind of that error. The
  text names the object: `objects/<xx>/<rest>: <reason>`. Such a run
  deletes no object and marks no commit as partial, also with
  `FsckOptions::delete`. Another read error of a dirmeta, of a content
  object, or of a commit that no ref names stays a
  `FsckErrorKind::Corrupt` finding.
- `Repo::pull_local`: an `Error::Io` from the load of a content object of
  the source, from the read of a content object that a pull under
  `PullFlags::UNTRUSTED` links, or from the load of a metadata object under
  `PullFlags::UNTRUSTED`, names the path of the object in the source:
  `<source>/objects/<xx>/<rest>: <reason>`. The kind of the error stays.
- `Repo::pull`: an `Error::Io` from the load of a content object of a
  localcache repository names the path of the object in that repository,
  in the same form.
- `ostrya-server`: `ServerEvent::ReadFailed` reports each request that gets
  500 because of a read error of the archive view or of the ref listing,
  with the method, the request path, and the error. It is an error event.

### CLI

- `ostrya commit --consume` writes the commit and the refs and prints its
  output, then removes each `dir=` source and PATH. A run that writes no
  commit removes no source. If a removal fails, the command prints the path
  and the error, removes the other sources, and exits 1. The command does
  not open or remove an entry that `--skip-list` names, and it keeps each
  directory that holds such an entry. A line `/` keeps the whole source. If
  the last component of the path is `.`, for example `./`, the command
  removes the contents and keeps the directory.
- `ostrya push-tree --consume` removes DIR after the push and the output
  line. DIR stays on each push error. If the push fails at or after the
  write of the refs, a warning line states that DIR is kept.
- With `[core] auto-update-summary` true, `ostrya commit`, `pull`,
  `pull-local`, `refs --create`, `refs --delete`, and `media import` write
  each summary again after a run that writes or removes a ref that a
  summary lists: a ref or an alias under `refs/heads/` or `refs/mirrors/`.
  A run that changes remote refs alone writes no summary.
  `pull --mirror` with no ref keeps the summary that it copies from the
  remote. `sign-summary` of `[ex-ostrya server]` names the keys that sign
  each summary. In a repository with a collection id, these commands write
  no new `ostree-metadata` commit.
  `ostrya receive --one-way` does not read the key and writes no summary.
  `ostrya-config(1)` gives the rules.
- `ostrya commit --skip-list` does not open an entry that the skip list
  names. A file or a directory that does not open, for example at mode
  0000, gives a commit at exit 0, as with the `ostree` command.
- `sign --verify`, `summary --verify`, `static-delta verify`,
  `static-delta apply-offline` with a key, `show`, `log`, `pull`, and
  `pull-local` when they verify refuse a dict with more than 64 signatures
  under the key of one engine with `error: signature: the signature dict
  holds more than 64 signatures under '<key>'` at exit 1. `remote fsck`
  gives the message as a finding. The `ostree` command reads each blob.
- `ostrya static-delta apply-offline` and `ostrya pull` refuse a static
  delta part whose xz stream needs more than 128 MiB of decoder memory, at
  exit 1, with `error: invalid format: static delta: part payload needs
  more than 128 MiB of xz decoder memory`. `apply-offline` writes no
  object.
- `ostrya init --mode=bare-user-private` makes a repository of the mode
  `bare-user-private`. `mount.ostrya` and `ostrya-mountd` mount it. The
  `ostree` command refuses to open such a repository.
- `ostrya fsck` stops at an object that it cannot read because of a
  permission error, with `error: i/o error: objects/<xx>/<rest>: Permission
  denied` and exit 1. It deletes no object and marks no commit, also with
  `--delete`. The `ostree` command deletes such an object under `--delete`.
  A read error on the commit of a ref or on a dirtree ends the run with the
  same form of line.
- `ostrya pull-local` names the path of a source object that it cannot
  read.
- `ostrya serve` writes one `error: METHOD PATH: the read failed, and the
  server answers 500: ERROR` line for each request that gets 500 because of
  a read error.

## [0.15.0] - 2026-11-23

### Library

- Breaking: `Repo::open_composefs_image` compares the key
  `ostree.composefs.digest.v0` with the image for a supplement `composefs`
  alone. A supplement of a commit that carries no key fails the lookup with
  `ComposefsImageDefect::NoKey`. For an attachment `composefs`, the lookup
  reads no key. The checksum chain from the commit to `/root.cfs` binds the
  image to the commit.
- Breaking: under `[ex-integrity] fsverity=yes`, `Repo::open_composefs_image`
  requires an fs-verity seal on the object of `/root.cfs`, with SHA-256,
  4096-byte blocks, no salt, and the full size of the file. An object with no
  such seal fails the lookup with `ComposefsImageDefect::NotSealed`.
- Breaking: `ComposefsImageDefect` is `#[non_exhaustive]` and has the variants
  `NoKey` and `NotSealed`.
- Breaking: `Repo::add_composefs_supplement` refuses a commit that carries no
  key `ostree.composefs.digest.v0` with `Error::InvalidInput`, before the
  build. `Repo::commit_add_composefs_metadata` stages a commit that carries the
  key.
- Under `[ex-integrity] fsverity=yes`, `Repo::add_composefs_supplement`
  replaces a supplement whose `/root.cfs` has no seal and whose digest is not
  the key. It refuses the commit with `ComposefsImageDefect::NotSealed` if the
  digest of such a file is the key, or if the repository holds the
  `/root.cfs` of the built image commit with no seal.
- The key `ostree.composefs.digest.v0` records the fs-verity digest of the
  image with no hook, which `Transaction::composefs_digest` gives. A commit
  with a labeled image records this digest, or carries no key. The module
  documentation of `ostrya::composefs`, "Labeled images", gives the steps.

### CLI

- Breaking: `ostrya composefs-image --add REV` refuses a commit that carries
  no `ostree.composefs.digest.v0` at exit 1, and writes no object. The error
  text names `commit --generate-composefs-metadata` and
  `commit --generate-composefs`, which write a commit with the key.
- With `[ex-integrity] fsverity=yes`, `ostrya composefs-image --add` checks
  the fs-verity seal of `/root.cfs`. It replaces a supplement whose
  `/root.cfs` has no seal, unless the digest of the file is the key. It
  refuses REV if the repository holds the `/root.cfs` of the built image
  commit with no seal. In `archive` mode, the seal checks do not apply.
- Breaking: `mount.ostrya` and `ostrya-mountd` mount the image of a supplement
  `composefs` only if the commit carries `ostree.composefs.digest.v0` and the
  fs-verity digest of `/root.cfs` is the value of the key. They do not compare
  the key for an attachment `composefs`. With `[ex-integrity] fsverity=yes`,
  the object of `/root.cfs` must have an fs-verity seal. The daemon refuses a
  defect with the code `repository`.
- With `[ex-integrity] fsverity=yes`, `mount.ostrya` and `ostrya-mountd`
  compare the fs-verity digest of a built image with
  `ostree.composefs.digest.v0`, if the commit carries the key. The daemon
  refuses a mismatch with the code `repository` and the text `composefs image
  of commit <checksum>: the built image does not match the key of the
  commit`. With another value of `fsverity`, they make no comparison.

## [0.14.0] - 2026-11-22

### Library

- Breaking: `ostrya` keeps a composefs image in one form, the image commit.
  The image store below `extensions/ostrya/composefs/` and its API are
  removed: `Transaction::build_composefs_image`,
  `Transaction::attach_composefs_image`, `Transaction::write_composefs_image`,
  `Repo::add_composefs_image`, `Repo::composefs_image_path`,
  `Repo::has_composefs_image`, `Repo::check_composefs_image`,
  `Repo::open_composefs_image_checked`, `StagedComposefsImage`,
  `ComposefsImageAdd`, `ComposefsImageState`, `RepoConfig::generate_composefs`,
  and `Error::ComposefsImageNotFound`. `FsckReport` has no fields
  `images_checked`, `image_errors`, `orphan_images`, and `missing_images`, and
  `FsckImageError` and `FsckImageErrorKind` are removed. Fsck, prune, and the
  receive side read and write no image file.
- `Transaction::write_composefs_content` writes the composefs image of a tree
  into a content object. `Transaction::write_composefs_commit` writes the image
  commit: one file `/root.cfs`, `root:root` 0400, in a root directory
  `root:root` 0755, with the subject `composefs image`, the timestamp 0, no
  parent, and no metadata. The same image gives the same commit in each
  repository mode.
- `Repo::open_composefs_image` finds the image commit through the attachment
  `composefs` of a commit, else through its supplement `composefs`, and
  returns a `ComposefsImage`. The image commit must be complete, and its tree
  must hold the regular file `/root.cfs` and no other entry. If the commit has
  the key `ostree.composefs.digest.v0`, the fs-verity digest of `/root.cfs`
  must be its value. Each refusal is `Error::InvalidComposefsImage` with a
  `ComposefsImageDefect`. The call refuses an `archive` repository.
- `Repo::add_composefs_supplement` writes the image commit of a commit, sets
  the supplement `composefs` of the commit to it, and returns a
  `ComposefsSupplementAdd`. `CheckedAttachments::add` checks one attachment
  and adds it to the entries, for example an image commit that the
  transaction stages. `ostrya` exports `COMPOSEFS_RELATION`.
- Breaking: `ostrya-mount` opens no repository and has no async API. It
  depends on `ostrya-core`, `ostrya-sys`, `rustix`, and `thiserror`. The
  features `server`, `smol`, and `tokio`, the module `ostrya_mount::server`,
  `Mounter`, `Direct::mount_stored`, `Direct::mount_built`, `Error::Repo`, and
  `Error::UnsupportedMode` are removed.
- Breaking: `Direct::mount_image` and `Direct::unmount` of `ostrya-mount` are
  synchronous. `mount_image` takes the image descriptor, a descriptor of the
  `objects` directory, a `Verity` value, the target, and `MountOptions`.
- Breaking: `Helper::mount_stored`, `Helper::mount_built`, and
  `Helper::unmount` of `ostrya-mount` block the calling thread. The mount calls
  take the repository path and an `ostrya_core::Checksum` in place of a
  `Repo`. The helper refuses a relative repository path.
- `MountOptions` of `ostrya-mount` has the field `flags` of the type
  `MountFlags`, with `nosuid`, `nodev`, and `noexec`. `Direct` gives the flags
  to each mount of the tree. `Helper` refuses `noexec` before it connects.
- `ostrya-mount` makes public the module `proto`, the protocol of the mount
  daemon, the module `sys`, the mount steps of the daemon, and `Verity`,
  `Helper::exchange`, `is_privileged`, and `in_initial_user_namespace`.
- Breaking: `Repo::export_composefs` and `Repo::export_composefs_to` take a
  `filter` argument after `opts`. With `None`, the export writes the image
  of the 0.13.0 release.
- `filter` is a hook of the type `ComposefsEntryFn`. The export calls it one
  time for each node of the tree, and for each top-level directory that the
  export adds. Each call gets the absolute path of the node, its `EntryKind`,
  and its `Metadata`. The whiteout stubs get no call. The hook can change the
  mode, the owner, the mtime, and the xattrs. An error of the hook stops the
  export, and the export returns that error.
  `Transaction::write_composefs_content` takes the same hook after `opts`,
  and `Transaction::write_composefs_commit` takes it after `root`.
- After the hook, the export checks the xattrs of each inode. It refuses with
  `Error::Unsupported` a name longer than 255 bytes, more than 32755 bytes of
  xattrs on one inode, an empty name, a name with a NUL byte, and a name that
  occurs two times. Each xattr spends its name, its value, and 7 bytes.
- `ostrya` exports `COMPOSEFS_DIGEST_KEY` and `ostrya_composefs::Metadata`.
- `Repo::pull` and `Repo::pull_with_session` take commit operands in
  `PullOptions::refs`: `CHECKSUM`, `REF@CHECKSUM`, and `@ID:REF@CHECKSUM`.
  The pull fetches the named commit, and reads no summary entry and no ref
  file of the remote for it. `CHECKSUM` writes no ref, and the other forms
  write their ref to the commit. A pull whose operands are all commit
  operands requests no `summary` and no `summary.sig`.
- A commit operand has these checks. The ref-binding check and the
  `TimestampCheck::CurrentRef` check of `REF@CHECKSUM` read `REF`. The
  collection binding of the commit of `REF@CHECKSUM` must be the `[core]
  collection-id` of the repository, or absent if the repository has none. The
  collection binding of the commit of `CHECKSUM` must be the key
  `collection-id` of the remote section, if the section states it.
  `TimestampCheck::CurrentRef` and `require_static_deltas` refuse a `CHECKSUM`
  operand before the first request, the second unless the repository holds the
  commit complete. A `CHECKSUM` operand takes no static delta.
- `ostrya::commit_operand` makes the text `REF@CHECKSUM` from a `Ref` and a
  `Checksum`.
- A pull from a remote, over HTTP, over a stream, and from a bucket, reads
  field 2 of an attachment that the repository holds complete from the local
  commit object, and takes the attachments below it, level by level. The
  0.13.0 release requested nothing below such an attachment. A defective entry
  in field 2 of such an attachment fails the pull with
  `Error::InvalidRelations`.
- A pull from a remote with `no_ref_writes` does not refuse two operands that
  write one ref. It fetches the commit of each operand.
- `Repo::pull_collection` takes commit operands in `PullOptions::refs`:
  `CHECKSUM`, `REF@CHECKSUM`, and `@ID:REF@CHECKSUM`. A plain operand of 64
  lowercase hex characters is a commit operand, and names no ref. The pull
  takes the commit from the first remote that serves its commit object. The
  collection binding of the commit must be the collection of the call. Two
  operands that write one ref with two commits are refused, unless
  `no_ref_writes` is set. A pull whose operands are all commit operands reads
  no ref listing, no `summary`, and no `summary.sig` of a remote.
  `CollectionPullStats::refs` holds an entry for `REF@CHECKSUM`, and none for
  `CHECKSUM`.
- `Repo::pull_local` takes commit operands in `PullOptions::refs`:
  `CHECKSUM`, `REF@CHECKSUM`, and `@ID:REF@CHECKSUM`, where `REF` can also be
  `REMOTE:NAME`. The pull reads no ref of the source for them. An abbreviated
  checksum stays a revision of the source. The collection binding of the
  commit of `NAME@CHECKSUM` and of `REMOTE:NAME@CHECKSUM` must be the
  `[core] collection-id` of the repository, or absent if the repository has
  none. `CHECKSUM` gets no ref-binding check and no collection-binding check.
  Two operands that write one ref with two commits, and `REF` beside
  `REF@CHECKSUM`, are refused before the pull reads the source, unless
  `no_ref_writes` is set. A malformed commit operand is refused with
  `Error::InvalidRefspec` before the pull reads the source.
- A local pull whose operands are all commit operands reads no `summary` and
  no `summary.sig` of the source. Under `require_static_deltas`, it reads the
  delta index of each target if the `config` of the source states `[core]
  indexed-deltas=true`, and else one superblock by name. The pull refuses a
  `CHECKSUM` operand under `require_static_deltas` before it reads the source,
  unless the repository holds the commit complete. The pull of a local
  candidate of `Repo::pull_collection` takes the same rules.
- A local pull reads field 2 of an attachment that the repository holds
  complete from the local commit object, and takes the attachments below it,
  level by level. The rule also applies to the pull of a local candidate of
  `Repo::pull_collection`, and to the media import and the media export. The
  0.13.0 release read nothing below such an attachment. A defective entry in
  field 2 of such an attachment fails the pull with `Error::InvalidRelations`.
- The receive side (`Repo::receive`, `Repo::receive_selected`,
  `Repo::receive_stream`, `Repo::receive_stream_to_commit`, and
  `ReceiveService::commit`) reads field 2 of an attachment or of a new
  commit that the repository holds complete from the local commit object,
  and checks the attachments below it, level by level. An attachment below
  it that the session did not stage and that the repository does not hold is
  `missing-objects`, and one that the repository marks partial is
  `missing-objects` with no object listed. The 0.13.0 release read nothing
  below such a commit. A defective entry in field 2 of such a commit is
  `internal`.
- Fix: `Repo::pull_local` of an operand of 64 lowercase hex characters wrote a
  ref named by the checksum, `refs/heads/<checksum>` or
  `refs/remotes/<remote>/<checksum>`. Such an operand is a `CHECKSUM` operand
  and writes no ref.
- Fix: the composefs image writer of `ostrya-composefs` refuses with
  `Error::Unsupported` a symlink whose xattrs fill its inode block. The
  refusal states 0 bytes of target. The writer panicked in a debug build, and
  stated a very large number of bytes in a release build. Each composefs
  export of `ostrya` uses this writer.

### CLI

- `ostrya pull` takes the commit operands `CHECKSUM`, `REF@CHECKSUM`, and
  `@ID:REF@CHECKSUM`. The pull fetches the named commit, and reads no summary
  entry and no ref file of the remote for it. `CHECKSUM` writes no ref, and
  the other forms write their ref to the commit. A pull whose operands are all
  commit operands requests no `summary` and no `summary.sig`.
- `ostrya pull` refuses a malformed commit operand with `error: Invalid refspec
  <operand>`, and two operands that write one ref, `REF` beside `REF@CHECKSUM`
  included, at exit 1. `-T` refuses a `CHECKSUM` operand before the first
  request. `--require-static-deltas` refuses a `CHECKSUM` operand before the
  first request, unless the repository holds the commit complete or
  `--commit-metadata-only` is given. In a pull whose operands are all commit
  operands, `--require-static-deltas` needs no summary of the remote.
- `ostrya pull --collection` takes the same commit operands. The pull takes
  the commit from the first candidate in the order of the config that serves
  its commit object. A pull whose operands are all commit operands reads no
  ref listing and no summary of a candidate.
- `ostrya pull-local` takes the commit operands `CHECKSUM`, `REF@CHECKSUM`,
  and `@ID:REF@CHECKSUM`, where `REF` can also be `REMOTE:NAME`. The pull
  reads no ref of the source for them. An abbreviated checksum stays a
  revision of the source. A pull whose operands are all commit operands reads
  no summary of the source.
- `ostrya pull`, `pull --collection`, `pull-local`, `media export`, and `media
  import` read field 2 of an attachment that the repository holds complete,
  and take the attachments below it, level by level.
- The help text and the man pages of `ostrya pull` and `ostrya pull-local`
  describe the commit operands.
- `ostrya receive` and `ostrya serve` read field 2 of an attachment or of a
  new commit that the repository holds complete, and check the attachments
  below it, level by level. An attachment below it that the push or the stream does not carry
  and that the repository does not hold gives `missing-objects`.
- Breaking: `ostrya commit --generate-composefs` writes the composefs image of
  the tree as an image commit, and names the image commit as the attachment
  `composefs` of the commit. The commit is different from the commit that
  `--generate-composefs-metadata` alone writes for the same tree. Each
  transfer that carries attachments carries the image commit. The option
  refuses `--related` with the name `composefs`.
- Breaking: `ostrya composefs-image --add REV` writes the image commit of REV
  and names it as the supplement `composefs` of REV. It refuses a commit that
  names an image commit as the attachment `composefs`. No transfer copies a
  supplement. `--get-path` and `--check` are refused.
- Breaking: the config key `[ex-ostrya] generate-composefs` has no effect.
  `ostrya fsck`, `ostrya prune`, `ostrya receive`, and `ostrya serve` read and
  write no file below `extensions/ostrya/composefs/`. A receive accepts a
  commit whose `ostree.composefs.digest.v0` is wrong or malformed.
- `mount.ostrya`, in the `ostrya-mountd` package, is the helper that mount(8)
  runs for `mount -t ostrya -o ro REPO:REV DIR`. For root in the initial user
  namespace, it mounts the image in its own process. For each other caller, it
  asks `ostrya-mountd`. The man page is mount.ostrya(8).
- Breaking: `ostrya-mountd` mounts the image of the image commit that a commit
  names as the attachment `composefs`, or else as the supplement `composefs`.
  It reads no image file below `extensions/ostrya/composefs/`. It refuses an
  image whose size is not a positive multiple of 4096 bytes, and a commit that
  names no image commit with the code `repository`.
- Fix: `ostrya pull-local SRC CHECKSUM` read the checksum as a ref name. It
  refused a commit with a ref binding at exit 1 with `error: pull: commit
  <checksum>: no requested ref '<checksum>' in ref binding metadata (<refs>)`.
  An `--orphan` commit has an empty ref binding, and the command refused it
  in the same way, with `(no refs)`, also with `--remote`. For a commit with
  no `ostree.ref-binding` key, and with `--disable-verify-bindings`, it
  imported the commit and wrote a ref named by the checksum,
  `refs/heads/<checksum>`, or `refs/remotes/<remote>/<checksum>` with
  `--remote`. It imports the commit at exit 0 and writes no ref.

## [0.13.0] - 2026-11-18

### Library

- Breaking: The API calls an entry of field 2 of a commit an attachment, and an
  entry of the detached metadata key `ostrya.related` a supplement.
  `CommitRelated` is `CommitRelations` (fields `attachments`, `supplements`),
  `RelatedField` is `RelationField`, `RelatedWarning` is `RelationWarning`,
  `CheckedRelated` is `CheckedAttachments`, and `Error::InvalidRelated` is
  `Error::InvalidRelations`.
- Breaking: `read_commit_related`, `add_detached_related`, `check_related`, and
  `CommitOptions::related` are `read_commit_relations`, `add_supplement`,
  `check_attachments`, and `CommitOptions::attachments`. The module
  `pull::dependency` is `pull::attachment`. The fsck and bucket fsck names say
  "attachment" in place of "dependency".
- Breaking: The error texts of related commits change, and the bucket fsck finding
  kind is `attachment`.
- An attachment can have attachments of its own. The commit write,
  `check_attachments`, the composefs rewrite, and the static delta apply accept
  it. The check is shallow: each attachment must be complete.
- The pull over HTTP, over a stream, from a bucket, and from a local repository,
  and the media export and import, take the full set of nested attachments level
  by level. A pull skips an attachment that the repository holds complete.
- The push, the bucket push, and the one-way export send nested attachments. An
  absent or partial attachment at any level refuses the transfer before any byte
  is sent.
- The receiver accepts nested attachments.
- fsck and bucket fsck give a `Partial` finding to an attachment when one of its
  own attachments is absent or partial, at each depth, up to each commit above it.

### CLI

- Breaking: `ostrya fsck --no-mark-dependencies` is `--no-mark-attachments`, with
  no alias. The help text, the man pages, the fsck lines, and the `ostrya remote
  fsck` error kind say "attachment" and "supplement".
- `ostrya commit --related` accepts an attachment that has attachments of its own.
- `ostrya pull`, `pull-local`, `push`, `send`, `receive`, and `media
  export`/`import` carry the full set of nested attachments of each commit.
- `ostrya fsck` and `ostrya remote fsck` report an attachment as partial when one
  of its own attachments is absent or partial, and mark the commit that names it.
- `ostrya static-delta apply` needs each attachment of the target commit complete,
  at each depth. Apply the deltas of the deepest attachments first.

## [0.12.1] - 2026-11-17

### Library

- Fix: the xattr read unit test of `ostrya` (`repo_fs::read`) fits in one ext4
  xattr block. The test set a value of 3000 bytes and 30 long names on one file,
  and `fsetxattr` gave `ENOSPC` on the ext4 CI runner. The test sets a value of
  1024 bytes. The value still makes both read buffers grow past 256 bytes. The
  library code does not change.

### CLI

- No changes.

## [0.12.0] - 2026-11-17

### Library

- Breaking: `ServerSigner` is removed. Use `ostrya::sign::SigningKey`, which no
  feature gates. New `SigningKey::from_key_group` builds the one `[ex-ostrya key
  "NAME"]` group that it names. `SigningKey::has_signed` is public. The signer
  fields of `ReceivePolicy` and `StreamPolicy` hold `Arc<SigningKey>`. New
  `Repo::has_signed_commit`.
- Breaking: `set_ref_alias_immediate`, `remove_ref_alias_immediate`,
  `UpdateGuard::set_ref_alias`, and `UpdateGuard::remove_ref_alias` take `&Ref`,
  so an alias can be under `refs/mirrors/ID/`. `RefAlias` has the fields `name`,
  `target`, and `body`. The alias listing also reads `refs/mirrors/`.
- Breaking: Each read and write of a repository file applies one set of rules. A
  symlink, a FIFO, a socket, or a device at a repository file or directory gives
  `Error::InvalidFormat` where it gave `Error::Io`. No open blocks on a FIFO. This
  applies to `config`, objects, `tmp/`, `state/`, lock files, refs, summaries,
  static deltas, delta indexes, and composefs images. New `Error::NotARef`.
- Breaking: A ref read refuses a symlink above the ref and a ref file over 4096
  bytes. An alias resolves only to a regular ref file inside `refs/`. A listing
  skips a broken alias. A symlink at `refs/remotes/R` or `refs/mirrors/ID` fails
  each listing, prune, and fsck.
- Breaking: A relative path in `config` resolves against the repository root, and
  in a `.conf` file against its remotes directory. A relative path with a `..`
  component is refused. `resolve_pull`, `resolve_push`, and `resolve_bucket` take
  `Option<&Repo>`. `read_token_file` and `read_pem_file` are private.
  `FromOstreeKeyrings::for_remote_in` takes no keypath, and `for_repo_in` is a new
  required method. In `ostrya-sign`, `GpgVerifier::add_keyring_skipping` replaces
  `add_keyring_files_skipping`.
- Breaking: The `tls_cert`, `tls_key`, and `tls_client_ca` fields of
  `ServerSettings` are `Option<ServerFile>`. New `read_tls_files` reads them with
  a 1 MiB cap. `ClientAccess::from_config` takes no directory argument.
- Breaking: `RemotesDir::Path` refuses a relative path. A remotes directory read
  skips special entries. A `.conf` write replaces a symlink with a regular file.
  An add never replaces an entry. A new remotes directory in a `bare-user-shared`
  repository gets mode 02770.
- Breaking: A symlink or a non-directory at `state/` fails a pull before it stages
  an object and a prune before it removes anything. fsck writes its markers before
  it deletes objects.
- Each ref, summary, config, keyring, and static delta write stages a temp file in
  `tmp/` and syncs it. An object write publishes with `RENAME_NOREPLACE`. Under
  `[core] fsync`, marker, prune, fsck, and `.conf` writes sync their directories.
- New `Repo::read_static_delta`, `Repo::static_delta_part_stats`,
  `Repo::has_static_delta`, and `Repo::ref_path_has_entry`.
- Fix: The receive session reads a ref below a symlink as absent at Hello and
  refuses the commit with `ref-denied`. It ended with an internal error before.

### CLI

- A symlink, a FIFO, a socket, or a device at a repository file or directory stops
  each command with an error. No open waits on a FIFO. `ostrya init` refuses a
  symlink or a non-directory at each layout directory.
- A ref read refuses a symlink above the ref and a ref file over 4096 bytes. A
  listing skips a broken alias.
- `ostrya commit --tag` refuses a symlink at `refs`, `refs/heads`, `refs/mirrors`,
  or `refs/mirrors/ID` before it takes the lock, and writes no object.
- `ostrya refs -A` and `ostrya refs --delete` with no `-c` also read the aliases
  under `refs/mirrors/`.
- A relative path in `config` or in a remotes `.conf` file resolves against the
  repository root or the remotes directory. A `..` component is refused. `ostrya
  serve` reads its TLS files by the same rules, with a 1 MiB cap, and makes each
  `--tls-*` path absolute. `--remotes-config-dir` is made absolute.
- `ostrya remote add` never replaces an entry, and a `.conf` write replaces a
  symlink with a regular file.
- `ostrya static-delta generate` checks that `tmp/` and the delta directory are on
  one file system before it removes an old superblock.
- Fix: A push to `ostrya receive` or `ostrya serve` that names a ref below a
  symlink gets `ref-denied`. It ended with an internal error before.
- `ostrya diff` accepts an xattr name that is not UTF-8. A verification key file
  that is absent gives "does not exist".

## [0.11.2] - 2026-11-13

### Library

- New `ReceiveSelector`, a ref pattern list with `!` exclusions. A build without
  the feature `receive` has `ReceivePattern` and `ReceiveSelector`.
- New `RepoConfig::gc_weak_references` reads `[ex-ostrya] gc-weak-references`. New
  public `PruneOptions::roots_on_refs_alone`. A value with no positive pattern is
  refused.
- New `Remote::push_branches` and `Remote::pull_branches`. `Repo::pull` with no
  ref and no MIRROR flag takes the refs of `branches` and the summary refs that
  `pull-branches` selects.
- `Repo::pull` checks `branches`, `pull-branches`, `[core] fsync`, and `[core]
  per-object-fsync` before it connects.
- New `check_push`, `PushKind`, `RepoPushOptions::check`, `PushSession::check`,
  and `ostrya_fetch::check_options` make the push option checks with no file read
  and no connection.
- New `Repo::list_refs_where` applies a predicate to each ref name before it reads
  the ref file.
- New `Repo::remove_refs_immediate` checks a batch of refs under one update lock
  before the first unlink. New `Repo::remove_ref_alias_immediate` and
  `UpdateGuard::remove_ref_alias`.
- Fix: `Transaction::set_ref`, `Repo::set_ref_immediate`, and
  `UpdateGuard::set_ref` refuse an alias with `Error::RefNotWritable`. A ref write
  or removal refuses a path that passes through an alias. A read still follows an
  alias.
- Fix: `Repo::create` and `create_at` refuse a path that holds an entry `config`
  with `Error::RepoExists`.
- Fix: each ref reader opens a ref file with no wait on a FIFO. A FIFO, a socket,
  or a device file is no ref.

### CLI

- New key `[ex-ostrya] gc-weak-references`. `ostrya prune` makes each selected ref
  weak when the roots are the refs alone. A value with no positive pattern stops
  each prune before it deletes anything.
- New key `[remote "NAME"] push-branches`. `ostrya push REMOTE` with no refspec
  sends the selected refs. `--collection=ID` keeps the local refs and the refs of
  `ID`. The push refuses `--tag` with no refspec.
- New key `[remote "NAME"] pull-branches`. `ostrya pull NAME` with no ref and no
  `--mirror` takes the refs of `branches` and of `pull-branches`. The pull checks
  both keys and the fsync keys before it connects.
- With no `--repo`, a command opens `/ostree/repo` when the current directory and
  `OSTREE_REPO` give no repository.
- Fix: `ostrya init` refuses a path that holds `config` and never writes into
  `/ostree/repo`.
- Fix: `ostrya commit --tag` refuses a ref that another writer makes at the tag
  path during the commit. The branch does not move.
- Fix: a ref write or removal refuses a path that names or passes through an
  alias. `refs --delete` and `refs -c --delete` check each selected ref under the
  update lock first. `refs -A --delete` removes an alias.
- Fix: a ref read does not wait on a FIFO.

## [0.11.1] - 2026-11-11

### Library

- Fix: `Transaction::commit` checks each queued ref path under the update lock
  before it writes the detached metadata and the first ref. A bad path refuses the
  commit with `Error::RefNotWritable`, and no ref changes.
- New `Transaction::set_ref_expecting` queues a ref write that applies only when
  the ref has the expected state. Another state refuses the commit with
  `Error::RefMismatch`.

### CLI

- Fix: a command that writes refs in one transaction checks each ref path first.
  `commit --branch B --tag T` with a directory at the path of `T` no longer moves
  `B`.

## [0.11.0] - 2026-11-10

### Library

- New `Repo::export_media` with `MediaExportOptions` and `MediaExportReport`
  copies collection refs into `MOUNT/.ostree/repo` in the layout of `ostree
  create-usb`. New `SummaryOptions::root_summary_only`.
- New `Repo::import_media` with `MediaImportOptions` and `MediaImportReport` finds
  the media repository on the mounted volumes and pulls the selected collection
  refs. The trust of the matched remote checks each commit. New
  `Error::MediaNotFound` and `Error::AmbiguousMedia`.
- `Repo::list_collection_refs` lists the refs of each remote under its
  `collection-id`. New field `CollectionRefEntry::remote`. A remote with a
  malformed `collection-id` gives no row.
- New claim API in `ostrya::access`: `Claims::rules`, public `Namespace::of`, and
  the read helpers of the rights types.
- A ref path that names a directory or passes through a ref file reads as no ref.
  A ref entry that is a FIFO or a socket is no ref.
- A local pull from an archive repository into an archive repository that cannot
  link a content object copies the `.filez` as it is.
- Fix: an untrusted local pull hashes each commit, dependency commit, and dirtree
  before it uses the bytes, and stages only the hashed bytes.
- Fix: a strict handle opens the payload of a file object, the `.filez` copy, and
  the linked or cloned objects with the strict open. A symlink or FIFO swapped in
  stops the read.

### CLI

- New command `ostrya media export MOUNT [-c ID] REF...` writes collection refs
  onto removable media. `--commit` exports one commit.
- New command `ostrya media import` finds the media repository on the mounted
  volumes, or under `--mount PATH`, and pulls collection refs from it.
- `ostrya refs -c` lists each ref of a remote under the `collection-id` of the
  remote. `refs -c --delete` deletes no ref of a remote.
- `ostrya refs -A --create` reports a ref path that names a directory or passes
  through a ref file as a ref that does not exist.
- Fix: the ref listing of `refs`, `summary -u`, and `serve` does not wait on a
  FIFO.
- Fix: `pull-local --untrusted` and a `file://` candidate of `pull --collection`
  hash each commit and dirtree before they use the bytes.
- Fix: `ostrya-mountd` opens the payload of a file object with `RESOLVE_BENEATH`
  and `RESOLVE_NO_SYMLINKS`.

## [0.10.0] - 2026-11-07

### Library

- Breaking: New `ostrya_core::Ref` (`Local`, `Remote`, `Collection`) reads and
  writes `NAME`, `REMOTE:NAME`, and `@ID:NAME`. New `Ref::validate`,
  `ParseRefError`, `Ref::canonical`, `Ref::namespace`, `Ref::in_collection`,
  `RefNamespace`, `split_collection`, and `is_valid_collection_id`.
  `MAX_COLLECTION_ID_LEN` moves into `ostrya-core`.
- Breaking: The ref store methods (`Transaction::set_ref`,
  `Repo::set_ref_immediate`, `UpdateGuard::read_ref`/`set_ref`,
  `Repo::resolve_ref_tip`) take `&Ref`. `CollectionRef`, the `*_collection_ref*`
  methods, `RefLocation`, and `PullOptions::collection_id` are removed.
  `resolve_rev` reads `@ID:NAME[^...]`.
- Breaking: The own collection id is the local namespace. `@OWN:NAME` writes
  `refs/heads/NAME`. Resolve, listing, summary, bucket summary, and S3 push ignore
  `refs/mirrors/OWN/`. Fsck gives a note for each ref there, and prune keeps its
  commit.
- Breaking: `PruneOptions::only_branch` and `retain_branch_depth` take `Ref`
  values. `Repo::prune` reads each value as a ref before the lock.
  `WeakRefFilterFn` takes `&Ref`. `PruneStats` has one `deleted_refs: Vec<Ref>`.
- Breaking: The push protocol carries `@ID:NAME` for each ref. `Hello`,
  `HelloReply`, and `ReceiveReport` have no collection field. The receive hooks
  take `ReceiveRefUpdate` and `ReceiveServerCommit`, and `ReceiveService::commit`
  returns `ReceiveCommit`. The push options take typed `Ref` values. New option to
  skip the ref-binding check (`disable-verify-bindings`).
- Breaking: Access rules are per namespace. Group items take
  `[MODES:]@ID:PATTERN`, and claims take `ostrya:ref:[MODES:][@ID:]PATTERN`.
  `CollectionScope` and `ClientGroup::scope`/`ReceivePolicy::scope` are removed.
  `rules` is `NamespaceRules`. The implicit group is `anonymous` alone.
- Pull from a named remote takes `@ID:NAME` refs of more than one collection. A
  mirror pull writes refs under the collection id of the summary. Pull and local
  pull refuse two names that write one ref.
- Breaking: New `OpenOptions` and `RemotesDir`. The open reads remotes from the
  `.conf` files of a remotes directory, and the update guard writes new remotes
  there. New `UpdateGuard::replace_remote`, `Remote::source`, and
  `Repo::remotes_dir`. `CreateOptions` fields are private. Use
  `CreateOptions::new` and `CreateOptions::collection_id`.
- Breaking: Remote GPG keyrings come from the repository, then from the remotes
  directory of the handle. Ostrya does not read `/etc/ostree/remotes.d` for each
  repository. New `FromOstreeKeyrings::for_remote_in`. `for_remote` and
  `for_remote_keypath` are removed. `gpg_offered_keys` and `Repo::gpg_import_keys`
  take `&[&[u8]]` and decode each stream as binary or armored.
- Breaking: The composefs image is the file `extensions/ostrya/composefs/<aa>/<62
  hex>.cfs` and stays local. No transfer carries it. `ObjectType::ComposefsImage`
  and `BucketFsckReport::orphan_images` are removed. New
  `Error::ComposefsImageNotFound`. Prune and fsck delete the image of a deleted
  commit.
- Breaking: With `[ex-ostrya] generate-composefs` true, each writer builds and
  checks the image of each complete commit with `ostree.composefs.digest.v0`. New
  `Repo::seals_objects` and `FsckReport::missing_images`.
- Fix: A receive gives `protocol` for a malformed composefs digest key and
  `checksum-mismatch` for a wrong digest. The server commit builds the image after
  the `before_server_commit` hook.
- Fix: The push refuses a ref that maps to a 64-hex local name. A one-way receive
  with no own collection id skips the local ref collection check. The archive view
  serves no file under `refs/mirrors/OWN/`.

### CLI

- New global option `--remotes-config-dir`. The command reads and writes remotes
  in `NAME.conf` files of the remotes directory. The system repository uses
  `/etc/ostree/remotes.d`. `init --remotes-config-dir` writes the key.
- `remote add` writes `NAME.conf` unless `[core] add-remotes-config-dir` is false.
  `remote add --force` and `remote delete` edit the file that holds the remote.
  `remote add` takes `--mirrored-collection-id`.
- Breaking: Remote GPG keys come from `NAME.trustedkeys.gpg` of the repository,
  then of the remotes directory. `remote gpg-import` reads a mix of binary and
  armored `-k` files and refuses key input over 4 MiB.
- Revisions, `commit -b`/`--tag`, `refs --create`/`--delete`/listing, `prune
  --only-branch`/`--retain-branch-depth`, `pull`, `pull-local`, `push`, `push
  --onto`, `push-tree`, and `send` take `@ID:NAME`. The own collection id names
  `refs/heads`.
- Breaking: `refs -c`, `summary -u`, and `serve` ignore `refs/mirrors/OWN/`.
  `fsck` prints a line for each ref there.
- `pull --mirror` writes refs under the collection id of the summary. `pull
  --collection=ID` selects remotes by `collection-id` or
  `mirrored-collection-ids`.
- Fix: `pull` and `pull-local` refuse two operands that write one ref. `refs
  --delete` refuses an `@ID:` prefix with an empty rest and checks each name
  before the first delete. `prune --only-branch` refuses a checksum and `main^`.
- New `--disable-verify-bindings` for `push`, `send`, and `receive`, and the
  client group key `disable-verify-bindings`. `receive --one-way` takes
  `--allow-collection=ID`.
- Breaking: Client group items take `@ID:PATTERN`, and the key `collection` is
  refused. Claims take `ostrya:ref:[MODES:]@ID:PATTERN`. `serve` refuses an
  `ostrya:collection:` certificate with 403.
- Breaking: The composefs image is in `extensions/ostrya/composefs/` and no
  transfer carries it. With `generate-composefs` true, `commit`, `pull`,
  `pull-local`, `receive`, `serve`, and `static-delta apply-offline` build and
  check the image. `fsck` checks each image, and `--delete` removes a faulty one.
- Fix: `pull` and `pull-local` write the unsealed-objects warning after a complete
  pull.
- `ostrya-mountd` reads images from `extensions/ostrya/composefs/` with `openat2`
  and needs a kernel with `openat2`.

## [0.9.0] - 2026-11-04

### Library

- Breaking: `Transaction::set_collection_ref`,
  `Repo::set_collection_ref_immediate`, and the `UpdateGuard` collection ref calls
  refuse a collection id that fails `is_collection_id` or is longer than 255
  bytes. `pull_local` with a collection id applies the same check.
- New `Repo::resolve_collection_ref` and `Repo::list_collection_refs_in`. Under
  the own collection id, the mirror ref wins over `refs/heads/NAME`.
- New `Repo::remote_list_collection_refs` and `remote_list_collection_refs_with`:
  list the refs of a collection on one remote, through the listing, the summary,
  an S3 bucket, or a `file://` remote.
- Breaking: `Repo::remote_list_collection_refs_with` takes an `on_event` callback.
  The probe skips a listed ref name that fails the ref-name rule and sends
  `CollectionPullEvent::RefSkipped`.
- `Repo::pull_collection` takes `file://` candidates and reads them as local
  repositories. When the trust of the remote checks signatures, the pull hashes
  each imported object.
- New `CollectionPullOptions::allow_unbound` passes a tip with no
  `ostree.collection-binding` key. New `CollectionPullStats::local` holds the
  counts of the `file://` runs.
- `Repo::pull_local` with `PullOptions::collection_id` writes collection refs and
  refuses a tip with an absent or a wrong collection binding.
- Breaking: `WeakRefFilterFn` and `WeakRefFilter::new` take `Fn(RefLocation<'_>,
  &Checksum) -> bool`. Prune sends collection refs to the weak ref filter. New
  `PruneStats::deleted_collection_refs`.
- New `CollectionRef::validate`.
- New `Ed25519Signer::public_key`. A valid ed25519 signature gives the
  `fingerprint` of its key in `SignatureInfo`.
- New `GpgVerifier::with_ignore_time` skips the time checks. New
  `GpgSigner::export_public` exports the public certificate of the key.
- New `Command::output_capped` in `ostrya-rt`.
- Fix: a collection pull under the own collection id writes
  `refs/mirrors/OWN/NAME` when the resolve reads that file, and `refs/heads/NAME`
  otherwise.
- Fix: `Command::output` and `Command::output_capped` kill the child process when
  the caller drops the run.
- Fix: a GPG keyring import reads the clock one time, so an expiry between two
  reads gives no mixed state.

### CLI

- `ostrya pull --collection` takes a remote with a `file://` `pull-url` or `url`
  as a local repository candidate. It hashes each imported object when the keys of
  the candidate check signatures.
- `ostrya pull --collection` skips a listed ref name that fails the ref-name rule,
  with a warning.
- Fix: `ostrya pull --collection` prints the HTTP statistics line and then the
  `pull-local` line when it fetches and imports objects, and the `pull-local` line
  when it only imports.
- Fix: `ostrya refs -c --delete` checks each ref before it deletes a ref, and
  refuses a local name with `:`.

## [0.8.0] - 2026-11-02

### Library

- Breaking: `Error::TarPathname` is removed. A tar member with a text field that
  is not valid UTF-8 fails with `Error::Io` (`smol-tar` 0.2.0).

### CLI

- The tar import fails with an I/O error on a member text field that is not valid
  UTF-8.

## [0.7.0] - 2026-11-02

### Library

- Breaking: new public field `FsckOptions::mark_dependencies` (default `true`)
  controls the partial marks of the dependency check. `mark_partial` controls the
  marks for missing and deleted objects.

### CLI

- `ostrya fsck` accepts `--no-mark-dependencies`.

## [0.6.0] - 2026-11-01

### Library

- New feature `s3` of `ostrya` and `ostrya-remote`: pull from and push to a bucket
  repository at an `s3://` address. `ostrya-remote` adds `s3::SigV4`,
  `s3::resolve` (AWS environment and shared files), `s3::Bucket` with multipart
  `put_stream`, and `scan_tree`. `ostrya` adds the `bucket` module: `BucketRepo`
  with `init`, `push_tree`, `fsck`, `prune`, and `update_summary`, a writer lock
  (`WriterLock`), and `Repo::push_to_bucket`. `Repo::pull_collection` accepts S3
  remotes.
- Breaking: `ostrya-fetch` adds `UploadMethod::Put`, the `RequestSigner` hook
  (`FetcherOptions::signer`), and `FetchRequest::max_error_body`.
  `Error::HttpStatus` has the new field `response`. `transport::Endpoint` is
  `#[non_exhaustive]` and has the variant `S3`. `EndpointOverrides` and
  `RepoPushOptions` have new public fields.
- Breaking: the spki engine signs and verifies RSA PKCS#1 v1.5, ECDSA P-384, and
  Ed25519 keys, and selects the key type from the OID. It reads key files as PEM
  `PUBLIC KEY` and `PRIVATE KEY` blocks and refuses base64-line key files, raw
  P-256 scalars, raw SEC1 points, and `r || s` signatures.
- New X.509 support behind `sign-x509`: the trait `X509Signer`,
  `SpkiSigner::with_certificates`, and `SpkiVerifier::from_certificates`.
- Breaking: `Verifier::verify` is synchronous, and `VerifyFuture` is removed. The
  GPG verifier moves to `ostrya-sign` behind the feature `gpg`, with the trait
  `FromOstreeKeyrings`. The `ostrya-sign` features are `spki`, `gpg`, `gpg-sign`,
  and `x509` (`sign-spki` and `sign-gpg` are renamed).
- Commit dependencies: `CommitOptions::related` writes field 2 of a commit. New
  `Repo::read_commit_related`, `Transaction::check_related`,
  `Transaction::write_commit_checked`, and `add_detached_related` for build
  sources (`ostrya.related`). Breaking: `CommitOptions` has the new field
  `related`.
- Pull, pull-local, push, the one-way stream, receive, and static delta apply
  carry or check the dependencies of each commit. A defective or nested dependency
  gives `Error::InvalidRelated`.
- Breaking: prune roots on field 2 and `ostrya.related`, and `PruneStats` has the
  new field `warnings`. The GC anchor keys are removed:
  `PruneOptions::gc_root_metadata_keys`, `PruneOptions::gc_roots`,
  `RepoConfig::gc_root_metadata_keys`, and their errors.
- Breaking: fsck reports dependency errors in the new field
  `FsckReport::dependency_errors`.
- Breaking: the config key `[ex-ostrya] detached-metadata-exclude` and
  `DetachedMetadataFilter` are removed. The new key `keep-detached-related`
  (`RepoConfig::keep_detached_related`) controls if a transfer stores
  `ostrya.related`.
- Breaking: `Repo::pull_local` reads the verification keys of the `[remote
  "NAME"]` section that `PullOptions::remote` names.
- A remote with `trust=NAME` takes its commit keys from `[ex-ostrya trust
  "NAME"]`. New `PullOptions::trust_group` and `TrustedKeys::from_trust_group`.
- `ReceiveHooks::before_server_commit` lets a host accept a server commit. New
  `Repo::receive_stream_to_commit` and `Repo::export_updates`. New
  `PushProgress::start_phase`.
- The fetcher reaches an origin through a `socks5://` or `socks5h://` proxy.
- Fix: the GPG keyring functions refuse an invalid remote name before they read or
  write a keyring path. A `gpgkeypath` directory gives each regular file,
  `gpgkeypath` is read raw, and the global trusted directory is a fallback. New
  `GpgVerifier::add_keyring_files_skipping`, `add_binary_keyring`, and
  `add_binary_keyring_files`.
- Fix: a failed pull waits for its blocking jobs before the cleanup.

### CLI

- New S3 support (feature `s3`, in the default set): `push`, `push-tree`, `pull`,
  `remote refs`, and `remote summary` take `--s3-region`, `--s3-endpoint`,
  `--s3-addressing`, and `--s3-profile`. `push` takes `--break-lock`. `remote add
  NAME s3://...` writes `pull-url` and `push-url`.
- New commands `ostrya remote init`, `ostrya remote fsck`, `ostrya remote prune`,
  and `ostrya remote summary -u` for a bucket repository.
- Breaking: the spki engine accepts RSA, P-384, and Ed25519 keys, and reads key
  files as PEM blocks. Raw spki key forms and `r || s` signatures are refused.
- Breaking: `--sign-type` applies to the keys after it, and a `--sign-type` with
  no key is refused. `sign -d/--delete` is removed.
- `commit` takes `--related=NAME=CHECKSUM`. Pull, push, receive, and static deltas
  carry the dependencies. `prune` keeps related commits, and `fsck` reports
  dependency errors.
- Breaking: the config keys `gc-root-metadata-keys` and
  `detached-metadata-exclude` are removed. The new config key
  `keep-detached-related` is added.
- `pull-local` reads the verification keys of the remote and takes
  `--sign-verify`, `--sign-verify-summary`, `--no-gpg-verify`,
  `--no-gpg-verify-summary`, `--no-sign-verify`, `--no-sign-verify-summary`, and
  `--trust`.
- `send --one-way` and `receive --one-way` are added.
- A pull reaches an origin through a `socks5` or `socks5h` proxy.
- Fix: a verify with no key skips an engine that finds no signature. `sign` and
  `summary` refuse a gpg `--keys-file` that names no file, `--keys-dir` where no
  key directory is read, and `--gpg-homedir` in a verify. `commit` checks
  `--sign-type` before it reads the tree.
- Fix: `show --gpg-verify-remote` checks the remote and reads its `gpgkeypath`.

## [0.5.0] - 2026-10-19

### Library

- Breaking: New object type `ObjectType::ComposefsImage` (type 100,
  `objects/<xx>/<commit>.cfs`) holds the composefs image of a commit that records
  `ostree.composefs.digest.v0`. The store seals it under `[ex-integrity]` fsverity
  and installs it only when its digest equals the key. `ObjectType` is
  `#[non_exhaustive]`.
- Breaking: Prune removes the image with its commit and removes orphan images.
  Fsck checks each image. `FsckReport` gains `images_checked`, `image_errors`, and
  `orphan_images`.
- Breaking: Pull (local, HTTP, stream), push, the one-way stream, and the archive
  view carry the `.cfs` image. Each receiver checks the digest. `Have` and
  `ObjectHeader` accept type 100, so an older receiver refuses a push that carries
  an image.
- Breaking: A static delta carries the image of its target commit as a type 100
  item. An older reader refuses such a delta. A fallback image is optional for a
  pull and for offline apply.
- New crate `ostrya-mount`: `Direct` mounts a commit as composefs (loop device,
  EROFS, overlayfs), read-only or read-write. `Helper`, the `Mounter` enum, and
  the feature `server` support the `ostrya-mountd` daemon.
- New `Repo::objects_dir`, `Repo::open_composefs_image_checked`, and a strict open
  mode for a repository opened for another user. `ostrya-sys` gains loop device,
  sealed memfd, namespace, idmapped `mount_setattr`, `SO_PEERGROUPS`, and systemd
  socket handover helpers.
- Breaking: The root summary holds each local ref and each collection ref with the
  real mode, and the archive view never serves it. The anonymous item gets its own
  summary under `extensions/ostrya/summary/`.
- Breaking: New field `SummaryOptions::auth_items_only` writes the summaries of
  the auth items alone.
- The summary of each auth item and the ref listing state `archive-z2`. Outside
  archive mode they name no static delta and no `indexed-deltas` key.
- Fix: A mirror pull keeps the summary of the anonymous item served.
- Fix: A plain HTTP serve starts next to an HTTPS serve of one repository. A
  `tls:` or `tls-sha256:` item on a server with no client CA matches no request.

### CLI

- `ostrya commit --generate-composefs` stores the composefs image with the commit.
  New `ostrya composefs-image` adds, locates, and checks the image of a commit.
- `ostrya prune` and `ostrya fsck` handle images. `pull`, `push`, `send`, `serve`,
  and `static-delta` carry the image.
- `ostrya summary -u` writes each ref into the root summary and writes the summary
  of the anonymous item. New `ostrya summary -c/--client-groups` (needs `-u`)
  writes the summaries of the auth items alone.
- Fix: `ostrya serve` keeps the anonymous summary served after a mirror pull.
- Fix: A plain HTTP `ostrya serve` starts next to an HTTPS serve. It ignores the
  `tls-client-ca` key when it has no `tls-cert` and no
  `trusted-proxy-client-cert`.
- New daemon `ostrya-mountd` mounts the composefs image of a commit for an
  unprivileged caller in its own user namespace. It supports systemd socket
  activation and `--listen`, and has the man page `ostrya-mountd(8)`.
- New Debian package `ostrya-mountd` from its own source package. The `ostrya`
  package adds the template unit `ostrya-serve@.service` and the sysusers.d file
  of the user `ostrya`.
- New NixOS module `services.ostrya-mountd`. `nixosModules.default` imports the
  serve and mountd modules.

## [0.4.0] - 2026-10-18

### Library

- New client access model: `[ex-ostrya server]` and `[ex-ostrya client "NAME"]`
  groups give auth items, collection scopes, and allow and deny rules
  (`ClientAccess` in `ostrya-core`). `is_collection_id` moves into `ostrya-core`.
- Breaking: A push checks the rights of its client group (`r`, `w`, `t`, `d`,
  force, verify, `allow-unsigned`, sign, `allow-privileged`). The `[ex-ostrya
  receive]` groups, `verify=remote:NAME`, and the policy file are removed.
  `Repo::receive_stream` takes a `StreamPolicy`.
- Breaking: `ostrya-server` identifies a client by an auth item: bearer token,
  Basic credentials, client certificate, peer network, or anonymous. The push
  credential file, `ServeOptions::allow_anonymous_push`, and `Error::Credentials`
  are removed. Receive takes `ReceivePolicies`.
- Breaking: Each read checks the `r` right of the client. `ArchiveView::get`,
  `ArchiveView::head`, `Repo::send`, `Repo::send_capped`, and
  `Repo::build_ref_listing` take a `ReadAccess`.
- With `tls-accept-claim=true`, the server reads access claims from the URI SANs
  of a client certificate. New `Claims`, `ClientAccess::claim_rules`, and
  `ServeOptions::on_event`.
- Breaking: The server works behind a proxy: PROXY protocol v1 and v2,
  `trusted-proxy-header`, and `trusted-proxy-client-cert`. `ServerSettings` gains
  `trusted_proxy_header`. `ServerTls::client_ca_pem` moves to `ServeOptions`.
- Breaking: A push goes into a collection namespace. `Hello`, `HelloReply`,
  `SessionOptions`, `ServerInfo`, `ReceivePolicy`, `ReceiveReport`, and
  `RepoPushOptions` gain fields.
- Breaking: The ref listing takes a collections selector and lists collection
  refs. `Repo::build_ref_listing` returns `RefListing`, and `Message::ListRefs`
  holds `ListRefsRequest`. New `ServerEvent::InvalidCollectionDir`.
- New `Repo::pull_collection` pulls the newest commit of each ref from the remotes
  of a collection.
- Breaking: The server builds and signs a commit from a pushed tree
  (`CommitRequest::server_commit`). New `Repo::push_onto`. `ParentPolicy`,
  `TreeModel::set_commit`, `Error::Sign`, and several `TreePushOptions` fields are
  removed. `ostrya-remote` does not depend on `ostrya-sign`. The container
  variants of `ostrya_gvariant::Type` take `ElementType` and `MemberTypes`.
- Breaking: Summary writes a summary for each auth item under
  `extensions/ostrya/summary/`. `ReadAccess::serves_summary` is removed.
  `ArchiveAnswer`, `ArchiveHead`, `ServerEvent`, and `SendEvent` gain
  `StaleSummary`. A summary over 64 MiB is refused.
- Breaking: `Repo::prune` reads `[ex-ostrya] gc-root-metadata-keys` itself. An
  anchor value can be `aay`, `a(say)`, or `a{s(say)}`. The prune walk pushes each
  anchor one time.
- `Transaction::write_commit`, `Transaction::commit`,
  `Repo::write_commit_detached_metadata`, and
  `Repo::commit_add_composefs_metadata` refuse a bad GC anchor value with
  `Error::InvalidGcAnchor`.
- Fix: A config integer with a leading plus sign, such as `+101`, is refused.
- Summaries, ref listings, and protocol frames use less memory and I/O.

### CLI

- Breaking: `ostrya serve` reads `[ex-ostrya server]`, and each option overrides
  its key. `--read-only`, `--push-credentials`, `--allow-anonymous-push`, and
  `--policy` are removed. `--client-ca` becomes `--tls-client-ca`.
  `--allow-cleartext-credentials` takes an optional BOOL.
- `ostrya serve` identifies clients by token, Basic credentials, client
  certificate, or network, reads certificate claims, and works behind a proxy with
  the PROXY protocol and forwarded headers.
- `ostrya receive` and `ostrya send` take `--client NAME` (default `LOGNAME`) and
  apply the client groups.
- `ostrya push` pushes into the collection namespace of the commit bindings. New
  `ostrya push --tag`.
- Breaking: `ostrya push --onto` and `ostrya push-tree` ask the server to build
  the commit. `push-tree` loses `-b`, `--parent`, `--sign*`, `--gpg-sign`,
  `--gpg-homedir`, `--add-detached-metadata-string`, `--force`, and
  `--no-bindings`.
- New `ostrya pull --collection ID [REF]...`.
- New `ostrya commit --tag NAME` binds a name and creates its ref.
- `ostrya summary -u` writes a summary for each auth item. New `ostrya summary
  --auth-group=NAME`.
- `ostrya prune` accepts named GC anchors. `ostrya commit` refuses a bad value of
  a GC anchor key.
- New man pages `ostrya-repo(5)` and `ostrya-config(1)`.
- New NixOS module `services.ostrya-serve.instances.<name>` runs one or more
  `ostrya serve` instances.

## [0.3.1] - 2026-10-14

### Library

- No changes.

### CLI

- New man pages of the `ostrya` command. The Debian package and the Nix package
  install them.
- New Debian package `ostrya`.
- Each help item gives a short line for `-h` and a long text for `--help`.
- `--help` wraps to the width of the terminal.

## [0.3.0] - 2026-10-13

### Library

- New published crates: `ostrya-sign` (signing engines), `ostrya-fetch` (HTTP
  fetcher with its own `Error`), `ostrya-remote` (wire protocol, push, receive,
  pull over ssh), and `ostrya-server` (HTTP server). `ostrya` re-exports them as
  `ostrya::fetch` and `ostrya::remote` and at the old item paths.
- New push: `Repo::push`, `Repo::push_over_stream`, `push_tree`, and `PushSession`
  over ssh and HTTP, with `Endpoint`, `SshAddress`, `SshOptions`, and
  `PushProgress`. A push refuses a target ref of 64 hex characters.
- New receive side: `Repo::receive`, `ReceiveService`, `ReceivePolicy` from
  `[ex-ostrya receive "PATTERN"]`, `[ex-ostrya trust "N"]`, and `[ex-ostrya key
  "N"]` groups, `ServerSigner`, and `ReceiveHooks` with `before_update` and
  `after_update`.
- New one-way transfer: `Repo::export_stream` and `Repo::receive_stream`.
- New `ostrya-server`: `ArchiveView` over HTTP/1.1 and TLS with h2, the receive
  endpoint `/_ostrya/receive/v1/` (`ReceiveEndpoint`, `ReceiveAuth`, `FileAuth`),
  and the ref listing `/_ostrya/refs/v1`.
- New pull over ssh and caller sessions: `Repo::send`, `PullSession` (HTTP or
  `StreamSession`), `Repo::pull_with_session`, `PullTrust`, and the module
  `ostrya::verify`. `Repo::pull` reads an ssh `pull-url` and the `ssh-command` and
  `send-command` keys.
- New module `ostrya::endpoint` with `resolve_pull` and `resolve_push`. Breaking:
  `PullOptions::overrides` replaces `url`, `http_headers`, `n_network_retries`,
  `low_speed_limit_bytes`, and `low_speed_time`.
- New `PullOptions::static_deltas` applies a chain of static deltas in a remote
  and a local pull. New `Summary::static_deltas`, `AdvertisedDelta`,
  `Repo::build_ref_listing`, and `PullSession::fetch_refs`.
- New `PullOptions::no_ref_writes`. `Repo::pull_local` resolves collection refs
  with `PullOptions::collection_id` and takes the GPG and static-delta switches.
  The HTTP pull reads the remote `proxy` key.
- New `RefPattern`, `RefSelector`, and `Error::InvalidRefPattern`. Breaking: the
  ostree ref-name rule applies to every ref name in each write, resolution, pull,
  push, and listing.
- Breaking: each writer of refs, config, keyrings, summary, and detached metadata
  takes `.update.lock` and can return `Error::LockTimeout`. New
  `Repo::begin_update` and `UpdateGuard` with `add_remote`, `set_remote_key`,
  `unset_remote_key`, and `delete_remote`.
- Breaking: `lock-timeout-secs=-1` waits with no limit, and a value below -1 is
  refused.
- New `Error::InvalidInput`, `Error::RemoteExists`, `Error::RemoteNotFound`,
  `valid_remote_name`, `KeyFile::set_string_list`, `ComposefsOptions::RECORDED`,
  `ostrya_rt::FileReader`, and `ostrya_gvariant::validate`.
- New `Fetcher::upload`, `Fetcher::counted`, and the `FetcherOptions` fields
  `bearer_token` and `allow_cleartext_credentials`. The `Debug` output of fetcher
  types redacts header values and URL secrets.
- `pull_local` reads the dirtrees that the destination holds from the destination,
  and fails on a child that no source holds.
- Fix: prune removes doomed commits before their content, so an interrupted prune
  leaves no complete-looking commit with a partial tree.
- Fix: ref files, aliases, `.commitmeta`, and `.tombstone-commit` are written as
  temp files in `tmp/`.
- Fix: the pull refuses a depth below -1, an invalid `PullOptions::remote`, and a
  deflate payload shorter than its header states.
- Fix: the fetcher refuses a proxy variable with white space around its value.
- Fix: the composefs writer refuses a child name that is empty, `.`, `..`, longer
  than 255 bytes, or holds `/`.
- Fix: the futures of `import_tar` and `import_tar_into` are `Send`.

### CLI

- New `ostrya push REMOTE REFSPEC...` over ssh and HTTP, with `--depth`,
  `--force`, `--compress`, `--ssh-command`, `--receive-command`, and the
  `push-token-file`, `push-user`, and `tls-*` keys. It draws a progress bar on a
  terminal.
- New `ostrya push-tree REMOTE DIR -b REF...` pushes a directory tree as a new
  commit.
- New `ostrya receive` with `--policy`, and new `ostrya send`, which serves a pull
  session over standard input and output.
- New `ostrya serve` with `--read-only`, and with `--policy`,
  `--push-credentials`, `--allow-anonymous-push`, `--allow-cleartext-credentials`,
  `--session-timeout`, `--max-sessions`, and `--parallel-uploads` for the receive
  endpoint.
- `ostrya pull`, `remote refs`, and `remote summary` read a remote with an ssh
  `pull-url`. The HTTP pull reads the remote `proxy` key.
- `ostrya pull-local` takes `--gpg-verify`, `--gpg-verify-summary`,
  `--require-static-deltas`, and `--disable-static-deltas`.
  `--require-static-deltas` refuses a commit that no usable delta produces.
- Breaking: each command refuses a ref name outside the ostree ref-name rule.
- `ostrya commit` looks up a GPG key from `--sign` or `--sign-from-file` and signs
  by its fingerprint.
- Fix: `config set`, `config unset`, `remote add`, and `remote delete` edit the
  config under the update guard, so no edit of another writer is lost.
- Fix: `ostrya pull` and `ostrya pull-local` refuse `--depth` below -1.
- Fix: `ostrya prune` removes doomed commits before their content.

## [0.2.8] - 2026-09-26

### Library

- Fix: With `fsverity=yes`, an unprivileged write of a content object with no
  owner-write bit fails no more with `EACCES`. The write seals the object first
  and then applies the logical mode and owner. With `fsverity=maybe`, such objects
  get the seal.
- Fix: The bare write path and the faithful checkout copy apply the owner, then
  the xattrs, then the mode, so a file capability (`security.capability`)
  survives.

### CLI

- Fix: Commands that write objects into a repository with `fsverity=yes` seal
  objects with a read-only logical mode. File capabilities survive a bare write
  and a checkout copy.

## [0.2.7] - 2026-09-26

### Library

- Breaking: `DeltaOptions` gains `superblock_file`, `signers`, `inline`, and
  `endianness`. Static deltas can hold inline parts and use big-endian byte order.
  Apply, pull, and show read inline parts.
- Breaking: `PullOptions` gains `disable_fsync`, `per_object_fsync`, `subpaths`,
  `low_speed_limit_bytes`, `low_speed_time`, and `progress`. `FetcherOptions`
  gains `low_speed`. `PullStats` gains the transfer counters and `elapsed`.
- A pull fetches a failed body again from the start, and takes no static delta for
  a commit that is present.
- New `Repo::delete_static_delta` and `Error::StaticDeltaNotFound`. New
  `DeltaSuperblock::verify`, which `Repo::verify_static_delta` calls.
- Delta and delta-index files get mode 0644 whatever the umask.
- A transaction start removes the aged top-level `tmp/` entries after
  `tmp-expiry-secs`.
- The static-delta scan does not follow a symlink below `deltas/`.
- Fix: The prune delta sweep does not delete files outside the repository through
  a symlink, and removes a delta directory that holds a subdirectory.
- The composefs digest reads the kernel fs-verity digest of a sealed object and
  does not stream its payload.

### CLI

- `pull` accepts `--subpath`, `--untrusted`, `--http-trusted`, `--disable-fsync`,
  `--per-object-fsync`, `--low-speed-limit-bytes`, `--low-speed-time-seconds`,
  `--disable-retry-on-network-errors`, and `--update-frequency`. `pull-local`
  accepts `--disable-fsync` and `--per-object-fsync`.
- `pull` prints the statistics line and draws a progress line on a terminal.
- `static-delta generate` accepts a positional `TO`, `--empty`, `-n`,
  `--filename`, `--inline`, `--set-endianness`, and `--swap-endianness`. It reads
  size options in decimal megabytes and uses the parent of `TO` as the default
  source.
- New `static-delta verify` and `static-delta delete`.
- `static-delta apply-offline` accepts a superblock path, a positional `KEY-ID`,
  `--sign-type`, `--keys-file`, and `--keys-dir`. `static-delta reindex` accepts
  `--to=REV`.
- `static-delta list` prints `(No static deltas)` for an empty repository.
- `sign --verify` and `summary --verify` read keys with the key rules of
  `static-delta verify`.

## [0.2.6] - 2026-09-24

### Library

- `Repo::export_composefs` and `Repo::export_composefs_to` export from every
  repository mode.
- New public `DeltaSuperblock`, `DeltaPart`, `DeltaFallback`,
  `DeltaSuperblock::part_stats`, `Repo::list_static_delta_indexes`, and
  `static_delta_relative_dir`. `offset_size_for` is public in `ostrya-gvariant`
  and `ostrya-core`.
- Breaking: `SummaryOptions` gains `additional_metadata`. New
  `Repo::sign_summary_all`, which writes `summary.sig` once for all signers.
- New `Summary::parse_metadata`, which decodes the metadata dict without the ref
  list. New `tuple_field_from_bytes` in the codec.
- New `Repo::diff`, `DiffSide`, `DiffOptions`, `Repo::diff_stats`, and
  `DiffStats`. A diff side can be a directory on the filesystem.
- Breaking: `Repo::diff_commits` gives its entries in walk order, not in three
  sorted lists.

### CLI

- New `static-delta show` and `static-delta indexes`.
- `summary` accepts `--sign`, `-m/--add-metadata`, and `--gpg-sign`.
- `summary` accepts `-v/--view`, `--raw`, `--list-metadata-keys`, and
  `--print-metadata-key`.
- Breaking: `summary -v` means `--view`. Use `--verbose` for verbose output.
- Breaking: `summary --sign-type` refuses an unknown name at exit 1, not exit 2.
- `diff` accepts `--stats`, `--fs-diff`, `--no-xattrs`, `--owner-uid`,
  `--owner-gid`, one argument, and a directory as a side.
- Fix: `summary` and `remote summary` print a string value with no label in
  quotes, as the tool does.

## [0.2.5] - 2026-09-22

### Library

- Breaking: `Repo::prune` holds the repository lock exclusive for the whole run
  and fails with `Error::LockTimeout`. A shared and an exclusive acquire exclude
  each other in the process.
- Breaking: `PruneOptions` gains `keep_younger_than`, `only_branch`,
  `retain_branch_depth`, `commit_only`, `static_deltas_only`, and
  `weak_ref_filter`. `PruneStats` gains `deleted_refs` and is no longer `Copy`.
- A prune with `weak_ref_filter` can delete local and remote refs that the
  classifier calls weak.
- A prune writes a `.tombstone-commit` object under `[core] tombstone-commits`,
  and removes a static delta whose target commit it deletes.
- Breaking: A negative prune depth other than -1 keeps the head alone.
- Breaking: `FsckOptions` and `FsckReport` gain fields. `Repo::fsck` runs four
  phases. New `FsckBindingError`, `FsckBindingErrorKind`, `FsckFailure`,
  `FsckPhase`, and `Repo::list_collection_refs`.

### CLI

- `prune` accepts `--keep-younger-than`, `--static-deltas-only`,
  `--retain-branch-depth`, `--only-branch`, and `--commit-only`, and prints the
  totals.
- `prune` writes a warning to standard error when `[core] locking` is false.
- `fsck` accepts `--add-tombstones`, `-q/--quiet`, `-a/--all`, `--delete`,
  `--verify-bindings`, and `--verify-back-refs`, and writes the output of the
  tool.
- `checkout` takes the fsync policy from `[core] fsync`, narrowed by `--fsync`.

## [0.2.4] - 2026-09-17

### Library

- In `bare-user-shared`, Ostrya forces mode 02770 on the directories it creates,
  0660 on lock files, and 0644 on `.commitpartial`, whatever the umask.
- Breaking: `CheckoutOptions` gains `require_hardlinks` and `bareuseronly_dirs`.
  `OverwriteMode::UnionIdentical` needs `require_hardlinks` and excludes
  `force_copy`.
- A checkout does not hardlink a zero-length regular file.
- Breaking: `CheckoutOptions.filter` gets a call for the checkout root and before
  the whiteout verdict, and no call for the object of a file subpath.

### CLI

- `checkout` accepts `-H/--require-hardlinks`, `-M/--bareuseronly-dirs`, and
  `--disable-cache`.
- `checkout` accepts `--skip-list`, `--from-stdin`, and `--from-file`.
- A group member can write to a `bare-user-shared` repository that another member
  created.

## [0.2.3] - 2026-09-15

### Library

- New `Repo::path`, `MergeOptions::symlink_target_dirmeta`,
  `MutableTree::subtree`, and `Repo::metadata_reader`.
- Breaking: `RepoTree::lookup` refuses a `..` component.
- Breaking: `StagingTree::make_dir_all` refuses a symlink at the final component.
- docs.rs builds the `ostrya` documentation with the signing and verification
  features.

### CLI

- `ls`, `cat`, `checkout --subpath`, and the tar export subpath refuse a `..`
  component.
- A Nix flake builds the `ostrya` binary.

## [0.2.2] - 2026-09-11

### Library

- Breaking: `FetcherOptions` gains `max_redirects`. The fetcher follows redirects
  and sends credentials and the client certificate to the first origin only.
- Breaking: `FetcherOptions` gains `proxy`. The fetcher reaches an origin through
  an HTTP proxy and reads the proxy environment variables by default.
- Breaking: `FetchRequest::new` is now `FetchRequest::path`. A request can name an
  absolute URL and carry its own headers and credentials.
- Breaking: `ClientIdentity` gains `key_passphrase`, which decrypts an encrypted
  PKCS#8 client key.
- Breaking: `TrustRoots` is `#[non_exhaustive]` and gains
  `DangerousAcceptAnyChain` and `DangerousAcceptAny`. `tls-permissive=true` maps
  to `DangerousAcceptAnyChain`.
- The fetcher sends `Accept-Encoding: identity` and refuses a coded response with
  `Error::ContentEncoded`.
- A fetch 404 maps to io `NotFound`, 401 and 403 to `PermissionDenied`, and
  `FetchTooLarge` to `FileTooLarge`.
- Breaking: `TcpStream::connect` in `ostrya-rt` races the addresses of a host.
- Breaking: `PruneOptions::gc_root_properties` is now `gc_root_metadata_keys`. New
  `RepoConfig::gc_root_metadata_keys` and `RepoConfig::detached_metadata_exclude`
  read the new `[ex-ostrya]` keys.
- New checkout union and whiteout behavior: `OverwriteMode::UnionIdentical`
  compares checksums, and `CheckoutOptions` gains `process_passthrough_whiteouts`.
  `Error::Checkout` for a subpath splits into `Error::SubpathNotFound` and
  `Error::SubpathNotADirectory`.
- Fix: The composefs image of a checkout gets mode 0644 whatever the umask.

### CLI

- `checkout` accepts `--union`, `--union-add`, `--union-identical`,
  `--allow-noent`, `--whiteouts`, and `--process-passthrough-whiteouts`.
- `prune`, `pull`, and `pull-local` read `[ex-ostrya] gc-root-metadata-keys` and
  `detached-metadata-exclude`.
- `pull` follows redirects, uses the proxy environment variables, and accepts
  `tls-permissive=true`.
- Fix: `checkout --composefs` writes the image with mode 0644 whatever the umask.

## [0.2.1] - 2026-09-08

### Library

- Breaking: `PruneOptions` gains `gc_root_properties` and `traverse_parent`. New
  `PruneOptions::gc_roots` and `Error::InvalidGcRoot`.
- Breaking: `PullOptions` gains `detached_metadata_filter`.
- New `Value::as_strv` in `ostrya-gvariant`.
- `TarExportOptions` carries a subpath, a prefix, and an xattr switch.
- `StagingTree::ensure_dir` stamps the tree root for `.`, `/`, and the empty path.
- Breaking: New feature `lzma-static` builds liblzma statically. It is off by
  default, and a build without it links the system liblzma.
- `miniz_oxide` and `smol-tar` take version ranges.

### CLI

- `export` accepts `--no-xattrs`, `--subpath`, `--prefix`, and `-o/--output`.
- `prune` refuses `--no-prune` with `--delete-commit`.
- The `ostrya` binary links liblzma statically.

## [0.2.0] - 2026-09-03

### Library

- New `Repo::export_tar` and `Repo::import_tar`. Tar import can remap `/etc` to
  `/usr/etc` and refuses device and FIFO members.
- New maintenance operations: `Repo::prune`, `Repo::fsck`, `Repo::diff_commits`,
  `Repo::list_objects`, `Repo::traverse_commit`, and `Repo::traverse_reachable`.
- The write path seals loose objects with fs-verity under the `[ex-integrity]`
  config section. New crate `ostrya-sys` holds the fs-verity ioctl and mmap
  wrappers.
- New commit signing API: `Signer`, `Verifier`, `Repo::sign_commit`,
  `Repo::verify_commit`, and the dummy, ed25519, spki (P-256, feature
  `sign-spki`), and GPG engines. The sign-api key store reads trusted and revoked
  keys.
- GPG verification and key management run in the process over the `pgp` crate
  (feature `verify-gpg`). `Repo::gpg_import_keys` and `Repo::gpg_list_keys` need
  no GnuPG binary. Signing (feature `sign-gpg`) runs the system `gpg`.
- New repository summaries: `Repo::regenerate_summary`, `Repo::sign_summary`, and
  `Repo::verify_summary`, with collection-map support.
- New static deltas: `Repo::generate_static_delta`, `Repo::sign_static_delta`,
  `Repo::reindex_static_deltas`, `Repo::apply_static_delta_offline`,
  `Repo::verify_static_delta`, and `Repo::list_static_deltas`. xz links liblzma,
  built statically from bundled source.
- New `Repo::pull` from an HTTP(S) remote over HTTP/1.1 and HTTP/2, with mirrors,
  retries, static deltas, localcache repositories, and GPG and sign-api
  verification of commits and summaries. New `Repo::pull_local` from a local
  repository. A pull into an archive repository stores the fetched `.filez` bytes
  unchanged.
- A revision of 1 to 63 lowercase hex characters resolves to the one commit whose
  checksum starts with it. New `Repo::resolve_rev`, `Repo::resolve_ref_tip`, ref
  alias and collection ref calls, and `Error::AmbiguousRefspec`.
- `StagingTree` gains `lookup`, `ensure_dir`, `place_object`, `remove`,
  `clear_dir`, `rename`, implied parent directories, and typed refusals
  (`PathNotFound`, `NotADirectory`, `DanglingSymlink`, `SymlinkLoop`,
  `EntryExists`).
- Breaking: `StagingTree::merge` is `merge_at`, and `MergeOptions` gains
  `root_dirmeta`.
- Breaking: `Repo::export_composefs` takes `ComposefsOptions` with a verity
  policy, `Content::Backed::verity` is an `Option`, `build_image` returns a
  `Result`, and `write_image_to` and `Repo::export_composefs_to` replace
  `write_image`. The composefs writer streams the image to a sink.
- New `DictBuilder`, public `Transaction::write_dirmeta` and `loose_path`,
  `Transaction::kernel_version`, `RepoTree::kernel_version`, and
  `BootableMetadata`. `ostrya-gvariant` gains a text-form printer and reader for
  every GVariant type.
- Fix: a bare or bare-user object, and a checked-out file, with a mode without
  owner write and `user.*` xattrs is stored without `EACCES`.
- Fix: a bare-user-only object and a commit under `CANONICAL_PERMISSIONS` get the
  same checksums as the `ostree` tool.
- Fix: a concurrent transaction in the same process cannot remove the staging
  directory of a live transaction.

### CLI

- The binary is `ostrya`. New `commit`, `checkout`, and `export`. `checkout` takes
  `-C`, `-H`, `-U`, `--subpath`, `--composefs`, and `--composefs-noverity`.
- New `init` and the global options `--repo`, `-v`, and `--version`. With no
  `--repo`, the command uses the current directory or `OSTREE_REPO`.
- New `refs`, `rev-parse`, `cat`, `show`, `log`, `ls`, `diff`, `prune`, and
  `fsck`.
- New `config get`, `config set`, `config unset`, and `remote
  add|delete|list|show-url|refs|summary|gpg-import|gpg-list-keys`.
- `commit` takes the parent options (`--parent`, `--orphan`, implicit branch tip),
  `-m`, `-F`, `-e`, the metadata and binding options, `--owner-uid`,
  `--owner-gid`, `--timestamp`, `--no-xattrs`, `--statoverride`, `--skip-list`,
  `--tree=dir|tar|ref`, `--bootable`, `--generate-sizes`,
  `--generate-composefs-metadata`, and the signing options.
- `commit --tar-pathname-filter` compiles the expression with a statically linked
  PCRE2.
- New `sign` with `--verify`, `--delete`, `-s ed25519|spki|gpg`, `--keys-file`,
  and `--remote`. GPG verification reads `OSTREE_GPG_HOME` and the default trusted
  keyrings, and needs no GnuPG binary.
- New `summary` and `static-delta list|apply-offline|generate|reindex`.
- New `pull` and `pull-local`.
- A revision can be an abbreviated commit checksum.
- The `smol` and `tokio` features select the runtime. The spki and GPG engines are
  on by default.

## [0.0.1] - 2026-07-14

### Library

- First release of `ostrya`, `ostrya-core`, `ostrya-gvariant`, `ostrya-rt`, and
  `ostrya-composefs`.
- `ostrya-gvariant` serializes and deserializes GVariant byte-exactly.
  `ostrya-core` holds the object model: `ObjectType`, `Checksum`, commit, dirtree,
  dirmeta, file header, xattrs, and keyfile.
- `ostrya-rt` hides the async runtime: `smol` by default, `tokio` behind a
  feature.
- `Repo::create` and `Repo::open` for the bare, bare-user, bare-user-only,
  bare-user-shared, and archive modes. bare-split-xattrs is read-only.
  `RepoConfig` reads the config.
- Read path: `load_commit`, `load_dirtree`, `load_dirmeta`, `load_file`,
  `has_object`, ref resolution and listing, and `RepoTree` traversal. Content
  streams through `ContentReader`.
- `Transaction` holds the repository lock and its own staging directory. One
  process can run more than one transaction at a time.
- Write path: `ContentWriter`, `MutableTree`, `Transaction::write_mtree`,
  `Transaction::write_dfd_to_mtree` with `CommitModifier`, commits from
  `CommitOptions`, `ostree.sizes`, detached metadata, min-free-space, and refs
  (`set_ref`, `set_collection_ref`, `set_ref_immediate`).
- `Transaction::merge_overlay_dfd_to_mtree` imports an overlayfs upper directory.
- `StagingTree` builds a commit tree by path, with file writers, links, and
  `merge`.
- `Repo::checkout_at` writes a commit tree in faithful or unprivileged mode, with
  the overwrite policies, subpaths, whiteouts, and reflink copies.
- `ostrya-composefs` writes composefs EROFS images byte-identical to the tool.
  `Repo::export_composefs` and `Repo::commit_add_composefs_metadata` use it.

### CLI

- The `ostrya-cli` binary has no subcommands.
