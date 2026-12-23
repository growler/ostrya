#![forbid(unsafe_code)]

//! The `ostrya` command, a command-line front-end for the `ostrya` library.
//!
//! The `ostrya` binary creates, reads, and changes ostree repositories. A
//! subcommand that the `ostree` command also has takes the same option names
//! and values, and writes the same bytes into the repository. The binary is
//! synchronous and drives the async library with [`ostrya_rt::block_on`].
//!
//! # Subcommands
//!
//! [`Command`] has one variant for each subcommand, and [`Cli`] holds the
//! global options.
//!
//! - Repository: `init`, `config`, `remote`, `summary`, `prune`, `fsck`.
//! - Write: `commit`, `refs`, `sign`, `static-delta`.
//! - Read: `checkout`, `export`, `rev-parse`, `cat`, `show`, `log`, `ls`,
//!   `diff`.
//! - Pull: `pull`, `pull-local`.
//! - ostrya extensions: `composefs-image`, `media export`, `media import`,
//!   `push`, `push-tree`, `receive`, `send`, `serve`, `remote init`,
//!   `remote fsck`, `remote prune`.
//!
//! # Features
//!
//! - `smol` (default): the `smol` runtime backend.
//! - `tokio`: the `tokio` runtime backend.
//! - `spki` (default): the spki signature engine.
//! - `gpg` (default): the gpg signature engine.
//! - `receive` (default): `receive`, the server side of a push over ssh.
//! - `push` (default): `push` and `push-tree`.
//! - `serve` (default): `serve`, the HTTP server of a repository.
//! - `send` (default): `send`, the server side of a pull over ssh.
//! - `s3` (default): the pull from and the push to a bucket repository at an
//!   `s3://` address, `remote init`, `remote fsck`, `remote prune`, and the
//!   S3 options.
//! - `oci` (default): `commit --oci-config`, which attaches an OCI image
//!   configuration.
//! - `lzma-static` (default): a static liblzma, so the binary needs no
//!   liblzma at run time.
//!
//! # Standard output
//!
//! The reading options of `summary` and `remote summary`, and the metadata key
//! options of `show`, write their report through [`ReportOut`]. If the reader
//! of standard output closes the pipe, the report drops the rest of its output,
//! writes nothing to standard error, and exits 0, as the `ostree` command does.
//! Each other write error on standard output, for example `ENOSPC`, prints an
//! `error:` line and exits 1.
//!
//! # Usage
//!
//! ```text
//! ostrya --repo=repo init --mode=archive
//! ostrya --repo=repo commit -b main -s 'First commit' tree/
//! ostrya --repo=repo log main
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use clap::{Args, CommandFactory, Parser, Subcommand};
use ostrya::config::{RemoteSectionExt as _, Section, TextInEffect, remote, repo};
#[cfg(feature = "gpg")]
use ostrya::gpg::MAX_KEYRING;
use ostrya::sign::X509Check;
use ostrya::{
    BootableMetadata, BootableRefusal, COMPOSEFS_DIGEST_KEY, COMPOSEFS_RELATION, CheckoutFilterFn,
    CheckoutMode, CheckoutOptions, Checksum, CollectionPullOptions, CollectionRefEntry,
    CommitModifier, CommitModifierFlags, CommitOptions, ComposefsOptions, CreateOptions,
    DeltaEndianness, DeltaOptions, DeltaPartStats, DeltaSuperblock, DevInoCache, DictBuilder,
    DiffChange, DiffOptions, DiffSide, Ed25519Signer, Ed25519Verifier, Error, FileKind, FileMeta,
    FileObject, FilterResult, FsckBindingError, FsckBindingErrorKind, FsckError, FsckErrorKind,
    FsckFailure, FsckOptions, FsckPhase, KeyFile, MutableTree, ObjectType, OpenOptions,
    OverwriteMode, PruneOptions, PullFlags, PullOptions, PullProgress, PullProgressSnapshot,
    PullStats, PullVerify, Ref, RefAlias, RefNamespace, RefSelector, RemoteSource, RemotesDir,
    Repo, RepoConfig, RepoMode, RepoTree, Result, Signer, Summary, SummaryOptions,
    TarExportOptions, TarImportOptions, TimestampCheck, Transaction, TransactionStats, TreeEntry,
    Type, Value, Verifier, VerifyOutcome, VerityPolicy, WeakRefFilter, Xattrs, from_bytes,
    load_sign_keys, load_sign_keys_from, to_text, to_text_unannotated, validate_refspec,
};
#[cfg(feature = "gpg")]
use ostrya::{FromOstreeKeyrings, GpgSigner, GpgVerifier, SignatureInfo, valid_remote_name};
#[cfg(feature = "oci")]
use ostrya::{MAX_OCI_CONFIG_SIZE, OCI_CONFIG_RELATION, OciConfig};
#[cfg(feature = "spki")]
use ostrya::{
    SpkiSigner, SpkiVerifier, X509Chain, X509Trust, spki_public_keys, spki_secret_key_lines,
    spki_secret_keys, x509_certificates, x509_crls,
};

use pcre2::bytes::{CaptureLocations, RegexBuilder};

#[cfg(all(
    test,
    feature = "receive",
    feature = "push",
    feature = "serve",
    feature = "send",
    feature = "s3",
    feature = "oci"
))]
mod man;

/// The command line of the `ostrya` binary: the global options and the
/// subcommand.
///
/// # Global options
///
/// `--repo`, `-v`, and `--version` are global. Each one is accepted before
/// and after the subcommand name. If `--repo` is given in both positions, the
/// value after the subcommand name wins, as in the `ostree` command.
#[derive(Parser)]
#[command(
    name = "ostrya",
    about,
    long_about = concat!(
        env!("CARGO_PKG_DESCRIPTION"),
        ".\n\n",
        "ostrya reads and writes ostree repositories. A repository keeps file \
         trees as commits. Each file, directory, and commit is stored as \
         objects, and the SHA-256 checksum of an object is its name. A ref is \
         a name that points to a commit. The on-disk format is the format of \
         the `ostree` command.\n\n",
        "Each subcommand operates on one repository. The command finds the \
         repository in this order: the --repo option, the current directory, \
         the `OSTREE_REPO` environment variable, and the system repository \
         `/ostree/repo`. Run `ostrya <COMMAND> --help` to see the options of \
         a subcommand."
    )
)]
struct Cli {
    /// The path of the repository to operate on.
    ///
    /// The option is accepted before and after the subcommand name. If both
    /// positions give a value, the value after the name wins. Without this
    /// option, the command opens the current directory if it is a repository.
    /// Else, if `OSTREE_REPO` is set and not empty, the command opens that
    /// path, and no other source follows. Else, if the command cannot find an
    /// entry named `config` in the current directory (a stat of the entry
    /// fails), it opens the system repository `/ostree/repo`. A source that
    /// does not open gives no repository. If no source gives a repository, the
    /// command prints its usage text and `error: Command requires a --repo
    /// argument`, then exits 1.
    ///
    /// `init` takes an explicit --repo as given. Without the option, `init`
    /// takes the path of the repository that the same sources give, and
    /// refuses it because a repository exists there. Each other subcommand
    /// exits 1 if an explicit --repo does not open as a repository.
    #[arg(long, global = true)]
    repo: Option<PathBuf>,
    /// The remotes directory of the repository.
    ///
    /// This option is an extension of ostrya. The remotes directory holds one
    /// `NAME.conf` file for each remote. A relative PATH is relative to the
    /// current directory. The command refuses an empty PATH. The option has
    /// no environment variable.
    ///
    /// The command selects the remotes directory of the repository in this
    /// order: this option, then the key `[ex-ostrya] remotes-config-dir` in
    /// `config`, then `/etc/ostree/remotes.d` if the repository is the system
    /// repository, then no remotes directory. A relative value of the key is
    /// relative to the repository directory. The system repository is the
    /// directory of `/ostree/repo`, also through a symlink or a bind mount.
    ///
    /// `init` writes the absolute path of PATH into the key of a new `config`.
    /// `remote add` writes into the remotes directory only when `[core]
    /// add-remotes-config-dir` is true, or for the system repository with no
    /// option when `config` does not set that key. The option applies to the
    /// repository of the command alone. The source
    /// repository of `pull-local` and each --localcache-repo take their
    /// remotes directory from the key alone.
    #[arg(long, value_name = "PATH", global = true)]
    remotes_config_dir: Option<PathBuf>,
    /// Write extra information to standard error.
    ///
    /// Most subcommands write the line `ostrya: using repository PATH` when
    /// they open the repository. `push` and `push-tree` also write a
    /// statistics line after the push. `receive` and `send` write nothing
    /// more.
    #[arg(short, long, global = true)]
    verbose: bool,
    /// Print version information and exit.
    #[arg(long, global = true)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
// `commit` has the largest option set of all subcommands, so its variant is
// the largest. The `Subcommand` derive of `clap` reads the field type as the
// argument group. A `Box` is not an argument group, so the indirection that
// the lint asks for is not possible. The process parses one `Cli` value.
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Initialize a new empty repository.
    ///
    /// The command creates the directory at the --repo path if it does not
    /// exist. The parent directory must exist. Then the command writes the
    /// directories of the repository layout and the `config` file. The
    /// `[core]` group of `config` holds `repo_version=1`, `mode`, and
    /// `collection-id` if --collection-id is given. With the global option
    /// --remotes-config-dir, the `[ex-ostrya]` group holds
    /// `remotes-config-dir` with the absolute path of its value.
    ///
    /// The command creates a new repository only. If the path holds an entry
    /// named `config` of any type, the command prints `error: repository
    /// exists: PATH`, exits 1, and writes nothing. In a directory that has
    /// entries and no `config`, the command keeps each part of the layout
    /// that exists. Without --repo, each source of the global option --repo
    /// gives a repository, so the command refuses it, or prints `error:
    /// Command requires a --repo argument` and exits 1. It prints nothing on
    /// success.
    Init(InitArgs),
    /// Commit a tree into the repository and print the new commit checksum.
    ///
    /// The command reads one or more tree sources: a directory, a tar
    /// archive, or a committed tree. With no --tree option and no PATH, it
    /// reads a tar stream from standard input. It writes the objects of the
    /// tree and the commit object. If signing options name keys, it signs the
    /// commit. Then it points the --branch ref at the new commit, and creates
    /// each --tag ref at the new commit.
    ///
    /// The command needs --branch or --orphan. Without --parent, the parent
    /// is the branch name resolved as a revision. On success, standard output
    /// carries the commit checksum, or the --table-output block. If the
    /// command refuses its input, it exits 1, moves no ref, and creates no
    /// ref.
    ///
    /// After a run that writes a tag or a branch that is not a remote ref,
    /// the command reads `[core] auto-update-summary`. If the key is true,
    /// the command writes the root summary and each summary of an item again.
    /// The key groups of `sign-summary` of `[ex-ostrya server]` sign them.
    /// The command writes no new `ostree-metadata` commit. A run that writes
    /// no such ref does not read the key. After a run that writes such a ref,
    /// a value that is not a boolean, or a failed write, makes the command
    /// exit 1.
    /// The commit and the refs stay.
    Commit(CommitArgs),
    /// Check a commit out onto the file system, or write its composefs image.
    ///
    /// The command writes the tree of COMMIT into DESTINATION. It applies the
    /// owner, the mode, and the extended attributes that the commit records.
    /// On macOS, it does not apply `com.apple.provenance`, and each entry
    /// keeps the value of the kernel.
    /// -U applies no owner and no extended attributes. A regular file is a
    /// hardlink to its loose object if the repository mode and the checkout
    /// mode permit it. Otherwise it is a copy. Without a union option, an
    /// existing entry at the path of a tree entry is an error.
    ///
    /// --composefs and --composefs-noverity write one EROFS image file at
    /// DESTINATION, and no tree. --from-stdin and --from-file read a stream of
    /// (REFSPEC, SUBPATH) pairs, and check out each pair into one destination.
    /// The command prints nothing.
    Checkout(CheckoutArgs),
    /// Write the tree of a commit as a tar stream, to stdout or to --output.
    ///
    /// The stream holds the files of the tree and no ostree objects. The root
    /// directory is the member `./`, and the other member names are relative
    /// paths. Ownership is numeric, and each timestamp is the commit
    /// timestamp. The extended attributes are `SCHILY.xattr.*` records, which
    /// --no-xattrs removes. The first regular file of a content object goes
    /// into the stream in full, and each later file of that object is a tar
    /// hardlink to it.
    Export(ExportArgs),
    /// List, create, or delete refs.
    ///
    /// Without an option, the command prints the local refs and the remote
    /// refs, one on each line, sorted by refspec. A remote ref prints as
    /// `remote:name`. Each PREFIX keeps the refs equal to it or below it, and
    /// the output groups the rows by PREFIX in the order given. -A lists the
    /// aliases, and -c lists the collection refs. --create and --delete write
    /// the refs and print nothing. --create wins over --delete.
    ///
    /// After --create writes a ref that is not a remote ref, or after --delete
    /// removes such a ref, the command reads `[core] auto-update-summary`. If
    /// the key is true, the command writes the root summary and each summary
    /// of an item again. The key groups of `sign-summary` of
    /// `[ex-ostrya server]` sign them. The
    /// command writes no new `ostree-metadata` commit. An alias under
    /// `refs/heads/` or `refs/mirrors/` is such a ref. With --force, --create
    /// writes the summaries also if NEWREF already points at the commit. A
    /// removal that fails with an I/O error counts as a removal of the ref. A
    /// run that writes or removes no such ref does not read the key. If
    /// a PREFIX of --delete fails after an earlier PREFIX removed such a ref,
    /// the command prints the error, writes the summaries, and exits 1. After
    /// a run that writes or removes such a ref, a value that is not a boolean,
    /// or a failed write, makes the command exit 1. The refs stay as the run
    /// left them.
    Refs(RefsArgs),
    /// Print the commit checksum that a revision names.
    ///
    /// The command prints one 64-character checksum on each line, one for each
    /// REV, in order. A revision that does not resolve is an error. --single
    /// prints the one commit object of the repository and takes no REV.
    #[command(name = "rev-parse")]
    RevParse(RevParseArgs),
    /// Write the content of files of a commit to stdout.
    ///
    /// The command writes the bytes of each PATH in order, with no separator.
    /// It follows a symlink in the last component of a PATH. A directory, or a
    /// PATH that names nothing, is an error.
    Cat(CatArgs),
    /// Print the report of an object, or one part of its commit metadata.
    ///
    /// For a commit, a dirtree, or a dirmeta, the command prints the object
    /// type and the checksum. A commit then gets its report: the parent, the
    /// content checksum, the date in UTC, the `version` metadata key if
    /// present, the subject, and the body. The GPG signatures of the commit
    /// follow, if it has any. For a file object, the command prints its
    /// header: the file type, the size or the symlink target, the mode, the
    /// owner, and the extended attributes.
    ///
    /// The report options exclude each other. If the command line holds more
    /// than one, the first in this order wins:
    /// --print-detached-metadata-key, --print-metadata-key,
    /// --list-detached-metadata-keys, --list-metadata-keys, --print-related,
    /// --print-variant-type, and --print-sizes.
    Show(ShowArgs),
    /// Show the log that starts at a commit or ref.
    ///
    /// The command walks the parent chain, newest first. For each commit, it
    /// prints `commit <checksum>` and the commit report of `show`. If the
    /// object of a parent commit is not in the repository, the command prints
    /// `<< History beyond this commit not fetched >>` and exits 0.
    Log(LogArgs),
    /// List the file paths of a commit.
    ///
    /// The command prints one line for each entry: the type and the permission
    /// bits, the uid, the gid, the size, and the path. A symlink adds
    /// ` -> <target>`. The type is `d` for a directory, `-` for a regular
    /// file, and `l` for a symlink. A directory prints its own line, then its
    /// files, then its subdirectories, each in name order.
    Ls(LsArgs),
    /// Read or write a repository configuration value.
    ///
    /// The command reads and writes the `config` file of the repository. `get`
    /// prints the value and a newline. `set` and `unset` print nothing. A
    /// missing group or key is an error for `get`. With --effective, `get`
    /// prints the value that ostrya uses, which can be the default of the
    /// key.
    Config(ConfigArgs),
    /// Manage the configured remotes and their trusted GPG keys.
    ///
    /// Each remote is a `[remote "NAME"]` section in the `config` file of the
    /// repository. The trusted GPG keyring of a remote is the file
    /// `NAME.trustedkeys.gpg` at the root of the repository. A nested
    /// subcommand is necessary. Without one, the command fails before it
    /// opens the repository.
    Remote(RemoteArgs),
    /// Delete the objects that no ref or commit of the repository reaches.
    ///
    /// The walk starts from each ref and from each commit in the store. The
    /// command deletes each loose object that the walk does not reach.
    /// --refs-only, --only-branch, --retain-branch-depth, and
    /// --keep-younger-than start the walk from the refs alone. The depth and
    /// date options then limit the history of each ref.
    ///
    /// The config key `[ex-ostrya] gc-weak-references` is a list of ref
    /// patterns. If the walk starts from the refs alone, each ref that the
    /// list selects is weak: it is not a root, and the command deletes it if
    /// the walk does not reach its commit. An empty value and a list of `!`
    /// patterns alone are bad values. Each run reads the key, and a bad value
    /// stops the command before it deletes anything. ostrya-config(1) states
    /// the key.
    ///
    /// The related commits of each commit that the walk reaches are also
    /// roots, under the bound of --depth or --keep-younger-than. A related
    /// commit gets this bound also if --retain-branch-depth gives the commit
    /// that names it a different depth. Field 2 of a commit holds its
    /// attachments, which `commit --related` writes. The detached metadata
    /// key `ostrya.related` holds its supplements. The walk reads the two
    /// fields of each related commit too. An entry that names a commit that
    /// is not in the store gives no error. The command then keeps the
    /// detached metadata of that commit if it is in the store. For each defective value, the command writes a warning
    /// on standard error, and the defective value roots nothing. A detached
    /// metadata file that holds the key `ostrya.related` and does not parse
    /// fails the command. The command parses no detached metadata file that
    /// does not hold the key, so such a file that does not parse gives no
    /// error. A detached metadata file that is larger than the size cap of a
    /// metadata object fails the command, also if it does not hold the key.
    ///
    /// The command also deletes each static delta whose target commit it
    /// deleted. A run with neither --no-prune nor --static-deltas-only also
    /// deletes each static delta and each `state/<commit>.commitpartial`
    /// marker whose commit is not in the store. If `[core] tombstone-commits`
    /// is true, the command writes a `.tombstone-commit` for each deleted
    /// commit.
    ///
    /// The command prints the total number of objects. It then prints the
    /// number of deleted objects and the freed size, or
    /// `No unreachable objects`. If `[core] locking` is false, the command
    /// takes no repository lock and prints a warning on standard error.
    Prune(PruneArgs),
    /// Verify object integrity and completeness across every commit.
    ///
    /// The command loads the commit of each ref, lists each commit in the
    /// store, and reads each object that these commits reach. Each object must
    /// be present, and its checksum must equal its name.
    ///
    /// The command skips each commit that has a `state/<commit>.commitpartial`
    /// marker, and prints the number of these commits. An empty marker comes
    /// from a pull that did not take the full commit, and is not an error. Each
    /// other marker counts as a mark of fsck for a damaged commit, and the
    /// command exits 1.
    ///
    /// The walk runs to its end and writes each finding on standard error. A
    /// ref to a missing commit, a missing dirtree, or a failed binding check
    /// ends the run early. If the command finds an error, or skips a commit
    /// with the marker of fsck, it exits 1.
    ///
    /// A permission error on the read of an object ends the run with one
    /// `error:` line that names the path of the object, and exit status 1.
    /// Each read error on the commit of a ref or on a dirtree ends the run in
    /// the same way. The command then deletes no object, marks no commit, and
    /// adds no tombstone. Another read error is a finding of a corrupt object.
    ///
    /// After the walk, the command checks the attachments in field 2 of each
    /// commit that it verified. It writes one line on standard error for each
    /// attachment that is absent, partial, or defective, and exits 1. An
    /// attachment is also partial if one of its own attachments is absent or
    /// partial, at each depth. The command marks a commit with an absent or a
    /// partial attachment as partial, so a later pull fetches the attachment.
    /// --no-mark-partial and --no-mark-attachments each stop these marks.
    ///
    /// The refs of the `collection-id` of the repository are the local refs.
    /// For each ref under `refs/mirrors/<collection-id>/` of that id, the
    /// command writes the line
    /// `Ref under the own collection id, not read: refs/mirrors/ID/NAME` on
    /// standard output, also with --quiet. The ref resolve, the listing of
    /// `refs -c`, the ref listing, the summary, and the archive view of
    /// `serve` and `send` ignore such a ref, and a prune keeps its commit.
    /// The line is not an error. The command checks the commit of such a ref
    /// as the commit of each other collection ref.
    Fsck(FsckArgs),
    /// Report the paths that changed between two revisions or directories.
    ///
    /// The command prints one line for each changed path: `M`, `D`, or `A`,
    /// four spaces, and the path. The modified paths come first, then the
    /// deleted paths, then the added paths. An added directory also gives a
    /// line for each entry below it. A deleted directory gives one line. A
    /// path of a commit side starts with `/`, and a path of a directory side
    /// does not.
    ///
    /// With --stats, the command prints the object statistics of two commits
    /// in place of the path lines. With --stats and --fs-diff, it prints the
    /// path lines and then the statistics.
    Diff(DiffArgs),
    /// Add or verify signatures on a commit.
    ///
    /// The signatures are in the detached metadata of the commit. Without
    /// --verify, the command signs the commit once for each key and prints
    /// nothing. Each key takes the engine of the --sign-type before it. With
    /// --verify, it verifies with one verifier for each engine, prints one
    /// line for each signature and a verdict for each engine, and exits 1 if
    /// an engine has no valid signature. A verify with no key and no --remote
    /// reads the key directories `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, and the GPG system trust. The command has no option that
    /// removes a signature.
    Sign(SignArgs),
    /// Regenerate, sign, or verify the repository summary.
    ///
    /// With -u, the command writes the root summary `summary`, which holds
    /// each ref, and the summary of each auth item of the client groups, from
    /// the refs of the repository. It signs each one with the given keys.
    /// With -u -c, it writes the summaries of the auth items alone, and leaves
    /// `summary` and `summary.sig` as they are. With --verify, it verifies
    /// the signatures in `summary.sig`, and --verify takes precedence over
    /// -u. Without -u and --verify, a KEY-ID or a --keys-file signs each
    /// existing summary.
    /// The read options --raw, -v, --list-metadata-keys, and
    /// --print-metadata-key print the local summary, or with --auth-group the
    /// summary of the item of one client group. If no option gives an
    /// action, the command exits 1.
    Summary(SummaryArgs),
    /// List, generate, apply, or index static deltas.
    ///
    /// A static delta carries the objects that a target commit reaches and its
    /// source commit does not reach. A delta from scratch has no source commit.
    /// The `deltas/` tree of the repository holds the deltas. The
    /// `delta-indexes/` cache lists them for a pull. The nested subcommands
    /// also show, delete, and verify one delta. Without a nested subcommand,
    /// the command reports `No command specified` and exits 1.
    #[command(name = "static-delta")]
    StaticDelta(StaticDeltaArgs),
    /// Fetch refs and their objects from a remote over HTTP, over ssh, or from
    /// a local repository.
    ///
    /// The address is --url, else the `pull-url` key of the remote, else its
    /// `url` key. An address that starts with `file:`, in ASCII letters of
    /// either case, is the address of a local repository. Else an address
    /// that starts with `ssh://`, or that holds no `://`, is an ssh address,
    /// and the pull runs the ssh client. The remote command is `ostrya send`,
    /// or the `send-command` key of the remote. Each other address goes to
    /// the HTTP fetcher, which takes `http` and `https` alone. The `url` key
    /// cannot hold an ssh address.
    ///
    /// An address `file://PATH` names a local repository. PATH is an
    /// absolute path, as written. The pull reads the repository at PATH
    /// through the file system, as `pull-local` reads SRC_REPO, and the file
    /// permissions are the access. The names, the refs that the pull writes,
    /// --mirror, the keys of the remote, and the checks are those of a pull
    /// over HTTP. The pull reads the commit of a ref from the summary of the
    /// repository, and else, with no summary check, from its ref file. If the
    /// keys of the remote or the verify options check the signatures of the
    /// commits or of the summary, the pull runs as with --untrusted. The pull
    /// refuses --http-header, --network-retries above 0, the low-speed
    /// options, the `--s3-*` options, and --allow-cleartext-credentials. It
    /// prints the statistics line of `pull-local`, or the line of a fetch
    /// with --require-static-deltas, and shows no progress line.
    ///
    /// The pull stores the objects in one transaction, and then writes each
    /// ref under `refs/remotes/<remote>/`, or under `refs/heads/` with
    /// --mirror. It verifies the signatures that the config of the remote or
    /// the verify options ask for. With `[ex-ostrya]
    /// keep-detached-related=false`, the pull drops `ostrya.related`.
    ///
    /// With no REF, the pull reads the keys `branches` and `pull-branches`
    /// of the section of REMOTE. It takes each ref of `branches`, and each
    /// ref of the summary of the remote that the list of ref patterns of
    /// `pull-branches` selects: a ref of the ref list of the summary as REF,
    /// and a ref of its collection map as @ID:REF. It writes each one as a
    /// pull of that ref does, and a ref that both keys give one time. A
    /// malformed value of either key stops the pull before it connects.
    /// --mirror and --collection read neither key. ostrya-config(1) states
    /// the keys.
    ///
    /// The pull also fetches the full set of attachments of each pulled
    /// commit, unless it takes --commit-metadata-only or --subpath: the
    /// attachments that field 2 names, and the attachments of each
    /// attachment, level by level. It fetches each one with no parent and no
    /// ref. For an attachment that this repository holds complete, it reads
    /// field 2 from the commit object of this repository, and fetches the
    /// attachments below it that this repository does not hold complete.
    ///
    /// On success, the command prints one statistics line to standard output.
    /// A pull with --collection can print two lines, as --collection states.
    /// If standard output is a terminal, a progress line shows while the pull
    /// runs, and the first statistics line is drawn over it.
    ///
    /// After a pull that creates or moves a ref that is not a remote ref, the
    /// command reads `[core] auto-update-summary`. If the key is true, the
    /// command writes the root summary and each summary of an item again,
    /// after the statistics lines. The key groups of `sign-summary` of
    /// `[ex-ostrya server]` sign them. The command writes no new
    /// `ostree-metadata` commit. A pull that creates or moves no such ref,
    /// and a --mirror pull with no REF, do not read the key. After a
    /// pull that creates or moves such a ref, a value that is not a boolean,
    /// or a failed write, makes the command exit 1. The objects and the refs
    /// stay.
    Pull(PullArgs),
    /// Import refs and their objects from another local repository.
    ///
    /// The command opens SRC_REPO and imports each ref, the commits that
    /// --depth reaches, and the objects that these commits reach. When the
    /// link is possible, the pull hardlinks an object of the source into this
    /// repository. The pull writes local refs, or remote refs under --remote.
    /// With --remote, the verification keys of the remote apply to the pull.
    /// With `[ex-ostrya] keep-detached-related=false`, it drops
    /// `ostrya.related`.
    ///
    /// The pull also imports the full set of attachments of each pulled
    /// commit, unless it takes --commit-metadata-only: the attachments that
    /// field 2 names, and the attachments of each attachment, level by level.
    /// It imports each one with no parent and no ref. For an attachment that
    /// this repository holds complete, it reads field 2 from the commit object
    /// of this repository, and imports each attachment that field 2 names. It
    /// reads no tree of such an attachment.
    ///
    /// On success, the command prints one statistics line to standard output:
    /// `M metadata, C content objects imported; SIZE content written`. Under
    /// --require-static-deltas, the line has the form of a pull from a
    /// remote. The command writes no progress line.
    ///
    /// After a pull that creates or moves a ref that is not a remote ref, the
    /// command reads `[core] auto-update-summary`. If the key is true, the
    /// command writes the root summary and each summary of an item again,
    /// after the statistics line. The key groups of `sign-summary` of
    /// `[ex-ostrya server]` sign them. The command writes no new
    /// `ostree-metadata` commit. A pull that creates or moves no such ref
    /// does not read the key. With --remote, a REF operand writes a
    /// remote ref, so a pull of REF operands alone writes no summary. After
    /// a pull that creates or moves such a ref, a value that is not a
    /// boolean, or a failed write, makes the command exit 1. The objects and
    /// the refs stay.
    #[command(name = "pull-local")]
    PullLocal(PullLocalArgs),
    /// Write the composefs image of a commit as an image commit.
    ///
    /// --add writes the image commit of a commit and names it as the
    /// supplement `composefs` of the commit. The option is required.
    ///
    /// The command prints nothing on success. If the action fails, the command
    /// writes one `error:` line to standard error and exits 1. This command is
    /// an extension of ostrya.
    #[command(name = "composefs-image")]
    ComposefsImage(ComposefsImageArgs),
    /// Copy collection refs onto removable media, or pull them from it.
    ///
    /// The media carry the commits of collection refs to a host with no
    /// network. The media repository is `MOUNT/.ostree/repo` on a mounted
    /// volume, in the layout that `ostree create-usb` writes, so
    /// `ostree find-remotes --pull` reads it. `media import` also reads the
    /// media that `ostree create-usb` writes. A nested subcommand is
    /// necessary. This command is an extension of ostrya.
    Media(MediaArgs),
    /// Receive one push session, or one one-way stream with --one-way.
    ///
    /// Without --one-way, `ostrya push` runs this command on the server over
    /// ssh. The client name is --client, else the value of `LOGNAME`, which
    /// sshd sets from the password entry of the user. With neither, the
    /// command writes an error line and exits 1 before it opens the
    /// repository. At start, the command reads and checks the client groups,
    /// the server group, the trust groups, and the key groups of the
    /// repository config, and a bad group ends it with status 1. Each ref of
    /// `Hello` names its own namespace: `NAME` is a local ref, and `@ID:NAME`
    /// is a ref of the collection ID, under `refs/mirrors/ID/`. `@ID:NAME` of
    /// the collection id of the repository is the local ref NAME. The session
    /// takes the policy of the client group that carries the item `ssh:NAME`,
    /// with the allow items and the deny items of the namespace of each ref.
    /// With no such group, `Hello` gets `ref-denied`. The session uses no
    /// `anonymous` and no `net:` item. With `[core] auto-update-summary=true`, a session that changes a
    /// ref writes each summary again, as `ostrya summary -u` does, signed
    /// with the key groups of `sign-summary`.
    /// Standard output carries the frames of the session alone. For each
    /// warning of the session, the command writes one `warning: STEP: MESSAGE`
    /// line to standard error. It writes nothing else, also under --verbose.
    /// The exit status is 0 after a committed session, also with warnings, and
    /// 1 otherwise.
    ///
    /// With --one-way, the command runs no session. It reads one one-way
    /// stream from standard input, or from the file of --input, and writes
    /// the objects and the refs of the stream in one transaction. `ostrya send
    /// --one-way` writes the stream. The repository must exist, so run
    /// `ostrya init` first. A `bare` repository refuses the stream with
    /// `mode-refused` unless the process runs as root. The command reads no
    /// client group, no server group, no key group, and no `LOGNAME`. It reads
    /// the trust group of --trust alone. Unless the config sets `[core]
    /// locking=false`, it holds the repository lock as shared from `Hello` to
    /// the end. It adds no server signature. It does not read `[core]
    /// auto-update-summary` and writes no summary, also when the key is true.
    ///
    /// A plain ref takes a fast-forward update. A remote ref needs
    /// --allow-remote, and a ref of a collection other than the collection id
    /// of the repository needs --allow-collection. Each gets `ref-denied`
    /// without its option. The stream deletes no ref. A stream of the commit that a ref holds changes nothing. The
    /// stream carries no parent commit, so the history check of an update
    /// stops at the first commit that neither the stream nor the repository
    /// holds. For example, the repository holds commit A on a ref, and the
    /// stream sets the ref to commit C, a child of commit B, a child of A.
    /// The update gets `non-fast-forward`, because the repository does not
    /// hold B, and the ref does not change.
    ///
    /// The input must end after the stream, or --stop-at-commit must be
    /// given. Without --stop-at-commit, the command commits only at the end
    /// of the input, and a byte after the `Commit` frame gets `protocol`. The
    /// command has no time limit. On a channel that gives no end of input, it
    /// waits for the writer and keeps the repository lock, if it holds the
    /// lock. Where a time limit is necessary, run the command under
    /// timeout(1). On a virtio-serial port, a receive that starts before the
    /// host side of the port connects can get an end of input at once. The
    /// command then writes `error: i/o error: unexpected end of file`, exits
    /// 1, and changes nothing.
    ///
    /// Standard output stays empty. For each warning of the report, the
    /// command writes one `warning: STEP: MESSAGE` line to standard error.
    /// When the command refuses the options, it writes the usage error of
    /// `receive` to standard error and exits 1. If no source gives a
    /// repository, the command writes its usage text and the line
    /// `error: Command requires a --repo argument` to standard error, and it
    /// exits 1. Each other failure writes one `error: MESSAGE` line to
    /// standard error and exits 1. A failure before the transaction commit
    /// changes nothing. The exit status is 0 after a committed stream, also
    /// with warnings. The command writes nothing else, also under --verbose.
    #[cfg(feature = "receive")]
    Receive(ReceiveArgs),
    /// Push commits to a remote over ssh or HTTP, or to a bucket repository.
    ///
    /// The command resolves REMOTE and sends the objects that the server does
    /// not have. The server then updates all the refs of the refspecs in one
    /// transaction. Over ssh, the push runs the ssh client with the receive
    /// command on the remote side. Over HTTP, the push sends its requests to
    /// the receive endpoint of `ostrya serve`. To an `s3://` address, the
    /// push reads `[ex-ostrya] keep-detached-related` from the `config` of the
    /// bucket, and with `false` drops `ostrya.related`.
    ///
    /// Each DST and each tag names its namespace on the server: a plain NAME
    /// is a local ref, and `@ID:NAME` is a ref of the collection ID. The
    /// server writes the refs of its own collection id under `refs/heads/`,
    /// and the refs of each other collection under `refs/mirrors/ID/`. One
    /// push can write local refs and the refs of more than one collection.
    /// The bindings of the source commits select no namespace.
    ///
    /// To an `s3://` address, the push writes a bucket repository in an S3
    /// bucket with signed requests, and needs no server program. The bucket
    /// repository needs a `config`, which `remote init` writes. The push
    /// holds the writer lock of the bucket repository, uploads each object
    /// that the bucket does not hold, in archive form, and then writes the ref
    /// files. A commit object goes up after each object of its tree. The
    /// bucket gets the `.filez` bytes at the `[archive] zlib-level` of this
    /// repository. The `config` of the bucket takes the role of the server:
    /// a plain DST, and `@ID:NAME` of its collection id, give `refs/heads/`,
    /// and each other collection gives `refs/mirrors/ID/`. The push writes no
    /// summary, and a summary of the bucket stays as it is. A pull of a ref
    /// that the summary lists takes the commit of the summary, so after the
    /// push moves that ref, the pull takes the old commit until `ostrya
    /// remote summary -u` writes the summary again. The push refuses --onto,
    /// --tag, --compress, a delete refspec, and the token and ssh options.
    ///
    /// With --onto, the push sends the tree of one local commit, and the
    /// server makes a new commit over it on the branch BRANCH. The server
    /// picks the parent, writes the bindings, and signs the commit.
    ///
    /// The push also sends the full set of attachments of each pushed
    /// commit: each attachment that field 2 of the commit names, and each
    /// attachment of such an attachment, at each depth. It sends each with no
    /// parent and no ref. With --onto, the new commit names the attachments
    /// of the local commit, and the push sends their full set.
    ///
    /// With no refspec, the command reads the key `push-branches` of the
    /// section of REMOTE, a list of ref patterns. It lists each local ref and
    /// each ref under `refs/mirrors/ID/`, and for each ref that the list
    /// selects, it sends the commit that the listing read to the ref of the
    /// same name: the local refs by name, then the collection refs by id and
    /// name. The listing reads only the ref files that the list selects. A
    /// remote ref is never sent. With --collection=ID, the command keeps only
    /// the selected local refs and the selected refs of `refs/mirrors/ID/`,
    /// and drops each other selected ref with no message. If no ref matches,
    /// the command checks the options, the keys of the remote, and the
    /// environment as a push of a refspec checks them, up to the first file
    /// read, then writes a message to standard error and exits 0. A refused
    /// value fails at exit 1 with the error of a push of a refspec. The
    /// command does not read the token file, the TLS files, or the shared
    /// AWS files, and does not connect. The command refuses --tag before it
    /// lists the refs.
    /// Without the key, with an address, or with --onto, a refspec is
    /// required. ostrya-config(1) states the key.
    ///
    /// On success, standard output carries one line for each ref, in the order
    /// of the refspecs and then of the tags. A line holds the DST name, the
    /// old state, and the new state. The old state is a full commit checksum,
    /// `(new)`, or `(absent)`. The new state is a full commit checksum,
    /// `(unchanged)`, or `(deleted)`. With --onto, standard output carries the
    /// checksum of the new commit alone.
    ///
    /// Under --verbose, one statistics line goes to standard error. If
    /// standard error is a terminal and `TERM` is set and is not `dumb`,
    /// standard error shows a progress bar while the push runs. A push to a
    /// bucket repository shows no bar while it lists the bucket and walks the
    /// commits. With --break-lock, a push that removed the writer lock of
    /// another writer writes one `warning: removed the writer lock of HOLDER`
    /// line to standard error. On failure, the command writes `error:
    /// MESSAGE` to standard error and nothing to standard output, and exits
    /// 1.
    #[cfg(feature = "push")]
    Push(PushArgs),
    /// Push a directory as a new commit to a server or a bucket repository.
    ///
    /// The command walks DIR and sends the objects of its tree that the server
    /// does not have. The server then makes one commit over the tree, moves
    /// the branch of --onto to it, and creates each --tag at it, in one
    /// transaction. The parent of the commit is the commit of the branch on
    /// the server. The server writes the bindings of its namespace and signs
    /// the commit with the keys of the client group. The tree holds no
    /// extended attributes. The option names and the value forms are those
    /// of `commit`.
    ///
    /// The client group needs `c` on the branch, and `t` or `w` on each
    /// --tag, each in its namespace. A server whose receive hooks take no
    /// server commit answers ref-denied. The push sends the server
    /// commit in one frame, which an ostrya server limits to 1 MiB. The reply
    /// names the branch and each --tag, and must also fit in one frame. In a
    /// commit, an --add-metadata value can hold two levels of containers
    /// fewer than a variant. The push checks the two frames and the depth of
    /// each value before it sends an object.
    ///
    /// The command makes its checks before the ssh client starts or the first
    /// HTTP request goes. It resolves REMOTE before it reads --body-file. A
    /// refusal of the remote thus reads no body file. For an `s3://` push
    /// address, the command makes the commit itself and writes the bucket
    /// repository.
    ///
    /// With --consume, the command removes DIR after it prints the commit.
    ///
    /// On success, standard output carries the commit checksum alone. Under
    /// --verbose, one statistics line goes to standard error. On a terminal,
    /// standard error shows the progress bar of `push` while the push runs. On
    /// failure, the command writes `error: MESSAGE` to standard error and
    /// nothing to standard output, and exits 1. If the removal of --consume
    /// fails, standard output carries the commit checksum, and the command
    /// exits 1.
    #[cfg(feature = "push")]
    #[command(name = "push-tree")]
    PushTree(PushTreeArgs),
    /// Serve the repository over HTTP as an archive repository for pull.
    ///
    /// The repository can be in any mode that ostrya reads. In a mode other
    /// than `archive`, the server builds each `.filez` object on request and
    /// serves no file under `deltas/` and `delta-indexes/`. The
    /// server also answers the ref listing at `/_ostrya/refs/v1`, and has
    /// the receive endpoint of a push. The client groups of the repository
    /// config give the read rights and the push rights. The server
    /// identifies the client of each request by the auth items of the client
    /// groups: a bearer token, a Basic credential, a client certificate, the
    /// client address, or `anonymous`. A request that identifies no item gets
    /// 401 or 403 and no file. A push session takes the policy of the client
    /// group that carries the item, with the allow items and the deny items
    /// of the namespace of each ref of its `Hello`. With no such group, or
    /// with a group that opens no push session, the session request gets
    /// 403.
    ///
    /// A ref under `refs/heads/` or `refs/mirrors/ID/` is served when the
    /// client group of the item has `r` on its name. An alias needs `r` on
    /// its name and on its target. The ref listing holds the local refs that
    /// the client reads, and with a `collection` pair in its query the
    /// collection refs that the client reads. A directory under
    /// `refs/mirrors/` whose name is not a collection id is not served and
    /// not listed. No file under `refs/mirrors/` of the own collection id is
    /// served. `refs/remotes/`, each other path
    /// under `refs/`, and `extensions/ostrya/` get 404. Objects, deltas,
    /// `config`, and the other files under `extensions/` are served to each
    /// identified client. A denied path gets the 404 of an absent path. With
    /// no client group, each client reads each local ref and each mirror
    /// ref of another collection.
    ///
    /// `summary` and `summary.sig` give the summary of the auth item of the
    /// client, which `ostrya summary -u` writes. The summary of an item and
    /// the ref listing state the mode `archive-z2`. In a mode other than
    /// `archive`, they name no static delta. An item with no summary gets
    /// 404. When the summary of the item does not match the client groups,
    /// the request gets 404, and the command writes one `error:` line that
    /// names the item and tells the operator to run `ostrya summary -u`, one
    /// time for each item in each run. The responses of `summary` and
    /// `summary.sig` carry `Cache-Control: private`. The server never serves
    /// the root `summary`, which holds each ref, so a `summary` that
    /// `ostree summary -u` or a mirror pull writes is not served. Also with no
    /// client group, the server serves the summary of the `anonymous` item,
    /// which `ostrya summary -u` writes.
    ///
    /// The server takes its settings from `[ex-ostrya server]` of the
    /// repository config. Each option of the command with the name of a key
    /// has precedence over the key. A relative path in a key is relative to
    /// the repository directory, and a relative path in an option is
    /// relative to the current directory. `sign-summary` has no option. At
    /// start, the command reads and checks the client groups, the server
    /// group, the trust groups, and the key groups. A bad group, or a key group whose key the command cannot
    /// read, ends the command with status 1. Until it restarts, the command
    /// maps the collection refs, applies the client groups and the
    /// `anonymous` item, and computes the access digests with the `[core]
    /// collection-id` that it read at start. The served `config` file shows a
    /// new value of the key at once. After a change of the key, run `ostrya
    /// summary -u` and restart the command: until the restart, a summary
    /// request gets 404, because the access digests differ.
    ///
    /// When all listeners are bound, the command writes the URL of each
    /// listener to standard output, one line each, and writes nothing else
    /// to standard output. Then it serves until the process ends. Warnings
    /// and errors go to standard error. For each push session that commits,
    /// the command writes one `warning: STEP: MESSAGE` line to standard error
    /// for each warning of the session. When a ref listing finds a directory
    /// under `refs/mirrors/` whose name is not a collection id, the command
    /// writes one `warning:` line that names it, one time in each run. When a
    /// read fails, for example on an object that the command cannot open,
    /// the request gets 500, and the command writes one `error:` line that
    /// names the method, the request path, and the error. With
    /// `[core] auto-update-summary=true`, each push that changes a ref writes
    /// the root summary and each summary of an item again, signed with the
    /// key groups of `sign-summary`.
    #[cfg(feature = "serve")]
    Serve(ServeArgs),
    /// Serve one pull session over standard input and standard output.
    ///
    /// Without --one-way, an ssh pull runs this command on the remote side.
    /// The command answers each `Get` path as the archive view of
    /// `ostrya serve` answers a `GET` of that path. It takes no lock and
    /// writes no file in the repository.
    ///
    /// The client name is --client, else the value of `LOGNAME`, which sshd
    /// sets from the password entry of the user. With neither, and with a
    /// name that the item `ssh:NAME` refuses, the command writes an error line
    /// and exits 1 before it opens the repository. At start, the command
    /// reads and checks the client groups and the server group of the
    /// repository config. It reads no key group. A bad group ends it with
    /// status 1.
    ///
    /// The session serves the refs that the client group of the item
    /// `ssh:NAME` reads, as `ostrya serve` serves them to that item. When the
    /// repository has client groups and none carries the item, the command
    /// writes an error line and exits 1 before it reads standard input. The
    /// session uses no
    /// `anonymous` and no `net:` item. In a repository with no client group,
    /// the session takes the item `anonymous`, so it serves each local ref and
    /// each mirror ref. `summary` and `summary.sig` give the summary of the
    /// item, as `ostrya serve` gives it.
    ///
    /// Standard output carries the frames of the session alone. On failure,
    /// the command writes `error: MESSAGE` to standard error. When a ref
    /// listing finds a directory under `refs/mirrors/` whose name is not a
    /// collection id, the command writes one `warning:` line that names it
    /// to standard error, one time in each session. When the summary of the
    /// item does not match the client groups, the session answers `summary`
    /// and `summary.sig` as absent paths, and the command writes one `error:`
    /// line to standard error, one time in each session. It exits 0 when
    /// standard input ends at a frame boundary, and 1 after an `Error` frame
    /// or a failed write.
    ///
    /// An `authorized_keys` entry with `command="ostrya send --repo=PATH"`
    /// limits an ssh key to a pull from one repository.
    ///
    /// With --one-way, the command serves no session. It writes the commits
    /// of the refspecs to standard output as one one-way stream, and it does
    /// not read standard input. It reads no client group and no `LOGNAME`. It
    /// holds the repository lock as shared while it writes the stream.
    /// Standard output carries the stream alone. When the command refuses
    /// the options, it writes the usage error of `send` to standard error
    /// and exits 1. A failure after the command reads the options writes one
    /// `error: MESSAGE` line to standard error and exits 1. On success, the
    /// command exits 0 and writes nothing to standard error, also under
    /// --verbose. A build without the feature `push` has no --one-way.
    #[cfg(feature = "send")]
    Send(SendArgs),
}

impl Command {
    /// Every name that [`Command::name`] returns.
    ///
    /// The test `tests::every_subcommand_name_renders_its_usage_text`
    /// compares this list with the subcommand set of `clap`. If a subcommand
    /// is renamed or added, that test fails before the change can break the
    /// usage-text lookup on an error path.
    #[cfg(test)]
    const NAMES: &'static [&'static str] = &[
        "init",
        "commit",
        "checkout",
        "export",
        "refs",
        "rev-parse",
        "cat",
        "show",
        "log",
        "ls",
        "config",
        "remote",
        "prune",
        "fsck",
        "diff",
        "sign",
        "summary",
        "static-delta",
        "pull",
        "pull-local",
        "composefs-image",
        "media",
        #[cfg(feature = "receive")]
        "receive",
        #[cfg(feature = "push")]
        "push",
        #[cfg(feature = "push")]
        "push-tree",
        #[cfg(feature = "serve")]
        "serve",
        #[cfg(feature = "send")]
        "send",
    ];

    /// Returns the name of this subcommand in `clap`. The error paths use it
    /// to print the usage text of the subcommand.
    fn name(&self) -> &'static str {
        match self {
            Command::Init(_) => "init",
            Command::Commit(_) => "commit",
            Command::Checkout(_) => "checkout",
            Command::Export(_) => "export",
            Command::Refs(_) => "refs",
            Command::RevParse(_) => "rev-parse",
            Command::Cat(_) => "cat",
            Command::Show(_) => "show",
            Command::Log(_) => "log",
            Command::Ls(_) => "ls",
            Command::Config(_) => "config",
            Command::Remote(_) => "remote",
            Command::Prune(_) => "prune",
            Command::Fsck(_) => "fsck",
            Command::Diff(_) => "diff",
            Command::Sign(_) => "sign",
            Command::Summary(_) => "summary",
            Command::StaticDelta(_) => "static-delta",
            Command::Pull(_) => "pull",
            Command::PullLocal(_) => "pull-local",
            Command::ComposefsImage(_) => "composefs-image",
            Command::Media(_) => "media",
            #[cfg(feature = "receive")]
            Command::Receive(_) => "receive",
            #[cfg(feature = "push")]
            Command::Push(_) => "push",
            #[cfg(feature = "push")]
            Command::PushTree(_) => "push-tree",
            #[cfg(feature = "serve")]
            Command::Serve(_) => "serve",
            #[cfg(feature = "send")]
            Command::Send(_) => "send",
        }
    }
}

#[derive(Args)]
struct InitArgs {
    /// The storage mode of the new repository.
    ///
    /// The values are `archive`, `archive-z2`, `bare`, `bare-user`,
    /// `bare-user-only`, `bare-user-shared`, and `bare-user-private`. `archive`
    /// is an alias for `archive-z2`, and the `config` file records
    /// `archive-z2`. `bare-user-shared` and `bare-user-private` are ostrya
    /// extensions. The command refuses any other value and exits 1.
    #[arg(long, default_value = "bare")]
    mode: String,
    /// A globally unique id for this repository as a collection of refs.
    ///
    /// The command writes the value to `[core] collection-id` in the `config`
    /// file. `commit` records this id in the `ostree.collection-binding` metadata
    /// key of each commit, unless --no-bindings is given. The command refuses an
    /// id that fails the collection-id rule, exits 1, and writes no repository.
    #[arg(long = "collection-id")]
    collection_id: Option<String>,
}

#[derive(Args)]
struct CommitArgs {
    /// The parent commit (a checksum or a ref), or `none` for a root commit.
    ///
    /// Without this option, the parent is the branch name resolved as a
    /// revision, unless --orphan is given: the commit that a short lowercase
    /// hexadecimal name abbreviates, or else the current tip of the branch.
    /// The command refuses a name that abbreviates more than one commit. A
    /// branch that names no ref and abbreviates no commit gives a root
    /// commit. Only the lowercase `none` asks for a root commit, and each
    /// other value is a revision. A revision chain is also valid, as the REV
    /// of `ostrya rev-parse` states.
    #[arg(long)]
    parent: Option<String>,
    /// Point this branch at the new commit and bind it into the commit.
    ///
    /// The command needs --branch or --orphan. BRANCH is NAME, REMOTE:NAME,
    /// or @ID:NAME. @ID:NAME is the ref NAME of the collection ID, under
    /// `refs/mirrors/ID`, or the local ref NAME if ID is the collection id of
    /// the repository. The branch name goes into the `ostree.ref-binding`
    /// metadata key, unless --no-bindings is given. For @ID:NAME, the key
    /// holds NAME. The help of --tag states the namespace rule and the
    /// `ostree.collection-binding` key. The command refuses a name that the
    /// ref-name rule refuses, and a local name of 64 lowercase hexadecimal
    /// characters. It checks the name after it reads the tree. A refused name
    /// gives no new object and no ref.
    #[arg(short, long)]
    branch: Option<String>,
    /// Take no implicit parent, and permit a commit that names no branch.
    ///
    /// The commit has no parent unless --parent names one. Without --branch,
    /// the command moves no branch, but it creates each --tag ref. Without
    /// --branch, --tag, and --bind-ref, the `ostree.ref-binding` key holds an
    /// empty list.
    #[arg(long)]
    orphan: bool,
    /// The commit subject.
    ///
    /// Without this option and without --editor, the subject is empty. With
    /// --editor, the value goes into the editor file, and the edit replaces
    /// it.
    #[arg(short, long)]
    subject: Option<String>,
    /// The commit body.
    ///
    /// If the option occurs more than once, the last value wins. --body-file
    /// wins over this option, and --editor replaces both. Without --body,
    /// --body-file, and --editor, the body is empty.
    #[arg(short = 'm', long, value_name = "BODY", overrides_with = "body")]
    body: Option<String>,
    /// Read the commit body from this file.
    ///
    /// This option wins over --body in either order. The full file becomes
    /// the body, byte for byte. The file must be valid UTF-8 with no NUL
    /// byte, and 128 MiB or less. If the option occurs more than once, the
    /// last value wins. --editor replaces the body.
    #[arg(short = 'F', long, value_name = "FILE", overrides_with = "body_file")]
    body_file: Option<PathBuf>,
    /// Write the subject and the body in an editor.
    ///
    /// The editor text replaces both. The command runs the first of
    /// `OSTREE_EDITOR`, `VISUAL`, and `EDITOR` that is set, else `vi`, through
    /// `/bin/sh -c`. The command ignores each line that starts with `#`. The
    /// first line that is not blank is the subject, and the lines after it
    /// are the body. An empty subject, or a non-zero exit of the editor,
    /// stops the commit. The command runs the editor before it reads the
    /// tree, and holds no repository lock during the edit.
    #[arg(short = 'e', long)]
    editor: bool,
    /// Do not write any ref bindings.
    ///
    /// The commit then has no `ostree.ref-binding` key and no
    /// `ostree.collection-binding` key.
    #[arg(long)]
    no_bindings: bool,
    /// Bind this ref name into the commit beside the branch.
    ///
    /// The option can occur more than once. The `ostree.ref-binding` key holds
    /// the --branch name, each --tag name, and each --bind-ref name, sorted
    /// byte by byte. The command moves no ref for a --bind-ref name.
    #[arg(long = "bind-ref", value_name = "BRANCH")]
    bind_ref: Vec<String>,
    /// Create the ref NAME at the new commit, and bind NAME into it.
    ///
    /// NAME is a local ref NAME, or @ID:NAME, the ref NAME of the collection
    /// ID. @ID:NAME is the local ref NAME if ID is the collection id of the
    /// repository. The option can occur more than once. Each name goes into
    /// the `ostree.ref-binding` key, as a --bind-ref name does. For @ID:NAME,
    /// the key holds NAME. After the command publishes the objects, it writes
    /// the --branch ref and then each ref NAME, under `refs/heads` or
    /// `refs/mirrors/ID`, one ref at a time. A name that is also a --bind-ref
    /// name occurs two times in the key.
    ///
    /// The refs of --branch and --tag are in one namespace: the local refs, or
    /// the refs of one collection ID. A REMOTE:NAME branch is in the local
    /// namespace. The command refuses refs of two namespaces. The
    /// `ostree.collection-binding` key holds the ID of the namespace, or the
    /// collection id of the repository for the local namespace.
    ///
    /// NAME passes the ref-name rule, is not REMOTE:NAME, and is not a local
    /// name of 64 lowercase hexadecimal characters. NAME is not the --branch
    /// ref, and each ref occurs one time. No ref of --branch and --tag is a
    /// path below another of these refs. The command refuses a NAME that has
    /// an entry at its path: a ref, an alias (also a dangling one), a
    /// directory, or a special file. It also refuses a NAME below a ref file,
    /// a special file, or an alias. A symbolic link at `refs`, `refs/heads`,
    /// `refs/mirrors`, or `refs/mirrors/ID` is above the path of NAME, and the
    /// command refuses NAME with the same error, also when the target of the
    /// link holds no entry for NAME. A NAME refused before the publish gives
    /// no new object and no ref. The command reads the path of each NAME
    /// again before it publishes the objects. After this read, another writer
    /// can create such an entry at the path, or a ref file, a special file,
    /// or an alias above it. The command then refuses NAME with the same
    /// error and writes no ref. The published objects stay until a prune. The
    /// option conflicts with --no-bindings and --skip-if-unchanged.
    #[arg(
        long = "tag",
        value_name = "NAME",
        conflicts_with_all = ["no_bindings", "skip_if_unchanged"]
    )]
    tags: Vec<String>,
    /// Name an attachment of the commit in field 2 of the commit object.
    ///
    /// The argument splits at its last `=`, so NAME can hold `=`. CHECKSUM
    /// is 64 lowercase hexadecimal characters. By convention, NAME has the
    /// form `<class>/<name>`, for example `container/fe`. The option can
    /// occur more than once. The commit holds the entries sorted by name in
    /// byte order.
    ///
    /// The command refuses an argument with no `=`, a CHECKSUM of another
    /// form, and a NAME that occurs two times in --related,
    /// --replace-related, and --drop-related before it takes the repository
    /// lock. With --inherit-relateds, it also refuses a NAME that the
    /// inherited attachments hold. It refuses an empty NAME and an attachment
    /// that the repository does not hold complete before it reads the tree.
    /// The command does not check the attachments of an attachment. With
    /// --generate-composefs, the command refuses the NAME `composefs` before
    /// it takes the repository lock.
    #[cfg_attr(
        feature = "oci",
        doc = " With --oci-config, the command refuses the NAME `oci/config` before it",
        doc = " takes the repository lock."
    )]
    /// A refusal gives no new object and no ref. This option is an extension of
    /// ostrya.
    #[arg(long = "related", value_name = "NAME=CHECKSUM")]
    related: Vec<String>,
    /// Copy the attachments of the commit REV into field 2 of the commit
    /// object.
    ///
    /// REV is a revision of the repository, and can be a revision chain. The
    /// command copies the name and the checksum of each attachment. It copies
    /// no signature, no supplement, no metadata, and no parent of REV. REV is
    /// independent of the parent and of the tree sources. --related adds an
    /// attachment, --replace-related gives an inherited attachment a new
    /// checksum, and --drop-related removes one. The order of the options does
    /// not change the commit.
    ///
    /// REV can be partial. The repository must hold each attachment of the new
    /// commit complete. The command does not check an attachment that it drops
    /// or replaces.
    ///
    /// The attachment `composefs` of REV is the image of the tree of REV.
    /// With --generate-composefs, the attachment that the command generates
    /// replaces it. Without --generate-composefs, the command refuses a REV
    /// that has this attachment, unless --replace-related or --drop-related
    /// names it.
    #[cfg_attr(
        feature = "oci",
        doc = " With --oci-config, the attachment that the command generates replaces the",
        doc = " attachment `oci/config` of REV."
    )]
    ///
    /// The command refuses a REV that does not exist, and a REV that has two
    /// attachments of one name, before it takes the repository lock. A refusal
    /// gives no new object and no ref. This option is an extension of ostrya.
    #[arg(long = "inherit-relateds", value_name = "REV")]
    inherit_relateds: Option<String>,
    /// Give the inherited attachment NAME the checksum CHECKSUM.
    ///
    /// The argument has the form of --related. The option can occur more than
    /// once, and needs --inherit-relateds. The command refuses a NAME that the
    /// commit of --inherit-relateds does not have. With --generate-composefs,
    /// it refuses the NAME `composefs`.
    #[cfg_attr(
        feature = "oci",
        doc = " With --oci-config, it refuses the NAME `oci/config`."
    )]
    /// This option is an extension of ostrya.
    #[arg(
        long = "replace-related",
        value_name = "NAME=CHECKSUM",
        requires = "inherit_relateds"
    )]
    replace_related: Vec<String>,
    /// Remove the inherited attachment NAME.
    ///
    /// NAME is the full argument, so it can hold `=`. The option can occur
    /// more than once, and needs --inherit-relateds. The command refuses a
    /// NAME that the commit of --inherit-relateds does not have. With
    /// --generate-composefs, it refuses the NAME `composefs`.
    #[cfg_attr(
        feature = "oci",
        doc = " With --oci-config, it refuses the NAME `oci/config`."
    )]
    /// This option is an extension of ostrya.
    #[arg(
        long = "drop-related",
        value_name = "NAME",
        requires = "inherit_relateds"
    )]
    drop_related: Vec<String>,
    /// Add a string-valued key to the commit metadata.
    ///
    /// The argument splits at its first `=`, so the value can hold `=`. The
    /// option can occur more than once, and a repeated key stays as a
    /// separate entry. The command refuses an argument with no `=` and an
    /// empty key. The metadata holds these entries first, then the
    /// --add-metadata entries, then the --keep-metadata entries.
    #[arg(long, value_name = "KEY=VALUE")]
    add_metadata_string: Vec<String>,
    /// Add a key to the commit metadata, with a value in GVariant text form.
    ///
    /// The argument splits at its first `=`. The type of the value comes from
    /// the text. The command refuses an argument with no `=`, a value that
    /// does not parse, and an empty key. A repeated key stays as a separate
    /// entry.
    #[arg(long, value_name = "KEY=VALUE")]
    add_metadata: Vec<String>,
    /// Carry this metadata key over from the parent commit.
    ///
    /// The value keeps its bytes. The option needs a parent, from --parent or
    /// from the tip of --branch. The command refuses a key that the parent
    /// does not hold.
    #[arg(long, value_name = "KEY")]
    keep_metadata: Vec<String>,
    /// Add a string-valued key to the detached commit metadata.
    ///
    /// The argument splits at its first `=`. These entries replace all
    /// detached metadata of the commit, so a signature that an earlier run
    /// left on the same commit checksum goes. The signatures of this run come
    /// after these entries.
    #[arg(long, value_name = "KEY=VALUE")]
    add_detached_metadata_string: Vec<String>,
    /// Record owner 0:0, modes of `perm & 0755`, and no extended attributes.
    ///
    /// The commit then does not depend on the owner or on the host. A symlink
    /// keeps its mode. The mode reduction applies after --mode-ro-executables
    /// and --statoverride. The command refuses a non-zero --owner-uid or
    /// --owner-gid with this switch.
    #[arg(long)]
    canonical_permissions: bool,
    /// Set the user id of the owner of the committed files.
    ///
    /// The value is a C `int` in decimal, in hexadecimal with `0x`, or in
    /// octal with a leading `0`. A negative value keeps the owner of the
    /// source. The command refuses a value that does not parse before it
    /// opens the repository.
    #[arg(long, value_name = "UID", allow_hyphen_values = true)]
    owner_uid: Option<String>,
    /// Set the group id of the owner of the committed files.
    ///
    /// The value is a C `int` in decimal, in hexadecimal with `0x`, or in
    /// octal with a leading `0`. A negative value keeps the group of the
    /// source. The command refuses a value that does not parse before it
    /// opens the repository.
    #[arg(long, value_name = "GID", allow_hyphen_values = true)]
    owner_gid: Option<String>,
    /// Do not import extended attributes.
    #[arg(long)]
    no_xattrs: bool,
    /// Change the modes of the paths that this file lists.
    ///
    /// Each line is `[=]<decimal mode> <absolute in-tree path>`. All text
    /// after the first space is the path, and the command ignores blank
    /// lines. Without the `=` prefix, the command ORs the value into the mode.
    /// With the `=` prefix, the value replaces the permission bits. If both
    /// forms name a path, only the OR value applies. An OR entry for a
    /// directory below the root applies to a member of a tar archive alone.
    ///
    /// The file must be valid UTF-8, and the command refuses a line with no
    /// space. After the command reads the tree, it refuses an OR entry whose
    /// path the walk did not reach. It names each such path on standard
    /// error. If the option occurs more than once, the last value wins.
    #[arg(long, value_name = "PATH", overrides_with = "statoverride")]
    statoverride: Option<PathBuf>,
    /// A file with the paths to leave out, one absolute in-tree path per line.
    ///
    /// A listed directory prunes its whole subtree. The command ignores blank
    /// lines, and the file must be valid UTF-8. After the command reads the
    /// tree, it refuses a listed path that the walk did not reach. It names
    /// each such path on standard error. A line `/` prunes every source, so
    /// the commit holds the --base tree alone, and without --base the command
    /// refuses the empty tree. If the option occurs more than once, the last
    /// value wins.
    #[arg(long, value_name = "PATH", overrides_with = "skip_list")]
    skip_list: Option<PathBuf>,
    /// Clear the write bits of every regular file that has an execute bit.
    ///
    /// The switch applies before --statoverride, so a --statoverride entry
    /// sets the final mode of its path.
    #[arg(long)]
    mode_ro_executables: bool,
    /// Skip the commit if the tree and the attachments are equal to the
    /// parent.
    ///
    /// The parent is the commit of --parent, else the tip of --branch. With
    /// --orphan and no --parent, there is no parent. The command compares the
    /// root contents, the root metadata, and the attachments. The attachments
    /// are the entries that --related, --inherit-relateds, --replace-related,
    /// --drop-related, and --generate-composefs give. Their order has no
    /// effect. A new commit with no attachment is different from a parent that
    /// has one. With --generate-composefs and an equal tree, the command
    /// builds the image before it compares the attachments.
    #[cfg_attr(
        feature = "oci",
        doc = " With --oci-config, the OCI config commit is also one of the attachments."
    )]
    ///
    /// The command does not compare the subject, the body, the commit
    /// metadata, the detached metadata, and the signatures. So a new subject
    /// alone gives no new commit. Do not use the option to guarantee a new
    /// commit or a new signature.
    ///
    /// On a skip, the command prints the parent checksum. It writes no commit,
    /// moves no ref, makes no signature, and keeps each source of --consume.
    /// With no parent, the command writes the commit. With --table-output, the
    /// block shows the parent checksum and a zero for each count. The option
    /// conflicts with --tag.
    #[arg(long)]
    skip_if_unchanged: bool,
    /// Find a source file by its inode among the stored content objects.
    ///
    /// If a source file is a hardlink to a loose content object of this
    /// repository, the command does not read the file. It applies the commit
    /// modifiers to the metadata of the stored object. If the result differs,
    /// it writes a new object from the stored content. An `archive`
    /// repository stores each content object compressed, so the switch has
    /// no effect there.
    #[arg(long)]
    link_checkout_speedup: bool,
    /// Use an inode match as the whole identity of a file.
    ///
    /// The commit modifiers then do not apply to that file, and the stored
    /// object goes into the commit as it is. This switch implies
    /// --link-checkout-speedup.
    #[arg(short = 'I', long)]
    devino_canonical: bool,
    /// Set the timestamp of the commit.
    ///
    /// The value is `@SECONDS` since the Unix epoch, or a date and time with a
    /// UTC offset, for example `2020-01-02T03:04:05Z`. The offset is `Z`,
    /// `+HH`, `+HH:MM`, or `+HHMM`, or one of these forms with `-`. The
    /// command drops a fractional second, and refuses a value that it cannot
    /// read. Without this option, the commit uses `SOURCE_DATE_EPOCH` if it is
    /// set, else the current time.
    #[arg(long, value_name = "TIMESTAMP")]
    timestamp: Option<String>,
    /// Set the fsync policy of this commit with a boolean word.
    ///
    /// The words are `true`, `yes`, `1`, `false`, `no`, and `0`, in any letter
    /// case. A false word turns off fsync for this commit. A true word keeps
    /// the `[core] fsync` value of the repository config, so the option never
    /// turns on fsync that the config turns off. The command refuses any
    /// other word before it opens the repository.
    #[arg(long, value_name = "POLICY", allow_hyphen_values = true)]
    fsync: Option<String>,
    /// Report the commit and the object counts in a `KEY: VALUE` block.
    ///
    /// Without this switch, the command prints the checksum alone. The block
    /// has seven lines in this order: `Commit`, `Metadata Total`,
    /// `Metadata Written`, `Content Total`, `Content Written`,
    /// `Content Cache Hits`, and `Content Bytes Written`. The last count is
    /// the content size of the regular files that the commit wrote, before
    /// compression.
    #[arg(long)]
    table_output: bool,
    /// Store the sizes of the objects of the commit in `ostree.sizes`.
    ///
    /// Only an `archive` repository writes this key. The key holds the
    /// objects that the last tree source adds, and the directory objects of
    /// the tree. A content object from an earlier source or from --base is
    /// not in the key.
    #[arg(long)]
    generate_sizes: bool,
    /// Store `ostree.linux` and `ostree.bootable` in the commit metadata.
    ///
    /// The command reads the kernel version from the committed tree. The
    /// version is the name of the one directory under `/usr/lib/modules` that
    /// holds a `vmlinuz` entry. The command refuses a tree with no such
    /// directory, or with more than one. `ostree.bootable` is `true`. The two
    /// keys come first in the metadata, and replace a value that another
    /// option gives for the same key.
    #[arg(long)]
    bootable: bool,
    /// Store the composefs image digest of the tree in the commit metadata.
    ///
    /// The key is `ostree.composefs.digest.v0`, and the value is the fs-verity
    /// digest of the image as a byte array. The value depends on the
    /// committed tree alone. `archive`, `bare`, and `bare-user` commit the
    /// same tree and give the same digest. `bare-user-only` canonicalizes the
    /// tree, so it can give another digest. It replaces a
    /// value that --add-metadata-string, --add-metadata, or --keep-metadata
    /// gives for the same key.
    #[arg(long)]
    generate_composefs_metadata: bool,
    /// Write the composefs image of the tree as an image commit, and name it
    /// as the attachment `composefs` of the commit.
    ///
    /// The option turns on --generate-composefs-metadata. The command builds
    /// the image of the tree one time. In the same transaction, it writes the
    /// image commit, whose tree holds the image as the file `/root.cfs`. The
    /// commit carries `ostree.composefs.digest.v0` with the fs-verity digest
    /// of the image, and names the image commit as the attachment `composefs`
    /// in field 2. The attachment makes the commit different from the commit
    /// that --generate-composefs-metadata alone writes for the same tree.
    /// Each transfer that carries attachments carries the image commit.
    ///
    /// The command refuses --related, --replace-related, and --drop-related
    /// with the name `composefs` before it takes the repository lock. The
    /// image commit replaces an attachment `composefs` of --inherit-relateds.
    /// The command refuses an image commit that the repository marks partial.
    /// A run that --skip-if-unchanged skips does not refuse it. The option
    /// works in each repository mode. In `archive` mode, the image file is
    /// compressed, and a mount refuses the repository. This option is an
    /// extension of ostrya.
    #[arg(long)]
    generate_composefs: bool,
    /// Write the OCI image configuration in FILE as an OCI config commit, and
    /// name it as the attachment `oci/config` of the commit.
    ///
    /// FILE holds the JSON text of one OCI image configuration. It gives the
    /// command, the environment, and the user of a container that runs the
    /// tree of the commit. In the transaction of the commit, the command
    /// writes the OCI config commit, whose tree holds the text, unchanged, as
    /// the file `/oci.json`. The commit names it as the attachment
    /// `oci/config` in field 2. The same text gives the same OCI config
    /// commit, and a change of the whitespace gives another one. Each transfer
    /// that carries attachments carries the OCI config commit.
    ///
    /// The command reads FILE one time, before it takes the repository lock.
    /// FILE can be a pipe, and holds at most 1 MiB. The command refuses a text
    /// that is not a valid configuration. It does not compare the architecture
    /// and the operating system with the host. A refusal gives no new object
    /// and no ref.
    ///
    /// The command refuses --related, --replace-related, and --drop-related
    /// with the name `oci/config` before it takes the repository lock. The OCI
    /// config commit replaces an attachment `oci/config` of
    /// --inherit-relateds. The command refuses an OCI config commit that the
    /// repository marks partial. A run that --skip-if-unchanged skips does not
    /// refuse it. In a `bare` repository that does not hold the file
    /// `/oci.json`, the write needs root. The option can occur one time. This
    /// option is an extension of ostrya.
    #[cfg(feature = "oci")]
    #[arg(long, value_name = "FILE")]
    oci_config: Option<PathBuf>,
    /// Add a tree source: a directory, a tar archive, or a committed tree.
    ///
    /// The option can occur more than once. `tar=-` and `tar=/dev/stdin` read
    /// standard input. The command overlays the sources in command-line
    /// order. A later source replaces the files of the same name and the
    /// directory metadata of an earlier source. The command refuses a name
    /// that is a directory in one source and a file in another. With this
    /// option, the command ignores PATH. The COMMIT of `ref=` can be a
    /// revision chain, as the REV of `ostrya rev-parse` states.
    #[arg(long, value_name = "dir=PATH or tar=TARFILE or ref=COMMIT")]
    tree: Vec<String>,
    /// Start from the given commit as a base.
    ///
    /// No modifiers apply to the base. The base is the bottom layer at any
    /// position on the command line, and the tree sources go on top of it. An
    /// entry that no source changes keeps the mode, the owner, and the
    /// extended attributes of the base. If the option occurs more than once,
    /// the last value wins. REV can be a revision chain, as the REV of
    /// `ostrya rev-parse` states.
    #[arg(long, value_name = "REV", overrides_with = "base")]
    base: Option<String>,
    /// Remove each directory source after the commit.
    ///
    /// The command first writes the commit and the refs, and prints its
    /// output. Then it removes each `dir=` source and PATH, with all files in
    /// it. The command does not open or remove an entry that --skip-list
    /// names, and it keeps each directory that holds such an entry. A line `/`
    /// keeps the whole source. If the last component of the path is `.`, for
    /// example `.`, `./`, or `a/.`, the command removes the contents and keeps
    /// the directory. A `tar` or `ref` source ignores this switch. If the
    /// command writes no commit, it removes no source. If a removal fails, the
    /// command prints the path and the error, removes the other sources, and
    /// exits 1. The commit and the refs stay.
    #[arg(long)]
    consume: bool,
    /// Create the missing parent directories of the members of a tar archive.
    #[arg(long)]
    tar_autocreate_parents: bool,
    /// Rename the members of a tar archive with REGEX,REPLACEMENT.
    ///
    /// The value splits at its first comma. REGEX is a PCRE2 expression with
    /// UTF and Unicode properties on. The command replaces each match in the
    /// path name of each member. In REPLACEMENT, `\0` to `\9`, `\g<name>`,
    /// and `\g<number>` insert the text of a group, and `\\` inserts a
    /// backslash. The command reads the value only when it reads a tar
    /// source. If the option occurs more than once, the last value wins.
    #[arg(
        long,
        value_name = "REGEX,REPLACEMENT",
        overrides_with = "tar_pathname_filter"
    )]
    tar_pathname_filter: Option<String>,
    /// The GPG key ID to sign the commit with.
    ///
    /// Each occurrence adds one signature under `ostree.gpgsigs` in the
    /// detached metadata, in command-line order. The key ID must name exactly
    /// one secret key, and the command refuses a key ID of less than 8 bytes.
    /// These signatures come after the --sign and --sign-from-file
    /// signatures. If a key cannot sign, the command writes no object and
    /// moves no ref.
    #[arg(long, value_name = "KEY-ID")]
    gpg_sign: Vec<String>,
    /// The GPG home directory that holds the keyrings.
    ///
    /// --gpg-sign reads it, and so do --sign and --sign-from-file under
    /// --sign-type=gpg. It wins over `GNUPGHOME`. Without this option, gpg
    /// uses its own home directory.
    #[arg(long, value_name = "HOMEDIR")]
    gpg_homedir: Option<PathBuf>,
    /// Sign the commit with this key.
    ///
    /// For `ed25519` and `spki`, the key is the base64 of the secret key. An
    /// `ed25519` secret key is 64 bytes: the 32-byte seed, then the 32-byte
    /// public key. An `spki` secret key is a PKCS#8 DER, a SEC1 DER that names
    /// the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key, and its
    /// base64 can hold line breaks. For `gpg`, the key is a key ID. Each
    /// occurrence adds one signature. The --sign-type before the key selects
    /// its engine. The command reads every key before it makes the first
    /// signature, so a bad key gives no signature. The order is the --sign
    /// keys, then the --sign-from-file keys, then the --gpg-sign keys.
    #[arg(long, value_name = "KEY_ID")]
    sign: Vec<String>,
    /// Sign the commit with the key of this file.
    ///
    /// Each occurrence adds one signature. For ed25519 and gpg, the key is on
    /// the first line of the file, and the command ignores the rest of the
    /// file. A NUL byte ends the line, and the command refuses a first line of
    /// more than 65536 bytes. For spki, the file holds one PEM `PRIVATE KEY`
    /// block, a PKCS#8 DER, and the command ignores the text outside the
    /// block. The command refuses an spki file of more than one block. The
    /// spki file is a regular file of at most 1 MiB. The command refuses an
    /// empty path with a message of its own. The --sign-type before the path
    /// selects the engine.
    #[arg(long, value_name = "PATH")]
    sign_from_file: Vec<std::ffi::OsString>,
    /// The signature engine of the --sign and --sign-from-file keys after it.
    ///
    /// The names are `ed25519`, `spki`, and `gpg`. The match is case
    /// sensitive, and the command refuses any other name. Each key takes the
    /// engine of the nearest --sign-type before it on the command line. A key
    /// before the first --sign-type takes `ed25519`. The option can occur more
    /// than once, and each occurrence needs a key of its own: a key after it
    /// and before the next --sign-type. --gpg-sign is not a key of this
    /// option.
    #[arg(long, value_name = "NAME")]
    sign_type: Vec<String>,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
    /// Attach the X.509 certificate chain of FILE to the spki signatures of
    /// the run.
    ///
    /// FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf
    /// certificate first, then the intermediate certificates. The key of the
    /// leaf certificate must be the key of an spki secret key of the run.
    /// Each signature of that key carries the chain in the detached-metadata
    /// key `ostrya.x509.chains`. The command does not append a chain that the
    /// array already holds. The option can occur more than once, and does not
    /// take the engine of a --sign-type. FILE is a regular file of at most 1
    /// MiB, with at most 8 certificates of at most 64 KiB each, and the array
    /// holds at most 16 chains. The command validates no chain. It refuses a
    /// chain whose leaf key is not the key of an spki secret key of the run,
    /// and it then writes nothing. A build without the spki engine refuses
    /// the option. The command reads FILE after it stages the tree, and
    /// before it publishes the objects. This option is an extension of
    /// ostrya.
    #[arg(long = "x509-chain", value_name = "FILE")]
    x509_chain: Vec<PathBuf>,
    /// Attach the X.509 CRLs of FILE to the spki signatures of the run.
    ///
    /// FILE holds PEM `X509 CRL` blocks. Each spki signature of the run
    /// carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The
    /// command does not append a CRL that the array already holds. The option
    /// can occur more than once. FILE is a regular file of at most 1.5 MiB,
    /// with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs.
    /// The command checks no signature of a CRL. It refuses the option in a
    /// run with no spki secret key. A build without the spki engine refuses
    /// the option. The command reads FILE after it stages the tree, and
    /// before it publishes the objects. This option is an extension of
    /// ostrya.
    #[arg(long = "x509-crl", value_name = "FILE")]
    x509_crl: Vec<PathBuf>,
    /// The directory to commit.
    ///
    /// If a --tree option is present, the command ignores this argument. It
    /// also ignores each argument after the first. With no --tree option and
    /// no PATH, the command reads a tar stream from standard input. The
    /// command refuses a symlink to a directory.
    path: Vec<PathBuf>,
}

#[derive(Args)]
struct CheckoutArgs {
    /// Refuse each entry that the checkout must copy.
    ///
    /// Without this switch, the checkout falls back to a copy. A regular file
    /// of non-zero length needs a copy in an `archive` repository, in a `bare`
    /// repository under -U, and in a `bare-user` repository without -U. A
    /// symlink is refused in an `archive` repository, and in a `bare`
    /// repository under -U. A directory and a zero-length file never need a
    /// copy. The checkout also refuses a destination directory on a different
    /// file system than the repository. The refusal comes at the entry, so the
    /// entries that the checkout wrote before it stay in the destination.
    #[arg(short = 'H', long)]
    require_hardlinks: bool,
    /// Copy every object, and make no hardlink.
    ///
    /// Outside an `archive` repository, a copy first tries a reflink of the
    /// loose object: `FICLONE` on Linux, and an `fclonefileat` clone on
    /// macOS. The copy writes the bytes when the file system cannot reflink,
    /// when the destination is on another volume, or, on macOS, when the
    /// object is immutable or append-only. Other errors fail the copy. This
    /// switch conflicts with -H/--require-hardlinks.
    #[arg(short = 'C', long, conflicts_with = "require_hardlinks")]
    force_copy: bool,
    /// Reduce every directory that the checkout creates to `mode & 0775`.
    ///
    /// A directory that the checkout reuses under a union option keeps its own
    /// mode. The switch has no effect on regular files and symlinks.
    #[arg(short = 'M', long)]
    bareuseronly_dirs: bool,
    /// Do not update or use the uncompressed object cache (no effect).
    ///
    /// ostrya keeps no such cache, so this switch has no effect on the
    /// destination.
    #[arg(long)]
    disable_cache: bool,
    /// Do not change file ownership or initialize extended attributes.
    ///
    /// A regular file that the checkout copies loses its setuid and setgid
    /// bits, and keeps its sticky bit. A hardlinked file keeps the mode of the
    /// object inode. A directory keeps all its mode bits. In a `bare-user`
    /// repository, this switch lets the checkout hardlink regular files. A
    /// `bare-user-only` repository always gets this checkout mode.
    #[arg(short = 'U', long)]
    user_mode: bool,
    /// Check out only this path of the commit.
    ///
    /// If PATH names a directory, the destination root gets the metadata of
    /// that directory. If PATH names a file or a symlink, the checkout creates
    /// the destination directory and puts the entry in it under its own name.
    /// If PATH names nothing and --allow-noent is not given, the command
    /// fails. With --from-stdin or --from-file, the command ignores this
    /// option, and each record gives the subpath. A composefs image always
    /// holds the full commit tree.
    #[arg(long, value_name = "PATH")]
    subpath: Option<PathBuf>,
    /// Keep existing directories, overwrite existing files, add new entries.
    ///
    /// An existing entry that the tree does not hold stays in place. An
    /// existing directory where the tree holds a file or a symlink is an
    /// error, and so is an existing regular file where the tree holds a
    /// directory. With --whiteouts, the checkout removes such an entry
    /// and writes the tree entry in its place. Without a union option, an
    /// existing entry at the path of a tree entry is an error. If the command
    /// line holds two union options, the command fails.
    ///
    /// On macOS, each union option first compares the name of an existing
    /// entry with the name of the tree entry, byte for byte. APFS by default
    /// does not tell apart names that differ only in letter case or in
    /// Unicode normalization. On such a file system, the tree entry `Aa` can
    /// find the existing entry `aa`. A different name is an error, and the
    /// checkout does not change the existing entry. The message starts with
    /// `checkout:`, names the path of the tree entry, and names the existing
    /// entry when the checkout can read its name. The entries that the
    /// checkout wrote before the error stay. The check also applies to the
    /// entry that a `.wh.<name>` marker of --whiteouts removes. It does not
    /// apply to DESTINATION. The check reads the names of the directory that
    /// holds the existing entry, so the checkout needs read permission on
    /// such a directory.
    #[arg(long)]
    union: bool,
    /// Keep every existing entry, and add only the entries that do not exist.
    ///
    /// On macOS, the name check of --union applies first. An existing entry
    /// whose name is not the name of the tree entry, byte for byte, is an
    /// error.
    #[arg(long)]
    union_add: bool,
    /// Add new entries, and keep an existing entry that matches the tree.
    ///
    /// An existing entry that does not match is an error. A regular file
    /// matches if it is the inode of the loose object. It also matches if it
    /// has the file object checksum and the permission bits of the object. A
    /// symlink matches if its target is the same. An existing directory stays
    /// with no comparison. This switch requires `-H/--require-hardlinks`.
    ///
    /// On macOS, the name check of --union applies before the comparison.
    #[arg(long)]
    union_identical: bool,
    /// Process Docker-style whiteout entries.
    ///
    /// A `.wh.<name>` entry removes `<name>` from the destination, and a
    /// `.wh..wh..opq` entry clears the destination directory. The checkout
    /// writes neither marker. Only a regular-file entry acts as a marker. A
    /// marker named `.wh.` alone is an error. With --union, this switch also
    /// lets the checkout replace an existing entry of a different type.
    #[arg(long)]
    whiteouts: bool,
    /// Turn a `.ostree-wh.<name>` entry into an overlayfs whiteout.
    ///
    /// The whiteout is a character device 0:0 at `<name>`, with the permission
    /// bits of the marker. The checkout does not write the marker under its
    /// own name. A marker named `.ostree-wh.` alone is an error.
    ///
    /// macOS has no overlayfs whiteout device. On macOS the command refuses
    /// this switch before it writes an entry: it prints `error: unsupported:
    /// process_passthrough_whiteouts: macOS has no overlayfs whiteout device`
    /// and exits 1. With --composefs, the command refuses this switch on each
    /// platform as incompatible with --composefs.
    #[arg(long)]
    process_passthrough_whiteouts: bool,
    /// If `--subpath` names nothing, write nothing and exit 0.
    ///
    /// With --from-stdin or --from-file, the switch applies to the subpath of
    /// each record, and the stream continues. A subpath through an entry that
    /// is not a directory is still an error.
    #[arg(long)]
    allow_noent: bool,
    /// Write the composefs EROFS image of the commit to the destination.
    ///
    /// The destination is the image file, and the checkout writes no tree.
    /// The image holds the fs-verity digest of each backed file, unless
    /// --composefs-noverity is given. The command writes a temporary file in
    /// the directory of the destination. Then it renames the file over the
    /// destination, at mode 0644. If the export fails, an existing destination
    /// stays as it was.
    ///
    /// `--subpath` has no effect on the image. With --from-stdin or
    /// --from-file, each record writes the image of its revision to the
    /// destination. The command refuses this switch together with --whiteouts,
    /// --process-passthrough-whiteouts, --skip-list, -H, -C, -M, or
    /// --disable-cache.
    #[arg(long)]
    composefs: bool,
    /// Write the composefs EROFS image with no fs-verity digest in it.
    ///
    /// The two composefs switches are independent, and this switch applies in
    /// any position. This switch also writes the image without --composefs.
    /// The other rules of --composefs apply.
    #[arg(long)]
    composefs_noverity: bool,
    /// Read NUL-separated (REFSPEC, SUBPATH) records from standard input.
    ///
    /// The command checks out each pair into the destination that the first
    /// positional names, and ignores the second positional and --subpath. An
    /// empty REFSPEC record ends the stream. A REFSPEC with no record after it
    /// names the whole tree. Each pair writes with the overwrite mode of the
    /// command line, so the pairs layer under --union. If a pair fails, the
    /// run stops, and the pairs before it stay written. The command refuses a
    /// stream larger than 128 MiB. A REFSPEC can be a revision chain, as the
    /// REV of `ostrya rev-parse` states.
    #[arg(long)]
    from_stdin: bool,
    /// Read NUL-separated (REFSPEC, SUBPATH) records from FILE.
    ///
    /// The records have the format of --from-stdin. If the option occurs more
    /// than once, the last value wins. --from-stdin wins over this option in
    /// any command-line order. The command refuses a file larger than 128 MiB.
    #[arg(long, value_name = "FILE", overrides_with = "from_file")]
    from_file: Option<PathBuf>,
    /// Specify how to invoke fsync() with a boolean word.
    ///
    /// POLICY is `true`, `yes`, `1`, `false`, `no`, or `0`. The letter case
    /// does not matter. The policy starts from `[core] fsync` of the
    /// repository configuration, which is on if the key is absent. `false`
    /// turns fsync off. `true` keeps the configured policy, so a repository
    /// with `[core] fsync=false` syncs nothing. With fsync on, the checkout
    /// syncs each directory and each new regular file. The command reads
    /// POLICY before it opens the repository, and refuses any other word.
    #[arg(long, value_name = "POLICY", allow_hyphen_values = true)]
    fsync: Option<String>,
    /// Prune each tree path that FILE names, one path per line.
    ///
    /// Each path starts with `/` at the checkout root, which is the `--subpath`
    /// root if one is given. Write a directory with a trailing slash. A
    /// directory matches only in that form. The path `/` prunes the whole
    /// tree. Blank lines are ignored, and the command reports no path that
    /// matches nothing. If the option occurs more than once, the last value
    /// wins. The command refuses a file larger than 128 MiB, and a file that
    /// is not UTF-8 or holds a NUL byte.
    #[arg(long, value_name = "FILE", overrides_with = "skip_list")]
    skip_list: Option<PathBuf>,
    /// The commit to check out (a checksum or a ref).
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states. With --from-stdin or --from-file, this positional is the
    /// destination, and each revision comes from the record stream.
    commit: String,
    // The `ostree` command has this arity.
    /// The destination directory, or the image file with --composefs.
    ///
    /// The parent directory of the destination must exist. With --from-stdin
    /// or --from-file, the first positional is the destination, and the
    /// command ignores this one.
    #[arg(required_unless_present_any = ["from_stdin", "from_file"])]
    destination: Option<PathBuf>,
}

#[derive(Args)]
struct ExportArgs {
    /// Emit no extended attributes.
    #[arg(long)]
    no_xattrs: bool,
    /// Export only this directory of the commit, as the archive root.
    ///
    /// PATH must name a directory. A file, a symlink, or a path that names
    /// nothing is an error. If the option occurs more than once, the last
    /// value wins.
    #[arg(long, value_name = "PATH", overrides_with = "subpath")]
    subpath: Option<PathBuf>,
    /// Put PATH in front of every member pathname.
    ///
    /// The command adds no separator after PATH, so a PATH that acts as a
    /// directory must end in `/`. The name of the root member is PATH with a
    /// `/` added if PATH does not end in one. The target of a symlink gets no
    /// prefix. If the option occurs more than once, the last value wins.
    #[arg(long, value_name = "PATH", overrides_with = "prefix")]
    prefix: Option<String>,
    /// Write the archive to PATH, and not to standard output.
    ///
    /// The command opens PATH before it resolves the commit. An existing file
    /// is truncated in place, and keeps its inode and its mode. A new file
    /// gets mode 0666, reduced by the umask. If the export fails after the
    /// open, PATH stays truncated. If the option occurs more than once, the
    /// last value wins.
    #[arg(short = 'o', long, value_name = "PATH", overrides_with = "output")]
    output: Option<PathBuf>,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The commit to export (a checksum or a ref). Required.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    commit: Option<String>,
}

#[derive(Args)]
struct RefsArgs {
    /// Delete the refs that each PREFIX matches.
    ///
    /// The command then lists no ref. At least one PREFIX is required. A
    /// PREFIX that matches nothing is not an error. With -A, each PREFIX
    /// selects the aliases that a -A listing prints for it. With -c, each
    /// PREFIX is a collection id. Without -c, if an alias under `refs/heads`
    /// names a local ref that a PREFIX matches, the command fails, and that
    /// PREFIX deletes nothing. Without -c, if a PREFIX `<remote>:` or `@ID:`
    /// matches a ref, the command fails, and that PREFIX deletes nothing. This
    /// applies to each ID, also to the collection id of the repository.
    /// Without -c and -A, if a PREFIX selects an alias, the command fails, and
    /// that PREFIX deletes nothing. With -c, if a PREFIX selects an alias, the
    /// command fails and deletes nothing, also with -A.
    #[arg(long)]
    delete: bool,
    /// Print the whole name of each ref, with the matched PREFIX in it.
    ///
    /// Without this switch, the command prints the part of the name below the
    /// PREFIX. A ref whose name is equal to the PREFIX prints its whole name.
    /// A ref of a collection prints as `@ID:NAME` with and without this
    /// switch.
    #[arg(long)]
    list: bool,
    /// Print the commit checksum of each ref after a tab.
    ///
    /// With -A, this switch adds nothing.
    #[arg(short = 'r', long)]
    revision: bool,
    /// List the aliases alone, each as `name -> target`.
    ///
    /// If a PREFIX names a ref, the command prints that ref with its commit
    /// checksum as the target. Each other PREFIX selects the aliases below it.
    /// With --create, the new ref is an alias. Its target must be a ref, and
    /// NEWREF must not name a remote ref. An alias is a local ref, so NEWREF
    /// and the target must not name a collection ref, and the command refuses
    /// an `@ID:` PREFIX. If ID is the collection id of the repository,
    /// `@ID:NAME` is the local ref NAME. -c wins over this switch.
    #[arg(short = 'A', long)]
    alias: bool,
    /// Create the ref NEWREF, and point it at the commit that PREFIX names.
    ///
    /// The command line must give exactly one PREFIX argument, which is a
    /// revision here. NEWREF is NAME, REMOTE:NAME, or @ID:NAME. @ID:NAME is
    /// the collection ref `refs/mirrors/ID/NAME`, or the local ref NAME if ID
    /// is the collection id of the repository. If NEWREF exists and --force
    /// is not given, the command fails. With -A, NEWREF is an alias of the
    /// ref that PREFIX names. With
    /// -c, NEWREF is `<collection-id>:<ref>`, and the command writes the
    /// collection ref `refs/mirrors/<collection-id>/<ref>`. If
    /// `<collection-id>` is the collection id of the repository, the command
    /// writes the local ref `refs/heads/<ref>`. The command refuses a NEWREF
    /// with `#` before it resolves NEWREF. This option wins over --delete.
    #[arg(long, value_name = "NEWREF")]
    create: Option<String>,
    /// List collection refs as `(collection-id, ref)` pairs.
    ///
    /// Each PREFIX is then a collection id. The local refs carry the
    /// collection id of the repository. The listing leaves out the refs of
    /// `refs/mirrors/<collection-id>/` of that id. The refs of a remote carry
    /// the `collection-id` of the remote, if it is not the collection id of
    /// the repository. With --delete and the collection id of the
    /// repository, the command deletes only the local refs, and the refs of
    /// that directory stay. This switch wins over -A.
    #[arg(short = 'c', long)]
    collections: bool,
    /// With --create, replace an existing ref. An alias is not replaced;
    /// remove it with -A --delete.
    #[arg(long)]
    force: bool,
    /// The ref-name prefixes to match, or the collection ids with -c.
    ///
    /// A PREFIX matches the ref with that name and each ref below it.
    /// `<remote>:` matches each ref of the remote. `@ID:` matches each ref of
    /// the collection ID under `refs/mirrors/ID`, and `@ID:PREFIX` matches the
    /// refs of ID by the rule of a PREFIX. If ID is the collection id of the
    /// repository, `@ID:PREFIX` is PREFIX, and `@ID:` matches each local ref.
    /// With no PREFIX, the command lists every local and remote ref. With
    /// --create, the one PREFIX is the revision that the new ref points at.
    /// Without -A, that revision can be a revision chain, as the REV of
    /// `ostrya rev-parse` states.
    prefix: Vec<String>,
}

#[derive(Args)]
struct RevParseArgs {
    /// Print the one commit of the repository.
    ///
    /// An empty repository is an error, and so is a repository with more than
    /// one commit. The command refuses a REV argument with this switch.
    #[arg(short = 'S', long)]
    single: bool,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The revisions to resolve. Required, unless --single is given.
    ///
    /// A revision is a full checksum, an abbreviated checksum of 1 to 63
    /// lowercase hex characters, or a refspec. An abbreviated checksum must
    /// match exactly one commit. Each trailing `^` steps back one generation
    /// of ancestry. The command prints one commit checksum for each revision,
    /// in order.
    ///
    /// A revision chain is a revision, then one or more entries, with `#`
    /// before each entry: REV#ENTRY#ENTRY. Each ENTRY is the name of an
    /// attachment in field 2 of the commit before it, and selects the commit
    /// of that attachment. The name of the attachment must be equal to the
    /// entry. The command refuses an empty entry, an entry with `^` after it,
    /// and an entry that is not a valid ref name. A commit before the last
    /// commit can be partial. A shell can read `#` as the start of a comment,
    /// so put a revision chain in quotes. To print each commit of the path,
    /// give the base, and the revision chain up to each entry, as REV
    /// arguments: `ostrya rev-parse main 'main#app' 'main#app#docs'`.
    rev: Vec<String>,
}

#[derive(Args)]
struct CatArgs {
    // ostrya checks this operand and PATH after the repository resolves, in
    // the order of the `ostree` command.
    /// The commit to read (a checksum or a ref).
    ///
    /// COMMIT and at least one PATH are required. A revision chain is also
    /// valid, as the REV of `ostrya rev-parse` states.
    commit: Option<String>,
    /// The paths to write, in order. A leading `/` is optional.
    ///
    /// Each PATH must name a regular file, or a symlink that leads to one. The
    /// command follows a symlink in the last component, up to 256 links. A
    /// symlink in another component is an error. A `.` or `..` component
    /// names nothing. The command stops at the first PATH that fails, and the
    /// content of the paths before it stays written.
    path: Vec<String>,
}

#[derive(Args, Default)]
struct ShowArgs {
    /// Show the "related" commits.
    ///
    /// The command prints one `<name> <checksum>` line for each attachment of
    /// the commit, the entries of field 2 of the commit object, in the stored
    /// order. An empty field prints nothing.
    #[arg(long)]
    print_related: bool,
    /// Read OBJECT as a file that holds a value of this GVariant type.
    ///
    /// The command prints the value in the GVariant text form, with the byte
    /// order of its numbers converted. -B has no effect here. The command
    /// refuses a file larger than 16 MiB.
    #[arg(long, value_name = "TYPE")]
    print_variant_type: Option<String>,
    /// List the metadata keys of the commit, one on each line, sorted.
    #[arg(long)]
    list_metadata_keys: bool,
    /// Print the value of one metadata key.
    ///
    /// The value prints in the GVariant text form. A key that the commit
    /// metadata does not hold is an error.
    #[arg(long, value_name = "KEY")]
    print_metadata_key: Option<String>,
    /// Print a byte-array key value as an unquoted hexadecimal string.
    ///
    /// This switch applies to --print-metadata-key and
    /// --print-detached-metadata-key. The hex digits are lowercase. A value of
    /// another type ignores the switch.
    #[arg(long)]
    print_hex: bool,
    /// List the detached metadata keys of the commit, one on each line, sorted.
    ///
    /// A commit with no detached metadata is an error.
    #[arg(long)]
    list_detached_metadata_keys: bool,
    /// Print the value of one detached metadata key.
    ///
    /// The value prints in the GVariant text form. A commit with no detached
    /// metadata is an error, and so is a key that it does not hold.
    #[arg(long, value_name = "KEY")]
    print_detached_metadata_key: Option<String>,
    /// Print the sizes that the `ostree.sizes` metadata of the commit records.
    ///
    /// The command prints the compressed size, the unpacked size, and the
    /// object count. Each is a needed/total pair. The needed values cover the
    /// objects that the local store does not hold. A commit with no
    /// `ostree.sizes` key is an error.
    #[arg(long)]
    print_sizes: bool,
    /// Show the raw variant data.
    ///
    /// The command prints the value of the object in the GVariant text form,
    /// after the type line. For a commit, the commit report does not follow.
    /// For a file object, this switch has no effect.
    #[arg(long)]
    raw: bool,
    /// Do not convert the variant data from big endian.
    ///
    /// The command prints the raw variant as stored. For a commit, the report
    /// of the commit follows it, also with --raw. The switch also applies to
    /// the values of --print-metadata-key and --print-detached-metadata-key.
    #[arg(short = 'B', long)]
    no_byteswap: bool,
    /// The GPG home directory that holds the keyrings.
    ///
    /// The command reads each `*.gpg` file in HOMEDIR as a keyring, together
    /// with the `gpgkeys.gpg` file of the repository. It uses these keyrings
    /// to verify the GPG signatures in the commit report. --gpg-verify-remote
    /// wins over this option.
    #[arg(long, value_name = "HOMEDIR")]
    gpg_homedir: Option<PathBuf>,
    /// Use the GPG configuration of this remote to verify signatures.
    ///
    /// The keyrings are `<remote>.trustedkeys.gpg` in the repository, or,
    /// when that file is absent, in the remotes directory of the repository,
    /// and each `gpgkeypath` entry of the remote. When neither
    /// `<remote>.trustedkeys.gpg` exists, the global trusted keyrings take
    /// part too. The global keyrings are the files whose names
    /// end in `.gpg` in the directory that `OSTREE_GPG_HOME` names, or in
    /// `/usr/share/ostree/trusted.gpg.d/`. Each keyring of the remote and
    /// each global keyring must be a binary OpenPGP keyring. The command
    /// refuses a remote that has no section in the config.
    #[arg(long, value_name = "REMOTE")]
    gpg_verify_remote: Option<String>,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The object to report: a revision or an object checksum. Required.
    ///
    /// A full checksum can name a metadata object or a file object. The
    /// command looks for a commit, a dirtree, a dirmeta, and a file object, in
    /// that order. A revision chain is also valid, as the REV of
    /// `ostrya rev-parse` states. With --print-variant-type, OBJECT is a file
    /// name.
    object: Option<String>,
}

#[derive(Args)]
struct LogArgs {
    /// Show the raw variant data.
    ///
    /// For each commit, the command prints the commit value in the GVariant
    /// text form, in place of the commit report.
    #[arg(long)]
    raw: bool,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The revision to start at. Required.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    rev: Option<String>,
}

#[derive(Args)]
struct LsArgs {
    /// Print the line of each directory argument alone, without its entries.
    ///
    /// This switch wins over -R.
    #[arg(short = 'd', long)]
    dironly: bool,
    /// Print directories recursively.
    ///
    /// The entries of each subdirectory follow its own line. Without this
    /// switch, the command prints one level of entries.
    #[arg(short = 'R', long)]
    recursive: bool,
    /// Print the checksum of each entry.
    ///
    /// A file shows its content checksum. A directory shows its dirtree
    /// checksum and then its dirmeta checksum.
    #[arg(short = 'C', long)]
    checksum: bool,
    /// Print the extended attributes of each entry.
    ///
    /// The set prints after the checksums, in the GVariant text form between
    /// `{ ` and ` }`.
    #[arg(short = 'X', long)]
    xattrs: bool,
    /// Print only the paths, NUL separated.
    ///
    /// Each path ends with a NUL byte, and the output has no newline. This
    /// switch wins over -C and -X.
    #[arg(long)]
    nul_filenames_only: bool,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The commit to list (a checksum or a ref). Required.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    commit: Option<String>,
    /// The paths in the commit to list, in order.
    ///
    /// With no PATH, the command lists the tree root. A leading `/` is
    /// optional. A PATH that names a file prints one line. A PATH that names
    /// nothing is an error.
    path: Vec<String>,
}

#[derive(Args)]
struct ConfigArgs {
    /// The group of KEY. With this option, KEY is a bare key name.
    ///
    /// The key name can then hold `.` characters.
    #[arg(long, value_name = "GROUP")]
    group: Option<String>,
    /// Print the value that ostrya uses, in place of the text of the file.
    ///
    /// This option is an ostrya extension, and it applies to `get` alone.
    /// For a key that ostrya defines, the command prints the value of the
    /// file in its canonical form, or the default of the key if the file
    /// does not set it. For example, `fsync=1` prints `true`. A value that
    /// does not parse is an error. A key with no default that the file does
    /// not set is a missing key. `ex-integrity.fsverity` prints the value
    /// that `ex-integrity.composefs` gives to an absent key.
    /// `ex-ostrya.remotes-config-dir` prints the remotes directory of the
    /// repository. A key of `remote "NAME"` also reads the `.conf` files of
    /// the remotes directory. `ex-ostrya client "NAME".allow-unsigned`
    /// prints `true` without `verify` and `false` with it, if the file does
    /// not set it. The keys of `ex-ostrya trust "NAME"` and of
    /// `ex-ostrya key "NAME"` are keys that ostrya defines, and `gpgkeypath`
    /// of a remote group or a trust group prints with no decode. For each
    /// other key, the command prints the text of the file, as `get` does with
    /// no option.
    #[arg(long)]
    effective: bool,
    /// The operation: `get`, `set`, or `unset`.
    ///
    /// `get` prints the value. `set` writes the value, and creates the group
    /// if it does not exist. `unset` removes the key. `set` and `unset` check
    /// the edited file before the write, and refuse a bad value of a key that
    /// ostrya defines, and an unknown key of `ex-ostrya server`, of
    /// `ex-ostrya client "NAME"`, of `ex-ostrya trust "NAME"`, and of
    /// `ex-ostrya key "NAME"`, with no write.
    /// The check reads the `config` file alone. It does not check the remote
    /// groups of the `.conf` files of the remotes directory. If the key or
    /// its group does not exist and the file passes the check, `unset`
    /// changes nothing and exits 0.
    /// `set` and `unset` write the whole `config` file of the repository
    /// again. This write drops the comment lines and the blank lines of the
    /// file. `set` and `unset` refuse a key of the group `remote "NAME"` when
    /// NAME is a remote of the remotes directory.
    operation: Option<String>,
    /// The key to read or write, and for `set` the value.
    ///
    /// The key is `section.key`, split on the first `.`, or a bare key name
    /// with --group. The command refuses more operands than the operation
    /// takes.
    args: Vec<String>,
}

#[derive(Args)]
struct RemoteArgs {
    #[command(subcommand)]
    command: Option<RemoteCommand>,
}

#[derive(Subcommand)]
enum RemoteCommand {
    /// Add a remote repository.
    ///
    /// The command writes the `[remote "NAME"]` section, and prints nothing.
    /// If the repository has a remotes directory and `[core]
    /// add-remotes-config-dir` is true, the command writes the section into
    /// the new file `NAME.conf` of that directory. Else it writes the section
    /// into the `config` file of the repository. The default of the key is
    /// false. When `config` does not set the key, the system repository with
    /// no --remotes-config-dir takes true. The command refuses a name
    /// that is not a valid remote name. If the remote exists, the command
    /// fails, unless --if-not-exists or --force is given. An add into the
    /// remotes directory fails if no source holds the remote and the
    /// directory holds an entry `NAME.conf`, also with --if-not-exists or
    /// --force.
    Add(RemoteAddArgs),
    /// Create a bucket repository in an S3 bucket.
    ///
    /// The command writes the `config` of a new bucket repository at the
    /// `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`. The
    /// `config` holds the group `[core]` with `repo_version=1` and
    /// `mode=archive-z2`, and `collection-id=ID` with --collection-id. A bucket
    /// repository with a collection id is the primary server of that
    /// collection, and a push of the refs of another collection writes them
    /// under `refs/mirrors/ID/`. With --zlib-level, the group `[archive]`
    /// with `zlib-level=LEVEL` follows. The command writes no ref and no
    /// summary, and prints nothing on success.
    ///
    /// The command takes the writer lock of the bucket repository, writes the
    /// `config` only if the bucket repository holds none, and removes the
    /// lock. It refuses a bucket repository that holds a `config`, so the
    /// collection id of a bucket repository never changes. A push needs the
    /// `config`. The command needs the S3 permissions `s3:GetObject`,
    /// `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`.
    ///
    /// With an address, the command needs no repository and opens none. With
    /// a remote name, it reads the remote from the config of the repository.
    /// With --break-lock, an init that removed the writer lock of another
    /// writer writes one `warning: removed the writer lock of HOLDER` line to
    /// standard error.
    #[cfg(feature = "s3")]
    Init(RemoteInitArgs),
    /// Check a bucket repository in an S3 bucket.
    ///
    /// The command reads the bucket repository at the `s3://` address of NAME,
    /// or at the address `s3://BUCKET[/PREFIX]`, and checks the `config`, the
    /// ref files, the summary, the keys under `objects/`, each commit, and
    /// each object of the tree of each commit. It reads each object that a
    /// commit reaches, so its cost is the download of these objects.
    ///
    /// Unless -q is given, the command first prints the counts: `Listed N
    /// objects`, `Checked C commits and O objects, B bytes`, and `N objects
    /// not reached by a commit`, then `N partial commits` when the count is not
    /// zero. It writes one line for each finding to standard error, sorted by
    /// key: `KIND KEY: DETAIL`, and `; in commits C1, C2` when the finding
    /// names commits. A note starts with `note: `. A report with an error ends
    /// with `error: Bucket repository corruption encountered` on standard
    /// error, and the command exits 1. Else the command prints `fsck of the
    /// bucket repository ADDRESS: no errors found`, and exits 0. A stale
    /// summary, an absent summary, a marker of a commit whose tree is whole, an
    /// incomplete multipart upload, and a writer lock are notes. A ref under
    /// `refs/mirrors/ID/` of the collection id of the bucket is a `ref` note:
    /// the summary and a push ignore it, and a prune keeps its commit. The
    /// command does not read such a ref file. A failed write to standard
    /// output gives an error line and exit 1.
    ///
    /// With a remote name, the command verifies the signature of the summary
    /// with the summary keys of the remote, as a pull with
    /// `gpg-verify-summary` or `sign-verify-summary` does. With an address,
    /// it verifies no signature.
    ///
    /// A run without --delete takes no lock, so a writer can change the
    /// bucket during the run. Before the command reports an object that the
    /// listing does not hold, it reads the object again: an object that is
    /// in the bucket now gives a note, and an object whose commits are all
    /// gone now gives no line.
    ///
    /// The command checks the attachments in field 2 of each commit. An
    /// attachment that is absent, partial, or defective gives an `attachment`
    /// error on the key of the commit that names it. An attachment is also
    /// partial if one of its own attachments is absent or partial, at each
    /// depth. With --delete, the
    /// command checks the attachments against the bucket after the repair,
    /// and writes and deletes no key for such an error.
    ///
    /// With --delete, the command takes the writer lock, writes the marker
    /// `state/<checksum>.commitpartial` for each commit that reaches a bad or
    /// a missing object of a tree, deletes the marker of each commit whose
    /// tree is whole, and deletes each bad object. It prints `Marking commit
    /// as partial: COMMIT` with the refs of the commit, `Deleted the
    /// partial-commit marker of commit COMMIT`, `Deleted KEY` for each
    /// deleted object, and `Deleted the commit object of a ref: COMMIT` with
    /// the refs of each deleted commit that a ref names. A push of a ref
    /// whose commit has a marker uploads the missing objects of its tree,
    /// and removes the marker. The command refuses --delete for a bucket
    /// repository with no valid `config`, and then changes nothing.
    ///
    /// If the repair fails after its first change, the command prints the
    /// report with the changes that completed, then an error line that
    /// states that the repair is incomplete, and exits 1. Run the command
    /// with --delete again before a push: until then, a marker can be in the
    /// bucket while the bad objects of its commit stay, and a push of the
    /// commit then uploads no object for them and removes the marker.
    ///
    /// The command needs the S3 permissions `s3:GetObject`, `s3:ListBucket`,
    /// and `s3:ListBucketMultipartUploads`. With --delete, it also needs
    /// `s3:PutObject` and `s3:DeleteObject`.
    ///
    /// With an address, the command needs no repository and opens none. With
    /// a remote name, it reads the remote from the config of the repository.
    #[cfg(feature = "s3")]
    Fsck(RemoteFsckArgs),
    /// Delete the unreachable objects of a bucket repository in an S3 bucket.
    ///
    /// The command prunes the bucket repository at the `s3://` address of
    /// NAME, or at the address `s3://BUCKET[/PREFIX]`, as `ostrya prune`
    /// prunes a local repository with the same options. The commit of each
    /// ref is a root, also the commit of a ref under `refs/mirrors/ID/` of the
    /// collection id of the bucket, which the summary and a push ignore.
    /// Without --refs-only and --keep-younger-than, each
    /// commit of the bucket is a root too. The commits that the summary names
    /// are roots, and the command keeps them with no parent. A kept commit
    /// keeps its detached metadata.
    ///
    /// The attachments in field 2 of each commit that the walk reaches are
    /// also roots, as in `ostrya prune`. With --refs-only or
    /// --keep-younger-than, an attachment gets the bound of --depth or
    /// --keep-younger-than, also an attachment of a commit that the summary
    /// names. Without them, each commit of the bucket is a root
    /// that keeps no parent, and an attachment keeps no parent too. The
    /// command reads field 2 from the commit object, with no other request.
    /// An entry that names a commit that is not in the bucket gives no error,
    /// and the command keeps the detached metadata of that commit if it is in
    /// the bucket. For each defective field 2 entry, the command writes one
    /// `warning: related commits in field 2 of commit CHECKSUM: REASON` line to
    /// standard error before the lines on standard output, and the defective
    /// entry roots nothing.
    ///
    /// The command reads no detached metadata, so it reads no supplement in
    /// the detached metadata key `ostrya.related`. It deletes a supplement
    /// that no root reaches, which `ostrya prune` keeps. Without --refs-only
    /// and --keep-younger-than, the command also deletes the detached
    /// metadata of a parent commit that the bucket does not hold, which
    /// `ostrya prune` can keep.
    ///
    /// The command deletes each object that no root reaches, then each
    /// static delta and each `state/<commit>.commitpartial` marker whose
    /// commit is not in the bucket after the run, and aborts each incomplete
    /// multipart upload. It deletes the commit objects first, so a run that
    /// stops leaves a bucket repository that a reader can use, and the next
    /// run deletes the rest. It deletes no ref, no `.tombstone-commit`, and
    /// no key under `delta-indexes/`.
    ///
    /// The command reads each commit and dirtree that the walk reaches with
    /// one GET, and checks its checksum. It reads the commits one at a time,
    /// and at most 8 dirtrees of the tree of one commit at a time. A commit
    /// or a dirtree whose bytes do not match its name stops the command
    /// before its first delete. Run `ostrya remote fsck --delete` to repair
    /// such an object.
    ///
    /// The command writes no summary, and keeps each commit that the summary
    /// names. A summary that names a deleted static delta stays as it is
    /// until `ostrya remote summary -u` writes the summary again.
    ///
    /// The command prints the lines of `ostrya prune`: `Total objects: N`,
    /// then `Deleted N objects, SIZE freed`, or with --no-prune `Would
    /// delete: N objects, freeing SIZE`, or `No unreachable objects`. The
    /// counts leave out the detached metadata and the static deltas. Then, for
    /// each count that is not zero, it prints `Deleted N static deltas`,
    /// `Deleted N partial-commit markers`, and `Aborted N incomplete multipart
    /// uploads`, or with --no-prune `Would delete N static deltas`, `Would
    /// delete N partial-commit markers`, and `Would abort N incomplete
    /// multipart uploads`.
    ///
    /// The command takes the writer lock of the bucket repository, also with
    /// --no-prune, and removes it at the end. It needs the S3 permissions of
    /// a push, `s3:GetObject`, `s3:PutObject`, `s3:ListBucket`,
    /// `s3:DeleteObject`, and `s3:AbortMultipartUpload`, and also
    /// `s3:ListBucketMultipartUploads`. It refuses a bucket repository whose
    /// `config` sets `[core] tombstone-commits` to true.
    ///
    /// With an address, the command needs no repository and opens none. With
    /// a remote name, it reads the remote from the config of the repository.
    /// With --break-lock, a prune that removed the writer lock of another
    /// writer writes one `warning: removed the writer lock of HOLDER` line to
    /// standard error, after the other lines.
    #[cfg(feature = "s3")]
    Prune(RemotePruneArgs),
    /// Delete a remote repository and its trusted GPG keyring.
    ///
    /// The command removes the keyring `NAME.trustedkeys.gpg` at the root of
    /// the repository, and then the `[remote "NAME"]` section from the file
    /// that holds it: `config` or a `.conf` file of the remotes directory. If
    /// a `.conf` file then holds no remote section, the command removes the
    /// file. It prints nothing. If the remote does not exist, the command
    /// fails, unless --if-exists is given.
    ///
    /// If the file system does not tell apart names that differ only in
    /// letter case or in Unicode normalization, a keyring stored under another
    /// name stays.
    Delete(RemoteDeleteArgs),
    /// List the configured remote names, sorted.
    ///
    /// The command prints one name on each line. With -u, the URL of each
    /// remote follows its name.
    List(RemoteListArgs),
    /// Print the URL of a remote.
    ///
    /// The command prints the value of the `url` key of the remote. It fails
    /// if the remote does not exist, or if the remote has no `url` key. A
    /// remote that a metalink describes has no `url` key.
    #[command(name = "show-url")]
    ShowUrl(RemoteNameArgs),
    /// List the refs that a remote publishes in its summary.
    ///
    /// The command fetches the summary of the remote over HTTP or ssh, as a
    /// pull does. From an `s3://` address in `pull-url`, it reads the summary
    /// of the bucket repository with signed requests. From a `file://`
    /// address, it reads the summary of the local repository at the path
    /// through the file system. It prints one `NAME:REF` line for each ref,
    /// in the order of the summary. It does not verify the signature of the
    /// summary. If the remote has no summary file, the command fails. A push
    /// to a bucket repository writes no summary, and
    /// `ostrya remote summary -u` writes it.
    Refs(RemoteRefsArgs),
    /// Report the summary of a remote, or write the summary of a bucket
    /// repository.
    ///
    /// The command fetches the summary of the remote over HTTP or ssh, as a
    /// pull does. From an `s3://` address in `pull-url`, it reads the summary
    /// of the bucket repository with signed requests. From a `file://`
    /// address, it reads the summary of the local repository at the path
    /// through the file system. It does not verify the signature of the
    /// summary. If the remote has no summary file, the command fails. A push
    /// to a bucket repository writes no summary, and -u writes it.
    ///
    /// The default report gives each ref with its commit size, its commit
    /// checksum, and its metadata. The global metadata of the summary follows
    /// the refs. The report shows each timestamp in UTC.
    ///
    /// With -u, the command writes the summary of the bucket repository at
    /// the `s3://` address of NAME, or at the address `s3://BUCKET[/PREFIX]`,
    /// and prints nothing. This is an ostrya extension, and a build without
    /// the feature `s3` does not have it. The summary lists each ref of
    /// `refs/heads/`, and the refs of each `refs/mirrors/ID/` in its
    /// collection map. It names each static delta with a superblock. Its bytes
    /// are the bytes of the root summary that `ostrya summary -u` writes for a
    /// local repository with the same refs, commits, deltas, and config, when
    /// that command writes no `ostree-metadata` anchor commit. The command
    /// skips each key under `refs/mirrors/ID/` of the collection id of the
    /// bucket, and reads no such ref file. It reads the commit of each other
    /// ref from the bucket, and checks its checksum. It refuses a ref whose
    /// commit the bucket does not hold, a key under `refs/` outside
    /// `refs/heads/` and `refs/mirrors/ID/`, and a ref name that is a
    /// directory of another ref name, as `a` is of `a/b`.
    ///
    /// Each --gpg-sign key, each --sign key, and each --keys-file key signs
    /// the summary, in this order. The command writes `summary`, and then
    /// `summary.sig` when it has a key. Between the two writes, a pull that
    /// verifies the summary refuses it. If the write of `summary.sig` fails
    /// after the write of `summary`, the command fails with an error that
    /// states that the two keys can fail to match, and a run again with the
    /// same keys writes a matching pair. The command never deletes
    /// `summary.sig`, so a bucket repository that holds one refuses an update
    /// with no signing key.
    ///
    /// The command takes the writer lock of the bucket repository, and
    /// removes it at the end. It needs the S3 permissions `s3:GetObject`,
    /// `s3:PutObject`, `s3:ListBucket`, and `s3:DeleteObject`. With an
    /// address, it needs no repository and opens none. With a remote name, it
    /// reads the remote from the config of the repository. With --break-lock,
    /// an update that removed the writer lock of another writer writes one
    /// `warning: removed the writer lock of HOLDER` line to standard error.
    Summary(RemoteSummaryArgs),
    /// Import GPG keys into the trusted keyring of a remote.
    ///
    /// The keyring is the file `NAME.trustedkeys.gpg` at the root of the
    /// repository. The keys come from the --keyring files or from standard
    /// input. A key source is a binary or an ASCII-armored public keyring. The
    /// command prints the number of keys that the keyring did not hold before.
    ///
    /// A key that the keyring holds stays as it is. The command replaces it
    /// only for a key revocation that it can verify, or for a later expiry
    /// time of the key.
    ///
    /// If the file system does not tell apart names that differ only in
    /// letter case or in Unicode normalization, the command refuses a keyring
    /// stored under another name, and writes no file. The error names both
    /// files.
    #[command(name = "gpg-import")]
    GpgImport(RemoteGpgImportArgs),
    /// List the GPG keys in the trusted keyring of a remote.
    ///
    /// The command reads the file `NAME.trustedkeys.gpg` at the root of the
    /// repository, or, when that file is absent, in the remotes directory of
    /// the repository. For each key, it prints a `Key:` line with the
    /// fingerprint, a `Created:` line with the creation time in UTC, and one
    /// `UID:` line for each user id. If neither file exists, the command
    /// prints nothing.
    ///
    /// If the file system does not tell apart names that differ only in
    /// letter case or in Unicode normalization, the command refuses a keyring
    /// stored under another name. The error names both files.
    #[command(name = "gpg-list-keys")]
    GpgListKeys(RemoteNameArgs),
}

impl RemoteCommand {
    /// Returns the name of this nested subcommand in `clap`. The error paths
    /// use it to print the usage text of the subcommand.
    fn name(&self) -> &'static str {
        match self {
            RemoteCommand::Add(_) => "add",
            #[cfg(feature = "s3")]
            RemoteCommand::Init(_) => "init",
            #[cfg(feature = "s3")]
            RemoteCommand::Fsck(_) => "fsck",
            #[cfg(feature = "s3")]
            RemoteCommand::Prune(_) => "prune",
            RemoteCommand::Delete(_) => "delete",
            RemoteCommand::List(_) => "list",
            RemoteCommand::ShowUrl(_) => "show-url",
            RemoteCommand::Refs(_) => "refs",
            RemoteCommand::Summary(_) => "summary",
            RemoteCommand::GpgImport(_) => "gpg-import",
            RemoteCommand::GpgListKeys(_) => "gpg-list-keys",
        }
    }
}

#[derive(Args)]
struct RemoteAddArgs {
    /// Set this configuration key in the section of the remote.
    ///
    /// The option can occur more than once. The command writes the pairs in
    /// the order of the command line. They come after the URL, the branches,
    /// --contenturl, and --custom-backend, and before the keys of
    /// --no-gpg-verify, --no-sign-verify, --sign-verify, --collection-id, and
    /// --mirrored-collection-id. A later write of a key replaces the earlier
    /// value. The command refuses a value with no `=`.
    #[arg(long = "set", value_name = "KEY=VALUE")]
    set: Vec<String>,
    /// Do not require a GPG signature on the commits pulled from this remote.
    ///
    /// The command writes `gpg-verify=false`. Without this option, a pull from
    /// the remote verifies the GPG signatures of its commits (see the key
    /// `gpg-verify` in ostrya-config(1)).
    #[arg(long)]
    no_gpg_verify: bool,
    // The `ostree` command writes both keys for this switch.
    /// Do not require an ed25519, spki, or GPG signature on pulled commits.
    ///
    /// The command writes `gpg-verify=false` and `sign-verify=false`. This
    /// option conflicts with --sign-verify.
    #[arg(long)]
    no_sign_verify: bool,
    /// Trust this public key for the ed25519 or the spki engine.
    ///
    /// The value is KEYTYPE=inline:PUBKEY or KEYTYPE=file:PATH. KEYTYPE is
    /// `ed25519`, or `spki` in a build with the `spki` feature. The command
    /// writes the key `verification-KEYTYPE-key` for an inline key, or
    /// `verification-KEYTYPE-file` for a file. It then writes `sign-verify`
    /// with the engine of each --sign-verify, separated by commas. The option
    /// can occur more than once, and it conflicts with --no-sign-verify. An
    /// spki PUBKEY is the base64 of a SubjectPublicKeyInfo DER.
    ///
    /// A pull refuses the value that two or more --sign-verify options
    /// write, because a `;` alone separates the engine names of
    /// `sign-verify` (see ostrya-config(1)). The `ostree` command writes the
    /// same value, and a pull of that command also refuses it. To select two
    /// engines, set the names joined by `;` with `ostrya config set`, for
    /// example `ed25519;spki`.
    #[arg(long, value_name = "KEYTYPE=[inline|file]:PUBKEY")]
    sign_verify: Vec<String>,
    /// If the remote exists, do nothing.
    ///
    /// The command then also imports no keys for --gpg-import, and it exits
    /// 0. This option conflicts with --force.
    #[arg(long)]
    if_not_exists: bool,
    /// If the remote exists, replace its section.
    ///
    /// The command removes the full section and writes a new one at the end
    /// of the file that holds the remote: `config` or a `.conf` file of the
    /// remotes directory. The other sections of the file stay. This option
    /// conflicts with --if-not-exists.
    #[arg(long)]
    force: bool,
    /// Import the keys of this keyring file into the trusted keyring.
    ///
    /// The import is the same as `remote gpg-import` with --keyring. The file
    /// is at most 4 MiB. The command imports the keys only after it writes
    /// the section of the remote, and then prints the number of imported keys.
    #[arg(long, value_name = "FILE")]
    gpg_import: Option<PathBuf>,
    /// Name a program other than ostrya that fetches this remote.
    ///
    /// The command writes NAME to the `custom-backend` key. ostrya does not
    /// read this key.
    #[arg(long, value_name = "NAME")]
    custom_backend: Option<String>,
    /// Write this URL to the `contenturl` key of the remote.
    ///
    /// The key names a different URL for the content objects. The pull of
    /// ostrya does not read this key. It fetches all objects from the
    /// `pull-url` or the `url` of the remote.
    #[arg(long, value_name = "URL")]
    contenturl: Option<String>,
    /// A globally unique id for the remote as a collection of refs.
    ///
    /// The command writes the value to the `collection-id` key of the remote.
    #[arg(long, value_name = "COLLECTION-ID")]
    collection_id: Option<String>,
    /// A collection that the remote serves from `refs/mirrors/COLLECTION-ID/`.
    ///
    /// The option can occur more than once. The command writes the ids to
    /// the `mirrored-collection-ids` key, in the order of the command line.
    /// It writes an id given two times one time.
    /// `pull --collection=COLLECTION-ID` then takes the remote as a
    /// candidate. The command refuses an empty value, an id that fails the
    /// collection-id rule or is longer than 255 bytes, and the
    /// `collection-id` of the remote. It applies the same rules to a
    /// `mirrored-collection-ids` value of --set.
    #[arg(long = "mirrored-collection-id", value_name = "COLLECTION-ID")]
    mirrored_collection_id: Vec<String>,
    // ostrya checks this operand and URL after the repository resolves, in
    // the order of the `ostree` command.
    /// The remote name. Required, with the URL.
    ///
    /// A name has one or more characters. Each character is a letter, a digit,
    /// `-`, `_`, or `.`. The first character is a letter, a digit, or `_`.
    name: Option<String>,
    /// The base URL of the remote, or `metalink=URL` for a metalink remote.
    ///
    /// The command writes a base URL to the `url` key. For `metalink=URL`, it
    /// writes URL to the `metalink` key and writes no `url` key. The pull of
    /// ostrya does not read the `metalink` key.
    ///
    /// The command writes an ssh address and an `s3://BUCKET[/PREFIX]`
    /// address to the `pull-url` and `push-url` keys, after the branches, and
    /// writes no `url` key. An ssh address starts with `ssh://`, or holds no
    /// `://` and does not start with `file:`, in ASCII letters of either
    /// case. The command writes each other address to the `url` key. It does
    /// not check the address. A pull or a push refuses a bad address when it
    /// uses the remote. --set writes the S3 keys `s3-region`, `s3-endpoint`,
    /// `s3-addressing`, and `s3-profile`.
    /// `show-url` and `list -u` refuse a remote with no `url` key.
    url: Option<String>,
    /// The refs that a pull of this remote takes if the pull names no ref.
    ///
    /// The command writes them to the `branches` key.
    branches: Vec<String>,
}

#[cfg(feature = "s3")]
#[derive(Args)]
struct RemoteInitArgs {
    /// Write `collection-id=ID` into the `config` of the bucket repository.
    ///
    /// The command refuses an ID that fails the collection-id rule or is
    /// longer than 255 bytes, before any request.
    #[arg(long, value_name = "ID")]
    collection_id: Option<String>,
    /// Write `[archive] zlib-level=LEVEL`, 1 to 9, into the `config` of the
    /// bucket repository.
    ///
    /// A push builds each `.filez` that it uploads at this level. Without
    /// this option, the `config` has no `[archive]` group, and a push takes
    /// the level 6. The command refuses a value outside 1 to 9 before any
    /// request.
    #[arg(
        long,
        value_name = "LEVEL",
        value_parser = clap::value_parser!(u8).range(1..=9)
    )]
    zlib_level: Option<u8>,
    /// Remove the writer lock of another writer of the bucket repository.
    ///
    /// The command reads the lock, deletes it, and then takes its own lock.
    /// It writes the holder of the removed lock to standard error after an
    /// init that succeeds. Use it only when the holder is gone, for example
    /// after a crash.
    #[arg(long)]
    break_lock: bool,
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves, unless it is
    // an address.
    /// The remote name or the address `s3://BUCKET[/PREFIX]`. Required.
    ///
    /// The address of a remote is its `push-url` key if that key holds an
    /// `s3://` address, else its `pull-url` key if that key holds an `s3://`
    /// address. The command refuses a remote with neither, and never reads the
    /// `url` key.
    name: Option<String>,
}

#[cfg(feature = "s3")]
#[derive(Args)]
struct RemoteFsckArgs {
    /// Repair the bucket repository.
    ///
    /// The command takes the writer lock, writes a partial-commit marker for
    /// each commit that reaches a bad or a missing object of a tree, deletes
    /// the marker of each commit whose tree is whole, and then deletes each
    /// object whose bytes do not match its name or do not parse. It deletes
    /// no commit because of a bad object of its tree.
    #[arg(long)]
    delete: bool,
    /// Remove the writer lock of another writer of the bucket repository.
    ///
    /// The command reads the lock, deletes it, and then takes its own lock.
    /// It writes the holder of the removed lock to standard error after the
    /// report of the run. Use it only when the holder is gone, for example
    /// after a crash.
    #[arg(long, requires = "delete")]
    break_lock: bool,
    /// Do not print the counts.
    ///
    /// The command still prints the findings, the actions of --delete, and
    /// the final result line.
    #[arg(short, long)]
    quiet: bool,
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves, unless it is
    // an address.
    /// The remote name or the address `s3://BUCKET[/PREFIX]`. Required.
    ///
    /// The address of a remote is its `push-url` key if that key holds an
    /// `s3://` address, else its `pull-url` key if that key holds an `s3://`
    /// address. The command refuses a remote with neither, and never reads the
    /// `url` key.
    name: Option<String>,
}

#[derive(Args)]
struct RemoteDeleteArgs {
    /// If the remote does not exist, do nothing.
    #[arg(long)]
    if_exists: bool,
    // ostrya checks this operand after the repository resolves.
    /// The remote to delete. Required.
    ///
    /// The command refuses a name that `remote add` refuses.
    name: Option<String>,
}

#[derive(Args)]
struct RemoteListArgs {
    /// Print the URL of each remote after its name.
    ///
    /// The command pads each name with spaces to the length of the longest
    /// name plus two, so the URLs align. A remote with no `url` key stops the
    /// listing with an error. The names before it stay printed.
    #[arg(short = 'u', long)]
    show_urls: bool,
}

#[derive(Args)]
struct RemoteNameArgs {
    // ostrya checks this operand after the repository resolves.
    /// The remote to report. Required.
    name: Option<String>,
}

#[derive(Args)]
struct RemoteRefsArgs {
    /// Print the commit checksum of each ref after a tab.
    #[arg(short = 'r', long)]
    revision: bool,
    #[cfg(feature = "s3")]
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves.
    /// The remote to list. Required.
    name: Option<String>,
}

#[derive(Args)]
struct RemoteSummaryArgs {
    /// List the available metadata keys.
    ///
    /// The command prints the keys of the global metadata of the summary,
    /// sorted, one key on each line. --raw takes precedence over this option.
    #[arg(long)]
    list_metadata_keys: bool,
    /// Print the value of one metadata key.
    ///
    /// The command prints the value in the GVariant text form, with its type.
    /// If the global metadata has no such key, the command fails. --raw and
    /// --list-metadata-keys take precedence over this option.
    #[arg(long, value_name = "KEY")]
    print_metadata_key: Option<String>,
    /// Show the raw variant data.
    ///
    /// The command prints the full summary in the GVariant text form, with the
    /// big-endian fields converted.
    #[arg(long)]
    raw: bool,
    /// Write the summary of the bucket repository of NAME, or at the address
    /// NAME.
    ///
    /// This is an ostrya extension. The option conflicts with --raw,
    /// --list-metadata-keys, and --print-metadata-key. The command prints
    /// nothing.
    #[cfg(feature = "s3")]
    #[arg(
        short = 'u',
        long,
        conflicts_with_all = ["raw", "list_metadata_keys", "print_metadata_key"]
    )]
    update: bool,
    /// With -u, sign the summary with the GPG key that this selector names.
    ///
    /// The option uses the gpg engine, and it is not a key of a --sign-type.
    /// Each occurrence adds one signature. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, value_name = "KEY-ID", requires = "update")]
    gpg_sign: Vec<String>,
    /// With -u, the GnuPG home directory where gpg resolves signing keys.
    ///
    /// Only the gpg engine reads it: for --gpg-sign, and for --sign under the
    /// gpg engine. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, value_name = "DIR", requires = "update")]
    gpg_homedir: Option<PathBuf>,
    /// With -u, sign the summary with this key.
    ///
    /// The --sign-type before the key selects its engine. For ed25519 and
    /// spki, the key is the base64 of the secret key. An spki secret key is a
    /// PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a
    /// PKCS#1 DER of an RSA key, and its base64 can hold line breaks. For gpg,
    /// the key is a selector, as for --gpg-sign. Each occurrence adds one
    /// signature. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, value_name = "KEY-ID", requires = "update")]
    sign: Vec<String>,
    /// With -u, the signature engine of the --sign and --keys-file keys after
    /// it.
    ///
    /// The names are `ed25519`, `spki`, and `gpg`, and the command refuses any
    /// other name. Each key takes the engine of the nearest --sign-type before
    /// it on the command line. A key before the first --sign-type takes
    /// `ed25519`. The option can occur more than once, and each occurrence
    /// needs a key of its own: a key after it and before the next
    /// --sign-type. --gpg-sign is not a key of this option. The option needs
    /// -u.
    #[cfg(feature = "s3")]
    #[arg(
        short = 's',
        long = "sign-type",
        value_name = "NAME",
        requires = "update"
    )]
    sign_type: Vec<String>,
    /// With -u, sign the summary with the keys of this file, in the format of
    /// `ostrya sign`.
    ///
    /// For ed25519, the file has base64 secret keys, one per line. For spki,
    /// the file holds PEM `PRIVATE KEY` blocks, each a PKCS#8 DER of a P-256, a
    /// P-384, an Ed25519, an RSA, an ML-DSA, or an SLH-DSA key. The
    /// --sign-type before the file selects its engine. The command reads
    /// every file, and each key adds one signature after each --sign key. The
    /// gpg engine refuses this option. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, value_name = "PATH", requires = "update")]
    keys_file: Vec<std::ffi::OsString>,
    /// With -u, attach the X.509 certificate chain of FILE to the spki
    /// signatures of the run.
    ///
    /// FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf
    /// certificate first, then the intermediate certificates. The key of the
    /// leaf certificate must be the key of an spki secret key of the run.
    /// Each signature of that key carries the chain in the detached-metadata
    /// key `ostrya.x509.chains`. The command does not append a chain that the
    /// array already holds. The option can occur more than once, and does not
    /// take the engine of a --sign-type. FILE is a regular file of at most 1
    /// MiB, with at most 8 certificates of at most 64 KiB each, and the array
    /// holds at most 16 chains. The command validates no chain. It refuses a
    /// chain whose leaf key is not the key of an spki secret key of the run,
    /// and it then writes nothing. A build without the spki engine refuses
    /// the option. The option needs -u. This option is an extension of
    /// ostrya.
    #[cfg(feature = "s3")]
    #[arg(long = "x509-chain", value_name = "FILE", requires = "update")]
    x509_chain: Vec<PathBuf>,
    /// With -u, attach the X.509 CRLs of FILE to the spki signatures of the
    /// run.
    ///
    /// FILE holds PEM `X509 CRL` blocks. Each spki signature of the run
    /// carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The
    /// command does not append a CRL that the array already holds. The option
    /// can occur more than once. FILE is a regular file of at most 1.5 MiB,
    /// with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs.
    /// The command checks no signature of a CRL. It refuses the option in a
    /// run with no spki secret key. A build without the spki engine refuses
    /// the option. The option needs -u. This option is an extension of
    /// ostrya.
    #[cfg(feature = "s3")]
    #[arg(long = "x509-crl", value_name = "FILE", requires = "update")]
    x509_crl: Vec<PathBuf>,
    /// The engine of each key, from the --sign-type values.
    #[cfg(feature = "s3")]
    #[arg(skip)]
    key_types: KeyTypes,
    /// With -u, remove the writer lock of another writer of the bucket
    /// repository.
    ///
    /// The command reads the lock, deletes it, and then takes its own lock.
    /// It writes the holder of the removed lock to standard error after an
    /// update that succeeds. Use it only when the holder is gone, for example
    /// after a crash. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, requires = "update")]
    break_lock: bool,
    /// With -u, set `ostree.summary.last-modified`, in seconds since the Unix
    /// epoch.
    ///
    /// A fixed value makes the output reproducible. Without this option, the
    /// command uses the current time. `SOURCE_DATE_EPOCH` does not change this
    /// value. The option needs -u.
    #[cfg(feature = "s3")]
    #[arg(long, value_name = "SECONDS", requires = "update")]
    last_modified: Option<u64>,
    #[cfg(feature = "s3")]
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves, unless -u is
    // given and the operand is an address.
    /// The remote to report. Required.
    ///
    /// With -u, the remote name or the address `s3://BUCKET[/PREFIX]`. The
    /// address of a remote is then its `push-url` key if that key holds an
    /// `s3://` address, else its `pull-url` key if that key holds an `s3://`
    /// address. The command refuses a remote with neither, and never reads
    /// the `url` key.
    name: Option<String>,
}

#[derive(Args)]
struct RemoteGpgImportArgs {
    /// Import the keys of this keyring file.
    ///
    /// The file is a binary or an ASCII-armored public keyring. The option can
    /// occur more than once, and it conflicts with --stdin. The files together
    /// are at most 4 MiB.
    #[arg(short = 'k', long = "keyring", value_name = "FILE")]
    keyring: Vec<PathBuf>,
    /// Import the keys from standard input.
    ///
    /// The input is at most 4 MiB. This option conflicts with --keyring.
    #[arg(long)]
    stdin: bool,
    // ostrya checks this operand after the repository resolves.
    /// The remote to import into. Required.
    name: Option<String>,
    /// The keys to import, by fingerprint, key id, or user id.
    ///
    /// With no KEY_IDS, the command imports each key of the source. The
    /// command reads a key name as `gpg --export` reads it. A run of 8 or 16
    /// hex digits is a key id, and a run of 32, 40, or 64 hex digits is a
    /// fingerprint. Each other value matches a part of a user id, and the
    /// match ignores the case of ASCII letters. If a value names no key of the
    /// source, the command fails.
    key_ids: Vec<String>,
}

#[cfg(feature = "s3")]
#[derive(Args)]
struct RemotePruneArgs {
    /// Delete each commit and object that no ref reaches.
    ///
    /// Without this option, each commit of the bucket is a root of the walk.
    /// A commit that no ref names then stays, with the objects that it
    /// reaches.
    #[arg(long)]
    refs_only: bool,
    /// The number of parents of each ref to keep.
    ///
    /// The value -1 keeps all history. The value 0 keeps only the commit that
    /// the ref names, and so does each negative value other than -1. The bound
    /// deletes commits only if the walk starts from the refs alone: with
    /// --refs-only or --keep-younger-than.
    #[arg(long, default_value_t = -1, allow_negative_numbers = true, overrides_with = "depth")]
    depth: i32,
    /// Delete the history of each ref that is older than DATE.
    ///
    /// DATE is `@SECONDS` since the Unix epoch, or a date and time with a UTC
    /// offset, for example `2024-05-01T12:00:00Z` or `2024-05-01 12:00+02:00`.
    /// The command refuses each other form before any request. The commit
    /// that a ref names stays at all ages. The walk starts from the refs
    /// alone, as with --refs-only. This bound replaces --depth.
    #[arg(long, value_name = "DATE", overrides_with = "keep_younger_than")]
    keep_younger_than: Option<String>,
    /// Compute and print the statistics, and delete nothing.
    ///
    /// The command still takes and removes the writer lock, so it needs the
    /// permissions of a writer. This option conflicts with --break-lock.
    #[arg(long)]
    no_prune: bool,
    /// Remove the writer lock of another writer of the bucket repository.
    ///
    /// The command reads the lock, deletes it, and then takes its own lock.
    /// It writes the holder of the removed lock to standard error after a
    /// prune that succeeds. Use it only when the holder is gone, for example
    /// after a crash. This option conflicts with --no-prune.
    #[arg(long, conflicts_with = "no_prune")]
    break_lock: bool,
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves, unless it is
    // an address.
    /// The remote name or the address `s3://BUCKET[/PREFIX]`. Required.
    ///
    /// The address of a remote is its `push-url` key if that key holds an
    /// `s3://` address, else its `pull-url` key if that key holds an `s3://`
    /// address. The command refuses a remote with neither, and never reads the
    /// `url` key.
    name: Option<String>,
}

#[derive(Args)]
struct PruneArgs {
    /// Delete each commit and object that no ref reaches, directly or through
    /// a related commit.
    ///
    /// Without this option, each commit in the store is a root of the walk. A
    /// commit that no ref names then stays, with the objects that it reaches.
    #[arg(long)]
    refs_only: bool,
    /// The number of parents of each ref to keep.
    ///
    /// The value -1 keeps all history. The value 0 keeps only the commit that
    /// the ref names, and so does each negative value other than -1. The bound
    /// deletes commits only if the walk starts from the refs alone: with
    /// --refs-only, --only-branch, --retain-branch-depth, or
    /// --keep-younger-than.
    #[arg(long, default_value_t = -1, allow_negative_numbers = true, overrides_with = "depth")]
    depth: i32,
    /// Compute and print the statistics, and delete nothing.
    ///
    /// The command prints the number of objects that a prune deletes and the
    /// size that it frees. This option conflicts with --delete-commit.
    #[arg(long)]
    no_prune: bool,
    /// Delete this specific, unreferenced commit before the sweep.
    ///
    /// The value is a revision. The command refuses a commit that a ref names.
    /// The sweep then deletes each object that only this commit reached. The
    /// command writes a `.tombstone-commit` for each commit that it deletes.
    /// This option conflicts with --no-prune. A revision chain is also valid,
    /// as the REV of `ostrya rev-parse` states.
    #[arg(long)]
    delete_commit: Option<String>,
    /// Delete the history of each ref that is older than DATE.
    ///
    /// DATE is `@SECONDS` since the Unix epoch, or a date and time with a UTC
    /// offset, for example `2024-05-01T12:00:00Z` or `2024-05-01 12:00+02:00`.
    /// The command refuses each other form. The commit that a ref names stays
    /// at all ages. The walk starts from the refs alone, as with --refs-only.
    /// For each branch that --retain-branch-depth does not set, this bound
    /// replaces --depth.
    #[arg(long, value_name = "DATE", overrides_with = "keep_younger_than")]
    keep_younger_than: Option<String>,
    /// Delete only the static deltas whose target commit is --delete-commit.
    ///
    /// The command deletes no loose object, so the commit stays. This option
    /// requires --delete-commit.
    #[arg(long)]
    static_deltas_only: bool,
    /// Keep DEPTH parents of BRANCH, in place of --depth for that branch.
    ///
    /// BRANCH is NAME, REMOTE:NAME, or @ID:NAME. @ID:NAME names the collection
    /// ref NAME of the collection ID, and it names the local ref NAME if ID is
    /// the collection id of the repository. DEPTH is a decimal integer with an
    /// optional leading `-`. The option can occur more than once, and the last
    /// value for a branch applies. The value 0 keeps the branch at --depth.
    /// The walk starts from the refs alone, as with --refs-only.
    #[arg(long, value_name = "BRANCH=DEPTH")]
    retain_branch_depth: Vec<String>,
    /// Prune BRANCH alone. Every other branch keeps its whole ancestry.
    ///
    /// BRANCH is NAME, REMOTE:NAME, or @ID:NAME, as for --retain-branch-depth.
    /// The option can occur more than once. A branch that
    /// --retain-branch-depth names is also pruned, to its own depth. The walk
    /// starts from the refs alone, as with --refs-only. Each BRANCH is a ref
    /// name. The command fails if no ref has the name, for example for a
    /// checksum or `main^`.
    #[arg(long, value_name = "BRANCH")]
    only_branch: Vec<String>,
    /// Delete commit objects alone.
    ///
    /// The objects that a deleted commit reached stay. The totals count commit
    /// objects alone.
    #[arg(long)]
    commit_only: bool,
}

#[derive(Args)]
struct FsckArgs {
    /// Do not mark a commit partial for a missing object or an attachment.
    ///
    /// Without this option, the command writes the marker
    /// `state/<commit>.commitpartial` for each commit that reaches a missing
    /// object, or an object that --delete removed, and for each commit with
    /// an absent or a partial attachment. This option stops all of these
    /// marks.
    #[arg(long)]
    no_mark_partial: bool,
    /// Do not mark a commit partial for an absent or a partial attachment.
    ///
    /// The command still reports each attachment that is absent, partial,
    /// or defective, and exits 1. It still marks each commit that reaches a
    /// missing object, or an object that --delete removed. A later run
    /// verifies again each commit that the run did not mark, and gives the
    /// same finding. --no-mark-partial also stops these marks.
    #[arg(long)]
    no_mark_attachments: bool,
    /// Delete each commit whose parent commit is missing, and add a tombstone.
    ///
    /// This step comes after the object walk. It writes a `.tombstone-commit`
    /// for each deleted commit, and a ref to a deleted commit stays. One run
    /// deletes one generation of commits. After a walk that found a corrupt
    /// object, the step runs only with -a or --delete. This option also stops
    /// the count of partial commits on standard output.
    #[arg(long)]
    add_tombstones: bool,
    /// Do not print the lines that name each phase of the check.
    ///
    /// The command still prints the findings, the tombstone lines, the count
    /// of partial commits, and the final result line.
    #[arg(short, long)]
    quiet: bool,
    // The fsck walk of ostrya always runs to its end, with all switches. This
    // option selects one thing only: if `--add-tombstones` can act on a walk
    // that found a corrupt object.
    /// Let --add-tombstones run after a walk that found a corrupt object.
    ///
    /// The object walk always runs to its end and reports each error, with or
    /// without this option. --delete also gives this permission.
    #[arg(short, long)]
    all: bool,
    /// Delete each corrupt object.
    ///
    /// A corrupt object is an object whose checksum differs from its name,
    /// or an object whose read or check failed. The command also marks each
    /// commit that reaches a deleted object as partial. A metadata object
    /// that does not parse stays, and the command reports it. A permission
    /// error on an object, and a read error on the commit of a ref or on a
    /// dirtree, end the run before the delete, so the command deletes no
    /// object and marks no commit.
    #[arg(long)]
    delete: bool,
    /// Verify that the commit of each ref is bound to that ref.
    ///
    /// The `ostree.ref-binding` metadata of the commit of each ref must hold
    /// the name of the ref. For a collection ref, the
    /// `ostree.collection-binding` of the commit must be the collection id of
    /// the ref. A commit with no binding key passes. A failure ends the run.
    #[arg(long)]
    verify_bindings: bool,
    /// Verify that the ref bindings of each commit resolve to that commit.
    ///
    /// For each commit in the store, each name in its `ostree.ref-binding`
    /// must name a ref that resolves to the commit. If the commit has an
    /// `ostree.collection-binding`, the collection ref with that id and that
    /// name must also resolve to the commit. This option does not include
    /// --verify-bindings. A failure ends the run.
    #[arg(long)]
    verify_back_refs: bool,
}

#[derive(Args)]
struct DiffArgs {
    /// Print the object counts and the size of the common objects.
    ///
    /// The command reads both arguments as revisions. It prints the object
    /// count of each commit, the number of objects that both commits hold, and
    /// the size of these common objects on disk. Without --fs-diff, the
    /// command prints no path lines.
    #[arg(long)]
    stats: bool,
    /// Print the file system diff.
    ///
    /// The path lines are the default output. This option is necessary only
    /// with --stats, to print the path lines before the statistics.
    #[arg(long)]
    fs_diff: bool,
    /// Do not read the extended attributes of a directory side.
    ///
    /// A commit side keeps the extended attributes of its objects.
    #[arg(long)]
    no_xattrs: bool,
    /// Use this user id as the owner of each file of a directory side.
    ///
    /// The option applies only to the second side, and only if that side is a
    /// directory. A negative value keeps the user id from the file system. The
    /// value is a C integer: decimal, hexadecimal with `0x`, or octal with `0`.
    #[arg(
        long,
        value_name = "UID",
        allow_hyphen_values = true,
        overrides_with = "owner_uid"
    )]
    owner_uid: Option<String>,
    /// Use this group id as the owner group of each file of a directory side.
    ///
    /// The option applies only to the second side, and only if that side is a
    /// directory. A negative value keeps the group id from the file system.
    /// The value is a C integer: decimal, hexadecimal with `0x`, or octal with
    /// `0`.
    #[arg(
        long,
        value_name = "GID",
        allow_hyphen_values = true,
        overrides_with = "owner_gid"
    )]
    owner_gid: Option<String>,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The first revision or directory. Required.
    ///
    /// An argument that starts with `/` or `./` names a directory. Each other
    /// argument names a revision. A revision chain is also valid, as the REV
    /// of `ostrya rev-parse` states. If there is no second argument and FROM
    /// names a revision, the command resolves FROM to a commit, and compares
    /// the parent of that commit against the commit. If there is no second
    /// argument and FROM
    /// names a directory, the command compares FROM with `^` appended against
    /// FROM.
    from: Option<String>,
    /// The second revision or directory.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    to: Option<String>,
}

/// The signature engine that `--sign-type` selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignType {
    /// ed25519 detached signatures (the sign-api default).
    Ed25519,
    /// SubjectPublicKeyInfo keys: ECDSA over NIST P-256 or P-384 with SHA-256,
    /// Ed25519, RSA PKCS#1 v1.5 with SHA-256, ML-DSA-44, ML-DSA-65, or
    /// ML-DSA-87, or one of the 12 parameter sets of SLH-DSA.
    Spki,
    /// GPG (OpenPGP) detached signatures.
    Gpg,
}

/// The `--sign-type` values of one command line, and the place of each key
/// among them.
///
/// `clap` gives each value of the command line an index. A key takes the
/// `--sign-type` with the highest index below its own. The capture keeps
/// these places, so a handler can give each key its engine after the parse.
#[derive(Clone, Debug, Default)]
struct KeyTypes {
    /// Each `--sign-type` value, in command-line order.
    names: Vec<String>,
    /// Each key option of the command, in the order of [`KeyTypes::capture`].
    options: Vec<KeyOption>,
}

/// The keys of one key option of a command line.
#[derive(Clone, Debug)]
struct KeyOption {
    /// The `clap` id of the option.
    id: &'static str,
    /// For each value of the option, in value order: the command-line index
    /// of the value, and the index in [`KeyTypes::names`] of the nearest
    /// `--sign-type` before it. `None` means that no `--sign-type` comes
    /// before the value.
    values: Vec<(usize, Option<usize>)>,
}

/// The `clap` id of the `--sign-type` option of each command.
const SIGN_TYPE_ID: &str = "sign_type";

impl KeyTypes {
    /// Reads the `--sign-type` values and the places of the keys of the
    /// options `ids` from the matches of one subcommand.
    fn capture(matches: &clap::ArgMatches, ids: &[&'static str]) -> KeyTypes {
        let names: Vec<String> = matches
            .get_many::<String>(SIGN_TYPE_ID)
            .map(|values| values.cloned().collect())
            .unwrap_or_default();
        let places: Vec<usize> = matches
            .indices_of(SIGN_TYPE_ID)
            .map(Iterator::collect)
            .unwrap_or_default();
        let options = ids
            .iter()
            .map(|&id| KeyOption {
                id,
                values: matches
                    .indices_of(id)
                    .map(|indices| {
                        indices
                            .map(|index| {
                                let before = places.partition_point(|&place| place < index);
                                (index, before.checked_sub(1))
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect();
        KeyTypes { names, options }
    }

    /// Gives each key its engine.
    ///
    /// `read` reads one `--sign-type` value into its engine, or gives the
    /// refusal of the value. The steps come in this order:
    ///
    /// 1. `read` reads each value in command-line order, also a value with no
    ///    key. The first refusal ends the call.
    /// 2. Each value needs a key of its own: a key after it and before the
    ///    next value. If `filter` is `true` and the command line names no
    ///    key, this step does not apply, and the values select the engines of
    ///    the run.
    ///
    /// A key before the first `--sign-type` takes the ed25519 engine.
    fn engines(
        &self,
        mut read: impl FnMut(&str) -> std::result::Result<SignType, String>,
        filter: bool,
    ) -> std::result::Result<KeyEngines, String> {
        let types = self
            .names
            .iter()
            .map(|name| read(name))
            .collect::<std::result::Result<Vec<SignType>, String>>()?;
        let mut keys: Vec<(&'static str, Vec<(usize, SignType)>)> =
            Vec::with_capacity(self.options.len());
        for option in &self.options {
            let engines = option
                .values
                .iter()
                .map(|&(index, owner)| (index, owner.map_or(SignType::Ed25519, |t| types[t])))
                .collect();
            keys.push((option.id, engines));
        }
        let mut engines = KeyEngines {
            types,
            keys,
            filter: Vec::new(),
        };
        let has_key = engines.has_key();
        if has_key || !filter {
            let mut owned = vec![false; self.names.len()];
            for option in &self.options {
                for &(_, owner) in &option.values {
                    if let Some(owner) = owner {
                        owned[owner] = true;
                    }
                }
            }
            if let Some(name) = owned
                .iter()
                .position(|owns| !owns)
                .map(|place| &self.names[place])
            {
                return Err(format!(
                    "--sign-type={name} has no key of its own; give a key after it and \
                     before the next --sign-type"
                ));
            }
        }
        if !has_key {
            for engine in &engines.types {
                if !engines.filter.contains(engine) {
                    engines.filter.push(*engine);
                }
            }
        }
        Ok(engines)
    }
}

/// The engine of each key of a command line.
#[derive(Debug)]
struct KeyEngines {
    /// The engine of each `--sign-type` value, in command-line order.
    types: Vec<SignType>,
    /// For each key option: its `clap` id, and for each value in value order,
    /// the command-line index of the value and its engine.
    keys: Vec<(&'static str, Vec<(usize, SignType)>)>,
    /// With no key on the command line, the engines that the `--sign-type`
    /// values select, each once, in command-line order.
    filter: Vec<SignType>,
}

impl KeyEngines {
    /// Returns the engine of each value of the key option `id`, in value
    /// order. An option that the capture did not read has no value.
    fn of(&self, id: &str) -> Vec<SignType> {
        self.keys
            .iter()
            .find(|(option, _)| *option == id)
            .map(|(_, values)| values.iter().map(|&(_, engine)| engine).collect())
            .unwrap_or_default()
    }

    /// Returns `true` if the command line names a key.
    fn has_key(&self) -> bool {
        self.keys.iter().any(|(_, values)| !values.is_empty())
    }

    /// Returns `true` if a `--sign-type` value names `engine`.
    fn names(&self, engine: SignType) -> bool {
        self.types.contains(&engine)
    }

    /// Returns the engines of the keys, each once, in the command-line order
    /// of the first key of each engine.
    fn order(&self) -> Vec<SignType> {
        let mut first: Vec<(usize, SignType)> = Vec::new();
        for (_, values) in &self.keys {
            for &(index, engine) in values {
                match first.iter_mut().find(|(_, held)| *held == engine) {
                    Some(entry) => entry.0 = entry.0.min(index),
                    None => first.push((index, engine)),
                }
            }
        }
        first.sort_by_key(|&(index, _)| index);
        first.into_iter().map(|(_, engine)| engine).collect()
    }
}

/// Parses the command line with `clap`, and gives each command that takes
/// `--sign-type` the places of its keys.
fn parse_cli<I, T>(args: I) -> std::result::Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut command = Cli::command();
    let matches = command.try_get_matches_from_mut(args)?;
    let mut cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches)
        .map_err(|err| err.format(&mut command))?;
    if let (Some(command), Some((_, sub))) = (cli.command.as_mut(), matches.subcommand()) {
        attach_key_types(command, sub);
    }
    Ok(cli)
}

/// Captures the [`KeyTypes`] of `command` from `matches`, the matches of its
/// subcommand.
fn attach_key_types(command: &mut Command, matches: &clap::ArgMatches) {
    match command {
        Command::Commit(args) => {
            args.key_types = KeyTypes::capture(matches, &["sign", "sign_from_file"]);
        }
        Command::Sign(args) => {
            args.key_types = KeyTypes::capture(matches, &["key_id", "keys_file", "x509_ca_file"]);
        }
        Command::Summary(args) => {
            args.key_types =
                KeyTypes::capture(matches, &["sign", "key_id", "keys_file", "x509_ca_file"]);
        }
        Command::StaticDelta(args) => {
            let (Some(command), Some((_, sub))) = (args.command.as_mut(), matches.subcommand())
            else {
                return;
            };
            match command {
                StaticDeltaCommand::Generate(args) => {
                    args.key_types = KeyTypes::capture(sub, &["sign", "keys_file"]);
                }
                StaticDeltaCommand::Verify(args) => {
                    args.key_types =
                        KeyTypes::capture(sub, &["key_id", "keys_file", "x509_ca_file"]);
                }
                StaticDeltaCommand::ApplyOffline(args) => {
                    args.key_types =
                        KeyTypes::capture(sub, &["key_id", "keys_file", "x509_ca_file"]);
                }
                _ => {}
            }
        }
        #[cfg(feature = "s3")]
        Command::Remote(args) => {
            if let (Some(RemoteCommand::Summary(args)), Some((_, sub))) =
                (args.command.as_mut(), matches.subcommand())
            {
                args.key_types = KeyTypes::capture(sub, &["sign", "keys_file"]);
            }
        }
        _ => {}
    }
}

#[derive(Args)]
struct SignArgs {
    /// Verify the signatures of the commit, and add no signature.
    ///
    /// The command verifies with one verifier for each engine of the run. For
    /// each engine, it prints one line for each signature, with `good`, `BAD`,
    /// or `no public key`. Then it prints `verification OK` or `verification
    /// FAILED`. If the commit has no signature for the engine, the command
    /// prints `no signatures found`. With more than one engine in the report,
    /// a line with the engine name and a colon comes before the lines of each
    /// engine. If an engine in the report has no valid signature, the command
    /// exits 1.
    ///
    /// With a KEY-ID or a --keys-file, the engines are the engines of these
    /// keys. With --remote, the engines are the engines that the config of the
    /// remote turns on. With no key and no --remote, the engines are the
    /// engines that have a key in the key directories or in the GPG system
    /// trust. If one of these engines finds a signature, the command skips
    /// each engine that finds none, and prints nothing for it. A --sign-type
    /// with no key selects its engine, and the command verifies with the
    /// selected engines alone. Each selected engine must then have a valid
    /// signature. The command refuses a run with no engine. If the gpg engine
    /// is not excluded by a --sign-type, a keyring of the GPG system trust
    /// that cannot be read, or that is not a binary OpenPGP keyring, refuses
    /// the run.
    #[arg(long)]
    verify: bool,
    /// The signature engine of the KEY-ID and --keys-file keys after it.
    ///
    /// The names are `ed25519`, `spki`, and `gpg`. The engine selects the key
    /// format and the detached-metadata key that holds the signatures:
    /// `ostree.sign.ed25519`, `ostree.sign.spki`, or `ostree.gpgsigs`. Each
    /// key takes the engine of the nearest --sign-type before it on the
    /// command line. A key before the first --sign-type takes `ed25519`. The
    /// option can occur more than once, and each occurrence needs a key of
    /// its own: a key after it and before the next --sign-type. A --verify run
    /// with no key on the command line takes each --sign-type as a selection
    /// of its engine, and each selected engine must have a valid signature.
    #[arg(short = 's', long = "sign-type", value_name = "NAME")]
    sign_type: Vec<String>,
    /// Read keys from a file.
    ///
    /// The --sign-type before the file selects its engine. For ed25519, the
    /// file has base64 keys, one per line: secret keys to sign, public keys
    /// to verify. For spki, the file holds PEM `PRIVATE KEY` blocks, each a
    /// PKCS#8 DER of a P-256, a P-384, an Ed25519, an RSA, an ML-DSA, or an
    /// SLH-DSA key, to sign, and PEM `PUBLIC KEY` blocks to verify. Each `PRIVATE KEY`
    /// block adds one signature. Signing reads every file. A signing file is a regular file
    /// of at most 1 MiB. An ed25519 or spki verify reads the last file of its
    /// engine. With this option or a KEY-ID, a verify reads no key directory,
    /// and the command refuses --keys-dir.
    ///
    /// For gpg, the file is a binary or armored keyring for verify, and every
    /// file is read. A gpg verify refuses a path that names no regular file.
    /// A gpg signing run refuses this option.
    #[arg(long, value_name = "PATH")]
    keys_file: Vec<std::ffi::OsString>,
    /// Add a directory to the key directories of a verify.
    ///
    /// The key directories are `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, in this order. A verify with no key and no --remote reads
    /// `trusted.<type>`, `revoked.<type>`, and the files in
    /// `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, for the
    /// ed25519 and spki engines. Without a --sign-type, if one engine finds a
    /// signature, the verify skips each engine that finds none. A revoked key
    /// of one directory applies to the keys of each directory. An ed25519 file
    /// has one base64 key per line, and an spki file has PEM `PUBLIC KEY`
    /// blocks. The option can occur more than once. An empty value names the
    /// working directory. The command refuses this option without --verify,
    /// with a KEY-ID or a --keys-file, and with --remote.
    #[arg(long, value_name = "PATH")]
    keys_dir: Vec<std::ffi::OsString>,
    /// The GnuPG home directory where gpg resolves signing keys.
    ///
    /// Without this option, gpg uses its own resolution. The command refuses
    /// it with --verify, and in a signing run where no key and no --sign-type
    /// names the gpg engine.
    #[arg(long)]
    gpg_homedir: Option<PathBuf>,
    /// Attach the X.509 certificate chain of FILE to the spki signatures of
    /// the run.
    ///
    /// FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf
    /// certificate first, then the intermediate certificates. The key of the
    /// leaf certificate must be the key of an spki secret key of the run.
    /// Each signature of that key carries the chain in the detached-metadata
    /// key `ostrya.x509.chains`. The command does not append a chain that the
    /// array already holds. The option can occur more than once, and does not
    /// take the engine of a --sign-type. FILE is a regular file of at most 1
    /// MiB, with at most 8 certificates of at most 64 KiB each, and the array
    /// holds at most 16 chains. The command validates no chain. It refuses a
    /// chain whose leaf key is not the key of an spki secret key of the run,
    /// and it then writes nothing. A build without the spki engine refuses
    /// the option. The command refuses the option with --verify. This option
    /// is an extension of ostrya.
    #[arg(long = "x509-chain", value_name = "FILE")]
    x509_chain: Vec<PathBuf>,
    /// Attach the X.509 CRLs of FILE to the spki signatures of the run.
    ///
    /// FILE holds PEM `X509 CRL` blocks. Each spki signature of the run
    /// carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The
    /// command does not append a CRL that the array already holds. The option
    /// can occur more than once. FILE is a regular file of at most 1.5 MiB,
    /// with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs.
    /// The command checks no signature of a CRL. It refuses the option in a
    /// run with no spki secret key. A build without the spki engine refuses
    /// the option. The command refuses the option with --verify. This option
    /// is an extension of ostrya.
    #[arg(long = "x509-crl", value_name = "FILE")]
    x509_crl: Vec<PathBuf>,
    /// Trust the X.509 anchors of FILE for the spki signatures that carry a
    /// certificate chain.
    ///
    /// FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of
    /// a key type of the spki engine. A signature is valid when its chain in
    /// the detached-metadata key `ostrya.x509.chains` reaches an anchor, the
    /// leaf certificate holds the EKU of --x509-eku, and an identity of
    /// --x509-identity matches a SAN of the leaf certificate.
    /// The check time is the `notBefore` of the leaf certificate, and each
    /// anchor takes part, an expired anchor too. A certificate of the path that
    /// the system clock finds expired or not valid yet gives a warning on
    /// standard error. The
    /// option is a key of the spki engine: it takes its engine from the
    /// nearest --sign-type before it, which must be `spki`, and it puts the
    /// run in the mode of a KEY-ID, so the run reads no key directory. The
    /// option needs --x509-identity, and can occur more than once. FILE is a
    /// regular file of at most 1 MiB. The check of a chain reads the X.509
    /// CRLs of the payload, of the CRL cache of the repository, and of
    /// `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and
    /// `/usr/share/ostree`. A build without the spki engine refuses
    /// the option. The command refuses the option without --verify, and with
    /// --remote. This option is an extension of ostrya.
    #[arg(long = "x509-ca-file", value_name = "FILE")]
    x509_ca_file: Vec<PathBuf>,
    /// An identity that the leaf certificate of an X.509 chain matches.
    ///
    /// The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match
    /// a SAN of the leaf certificate byte for byte, and `*`, which turns the
    /// identity check off and is valid alone. The option can occur more than
    /// once, and a chain passes when one identity matches. In a run with no
    /// key, the option makes the run read the X.509 anchors of the key
    /// directories, `trusted.x509` and the files of `trusted.x509.d/`, and
    /// their CRLs, `crl.x509` and the files of `crl.x509.d/`, and
    /// the command refuses it when no directory holds an anchor, or when the
    /// run has --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. The command refuses the option without --verify, and with
    /// --remote. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-identity", value_name = "IDENTITY")]
    x509_identity: Vec<String>,
    /// The EKU that the leaf certificate of an X.509 chain holds, an OID in
    /// dotted form.
    ///
    /// The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate
    /// certificate with an EKU extension also holds it. The command refuses
    /// the option with no --x509-ca-file and no --x509-identity.
    /// In a run with no key, the command refuses the option if the run has
    /// --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. The command refuses the option without --verify, and with
    /// --remote. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-eku", value_name = "OID")]
    x509_eku: Option<String>,
    /// Verify with the keys of this remote.
    ///
    /// The engines are the engines that the config of the remote turns on for
    /// its commits: `gpg-verify` and `sign-verify`, or the trust group that
    /// the key `trust` names. The keys are the keys of the remote alone:
    /// `<remote>.trustedkeys.gpg` in the repository, or, when that file is
    /// absent, in the remotes directory of the repository, each `gpgkeypath`
    /// entry, and the `verification-<type>-key` and
    /// `verification-<type>-file` keys, or the keys of the trust group. The
    /// `<remote>.trustedkeys.gpg` must be a binary OpenPGP keyring, so the
    /// command refuses an armored one. The command reads no global GPG trusted
    /// directory and no key directory. A --sign-type selects its engine. The
    /// command then reads the keys of the selected engines alone, and refuses
    /// an engine that the config does not turn on. The command refuses this
    /// option with a KEY-ID, a --keys-file, or a --keys-dir, and without
    /// --verify.
    #[arg(long)]
    remote: Option<String>,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The commit to operate on (a checksum or a ref). Required.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    commit: Option<String>,
    /// Key identifiers: base64 keys, or gpg key selectors.
    ///
    /// The --sign-type before a KEY-ID selects its engine. For ed25519 and
    /// spki, each KEY-ID is a base64 key: a secret key to sign, or a public
    /// key to verify. An spki secret key is a PKCS#8 DER, a SEC1 DER that
    /// names the P-256 or the P-384 curve, or a PKCS#1 DER of an RSA key. An
    /// spki public key is a SubjectPublicKeyInfo DER. The base64 of an spki
    /// key can hold line breaks. For gpg, each KEY-ID is a signing key that
    /// gpg resolves (a fingerprint, key id, or user id). A verify refuses a
    /// gpg KEY-ID: a gpg verify reads --keys-file, --remote, or the system
    /// trust.
    key_id: Vec<String>,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
}

#[derive(Args)]
struct SummaryArgs {
    /// Regenerate the root summary and the summary of each auth item from the
    /// refs of the repository.
    ///
    /// The root summary `summary` holds each ref, whatever the client groups.
    /// An auth item has a summary when its client group has `summary=true`.
    /// With no client group, the `anonymous` item has a summary that holds
    /// each ref. The summary of an item holds the refs that the item reads in
    /// each namespace. The summary of each item, `anonymous` included, is under
    /// `extensions/ostrya/summary/`. The root summary states the mode of the
    /// repository. The summary of an item states `archive-z2`, the mode that
    /// `ostrya serve` serves. In a mode other than `archive`, the summary of
    /// an item names no static delta. The command writes each summary and
    /// replaces its signature file. Each summary gets a signature of each
    /// --gpg-sign key, each --sign key, and each KEY-ID and --keys-file key,
    /// in this order. The command writes the `.access` file of each item
    /// last, and removes the files of each item that has no summary.
    ///
    /// The command checks every -m value, every key, and the client groups
    /// before the regeneration, so a refusal leaves each summary as it was.
    /// For each directory under `refs/mirrors/` whose name is not a
    /// collection id, the command writes one `warning:` line to standard
    /// error. It prints nothing else. With -c, the command does not write the
    /// root summary.
    #[arg(short = 'u', long)]
    update: bool,
    /// With -u, write the summaries of the auth items alone.
    ///
    /// This is an ostrya extension. The command writes and signs the summary
    /// of each auth item under `extensions/ostrya/summary/`, and removes the
    /// files of each item that has no summary, as -u does. It leaves `summary`
    /// and `summary.sig` in the repository root as they are. In a repository
    /// with a collection id, it writes no `ostree-metadata` anchor commit.
    /// The option needs -u.
    #[arg(short = 'c', long, requires = "update")]
    client_groups: bool,
    /// View a report of the local summary file.
    ///
    /// The report holds each ref, the refs of each collection, and the global
    /// metadata. This option takes precedence over --list-metadata-keys and
    /// --print-metadata-key. If the repository has no `summary` file, the
    /// command exits 1.
    #[arg(short = 'v', long)]
    view: bool,
    /// Print debug information during command processing.
    // This subcommand declares the switch, so that `-v` stays bound to
    // `--view`. `clap` carries the value up to the global flag, and every
    // handler reads that flag. No code reads this field.
    #[arg(long)]
    #[allow(dead_code)]
    verbose: bool,
    /// View the local summary file in the GVariant text form.
    ///
    /// This option takes precedence over every other read option.
    #[arg(long)]
    raw: bool,
    /// List the available metadata keys.
    ///
    /// The command prints the keys of the global metadata, in sorted order.
    #[arg(long)]
    list_metadata_keys: bool,
    /// Print the value of one metadata key.
    ///
    /// If the global metadata has no such key, the command exits 1.
    #[arg(long, value_name = "KEY")]
    print_metadata_key: Option<String>,
    /// Add a metadata field to the summary, as KEY=VALUE.
    ///
    /// VALUE is in the GVariant text form. The option can occur more than once.
    /// Only -u reads it. If the summary writes KEY as one of its own entries,
    /// the summary keeps its own value. In a mode other than `archive`, the
    /// summary of an auth item drops `ostree.static-deltas` and
    /// `ostree.summary.indexed-deltas`. A repository with a collection id
    /// refuses this option.
    #[arg(short = 'm', long = "add-metadata", value_name = "KEY=VALUE")]
    add_metadata: Vec<String>,
    /// Sign the summary with this key.
    ///
    /// The --sign-type before the key selects its engine. For ed25519 and
    /// spki, the key is the base64 of the secret key. An spki secret key is a
    /// PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a
    /// PKCS#1 DER of an RSA key, and its base64 can hold line breaks. For gpg,
    /// the key is a selector, as for --gpg-sign. Each occurrence adds one
    /// signature. Only -u reads it. --verify refuses it.
    #[arg(long, value_name = "KEY-ID")]
    sign: Vec<String>,
    /// Sign the summary with the GPG key that this selector names.
    ///
    /// The option uses the gpg engine, and it is not a key of a --sign-type.
    /// Each occurrence adds one signature. Only -u reads it. --verify refuses
    /// it.
    #[arg(long, value_name = "KEY-ID")]
    gpg_sign: Vec<String>,
    /// Verify the signatures of the summary.
    ///
    /// The command then does not regenerate or sign the summary, also with -u.
    /// It verifies with one verifier for each engine of the run, and reads
    /// the key sources of `ostrya sign --verify`. With no key, no --remote,
    /// and no --sign-type, if one engine finds a signature, the command skips
    /// each engine that finds none. For each engine in the report, it prints
    /// one line for each signature and then `verification OK` or
    /// `verification FAILED`. With more than one engine in the report, a line
    /// with the engine name and a colon comes before the lines of each engine.
    /// If an engine in the report has no valid signature, the command exits 1.
    #[arg(long)]
    verify: bool,
    /// The signature engine of the --sign, KEY-ID, and --keys-file keys after
    /// it.
    ///
    /// The names are `ed25519`, `spki`, and `gpg`, and the command refuses any
    /// other name. Each key takes the engine of the nearest --sign-type before
    /// it on the command line. A key before the first --sign-type takes
    /// `ed25519`. The option can occur more than once, and each occurrence
    /// needs a key of its own: a key after it and before the next
    /// --sign-type. --gpg-sign is not a key of this option. A --verify run
    /// with no key on the command line takes each --sign-type as a selection
    /// of its engine, and each selected engine must have a valid signature.
    #[arg(short = 's', long = "sign-type", value_name = "NAME")]
    sign_type: Vec<String>,
    /// Set `ostree.summary.last-modified`, in seconds since the Unix epoch.
    ///
    /// A fixed value makes the output reproducible. Without this option, the
    /// command uses the current time. `SOURCE_DATE_EPOCH` does not change this
    /// value. Only -u reads it.
    #[arg(long)]
    last_modified: Option<u64>,
    /// The timestamp of the collection anchor commit, in Unix epoch seconds.
    ///
    /// The anchor commit is the `ostree-metadata` commit. Without this option,
    /// the timestamp is `SOURCE_DATE_EPOCH` if it is set, or else the current
    /// time. Only -u without -c reads it, and only a repository with a
    /// collection id uses it.
    #[arg(long)]
    metadata_commit_timestamp: Option<u64>,
    /// Read keys from a file, in the format of `ostrya sign`.
    ///
    /// The --sign-type before the file selects its engine. For spki, a
    /// signing file holds PEM `PRIVATE KEY` blocks, and a verify file holds
    /// PEM `PUBLIC KEY` blocks. An ed25519 or spki verify reads the last file
    /// of its engine. With this option or a KEY-ID, a verify reads no key
    /// directory, and the command refuses --keys-dir. A signing run reads
    /// every file. A gpg verify reads every file as a keyring, and refuses a
    /// path that names no regular file. A gpg signing run refuses this option.
    /// Without -u and --verify, the keys sign the existing summary.
    #[arg(long, value_name = "PATH")]
    keys_file: Vec<std::ffi::OsString>,
    /// Attach the X.509 certificate chain of FILE to the spki signatures of
    /// the run.
    ///
    /// FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf
    /// certificate first, then the intermediate certificates. The key of the
    /// leaf certificate must be the key of an spki secret key of the run.
    /// Each signature of that key carries the chain in the detached-metadata
    /// key `ostrya.x509.chains`. The command does not append a chain that the
    /// array already holds. The option can occur more than once, and does not
    /// take the engine of a --sign-type. FILE is a regular file of at most 1
    /// MiB, with at most 8 certificates of at most 64 KiB each, and the array
    /// holds at most 16 chains. The command validates no chain. It refuses a
    /// chain whose leaf key is not the key of an spki secret key of the run,
    /// and it then writes nothing. A build without the spki engine refuses
    /// the option. The option applies to -u and to a run that signs the
    /// existing summary with a KEY-ID or a --keys-file. The command refuses
    /// it with --verify and with a read option alone. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-chain", value_name = "FILE")]
    x509_chain: Vec<PathBuf>,
    /// Attach the X.509 CRLs of FILE to the spki signatures of the run.
    ///
    /// FILE holds PEM `X509 CRL` blocks. Each spki signature of the run
    /// carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The
    /// command does not append a CRL that the array already holds. The option
    /// can occur more than once. FILE is a regular file of at most 1.5 MiB,
    /// with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs.
    /// The command checks no signature of a CRL. It refuses the option in a
    /// run with no spki secret key. A build without the spki engine refuses
    /// the option. The option applies to -u and to a run that signs the
    /// existing summary with a KEY-ID or a --keys-file. The command refuses
    /// it with --verify and with a read option alone. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-crl", value_name = "FILE")]
    x509_crl: Vec<PathBuf>,
    /// Trust the X.509 anchors of FILE for the spki signatures that carry a
    /// certificate chain.
    ///
    /// FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of
    /// a key type of the spki engine. A signature is valid when its chain in
    /// the detached-metadata key `ostrya.x509.chains` reaches an anchor, the
    /// leaf certificate holds the EKU of --x509-eku, and an identity of
    /// --x509-identity matches a SAN of the leaf certificate.
    /// The check time is the `notBefore` of the leaf certificate, and each
    /// anchor takes part, an expired anchor too. A certificate of the path that
    /// the system clock finds expired or not valid yet gives a warning on
    /// standard error. The
    /// option is a key of the spki engine: it takes its engine from the
    /// nearest --sign-type before it, which must be `spki`, and it puts the
    /// run in the mode of a KEY-ID, so the run reads no key directory. The
    /// option needs --x509-identity, and can occur more than once. FILE is a
    /// regular file of at most 1 MiB. The check of a chain reads the X.509
    /// CRLs of the payload, of the CRL cache of the repository, and of
    /// `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and
    /// `/usr/share/ostree`. A build without the spki engine refuses
    /// the option. The command refuses the option without --verify, and with
    /// --remote. This option is an extension of ostrya.
    #[arg(long = "x509-ca-file", value_name = "FILE")]
    x509_ca_file: Vec<PathBuf>,
    /// An identity that the leaf certificate of an X.509 chain matches.
    ///
    /// The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match
    /// a SAN of the leaf certificate byte for byte, and `*`, which turns the
    /// identity check off and is valid alone. The option can occur more than
    /// once, and a chain passes when one identity matches. In a run with no
    /// key, the option makes the run read the X.509 anchors of the key
    /// directories, `trusted.x509` and the files of `trusted.x509.d/`, and
    /// their CRLs, `crl.x509` and the files of `crl.x509.d/`, and
    /// the command refuses it when no directory holds an anchor, or when the
    /// run has --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. The command refuses the option without --verify, and with
    /// --remote. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-identity", value_name = "IDENTITY")]
    x509_identity: Vec<String>,
    /// The EKU that the leaf certificate of an X.509 chain holds, an OID in
    /// dotted form.
    ///
    /// The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate
    /// certificate with an EKU extension also holds it. The command refuses
    /// the option with no --x509-ca-file and no --x509-identity.
    /// In a run with no key, the command refuses the option if the run has
    /// --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. The command refuses the option without --verify, and with
    /// --remote. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-eku", value_name = "OID")]
    x509_eku: Option<String>,
    /// Add a directory to the key directories of a verify.
    ///
    /// The key directories are `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, in this order. A verify with no key and no --remote reads
    /// `trusted.<type>`, `revoked.<type>`, and the files in
    /// `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, for the
    /// ed25519 and spki engines. Without a --sign-type, if one engine finds a
    /// signature, the verify skips each engine that finds none. A revoked key
    /// of one directory applies to the keys of each directory. An ed25519 file
    /// has one base64 key per line, and an spki file has PEM `PUBLIC KEY`
    /// blocks. The option can occur more than once. An empty value names the
    /// working directory. The command refuses this option without --verify,
    /// with a KEY-ID or a --keys-file, and with --remote.
    #[arg(long, value_name = "PATH")]
    keys_dir: Vec<std::ffi::OsString>,
    /// The GnuPG home directory where gpg resolves signing keys.
    ///
    /// Only the gpg engine reads it: for --gpg-sign, and for --sign and the
    /// positional keys under the gpg engine. --verify refuses it.
    #[arg(long)]
    gpg_homedir: Option<PathBuf>,
    /// Verify with the keys of this remote.
    ///
    /// The engines are the engines that the config of the remote turns on for
    /// its summary: `gpg-verify-summary` and `sign-verify-summary`. The keys
    /// are the keys of the remote alone: `<remote>.trustedkeys.gpg` in the
    /// repository, or, when that file is absent, in the remotes directory of
    /// the repository, each `gpgkeypath` entry, and the
    /// `verification-<type>-key` and `verification-<type>-file` keys. The
    /// `<remote>.trustedkeys.gpg` must be a binary OpenPGP keyring, so the
    /// command refuses an armored one. The command reads no global GPG
    /// trusted directory and no key directory. A --sign-type selects its
    /// engine. The command then reads the keys of the selected engines alone,
    /// and refuses an engine that the config does not turn on. The command
    /// refuses this option without --verify, and with a KEY-ID, a
    /// --keys-file, or a --keys-dir.
    #[arg(long)]
    remote: Option<String>,
    /// Read the summary of the auth item of the client group NAME.
    ///
    /// This is an ostrya extension. It applies to -v, --raw,
    /// --list-metadata-keys, and --print-metadata-key. The command reads the
    /// file of the summary of the item, and does not compare its `.access`
    /// file with the client groups. In a repository with no client group,
    /// NAME is `anonymous`, the implicit group.
    /// The command refuses a group that does not exist, a group with
    /// `summary=false`, and a group whose `auth` list holds more than one
    /// item. It also refuses this option with -u, with --verify, with a
    /// signing key, and with no read option.
    #[arg(long, value_name = "NAME")]
    auth_group: Option<String>,
    /// Signing or verification keys, in the format of `ostrya sign`.
    ///
    /// This is an ostrya extension. The --sign-type before a key selects its
    /// engine. With -u, the keys sign each summary after every --sign key.
    /// Without -u, they sign each existing summary, and the command then
    /// ignores every read option. With --verify, they are the trusted keys,
    /// and the command refuses a gpg key.
    key_id: Vec<String>,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
}

#[derive(Args)]
struct StaticDeltaArgs {
    // The subcommand is optional for `clap`, so that ostrya reports a missing
    // subcommand with the text of the `ostree` command. The report comes
    // before the repository resolves, in the order of the `ostree` command.
    /// The `static-delta` subcommand to run.
    #[command(subcommand)]
    command: Option<StaticDeltaCommand>,
}

#[derive(Args)]
struct DeltaReindexArgs {
    /// Rewrite or remove only the index of the target REV.
    ///
    /// REV is a full lowercase commit checksum. If no delta to REV exists, the
    /// command removes the index file of REV. The other index files do not
    /// change. If the option occurs more than once, the last value wins.
    #[arg(long, value_name = "REV", overrides_with = "to")]
    to: Option<String>,
}

#[derive(Subcommand)]
// `generate` has the largest option set of the `static-delta` subcommands, so
// its variant is the largest. The `Subcommand` derive of `clap` reads the
// field type as the argument group, so a `Box` is not possible, as for
// `Command`.
#[allow(clippy::large_enum_variant)]
enum StaticDeltaCommand {
    /// List the static deltas of the repository.
    ///
    /// The command prints one delta name on each line, in sorted order: `TO`
    /// for a delta from scratch, or `FROM-TO`. If the repository has no delta,
    /// the command prints `(No static deltas)`.
    List,
    /// Apply a static delta offline and write the objects of its target commit.
    ///
    /// The source is a superblock file or a directory that holds `superblock`.
    /// The command prints nothing and writes no ref. A key source is a KEY-ID,
    /// --keys-file, or --keys-dir. With a key source, the command verifies a
    /// signed delta with each engine before it writes an object, and applies
    /// an unsigned delta with no check. With a --keys-dir and no key, if one
    /// engine finds a signature, the command skips each engine that finds
    /// none. Without a key source, the command verifies no signature.
    /// Each attachment of the target commit must be complete in the
    /// repository, so apply the deltas of the deepest attachments first.
    ApplyOffline(DeltaApplyArgs),
    /// Generate a static delta and print what it is generated from and to.
    ///
    /// The command prints `Generating static delta:` and the `From:` and `To:`
    /// commits before it writes a file. Without --output-dir or --filename,
    /// the delta goes into the `deltas/` tree of the repository. With --sign
    /// or --keys-file, the command signs the superblock.
    Generate(DeltaGenerateArgs),
    /// Rebuild the `delta-indexes/` cache from the existing deltas.
    ///
    /// Each target commit gets one index file. The file lists each delta to
    /// that target with the SHA-256 of its superblock. The command removes the
    /// index file of a target that has no delta. With `--to`, the command
    /// rebuilds the index of one target alone.
    Reindex(DeltaReindexArgs),
    /// Print the superblock fields of a delta and what each part holds.
    ///
    /// The command prints the signed state, the source and target commits, the
    /// byte order, the timestamp, and the fallback objects. Then it prints the
    /// statistics of each part and the total sizes.
    Show {
        /// A delta name, or the path of a superblock file.
        ///
        /// A delta name is `TO` or `FROM-TO` in full lowercase hex. An
        /// argument with a `/` is a path. For a path, the command reads the
        /// parts from the directory of the superblock.
        delta: Option<String>,
    },
    /// Remove a static delta: its entry under `deltas/` and everything in it.
    ///
    /// The `delta-indexes/` cache and `summary` do not change, so they can
    /// still name the delta. `ostrya static-delta reindex` and `ostrya summary
    /// -u` update them.
    Delete {
        /// A delta name, `TO` or `FROM-TO` in full lowercase hex.
        ///
        /// The command reads a path as a name and refuses it.
        delta: Option<String>,
    },
    /// List the targets that the `delta-indexes/` cache has an index for.
    ///
    /// The command prints one checksum on each line, in sorted order. If the
    /// cache has no index, the command prints `(No static deltas indexes)`.
    /// The command reads no delta, so it lists a target also if no delta to it
    /// exists.
    Indexes,
    /// Verify the superblock signatures of a static delta.
    ///
    /// The command verifies with one verifier for each engine. If each engine
    /// has a valid signature, the command prints `Verification OK` one time.
    /// After the keys load, each failure prints `Verification fails` on
    /// standard output and an error on standard error, and the command exits
    /// with status 1. The first engine that fails gives the error. An unsigned
    /// delta is a failure. Without --keys-file or a KEY-ID, the command reads
    /// the key directories `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, and verifies with each engine that has a trusted key in
    /// them. Without a --sign-type, if one of these engines finds a signature,
    /// the command skips each engine that finds none.
    Verify(DeltaVerifyArgs),
}

#[derive(Args)]
struct DeltaVerifyArgs {
    /// The signature engine of the KEY-ID and --keys-file keys after it:
    /// `ed25519` or `spki`.
    ///
    /// The command refuses any other name, `gpg` included. Each key takes the
    /// engine of the nearest --sign-type before it on the command line. A key
    /// before the first --sign-type takes `ed25519`. The option can occur
    /// more than once. With a key on the command line, each occurrence needs a
    /// key of its own: a key after it and before the next --sign-type. With
    /// no key, each --sign-type selects its engine, and the command verifies
    /// with the selected engines alone. Each selected engine must then have a
    /// valid signature.
    #[arg(long = "sign-type", value_name = "NAME")]
    sign_type: Vec<String>,
    /// Read public keys from a file.
    ///
    /// The --sign-type before the file selects its engine. For ed25519, the
    /// file has one base64 key per line. For spki, it has PEM `PUBLIC KEY`
    /// blocks. The command reads the last file of each engine. With this
    /// option or a KEY-ID, the command reads no key directory, and refuses
    /// --keys-dir. The path must name a regular file of 1 MiB or less. The
    /// command takes an empty value as given, and refuses it because it is
    /// not a regular file.
    #[arg(long, value_name = "PATH")]
    keys_file: Vec<std::ffi::OsString>,
    /// Add a directory to the key directories.
    ///
    /// The key directories are `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, in this order. With no key, the command reads
    /// `trusted.<type>`, `revoked.<type>`, and the files in
    /// `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, and
    /// verifies with each engine that has a trusted key. Without a
    /// --sign-type, if one engine finds a signature, the command skips each
    /// engine that finds none. A revoked key of one directory applies to the
    /// keys of each directory. An ed25519 file has one base64 key per line, and
    /// an spki file has PEM `PUBLIC KEY` blocks. The option can occur more than
    /// once. An empty value names the working directory. The command refuses
    /// this option with a KEY-ID or a --keys-file.
    #[arg(long, value_name = "PATH")]
    keys_dir: Vec<std::ffi::OsString>,
    /// Trust the X.509 anchors of FILE for the spki signatures that carry a
    /// certificate chain.
    ///
    /// FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of
    /// a key type of the spki engine. A signature is valid when its chain in
    /// the detached-metadata key `ostrya.x509.chains` reaches an anchor, the
    /// leaf certificate holds the EKU of --x509-eku, and an identity of
    /// --x509-identity matches a SAN of the leaf certificate.
    /// The check time is the `notBefore` of the leaf certificate, and each
    /// anchor takes part, an expired anchor too. A certificate of the path that
    /// the system clock finds expired or not valid yet gives a warning on
    /// standard error. The
    /// option is a key of the spki engine: it takes its engine from the
    /// nearest --sign-type before it, which must be `spki`, and it puts the
    /// run in the mode of a KEY-ID, so the run reads no key directory. The
    /// option needs --x509-identity, and can occur more than once. FILE is a
    /// regular file of at most 1 MiB. The check of a chain reads the X.509
    /// CRLs of the payload, of the CRL cache of the repository, and of
    /// `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and
    /// `/usr/share/ostree`. A build without the spki engine refuses
    /// the option. This option is an extension of ostrya.
    #[arg(long = "x509-ca-file", value_name = "FILE")]
    x509_ca_file: Vec<PathBuf>,
    /// An identity that the leaf certificate of an X.509 chain matches.
    ///
    /// The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match
    /// a SAN of the leaf certificate byte for byte, and `*`, which turns the
    /// identity check off and is valid alone. The option can occur more than
    /// once, and a chain passes when one identity matches. In a run with no
    /// key, the option makes the run read the X.509 anchors of the key
    /// directories, `trusted.x509` and the files of `trusted.x509.d/`, and
    /// their CRLs, `crl.x509` and the files of `crl.x509.d/`, and
    /// the command refuses it when no directory holds an anchor, or when the
    /// run has --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-identity", value_name = "IDENTITY")]
    x509_identity: Vec<String>,
    /// The EKU that the leaf certificate of an X.509 chain holds, an OID in
    /// dotted form.
    ///
    /// The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate
    /// certificate with an EKU extension also holds it. The command refuses
    /// the option with no --x509-ca-file and no --x509-identity.
    /// In a run with no key, the command refuses the option if the run has
    /// --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-eku", value_name = "OID")]
    x509_eku: Option<String>,
    // ostrya checks this operand after the repository resolves.
    /// A delta name, or the path of a superblock file. Required.
    ///
    /// A delta name is `TO` or `FROM-TO` in full lowercase hex. An argument
    /// with a `/` is a path. The command reads only the superblock.
    delta: Option<String>,
    /// Trusted public keys in base64.
    ///
    /// The --sign-type before a key selects its engine. An ed25519 key must
    /// decode to 32 bytes. An spki key is a SubjectPublicKeyInfo DER, and its
    /// base64 can hold line breaks.
    key_id: Vec<String>,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
}

#[derive(Args)]
struct DeltaApplyArgs {
    /// The signature engine of the KEY-ID and --keys-file keys after it:
    /// `ed25519` or `spki`.
    ///
    /// The command reads this option also with no key source, and refuses
    /// any other name, `gpg` included. Each key takes the engine of the
    /// nearest --sign-type before it on the command line. A key before the
    /// first --sign-type takes `ed25519`. The option can occur more than once,
    /// and each occurrence needs a key of its own: a key after it and before
    /// the next --sign-type.
    #[arg(long = "sign-type", value_name = "NAME")]
    sign_type: Vec<String>,
    /// Read public keys from a file.
    ///
    /// The --sign-type before the file selects its engine. For ed25519, the
    /// file has one base64 key per line. For spki, it has PEM `PUBLIC KEY`
    /// blocks. The command reads the last file of each engine. With this
    /// option or a KEY-ID, the command reads no key directory, and refuses
    /// --keys-dir. The path must name a regular file of 1 MiB or less.
    #[arg(long, value_name = "PATH")]
    keys_file: Vec<std::ffi::OsString>,
    /// Add a directory to the key directories.
    ///
    /// The key directories are `/etc/ostree`, `/usr/share/ostree`, and each
    /// --keys-dir, in this order. With no key, a --keys-dir makes the command
    /// read `trusted.<type>`, `revoked.<type>`, and the files in
    /// `trusted.<type>.d/` and `revoked.<type>.d/` of each directory, and
    /// check a signed delta with each engine that has a trusted key. If one
    /// engine finds a signature, the command skips each engine that finds
    /// none. A revoked key of one directory applies to the keys of each
    /// directory. An ed25519 file has one base64 key per line, and an spki file
    /// has PEM `PUBLIC KEY` blocks. The option can occur more than once. An
    /// empty value names the working directory. The command refuses this
    /// option with a KEY-ID or a --keys-file.
    #[arg(long, value_name = "PATH")]
    keys_dir: Vec<std::ffi::OsString>,
    /// Trust the X.509 anchors of FILE for the spki signatures that carry a
    /// certificate chain.
    ///
    /// FILE holds PEM `CERTIFICATE` blocks. The key of each certificate is of
    /// a key type of the spki engine. A signature is valid when its chain in
    /// the detached-metadata key `ostrya.x509.chains` reaches an anchor, the
    /// leaf certificate holds the EKU of --x509-eku, and an identity of
    /// --x509-identity matches a SAN of the leaf certificate.
    /// The option is a key source. A signed superblock must then verify with
    /// the admission check: each certificate of the path is valid at the
    /// system time, and only the anchors that are valid at that time take
    /// part. The
    /// option is a key of the spki engine: it takes its engine from the
    /// nearest --sign-type before it, which must be `spki`, and it puts the
    /// run in the mode of a KEY-ID, so the run reads no key directory. The
    /// option needs --x509-identity, and can occur more than once. FILE is a
    /// regular file of at most 1 MiB. The check of a chain reads the X.509
    /// CRLs of the payload, of the CRL cache of the repository, and of
    /// `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and
    /// `/usr/share/ostree`. The command writes the CRLs that the check
    /// selects to the CRL cache, also when the check fails. A build without the spki engine refuses
    /// the option. This option is an extension of ostrya.
    #[arg(long = "x509-ca-file", value_name = "FILE")]
    x509_ca_file: Vec<PathBuf>,
    /// An identity that the leaf certificate of an X.509 chain matches.
    ///
    /// The forms are `uri:VALUE`, `email:VALUE`, and `dns:VALUE`, which match
    /// a SAN of the leaf certificate byte for byte, and `*`, which turns the
    /// identity check off and is valid alone. The option can occur more than
    /// once, and a chain passes when one identity matches. In a run with no
    /// key, the option makes the run read the X.509 anchors of the key
    /// directories, `trusted.x509` and the files of `trusted.x509.d/`, and
    /// their CRLs, `crl.x509` and the files of `crl.x509.d/`, and
    /// the command refuses it when no directory holds an anchor, or when the
    /// run has --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-identity", value_name = "IDENTITY")]
    x509_identity: Vec<String>,
    /// The EKU that the leaf certificate of an X.509 chain holds, an OID in
    /// dotted form.
    ///
    /// The default is codeSigning, `1.3.6.1.5.5.7.3.3`. Each intermediate
    /// certificate with an EKU extension also holds it. The command refuses
    /// the option with no --x509-ca-file and no --x509-identity.
    /// In a run with no key, the command refuses the option if the run has
    /// --sign-type and no --sign-type selects spki. A build
    /// without the spki engine refuses the option. This option is an
    /// extension of ostrya.
    #[arg(long = "x509-eku", value_name = "OID")]
    x509_eku: Option<String>,
    // ostrya checks this operand after the repository resolves.
    /// A superblock file, or a directory with `superblock` and the parts.
    ///
    /// The superblock file can have any name. For a file, the command reads
    /// the parts from the directory of the file. The command applies each `..`
    /// component of PATH as text before it resolves the path. Required.
    path: Option<PathBuf>,
    /// Trusted public keys in base64.
    ///
    /// The --sign-type before a key selects its engine. An ed25519 key must
    /// decode to 32 bytes. An spki key is a SubjectPublicKeyInfo DER, and its
    /// base64 can hold line breaks.
    key_id: Vec<String>,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
}

#[derive(Args)]
struct DeltaGenerateArgs {
    /// Create the delta from revision REV.
    ///
    /// With neither --from nor --empty, the source is the parent of TO. The
    /// command refuses --from together with --empty. REV can be a revision
    /// chain, as the REV of `ostrya rev-parse` states.
    #[arg(long, value_name = "REV")]
    from: Option<String>,
    /// Create the delta from scratch, with no source commit.
    #[arg(long)]
    empty: bool,
    /// Create the delta to revision REV.
    ///
    /// This option wins over the positional TO. With neither, the command
    /// refuses the run. REV can be a revision chain, as the REV of
    /// `ostrya rev-parse` states.
    #[arg(long, value_name = "REV")]
    to: Option<String>,
    /// The target revision, if --to is absent.
    ///
    /// A revision chain is also valid, as the REV of `ostrya rev-parse`
    /// states.
    #[arg(value_name = "TO")]
    to_positional: Option<String>,
    /// Generate only if the repository has no superblock for the delta.
    ///
    /// If the superblock exists, the command prints `Delta <name> already
    /// exists.` and exits 0. The check reads the `deltas/` tree of the
    /// repository, also with --output-dir or --filename.
    #[arg(short = 'n', long)]
    if_not_exists: bool,
    /// Write the superblock to PATH and the parts to the directory of PATH.
    ///
    /// The command does not create the directory. It refuses a PATH that names
    /// a directory, or whose last component is empty, `.`, `..`, or a part
    /// file name such as `0`. This option conflicts with --output-dir.
    #[arg(long, value_name = "PATH", conflicts_with = "output_dir")]
    filename: Option<PathBuf>,
    /// Send an object of this many decimal megabytes or more as a fallback.
    ///
    /// The size is the size of the uncompressed stream of the object: the file
    /// header and the content. A loose fallback goes outside the parts, and
    /// the receiver fetches it whole. The value is a whole number. A value of
    /// `0` turns fallbacks off for content objects.
    #[arg(long, value_name = "MB", default_value = "4", value_parser = parse_megabytes)]
    min_fallback_size: u64,
    /// The largest content size, in decimal megabytes, for a bspatch stream.
    ///
    /// A fixed limit of 64 KiB also applies, and the smaller limit decides.
    /// Both limits apply to the source object and to the target object.
    #[arg(long, value_name = "MB", default_value = "64", value_parser = parse_megabytes)]
    max_bsdiff_size: u64,
    /// Close a part before its payload passes this many decimal megabytes.
    ///
    /// A part that holds one large object can pass this size. The command
    /// refuses a value of `0`.
    #[arg(long, value_name = "MB", default_value = "32", value_parser = parse_megabytes)]
    max_chunk_size: u64,
    /// Emit no bspatch stream.
    ///
    /// The command splices the content that chunking cannot express.
    #[arg(long)]
    disable_bsdiff: bool,
    /// Set the superblock timestamp, in seconds since the Unix epoch.
    ///
    /// A fixed value makes the output reproducible. Without this option, the
    /// command uses the current time.
    #[arg(long)]
    timestamp: Option<u64>,
    /// Write the files of the delta to this directory.
    ///
    /// Without this option, the files go to `deltas/` of the repository. The
    /// command creates the directory if it is absent. The other content of the
    /// directory does not change, so part files of an earlier, longer delta
    /// stay.
    #[arg(long)]
    output_dir: Option<PathBuf>,
    /// Sign the generated delta with this key.
    ///
    /// The option can occur more than once. The --sign-type before the key
    /// selects its engine. The key is a base64 secret key for ed25519 and
    /// spki, and a KEY-ID for gpg, as for `ostrya sign`. An spki secret key is
    /// a PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a
    /// PKCS#1 DER of an RSA key, and its base64 can hold line breaks.
    #[arg(long = "sign")]
    sign: Vec<String>,
    /// The signature engine of the --sign and --keys-file keys after it.
    ///
    /// The names are `ed25519`, `spki`, and `gpg`, and the command refuses any
    /// other name. Each key takes the engine of the nearest --sign-type before
    /// it on the command line. A key before the first --sign-type takes
    /// `ed25519`. The option can occur more than once, and each occurrence
    /// needs a key of its own: a key after it and before the next
    /// --sign-type.
    #[arg(short = 's', long = "sign-type", value_name = "NAME")]
    sign_type: Vec<String>,
    /// Read signing keys from a file.
    ///
    /// For ed25519, the file has base64 secret keys, one per line, as for
    /// `ostrya sign`. For spki, each line is the base64 of one secret key: a
    /// PKCS#8 DER, a SEC1 DER that names the P-256 or the P-384 curve, or a
    /// PKCS#1 DER of an RSA key. A line ends at LF
    /// or CRLF, and the last line can have no line end. The command refuses an
    /// empty spki file, an empty line, and a line with white space. Each key
    /// adds one signature. The --sign-type before the file selects its
    /// engine. The option can occur more than once, and the command reads
    /// every file. The gpg engine refuses this option.
    #[arg(long)]
    keys_file: Vec<PathBuf>,
    /// Attach the X.509 certificate chain of FILE to the spki signatures of
    /// the run.
    ///
    /// FILE holds the PEM `CERTIFICATE` blocks of one chain: the leaf
    /// certificate first, then the intermediate certificates. The key of the
    /// leaf certificate must be the key of an spki secret key of the run.
    /// Each signature of that key carries the chain in the detached-metadata
    /// key `ostrya.x509.chains`. The command does not append a chain that the
    /// array already holds. The option can occur more than once, and does not
    /// take the engine of a --sign-type. FILE is a regular file of at most 1
    /// MiB, with at most 8 certificates of at most 64 KiB each, and the array
    /// holds at most 16 chains. The command validates no chain. It refuses a
    /// chain whose leaf key is not the key of an spki secret key of the run,
    /// and it then writes nothing. A build without the spki engine refuses
    /// the option. This option is an extension of ostrya.
    #[arg(long = "x509-chain", value_name = "FILE")]
    x509_chain: Vec<PathBuf>,
    /// Attach the X.509 CRLs of FILE to the spki signatures of the run.
    ///
    /// FILE holds PEM `X509 CRL` blocks. Each spki signature of the run
    /// carries the CRLs in the detached-metadata key `ostrya.x509.crls`. The
    /// command does not append a CRL that the array already holds. The option
    /// can occur more than once. FILE is a regular file of at most 1.5 MiB,
    /// with CRLs of at most 1 MiB each, and the array holds at most 16 CRLs.
    /// The command checks no signature of a CRL. It refuses the option in a
    /// run with no spki secret key. A build without the spki engine refuses
    /// the option. This option is an extension of ostrya.
    #[arg(long = "x509-crl", value_name = "FILE")]
    x509_crl: Vec<PathBuf>,
    /// The GnuPG home directory where gpg resolves signing keys.
    ///
    /// Only the gpg engine reads it.
    #[arg(long)]
    gpg_homedir: Option<PathBuf>,
    /// Rebuild the index cache after the delta is generated.
    ///
    /// The rebuild covers the deltas under the `deltas/` tree of the
    /// repository, so the command refuses this switch with --output-dir or
    /// --filename.
    #[arg(long)]
    reindex: bool,
    /// Carry the parts in the superblock and write no part file.
    ///
    /// The parts count toward the superblock limit of 128 MiB. If the
    /// superblock passes this limit, the command fails before it writes the
    /// superblock.
    #[arg(long)]
    inline: bool,
    /// The byte order of the superblock size fields: `l` or `B`.
    ///
    /// `l` is little-endian, and `B` is big-endian. Without this option, the
    /// byte order is the host order. The command refuses any other value. If
    /// the option occurs more than once, the last value wins.
    #[arg(
        long = "set-endianness",
        value_name = "ENDIAN",
        overrides_with = "set_endianness"
    )]
    set_endianness: Option<String>,
    /// Swap the byte order from the host order, or from --set-endianness.
    #[arg(long, overrides_with = "swap_endianness")]
    swap_endianness: bool,
    /// The engine of each key, from the --sign-type values.
    #[arg(skip)]
    key_types: KeyTypes,
}

/// The options of a command that reads or writes a bucket repository at an
/// `s3://` address.
///
/// Each option wins over the key of the remote with its name, and over the
/// environment and the shared AWS files. A command refuses each option for
/// an address that is not `s3://`.
#[cfg(feature = "s3")]
#[derive(Args, Default)]
struct S3Args {
    /// The region of the signature of each request to the S3 server.
    ///
    /// It wins over the `s3-region` key of the remote, over `AWS_REGION` and
    /// `AWS_DEFAULT_REGION`, and over the `region` of the AWS profile. The
    /// default is `us-east-1`. The command refuses this option for an
    /// address that is not `s3://`.
    #[arg(long, value_name = "REGION")]
    s3_region: Option<String>,
    /// The `http://` or `https://` URL of the S3 server, with no path.
    ///
    /// It wins over the `s3-endpoint` key of the remote, over
    /// `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL`, and over the endpoint of
    /// the AWS profile. Without each of them, the server is AWS. An `http://`
    /// URL needs --allow-cleartext-credentials. The command refuses this
    /// option for an address that is not `s3://`.
    #[arg(long, value_name = "URL")]
    s3_endpoint: Option<String>,
    /// The addressing style of the bucket: `path` or `virtual`.
    ///
    /// `path` puts the bucket in the path of each request, and `virtual` puts
    /// it in the host name. The option wins over the `s3-addressing` key of
    /// the remote and over the `addressing_style` of the AWS profile. The
    /// default is `virtual` for AWS and `path` for a set server. A bucket
    /// name that holds a `.` gets `path` by default. The command refuses this
    /// option for an address that is not `s3://`.
    #[arg(long, value_name = "STYLE", value_parser = ["path", "virtual"])]
    s3_addressing: Option<String>,
    /// The profile of the shared AWS files.
    ///
    /// It wins over the `s3-profile` key of the remote and over
    /// `AWS_PROFILE`. A profile that this option or the key names skips the
    /// key pair, the region, and the endpoint of the environment. The
    /// default profile is `default`. The command refuses this option for an
    /// address that is not `s3://`.
    #[arg(long, value_name = "PROFILE")]
    s3_profile: Option<String>,
}

#[cfg(feature = "s3")]
impl S3Args {
    /// Returns the name of the first option that is set, or `None` if no
    /// option is set.
    fn first_set(&self) -> Option<&'static str> {
        [
            ("--s3-region", self.s3_region.is_some()),
            ("--s3-endpoint", self.s3_endpoint.is_some()),
            ("--s3-addressing", self.s3_addressing.is_some()),
            ("--s3-profile", self.s3_profile.is_some()),
        ]
        .into_iter()
        .find(|(_, set)| *set)
        .map(|(name, _)| name)
    }

    /// Moves the options into the S3 fields of `overrides`.
    fn apply(self, overrides: &mut ostrya::endpoint::EndpointOverrides) {
        overrides.s3_region = self.s3_region;
        overrides.s3_endpoint = self.s3_endpoint;
        overrides.s3_addressing = self.s3_addressing;
        overrides.s3_profile = self.s3_profile;
    }
}

/// The S3 options of a command that has no other HTTP credential, with the
/// permission of an `http://` S3 server.
#[cfg(feature = "s3")]
#[derive(Args)]
struct S3AccessArgs {
    #[command(flatten)]
    s3: S3Args,
    /// Send the signature of each request to an `http://` S3 server.
    ///
    /// The signature is a credential. Without this switch, the command
    /// refuses an `http://` S3 server before any request. Use it for a
    /// server on a loopback address or behind a proxy that terminates TLS. No
    /// key of the remote sets this switch. The command refuses it for an
    /// address that is not `s3://`.
    #[arg(long)]
    allow_cleartext_credentials: bool,
}

#[cfg(feature = "s3")]
impl S3AccessArgs {
    /// Returns the name of the first option that is set, or `None` if no
    /// option is set.
    fn first_set(&self) -> Option<&'static str> {
        self.s3.first_set().or(self
            .allow_cleartext_credentials
            .then_some("--allow-cleartext-credentials"))
    }

    /// Returns the endpoint overrides of the options.
    fn into_overrides(self) -> ostrya::endpoint::EndpointOverrides {
        let mut overrides = ostrya::endpoint::EndpointOverrides {
            allow_cleartext_credentials: self.allow_cleartext_credentials,
            ..Default::default()
        };
        self.s3.apply(&mut overrides);
        overrides
    }

    /// Returns the endpoint overrides of the options for a pull of `remote`
    /// from an address of the kind `kind`, as
    /// [`pull_address_kind`](ostrya::endpoint::pull_address_kind) reads it.
    ///
    /// If an option is set and the address of the pull is an HTTP, an ssh, or
    /// a valid `file://` address, the process exits with an error that names
    /// the option. An address that the address rules refuse, `kind` `None`,
    /// keeps the options, so that the resolver states its refusal.
    fn pull_overrides(
        self,
        remote: &str,
        kind: Option<ostrya::endpoint::AddressKind>,
    ) -> ostrya::endpoint::EndpointOverrides {
        if let Some(name) = self.first_set()
            && kind.is_some_and(|kind| kind != ostrya::endpoint::AddressKind::S3)
        {
            exit_error(&format!(
                "{name} applies to an s3:// address, and the pull address of remote \
                 '{remote}' is not one"
            ));
        }
        self.into_overrides()
    }
}

#[derive(Args)]
struct PullArgs {
    /// Fetch from this address, an HTTP URL, an ssh address, an `s3://`
    /// address, or the `file://` address of a local repository.
    ///
    /// The address replaces the configured `pull-url` or `url` of the remote.
    /// An address that starts with `ssh://`, or that holds no `://` and does
    /// not start with `file:` in ASCII letters of either case, is an ssh
    /// address. `file://PATH` is the address of the local repository at the
    /// absolute path PATH. `s3://BUCKET[/PREFIX]` is
    /// the address of a bucket repository in an S3 bucket, which the pull
    /// reads with signed requests.
    /// A build without the feature `s3` refuses it. With this option, a pull
    /// can use a remote that the config
    /// does not describe. The config gives no keys for such a remote, and
    /// `gpg-verify` keeps its default of true. So the pull requires a GPG
    /// signature on the commits, as --gpg-verify states, unless the command
    /// line states its own signature policy, for example --gpg-verify=false.
    #[arg(long)]
    url: Option<String>,
    /// Pull refs of the collection ID from each remote that serves it.
    ///
    /// The candidates are the remotes whose `collection-id` key is ID or
    /// whose `mirrored-collection-ids` key holds ID, in the order of the
    /// config. If no remote has ID in either key, the command fails. The
    /// command reads both keys of each remote. A `collection-id` value with a
    /// malformed escape sequence in any remote fails the command, and a value
    /// that breaks the collection-id rule does not. A
    /// `mirrored-collection-ids` value that breaks a rule of that key in any
    /// remote fails the command. With this option, each operand is a ref of
    /// the collection, REF or @ID:REF, and the command takes no REMOTE. An
    /// operand can also be a commit operand of the collection: CHECKSUM,
    /// REF@CHECKSUM, or @ID:REF@CHECKSUM. An operand @C:REF of another
    /// collection C is refused before the first request. With no ref, the pull takes each ref of the
    /// collection that a candidate lists, and fails if no candidate lists a
    /// ref. The pull asks
    /// each candidate for the commit of each ref, through the ref listing of
    /// the server or else through its summary. Under `gpg-verify-summary` or
    /// `sign-verify-summary`, it reads the refs from the verified summary
    /// alone. A candidate at an `s3://` address is a bucket repository: the
    /// pull reads its refs from its summary alone. In a pull with no operand
    /// or with an operand that is not a commit operand, the pull skips a
    /// bucket repository with no summary. A build without the feature `s3`
    /// refuses an `s3://` candidate, and the pull fails before its first
    /// request. The S3
    /// settings of each candidate come from the config, and the command
    /// refuses the `--s3-*` options. It refuses --allow-cleartext-credentials
    /// if the pull address of a candidate is an HTTP, an ssh, or a valid
    /// `file://` address.
    /// A candidate whose `pull-url`, or else `url`, is `file://PATH` is a
    /// local repository: the pull reads the repository at PATH through the
    /// file system, as `pull-local` does, and the file permissions are the
    /// access. PATH is an absolute path, as written. A host part, an empty
    /// path, a `file:` address with no `//`, `%`, `?`, and `#` are errors,
    /// and the pull fails before its first request. The
    /// pull also refuses --http-header, --network-retries above 0, and the
    /// low-speed options with a local candidate. For
    /// each ref, it selects the candidate with the newest commit, and a tie
    /// goes to the first candidate in the config. For a commit operand, the
    /// pull asks the candidates in the order of the config for the commit,
    /// and takes the first candidate that serves it. If each operand is a
    /// commit operand, the pull reads no ref listing and no summary of a
    /// candidate. A candidate that fails to
    /// answer is skipped with a warning. A listed ref whose name fails the
    /// ref-name rule is skipped with a warning. The pull from each selected
    /// candidate is a pull of its own, so a failure of a later candidate
    /// keeps the refs of the earlier ones. The keys of the selected candidate
    /// apply. If the keys of a `file://` candidate check the signatures of
    /// the commits or of the summary, the pull runs as with --untrusted: it
    /// hashes each commit that it reads for the checks and the walk of the
    /// chain, each dirtree that the walk of the tree reads from the
    /// candidate, and each object that it imports, and compares the result
    /// with the name of the object. A signature covers the commit or the summary
    /// alone. The commit names its tree, so each imported object is an object
    /// of the tree of the verified commit.
    /// Each commit must be bound to ID. If a commit has a ref binding, the
    /// binding must hold the ref. The pull writes `refs/mirrors/ID/REF`. If
    /// the `collection-id` of this repository is ID, the pull writes
    /// `refs/heads/REF`. The timestamp check reads the same ref.
    /// If the pull fetched nothing and imported objects, the statistics line
    /// has the form of `pull-local`. If the pull fetched objects, and the
    /// local candidates imported objects and fetched nothing, the command
    /// prints two lines. The first line has the form of a fetch. The second
    /// line has the form of `pull-local` and gives the counts of the local
    /// candidates. The content written of the two lines adds up to the
    /// content written of the pull. Each other pull prints one line in the
    /// form of a fetch.
    #[arg(
        long,
        value_name = "ID",
        conflicts_with_all = ["url", "mirror", "disable_verify_bindings"]
    )]
    collection: Option<String>,
    /// Write the pulled refs in the collections of the remote, not under
    /// `refs/remotes/`.
    ///
    /// A ref REF is the ref @ID:REF if the summary of the remote states the
    /// collection id ID. The pull writes it to `refs/mirrors/ID/REF`, or to
    /// `refs/heads/REF` if the `collection-id` of this repository is ID, and
    /// the commit must be bound to ID. If the remote serves no summary, or
    /// its summary states no collection id, the pull writes
    /// `refs/heads/REF`. A ref @ID:REF keeps its collection. A commit operand
    /// REF@CHECKSUM writes `refs/heads/REF`, and @ID:REF@CHECKSUM keeps its
    /// collection.
    ///
    /// If no ref is named, the pull takes every ref that the summary of the
    /// remote lists, in its ref list and in its collection map, and fails if
    /// the remote serves no summary. This pull also copies the `summary` and
    /// `summary.sig` of the remote to this repository. If the remote has no
    /// `summary.sig`, the `summary.sig` of this repository stays as it is. A
    /// pull of named refs copies no summary. Under `auto-update-summary`, the
    /// pull keeps this copy and does not write the summary again.
    #[arg(long)]
    mirror: bool,
    /// The number of parents of each pulled commit to follow.
    ///
    /// 0 takes the commit alone, and -1 takes the whole ancestry on the
    /// remote. The pull follows the chain of each ref separately. The command
    /// refuses a value less than -1.
    #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
    depth: i32,
    /// Fetch only the commit objects, and mark each commit partial.
    ///
    /// The pull walks no tree and takes no static delta. With a revision
    /// chain operand, the pull fetches the commit objects of the path alone.
    #[arg(long)]
    commit_metadata_only: bool,
    /// Fetch only the part of the tree of each commit under this path.
    ///
    /// PATH is an absolute path, and the command refuses a value that does
    /// not start with `/`. The option can occur more than once, and the pull
    /// takes the union. The pull marks each commit partial, and a later pull
    /// without this option completes the commit. Into an `archive`
    /// repository, the pull takes no static delta, unless
    /// --require-static-deltas is given. From a remote or a candidate at a
    /// `file://` address, the pull takes a static delta only with
    /// --require-static-deltas, as `pull-local` does.
    #[arg(long = "subpath", value_name = "PATH")]
    subpath: Vec<String>,
    /// Verify the checksum of every object.
    ///
    /// A pull over HTTP, over ssh, or from an `s3://` address hashes each
    /// object that it stores, and compares the result with the name of the
    /// object, with or without this switch. For a remote at a `file://`
    /// address, with or without --collection, this switch makes the pull
    /// hash each object that it imports. Without this switch, and if the keys
    /// of the remote and the verify options check no signature, the pull
    /// links, clones, or copies an object with no hash. An object that the pull writes again in another
    /// form always gets a hash.
    #[arg(long)]
    untrusted: bool,
    /// A switch of the `ostree` command that this pull accepts and ignores.
    ///
    /// The pull still verifies the checksum of every fetched object, so a
    /// corrupt object fails the pull.
    #[arg(long)]
    http_trusted: bool,
    /// Refuse regular files with mode bits outside 0775.
    ///
    /// A world-writable, setuid, setgid, or sticky file fails the pull. A
    /// symlink passes. The check applies to the loose objects and to the
    /// objects that a static delta gives.
    #[arg(long)]
    bareuseronly_files: bool,
    /// Do not check the ostree.ref-binding list of each pulled commit.
    ///
    /// Without this switch, the list must name the ref that the commit is
    /// pulled under, or the pull fails. A commit with no ostree.ref-binding
    /// key passes. The switch does not skip the collection-binding check of
    /// a ref @ID:REF or of a commit operand. A CHECKSUM operand gets no
    /// ref-binding check.
    #[arg(long)]
    disable_verify_bindings: bool,
    /// Copy each object from a localcache repository, and make no hardlink.
    ///
    /// The pull copies an object from a repository on another file system
    /// also without this switch.
    #[arg(long)]
    force_copy: bool,
    /// Look in this repository for an object before the network.
    ///
    /// The option can occur more than once, and the pull reads the
    /// repositories in the order given. It verifies the checksum of each
    /// object that it takes from them. Each path must be a repository, or the
    /// command fails before the pull sends a request.
    #[arg(short = 'L', long = "localcache-repo")]
    localcache_repo: Vec<PathBuf>,
    /// Do not sync anything that this pull writes.
    ///
    /// This switch changes no byte that the pull writes. It wins over
    /// --per-object-fsync.
    #[arg(long)]
    disable_fsync: bool,
    /// Sync the file of each content object when the pull stages it.
    ///
    /// The switch applies whatever `[core] per-object-fsync` says. The pull
    /// does not sync metadata objects one by one. --disable-fsync and
    /// `[core] fsync=false` win over this switch.
    ///
    /// On macOS the switch has no effect, because with fsync on the pull syncs
    /// each regular file that it writes for an object, a metadata object
    /// included. ostrya-config(1) states the key.
    #[arg(long)]
    per_object_fsync: bool,
    /// Send NAME=VALUE as an HTTP header with every request.
    ///
    /// The option can occur more than once. The value splits at its first
    /// `=`, and the command refuses an empty NAME. A pull over ssh refuses
    /// this option.
    #[arg(long = "http-header", value_name = "NAME=VALUE", value_parser = parse_http_header)]
    http_header: Vec<(String, String)>,
    /// The number of fetches to keep in flight (default: 8).
    #[arg(long, value_name = "N")]
    max_outstanding_fetcher_requests: Option<usize>,
    /// The number of repeats after a retryable failure (default: 5).
    ///
    /// Each repeat goes through the round of mirrors again, from the first
    /// mirror. A 404 gets no repeat. If a body fails in transit, the pull
    /// fetches it again from the start, and each refetch uses one repeat. The
    /// pull waits 250 milliseconds before the first repeat, and doubles the
    /// wait up to 2 seconds. A pull over ssh refuses a value above 0.
    #[arg(long, value_name = "N")]
    network_retries: Option<u32>,
    /// Retry nothing, whatever the value of --network-retries.
    ///
    /// The switch wins in either order of the two options. A pull over ssh
    /// accepts it, because a pull over ssh never sends a request again.
    #[arg(long)]
    disable_retry_on_network_errors: bool,
    /// The lowest rate in bytes per second of a transfer (default: 1000).
    ///
    /// If the rate of a transfer stays at N bytes per second or less for
    /// --low-speed-time-seconds, the transfer fails as a retryable failure.
    /// The pull samples the rate once a second over the last five seconds. 0
    /// turns the check off, and a negative value keeps the default. The value
    /// is read as a C `int`, and a value that this reader refuses ends the
    /// command before the repository opens. A pull over ssh refuses a value
    /// of 0 or more.
    #[arg(long, value_name = "N", allow_hyphen_values = true)]
    low_speed_limit_bytes: Option<String>,
    /// The seconds that a transfer can stay at the lowest rate (default: 30).
    ///
    /// --low-speed-limit-bytes sets the lowest rate. 0 turns the check off,
    /// and a negative value keeps the default. The value is read as a C `int`,
    /// as the value of --low-speed-limit-bytes is. A pull over ssh refuses a
    /// value of 0 or more.
    #[arg(long, value_name = "N", allow_hyphen_values = true)]
    low_speed_time_seconds: Option<String>,
    /// The time between two redraws of the progress line (default: 1000 ms).
    ///
    /// FREQUENCY is in milliseconds. 0 and a negative value keep the default.
    /// The value is read as a C `int`, as the value of --low-speed-limit-bytes
    /// is. The progress line goes to standard output. If the output is not a
    /// terminal, the pull prints no progress line.
    #[arg(long, value_name = "FREQUENCY", allow_hyphen_values = true)]
    update_frequency: Option<String>,
    /// Refuse a fetched tip that is older than the current commit of its ref.
    ///
    /// The current commit is the commit that the ref names in this
    /// repository. A tip with an equal timestamp passes. A ref that this
    /// repository does not hold passes. For REF@CHECKSUM, the ref is the ref
    /// that the pull writes. The command refuses a CHECKSUM operand with this
    /// option, before the first request.
    #[arg(short = 'T', long)]
    timestamp_check: bool,
    /// Refuse a fetched tip that is older than the commit that REV names.
    ///
    /// The command resolves REV in this repository, so this repository must
    /// have the commit. REV can be a revision chain, as the REV of
    /// `ostrya rev-parse` states. A tip with an equal timestamp passes. The
    /// option conflicts with --timestamp-check.
    #[arg(long, value_name = "REV", conflicts_with = "timestamp_check")]
    timestamp_check_from_rev: Option<String>,
    /// Fetch every object loose, and ignore all static deltas of the remote.
    #[arg(long)]
    disable_static_deltas: bool,
    /// Refuse the pull if a missing commit has no static delta on the remote.
    ///
    /// A missing commit is a commit that this repository does not hold
    /// complete, an attachment of a pulled commit included. The pull also fails
    /// if the remote serves no summary, unless each operand is a commit
    /// operand. Such a pull requests the delta of a REF@CHECKSUM operand
    /// through the delta index of the commit if the `config` of the remote
    /// states `[core] indexed-deltas=true`, else by name. A CHECKSUM operand
    /// takes no delta, so the command refuses it before the first request,
    /// unless this repository holds the commit complete or
    /// --commit-metadata-only is given. For a revision chain, also with a
    /// CHECKSUM head, the option applies to the final commit of the path and
    /// to its attachments alone.
    /// The final commit takes the delta from the old final commit, the final
    /// commit of the same entries below the commit that the local ref of the
    /// head names before the pull, or from another commit that this
    /// repository holds complete. It takes no delta from scratch. Such a
    /// delta counts only if this repository holds the old final commit
    /// complete, and the pull then fetches the final commit loose. The option
    /// conflicts with --disable-static-deltas.
    #[arg(long, conflicts_with = "disable_static_deltas")]
    require_static_deltas: bool,
    /// Require a GPG signature on the commits that the pull carries.
    ///
    /// Without this option, the `gpg-verify` key of the remote applies, and
    /// its default is true. `--gpg-verify` requires a signature, and
    /// `--gpg-verify=false` requires none. The pull checks no signature of an
    /// attachment, unless the attachment is also a target, a parent that
    /// --depth takes, or a commit of a chain of static deltas. The trusted keys
    /// are `<remote>.trustedkeys.gpg` of the repository, or, when that file is
    /// absent, of the remotes directory of the repository, and the keyrings
    /// that the `gpgkeypath` key of the remote names. When neither
    /// `<remote>.trustedkeys.gpg` exists, the global trusted keyrings take part
    /// too. If the remote has the key `trust`, the keys of the commits come
    /// from its trust group (see ostrya-config(1)). The command then refuses
    /// `--gpg-verify`, and `--gpg-verify=false` turns off the GPG check of the
    /// group.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    gpg_verify: Option<bool>,
    /// Require a GPG signature on the summary of the remote.
    ///
    /// Without this option, the `gpg-verify-summary` key of the remote
    /// applies, and its default is false. `--gpg-verify-summary` requires a
    /// signature, and `--gpg-verify-summary=false` requires none. If a
    /// signature is required and the remote has no `summary` or no
    /// `summary.sig`, the pull fails. A pull whose operands are all commit
    /// operands reads no summary, so the option has no effect on it.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    gpg_verify_summary: Option<bool>,
    /// Require an ed25519 or spki signature on the pulled commits.
    ///
    /// Without this option, the `sign-verify` key of the remote applies, and
    /// its default is off. `--sign-verify` requires a signature and selects
    /// every engine of this build. `--sign-verify=false` requires none. A
    /// valid signature of one engine is sufficient. The pull checks no
    /// signature of an attachment, unless the attachment is also a target, a
    /// parent that --depth takes, or a commit of a chain of static deltas. The
    /// trusted keys come from the `verification-<engine>-key` and
    /// `verification-<engine>-file` keys of the remote, and from the system
    /// key store. If the remote has the key `trust`, the keys of the commits
    /// come from its trust group (see ostrya-config(1)). The command then
    /// refuses `--sign-verify`, and `--sign-verify=false` turns off the
    /// sign-api check of the group.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    sign_verify: Option<bool>,
    /// Require an ed25519 or spki signature on the summary of the remote.
    ///
    /// Without this option, the `sign-verify-summary` key of the remote
    /// applies, and its default is off. `--sign-verify-summary` requires a
    /// signature and selects every engine of this build.
    /// `--sign-verify-summary=false` requires none. A pull whose operands are
    /// all commit operands reads no summary, so the option has no effect on
    /// it.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    sign_verify_summary: Option<bool>,
    #[cfg(feature = "s3")]
    #[command(flatten)]
    s3: S3AccessArgs,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The remote to pull from, a `[remote "<name>"]` section of the config.
    ///
    /// The remote name is also the prefix of the written refs,
    /// `refs/remotes/<name>/`. Without --collection, the operand is required,
    /// and the command refuses a pull with no remote. With --collection, this
    /// operand is the first ref of the collection.
    remote: Option<String>,
    /// The refs to pull.
    ///
    /// With none, the pull takes every ref that the summary of the remote
    /// lists with --mirror. Else it takes the configured `branches` of the
    /// remote and the refs of the summary that the `pull-branches` key of
    /// the remote selects. The pull looks up each
    /// ref in the summary of the remote. If the summary does not list the ref,
    /// the pull reads `refs/heads/<ref>` of the remote, with no summary check.
    /// Under gpg-verify-summary or sign-verify-summary, the pull reads no ref
    /// file, and a ref that the summary does not list fails the pull. With
    /// --collection, these are the other refs of the collection.
    ///
    /// A ref is REF or @ID:REF, the ref REF of the collection ID. One pull
    /// takes both forms, and the refs of more than one collection. The
    /// command refuses REMOTE:REF and a `^` suffix before the first request.
    /// The pull looks up @ID:REF in the summary: in the ref list if the
    /// summary states the collection id ID, else in its collection map. If
    /// the summary does not list the ref, and the pull makes no summary
    /// check, the pull reads `refs/heads/REF` of
    /// the remote if the `[core] collection-id` of the `config` file that the
    /// remote serves is ID, else `refs/mirrors/ID/REF`. If the remote serves
    /// no `config` file, or the file has no `collection-id`, the pull uses
    /// the collection id of the summary in its place. The pull writes
    /// `refs/mirrors/ID/REF`, or `refs/heads/REF` if the `collection-id` of
    /// this repository is ID. The
    /// commit must be bound to ID, also with --disable-verify-bindings. The
    /// ref-binding check reads REF.
    ///
    /// An operand can also name a commit by its checksum, 64 lowercase hex
    /// characters. Such a commit operand is CHECKSUM, REF@CHECKSUM, or
    /// @ID:REF@CHECKSUM. The pull fetches the commit, and reads no summary
    /// entry and no ref file of the remote for it. CHECKSUM writes no ref and
    /// gets no ref-binding check. Without --collection, if the
    /// `[remote "REMOTE"]` section has the key `collection-id`, the commit of
    /// CHECKSUM must be bound to that collection id, also with
    /// --disable-verify-bindings. Without --mirror, REF@CHECKSUM writes the
    /// ref that REF writes. Under --mirror, REF@CHECKSUM writes
    /// `refs/heads/REF`. @ID:REF@CHECKSUM writes the ref that @ID:REF writes.
    /// The ref-binding check reads REF. Without --collection, the
    /// commit of REF@CHECKSUM must be bound to the `collection-id` of this
    /// repository, also with --disable-verify-bindings. If this repository
    /// has no `collection-id`, the commit must have no collection binding.
    /// If each operand is a commit operand, the pull reads no summary. The
    /// command refuses an operand with an `@` after its first character that
    /// does not end in `@` and 64 lowercase hex characters, before the first
    /// request.
    ///
    /// An operand named two times counts one time. With --collection, REF and
    /// @ID:REF count as one operand, and REF@CHECKSUM and @ID:REF@CHECKSUM
    /// with one checksum count as one operand. The command refuses two
    /// different operands that write one ref, also REF beside REF@CHECKSUM,
    /// before it reads a ref file or an object.
    ///
    /// An operand can also be a revision chain: REF, @ID:REF, or a commit
    /// operand, then one or more entries, each after a `#`. An example is
    /// `REF#release/appliance#role/mp`. Each entry is the name of an
    /// attachment in field 2 of the commit before it. The pull fetches the
    /// commit object and the detached metadata of each commit of the path.
    /// The base commit gets the checks of a ref, and the pull writes the ref
    /// of the head at the base commit. Then the pull fetches the tree of the
    /// final commit, and each of its attachments, with their attachments, as
    /// a pull of a ref does. The final commit takes the static delta from the
    /// final commit of the same entries below the commit that the local ref
    /// of the head names before the pull, and its attachments pair below
    /// that commit. The base commit and the commits between stay partial
    /// with no tree and no static delta, and the pull fetches no other
    /// attachment. A commit that this repository holds complete before the
    /// pull stays complete. A commit that another operand fetches complete
    /// becomes complete, with the rules of that operand. With
    /// --commit-metadata-only, the pull fetches the commit objects of the
    /// path alone, and each commit of the path that this repository does not
    /// hold complete stays partial. After the pull,
    /// `rev-parse REMOTE:REF#ENTRY...` prints the final commit of the path.
    /// Operands with the same text before the first `#` count as one ref, and
    /// REF beside REF#ENTRY fetches the commit of REF complete.
    /// REF@CHECKSUM#ENTRY... and CHECKSUM#ENTRY... take the path from that
    /// commit, with no read of the ref of the remote. The command refuses a
    /// revision chain with a --depth other than 0, and with --subpath, before
    /// the first request.
    ///
    /// With --collection, the pull selects the candidate for the head of a
    /// revision chain as for a ref, and takes each commit of the path, the
    /// final commit, and its attachments from that candidate alone, and from
    /// each --localcache-repo. If that candidate does not hold a commit of the
    /// path, the pull fails, and asks no other candidate. @ID:REF@CHECKSUM#ENTRY... takes the path from the
    /// first candidate that serves the commit. After the pull,
    /// `rev-parse @ID:REF#ENTRY...` prints the final commit of the path.
    refs: Vec<String>,
}

#[cfg(feature = "receive")]
#[derive(Args)]
struct ReceiveArgs {
    /// The client name of the session, in place of `LOGNAME`.
    ///
    /// The session selects the client group that carries the item
    /// `ssh:NAME`. NAME is not empty, holds no control character, and does
    /// not start or end with white space. The option is safe only under a
    /// forced `command=` in `authorized_keys`, because a user with a shell
    /// can give any name.
    #[arg(long, value_name = "NAME")]
    client: Option<String>,
    /// Read one one-way stream from standard input, or from the file of
    /// --input, into the repository.
    ///
    /// `ostrya send --one-way` writes the stream. The option conflicts with
    /// --client.
    #[arg(long, conflicts_with = "client")]
    one_way: bool,
    /// Accept the remote refs of REMOTE, each `REMOTE:NAME`. The option is
    /// repeatable, and `*` accepts the remote refs of each remote.
    ///
    /// REMOTE is `*`, or a remote name: one or more alphanumeric characters,
    /// `-`, `_`, and `.`, that starts with an alphanumeric character or `_`.
    /// A remote ref takes the rules of a plain ref: a fast-forward update,
    /// and the keys of --trust. Without a value that covers its remote, an
    /// update of a remote ref gets `ref-denied`. The option needs --one-way.
    #[arg(
        long = "allow-remote",
        value_name = "REMOTE",
        requires = "one_way",
        value_parser = parse_allow_remote
    )]
    allow_remote: Vec<ostrya::ReceivePattern>,
    /// Accept the refs of the collection ID, each `@ID:NAME`. The option is
    /// repeatable.
    ///
    /// ID is one literal collection id. A ref of the collection takes the
    /// rules of a plain ref: a fast-forward update, and the keys of --trust.
    /// The receiver writes it under `refs/mirrors/ID/`. Without a value that
    /// names its collection, an update of a collection ref gets `ref-denied`.
    /// @ID:NAME of the collection id of this repository is the local ref NAME,
    /// and needs no value. The option needs --one-way.
    #[arg(
        long = "allow-collection",
        value_name = "ID",
        requires = "one_way",
        value_parser = parse_allow_collection
    )]
    allow_collection: Vec<ostrya::ReceivePattern>,
    /// Verify each new commit with the keys of the trust group
    /// `[ex-ostrya trust "NAME"]` (see ostrya-config(1)).
    ///
    /// The keys apply to each plain ref, to each remote ref of
    /// --allow-remote, and to each collection ref of --allow-collection. A
    /// commit that is the new value of a ref must pass the verification, and
    /// a commit with no signature gets `signature-required`. An attachment of
    /// a commit gets no verification of its own. Field 2 of the signed commit holds the checksum of each
    /// attachment, so the signature of the commit covers each attachment. A
    /// NAME that the config has no group for, and a bad group, end the
    /// command with one `error:` line and exit 1 before it reads its input.
    /// The option needs --one-way.
    #[arg(long, value_name = "NAME", requires = "one_way")]
    trust: Option<String>,
    /// Accept privileged content in a `bare` repository.
    ///
    /// Privileged content is a setuid or setgid mode bit, or the
    /// `security.capability` or `security.selinux` extended attribute.
    /// Without this option, a `bare` repository refuses it with
    /// `mode-refused`. In the other modes, the option changes nothing. The
    /// option needs --one-way.
    #[arg(long, requires = "one_way")]
    allow_privileged: bool,
    /// Do not check the `ostree.ref-binding` list of each new commit.
    ///
    /// Without this switch, the list of the new commit of each update must
    /// hold the name part of its ref, or the stream gets `binding-mismatch`.
    /// A commit with no `ostree.ref-binding` key passes. The switch skips no
    /// check of `ostree.collection-binding`: a commit bound to a collection
    /// other than the namespace of its ref, and a commit with no collection
    /// binding on a ref of another collection, still get `binding-mismatch`.
    /// In a repository with no collection id, the receive does not check the
    /// collection binding of a plain ref and of a remote ref. The option
    /// needs --one-way. Without --one-way, the key
    /// `disable-verify-bindings` of the client group applies.
    #[arg(long, requires = "one_way")]
    disable_verify_bindings: bool,
    /// Commit at the `Commit` frame of the stream.
    ///
    /// The command runs the commit checks when it has read the `Commit`
    /// frame, and it checks no byte after the frame. It can read bytes after
    /// the frame, and a later reader of the channel does not get them. Use
    /// this option on a channel that gives no end of input, for example a
    /// virtio-serial port. The option needs --one-way.
    #[arg(long, requires = "one_way")]
    stop_at_commit: bool,
    /// Read the stream from FILE in place of standard input.
    ///
    /// FILE is a regular file, a character device, for example
    /// `/dev/virtio-ports/NAME`, or a FIFO. The open of a FIFO waits until a
    /// writer opens it. A FILE that does not open ends the command with
    /// `error: FILE: REASON` and exit 1, before the command opens a
    /// transaction. The option needs --one-way.
    #[arg(long, value_name = "FILE", requires = "one_way")]
    input: Option<PathBuf>,
}

/// The words of the remote-name rule in a usage error.
#[cfg(any(all(feature = "send", feature = "push"), feature = "receive"))]
const REMOTE_NAME_RULE: &str = "a remote name is one or more alphanumeric characters, '-', '_', \
                                and '.', that starts with an alphanumeric character or '_'";

/// Reads a value of `receive --allow-remote` into the pattern `REMOTE:**`.
///
/// The value is `*` or a remote name that `valid_remote_name` accepts. A
/// remote name that the pattern refuses as a remote part gives the error of
/// the pattern.
#[cfg(feature = "receive")]
fn parse_allow_remote(text: &str) -> std::result::Result<ostrya::ReceivePattern, String> {
    if text != "*" && !ostrya::valid_remote_name(text) {
        return Err(format!("{REMOTE_NAME_RULE}, or '*'"));
    }
    ostrya::ReceivePattern::parse(&format!("{text}:**")).map_err(|err| err.to_string())
}

/// Reads a value of `receive --allow-collection` into the pattern `@ID:**`.
///
/// The value is one collection id of at most 255 bytes.
#[cfg(feature = "receive")]
fn parse_allow_collection(text: &str) -> std::result::Result<ostrya::ReceivePattern, String> {
    if !ostrya::is_valid_collection_id(text) {
        return Err(
            "a collection id is two or more elements split at '.', each of ASCII letters, \
             digits, and '_', that does not start with a digit, and at most 255 bytes"
                .to_owned(),
        );
    }
    ostrya::ReceivePattern::parse(&format!("@{text}:**")).map_err(|err| err.to_string())
}

#[cfg(feature = "send")]
#[derive(Args)]
struct SendArgs {
    /// The client name of the session, in place of `LOGNAME`.
    ///
    /// The session serves the refs of the client group that carries the item
    /// `ssh:NAME`. NAME is not empty, holds no control character, and does
    /// not start or end with white space. The option is safe only under a
    /// forced `command=` in `authorized_keys`, because a user with a shell
    /// can give any name.
    #[arg(long, value_name = "NAME")]
    client: Option<String>,
    /// Write the commits of the refspecs to standard output as one one-way
    /// stream.
    ///
    /// The stream carries each commit, the objects of its tree, and its
    /// detached metadata. It also carries the full set of attachments of each
    /// commit, with no ref update: each attachment that field 2 of the commit
    /// names, and each attachment of such an attachment, at each depth. It
    /// ends with a `Commit` frame that holds one ref update for each refspec.
    /// The stream carries no parent commit. The command does no negotiation,
    /// so it sends each object.
    ///
    /// Each update expects any state of the ref, so the receiver applies its
    /// own rules. A failure before the first byte writes nothing to standard
    /// output. A failure after the first byte ends the stream with `Abort`,
    /// and a receiver changes nothing. The option conflicts with --client.
    #[cfg(all(feature = "send", feature = "push"))]
    #[arg(long, conflicts_with = "client")]
    one_way: bool,
    /// Prefix each DST with REMOTE, so the receiver writes the remote ref
    /// REMOTE:DST.
    ///
    /// REMOTE is a remote name: one or more alphanumeric characters, `-`,
    /// `_`, and `.`, that starts with an alphanumeric character or `_`. The
    /// option needs --one-way.
    #[cfg(all(feature = "send", feature = "push"))]
    #[arg(
        long,
        value_name = "REMOTE",
        requires = "one_way",
        value_parser = parse_remote_name
    )]
    remote: Option<String>,
    /// Send the content objects deflated at LEVEL, 1 to 9.
    ///
    /// The value needs the `=` form, and --compress alone gives level 6.
    /// Without this option, the stream carries the content objects raw. With
    /// it, if this repository is an archive repository, the stream carries
    /// each stored content object as it is, whatever LEVEL is. The object
    /// keeps the zlib level that the repository wrote it with. The option
    /// needs --one-way.
    #[cfg(all(feature = "send", feature = "push"))]
    #[arg(
        long,
        value_name = "LEVEL",
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "6",
        value_parser = clap::value_parser!(u8).range(1..=9),
        requires = "one_way"
    )]
    compress: Option<u8>,
    /// Do not check the `ostree.ref-binding` list of the commit of each DST.
    ///
    /// A receiver whose rules check the list refuses such a stream with
    /// `binding-mismatch`, so the receiver also needs
    /// --disable-verify-bindings. The switch skips no check of
    /// `ostree.collection-binding`. The option needs --one-way.
    #[cfg(all(feature = "send", feature = "push"))]
    #[arg(long, requires = "one_way")]
    disable_verify_bindings: bool,
    /// The refspecs of --one-way, each `SRC[:DST]`. At least one refspec is
    /// required.
    ///
    /// SRC is a revision of this repository, and DST is the ref that the
    /// receiver sets to its commit: a local ref NAME, or @ID:NAME, the ref
    /// NAME of the collection ID. The command splits each refspec with the
    /// rule of `push`: DST is the last ref of the refspec, so `main:@X:a`
    /// sends `main` to `@X:a`. If SRC is a ref, DST defaults to the text of
    /// SRC. A SRC that is a checksum, or that has a `^` suffix, needs a DST.
    /// A one-way stream deletes no ref, so the command refuses `:DST`. SRC
    /// takes no revision chain: the command refuses a SRC with `#`.
    ///
    /// The command refuses a DST that is not NAME or @ID:NAME under the
    /// ref-name rule, which includes a DST with `^`. It also refuses a plain
    /// DST of 64 lowercase hex characters. Without --remote, the reason is
    /// that a revision reads such a name as a commit checksum. With --remote,
    /// the command refuses it by the refspec rule of `push`, and it refuses a
    /// DST @ID:NAME, because a remote ref has no collection.
    ///
    /// If the commit of a SRC has a ref binding, the binding must hold the
    /// name part of DST, unless --disable-verify-bindings is given. For a DST
    /// @ID:NAME, the commit must be bound to the collection ID, also with
    /// --disable-verify-bindings. Otherwise the command writes `error:
    /// binding-mismatch: MESSAGE` before it writes a byte, and exits 1.
    /// `ostrya commit -b BRANCH` binds the commit to BRANCH. The refspecs
    /// need --one-way.
    #[cfg(all(feature = "send", feature = "push"))]
    #[arg(requires = "one_way")]
    refspecs: Vec<String>,
}

/// Reads a value of `send --remote`.
#[cfg(all(feature = "send", feature = "push"))]
fn parse_remote_name(text: &str) -> std::result::Result<String, String> {
    if ostrya::valid_remote_name(text) {
        Ok(text.to_owned())
    } else {
        Err(REMOTE_NAME_RULE.to_owned())
    }
}

#[cfg(feature = "serve")]
#[derive(Args)]
struct ServeArgs {
    /// Listen on ADDR:PORT, an IP address and a port.
    ///
    /// Give the option once for each address. The options replace the whole
    /// `listen` key. Without the option and the key, the server listens on
    /// `127.0.0.1:8080`. Port 0 lets the kernel choose a port. The command
    /// refuses a host name. When all listeners are bound, the command writes
    /// the URL of each listener to standard output, one line each.
    #[arg(long, value_name = "ADDR:PORT")]
    listen: Vec<std::net::SocketAddr>,
    /// Serve HTTPS with the certificate chain in FILE, in PEM.
    ///
    /// The certificate needs a key, from --tls-key or from the `tls-key`
    /// key. ALPN selects HTTP/2 or HTTP/1.1. A relative FILE is relative to
    /// the working directory. The command reads FILE once, at start. It
    /// refuses a file that is not a regular file, and a file larger than
    /// 1 MiB.
    #[arg(long, value_name = "FILE")]
    tls_cert: Option<PathBuf>,
    /// The private key of the server certificate, in PEM.
    ///
    /// The key needs a certificate, from --tls-cert or from the `tls-cert`
    /// key. The command refuses an encrypted key, because it has no option
    /// for a passphrase. A relative FILE is relative to the working
    /// directory. The command reads FILE once, at start. It refuses a file
    /// that is not a regular file, and a file larger than 1 MiB.
    #[arg(long, value_name = "FILE")]
    tls_key: Option<PathBuf>,
    /// Verify client certificates against the CA certificates in FILE, in PEM.
    ///
    /// The CA needs a server certificate, from --tls-cert or from the
    /// `tls-cert` key, or a header of a forwarded certificate, from
    /// --trusted-proxy-client-cert or from the `trusted-proxy-client-cert`
    /// key. The CA verifies the certificate of the TLS handshake and the
    /// certificate that a trusted proxy forwards. A client that presents a
    /// certificate in the handshake must present one that the CA signed. A
    /// client that presents no certificate completes the handshake, and the
    /// other auth items identify it. A client certificate
    /// that the CA signed can match a `tls:*`, `tls:NAME`, or
    /// `tls-sha256:HEX` item of a client group. A relative FILE is relative
    /// to the working directory. The command reads FILE once, at start. It
    /// refuses a file that is not a regular file, and a file larger than
    /// 1 MiB.
    #[arg(long, value_name = "FILE")]
    tls_client_ca: Option<PathBuf>,
    /// Read the forwarding headers of a peer in the network CIDR.
    ///
    /// CIDR is ADDR/LEN or a bare ADDR. A network with host bits set is
    /// refused. Give the option once for each network. The options replace
    /// the whole `trusted-proxy` key. The option needs a header of the client
    /// address, from --trusted-proxy-header or from the
    /// `trusted-proxy-header` key. From a peer in such a network, the
    /// server reads the client address from that header, the
    /// scheme `https`, and a forwarded client certificate. It walks the hops
    /// of the header from the right, and skips each hop in a trusted network.
    /// The first other hop is the client address. A proxy in the list must
    /// set or remove these headers in each request. No option removes the
    /// key: to trust no peer, remove the key.
    #[arg(long, value_name = "CIDR", value_parser = parse_trusted_proxy)]
    trusted_proxy: Vec<ostrya::access::IpNet>,
    /// Read the client address of a request from a trusted proxy in HEADER.
    ///
    /// HEADER is `forwarded` for the `Forwarded` header of RFC 7239,
    /// `x-forwarded-for`, or `x-real-ip`. The server reads this one header.
    /// With `forwarded`, the `proto` of the client hop gives the scheme. With
    /// the other two, the rightmost value of `X-Forwarded-Proto` gives the
    /// scheme. The option needs a trusted network, from --trusted-proxy or
    /// from the `trusted-proxy` key. No option removes the key.
    #[arg(long, value_name = "HEADER", value_parser = parse_forwarded_header)]
    trusted_proxy_header: Option<ostrya::access::ForwardedHeader>,
    /// Read the client certificate of a request from a trusted proxy in the
    /// request header HEADER.
    ///
    /// HEADER is a header name: an HTTP token of RFC 9110, which is one or
    /// more ASCII letters, digits, and token characters. The value is a
    /// URL-escaped PEM
    /// certificate, as nginx `$ssl_client_escaped_cert` gives it, or a base64
    /// DER certificate, as HAProxy `ssl_c_der,base64` and Traefik
    /// `passTLSClientCert` give it. The client CA verifies the certificate,
    /// also on a plain HTTP listener. A value with more than one certificate,
    /// a value that does not parse, and a certificate that the CA does not
    /// verify get 403. The option needs a client CA and a trusted network,
    /// each from its option or its key. No option removes the key.
    #[arg(long, value_name = "HEADER", value_parser = parse_header_name)]
    trusted_proxy_client_cert: Option<String>,
    /// Read a PROXY protocol header, version 1 or 2, at the start of each
    /// connection.
    ///
    /// `--proxy-protocol` reads the header, and `--proxy-protocol=false`
    /// does not. The header comes before the TLS handshake, and its source
    /// address is the client address. The server closes a connection with
    /// no valid header, or with no header within 30 seconds, with no
    /// response. Each peer that can connect states its own client address
    /// in the header, so only the proxy must be able to reach the listener.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    proxy_protocol: Option<bool>,
    /// Take a bearer or Basic credential over plain HTTP.
    ///
    /// `--allow-cleartext-credentials` takes such a credential, and
    /// `--allow-cleartext-credentials=false` refuses it. Without the option
    /// and the key, the server answers 403 to such a request, also
    /// when a client group has the `anonymous` item, unless a trusted proxy
    /// states the scheme `https` (see --trusted-proxy). Use it for a server
    /// on a loopback address, or behind a proxy that terminates TLS and is
    /// not a trusted proxy. A read of the files of a pull takes the same
    /// rule.
    #[arg(long, require_equals = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    allow_cleartext_credentials: Option<bool>,
    /// Abort a push session that stays idle for SECONDS.
    ///
    /// A push session is idle when it has no request in progress, or when its
    /// request body delivers no byte. The value is a positive integer.
    /// Without the option and the key, the value is 300.
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    session_timeout: Option<u64>,
    /// Serve at most N push sessions at the same time.
    ///
    /// The value is a positive integer. Without the option and the key, the
    /// value is 16. A request that opens a session past this limit gets the
    /// HTTP status 503.
    #[arg(
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    max_sessions: Option<u64>,
    /// Let a push session send N object streams at the same time.
    ///
    /// The value is 1 to 31. Without the option and the key, the value is 4.
    /// The `HelloReply` of a session announces it. Over HTTP/2, the receive
    /// window of a stream is 2 MiB, and the window of a connection is N
    /// times 2 MiB.
    #[arg(
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..=31)
    )]
    parallel_uploads: Option<u32>,
    /// End a connection whose response waits more than SECONDS for the client.
    ///
    /// The response waits for the client to take its next bytes. If an HTTP/2
    /// client does not answer a ping within SECONDS, it also loses its
    /// connection. The value is a positive integer. Without the option and
    /// the key, the value is 60.
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    body_timeout: Option<u64>,
}

#[cfg(feature = "serve")]
impl ServeArgs {
    /// Returns the options as the server settings that they replace. An
    /// option that is not given is `None`.
    ///
    /// The path of a TLS option is a caller path, made absolute against the
    /// current directory. If the current directory cannot be read, the
    /// process ends with an error at exit 1.
    fn settings(self) -> ostrya::access::ServerSettings {
        use ostrya::access::ServerFile;

        let file = |option: &str, path: Option<PathBuf>| {
            absolute_option(option, path).map(ServerFile::Caller)
        };
        ostrya::access::ServerSettings {
            listen: (!self.listen.is_empty()).then_some(self.listen),
            tls_cert: file("--tls-cert", self.tls_cert),
            tls_key: file("--tls-key", self.tls_key),
            tls_client_ca: file("--tls-client-ca", self.tls_client_ca),
            trusted_proxy: (!self.trusted_proxy.is_empty()).then_some(self.trusted_proxy),
            trusted_proxy_header: self.trusted_proxy_header,
            trusted_proxy_client_cert: self.trusted_proxy_client_cert,
            proxy_protocol: self.proxy_protocol,
            allow_cleartext_credentials: self.allow_cleartext_credentials,
            session_timeout: self.session_timeout,
            max_sessions: self.max_sessions,
            parallel_uploads: self.parallel_uploads,
            body_timeout: self.body_timeout,
            ..ostrya::access::ServerSettings::default()
        }
    }
}

/// Reads a value of `--trusted-proxy`.
#[cfg(feature = "serve")]
fn parse_trusted_proxy(text: &str) -> std::result::Result<ostrya::access::IpNet, String> {
    ostrya::access::IpNet::parse(text).map_err(|err| err.to_string())
}

/// Reads a value of `--trusted-proxy-header`.
#[cfg(feature = "serve")]
fn parse_forwarded_header(
    text: &str,
) -> std::result::Result<ostrya::access::ForwardedHeader, String> {
    ostrya::access::ForwardedHeader::parse(text).map_err(|err| err.to_string())
}

/// Reads a value of `--trusted-proxy-client-cert`.
#[cfg(feature = "serve")]
fn parse_header_name(text: &str) -> std::result::Result<String, String> {
    if ostrya::access::is_header_name(text) {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "'{text}' is not a header name: one or more ASCII letters, digits, and the \
             characters !#$%&'*+-.^_`|~"
        ))
    }
}

#[cfg(feature = "push")]
#[derive(Args)]
struct PushArgs {
    /// The number of parents of each source commit to send.
    ///
    /// 0 sends the commit alone, and -1 sends the whole chain that this
    /// repository holds. The command refuses a value less than -1.
    ///
    /// Without this option, the push sends the chain back to the commit of the
    /// ref on the server. If the server does not have the ref, or the local
    /// chain does not have that commit, the push sends the source commit
    /// alone.
    #[arg(long, value_name = "N", allow_negative_numbers = true)]
    depth: Option<i32>,
    /// Update each ref whatever its state on the server.
    ///
    /// The push also asks the server to allow an update that is not a
    /// fast-forward. The server still refuses such an update unless the
    /// client group of the push has `w` and `d` on the ref.
    #[arg(long)]
    force: bool,
    /// Write each plain DST and each plain tag to the refs of the collection
    /// ID on the server.
    ///
    /// A plain DST or tag NAME becomes @ID:NAME. A DST or tag @ID:NAME stays.
    /// The command refuses a DST or tag @Y:NAME with Y other than ID, also a
    /// DST that defaults to a SRC @Y:NAME. It refuses an ID that fails the
    /// collection-id rule or is longer than 255 bytes. Each refusal comes
    /// before the command starts the transport.
    ///
    /// The server writes the refs of its own collection id under
    /// `refs/heads/`, and the refs of each other collection under
    /// `refs/mirrors/ID/`. The bindings of the source commits select no
    /// namespace.
    ///
    /// With --onto, the option applies to BRANCH and to each --tag, and does
    /// not change --bind-ref.
    ///
    /// With no refspec, the option keeps the local refs and the refs of
    /// `refs/mirrors/ID/` that `push-branches` selects, and drops each other
    /// selected ref.
    ///
    /// To a bucket repository, the `config` of the bucket takes the role of
    /// the server: @ID:NAME of the collection id of the bucket writes
    /// `refs/heads/NAME`, and each other ID writes `refs/mirrors/ID/NAME`,
    /// also in a bucket with no collection id.
    #[arg(long, value_name = "ID")]
    collection: Option<String>,
    /// Create the ref NAME on the server at the source commit.
    ///
    /// NAME is a local ref NAME of the server, or @ID:NAME, the ref NAME of
    /// the collection ID. The option can occur more than once. A tag is a ref
    /// update that expects no ref, also with --force. So a tag that exists
    /// gets ref-mismatch after the server reports its refs, and before the
    /// push sends an object. The refspecs that are not deletes must give one
    /// commit, and the `ostree.ref-binding` of that commit must hold the name
    /// part of each tag: `v1` for @ID:v1. NAME passes the ref-name rule, is
    /// not a remote ref, is not 64 lowercase hex characters if it is plain,
    /// and is not a DST. The name part of a tag @OWN:NAME is not 64
    /// lowercase hex characters either, where OWN is the collection id of
    /// the server. The client group of the push needs `t` or `w` on the
    /// tag in its namespace. With no refspec on the command line, the command
    /// refuses the option.
    ///
    /// With --onto, the server creates the tag at the new commit, and the
    /// `ostree.ref-binding` of that commit holds its name part. The tag is
    /// not BRANCH. A tag that exists also gets ref-mismatch before the push
    /// sends an object.
    #[arg(long = "tag", value_name = "NAME")]
    tags: Vec<String>,
    /// Do not check the `ostree.ref-binding` list of the commit of each DST
    /// and each tag.
    ///
    /// Without this switch, the list must hold the name part of each DST and
    /// of each tag, or the push fails before it starts the transport. A
    /// commit with no `ostree.ref-binding` key passes for a DST. A server
    /// then applies the key `disable-verify-bindings` of the client group of
    /// the push, and without the key it refuses such a commit. A bucket
    /// repository has no server check, so the switch alone skips the check.
    /// The switch skips no check of `ostree.collection-binding`. A ref that
    /// the push writes with the switch fails a pull without
    /// --disable-verify-bindings. The switch does not change a push with
    /// --onto.
    #[arg(long)]
    disable_verify_bindings: bool,
    /// Ask the server to commit the tree of REF onto the branch BRANCH.
    ///
    /// The push sends the objects of the tree of the local commit that the
    /// server does not have. The server then makes a new commit over the
    /// tree, moves BRANCH to it, and creates each --tag at it, in one
    /// transaction. The parent of the new commit is the commit of BRANCH on
    /// the server. The new commit takes the subject, the body, the metadata,
    /// the attachments (field 2), and the timestamp of the local commit. The
    /// push leaves out the local `ostree.ref-binding` and
    /// `ostree.collection-binding`, and the server writes the bindings of the
    /// namespace of BRANCH: the name parts of BRANCH and of each --tag, and
    /// each --bind-ref. The push does not check the bindings of the local
    /// commit.
    ///
    /// The push sends no parent, and no commit object and no detached
    /// metadata of the local commit, so no signature of the local commit
    /// reaches the server. The server signs the new commit with the keys of
    /// its own client group.
    ///
    /// The push sends each attachment of the full set that the server does
    /// not have: the commit object, the objects of its tree, and its detached
    /// metadata. It sends no supplement of the local commit.
    ///
    /// The client group needs `c` on BRANCH, and `t` or `w` on each --tag,
    /// each in its namespace. A server whose receive hooks take no server
    /// commit answers ref-denied. The push sends the server commit in one
    /// frame, which an ostrya server limits to 1 MiB. The reply names BRANCH
    /// and each --tag, and must also fit in one frame. The push checks the
    /// two frames against the limit of the server before it sends an object.
    ///
    /// BRANCH is a local ref NAME of the server, or @ID:NAME, the ref NAME of
    /// the collection ID. It passes the ref-name rule, is not a remote ref,
    /// and is not 64 lowercase hex characters if it is plain. The NAME of a
    /// BRANCH @OWN:NAME is not 64 lowercase hex characters either, where OWN
    /// is the collection id of the server. BRANCH and each
    /// --tag are in one namespace, after the server maps the refs of its own
    /// collection id to its local refs. The push refuses refs of two
    /// namespaces before it sends an object. With --onto, the command takes
    /// exactly one REF, a revision of this repository, and does not split it
    /// at `:`. REF can be a revision chain, as the REV of `ostrya rev-parse`
    /// states. The local commit must not be partial. --onto conflicts with
    /// --depth and --force.
    #[arg(long, value_name = "BRANCH", conflicts_with_all = ["depth", "force"])]
    onto: Option<String>,
    /// Bind the commit of --onto to NAME, and create no ref.
    ///
    /// The option can occur more than once. The `ostree.ref-binding` of the
    /// new commit holds each NAME. NAME passes the ref-name rule and has no
    /// `:`. The option needs --onto.
    #[arg(long = "bind-ref", value_name = "NAME", requires = "onto")]
    bind_refs: Vec<String>,
    /// Make the commit of --onto with no parent.
    ///
    /// If BRANCH exists on the server, the client group needs `c` and `d` on
    /// it, else the server answers non-fast-forward. The option needs --onto.
    #[arg(long, requires = "onto")]
    orphan: bool,
    /// Override the timestamp of the commit of --onto.
    ///
    /// The value is `@SECONDS` since the Unix epoch, or a date and time with
    /// a UTC offset (`2020-01-02T03:04:05Z`). Without this option, the new
    /// commit takes the timestamp of the local commit. The option needs
    /// --onto.
    #[arg(long, value_name = "TIMESTAMP", requires = "onto")]
    timestamp: Option<String>,
    /// Send the content objects deflated at LEVEL, 1 to 9.
    ///
    /// The value needs the `=` form, and --compress alone gives level 6.
    /// Without this option, the push sends the content objects raw. With it,
    /// if this repository is an archive repository, the push sends each stored
    /// content object as it is, whatever LEVEL is. The object keeps the zlib
    /// level that the repository wrote it with.
    #[arg(
        long,
        value_name = "LEVEL",
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "6",
        value_parser = clap::value_parser!(u8).range(1..=9)
    )]
    compress: Option<u8>,
    #[command(flatten)]
    connect: PushConnectArgs,
    #[cfg(feature = "s3")]
    #[command(flatten)]
    s3: S3Args,
    /// Remove the writer lock of another writer of a bucket repository.
    ///
    /// The push reads the lock, deletes it, and then takes its own lock. It
    /// writes the holder of the removed lock to standard error after a push
    /// that succeeds. Use it only when the holder is gone, for example after
    /// a crash: a writer whose lock is removed stops at its next check. The
    /// command refuses this option for an address that is not `s3://`, and
    /// with --onto.
    #[cfg(feature = "s3")]
    #[arg(long, conflicts_with = "onto")]
    break_lock: bool,
    // ostrya checks this operand after the repository resolves.
    /// The remote: a remote name, or an ssh, HTTP, or `s3://` address.
    /// Required.
    ///
    /// A value with a `:` or a `/` is an address:
    /// `ssh://[USER@]HOST[:PORT]/PATH`, `[USER@]HOST:PATH`, `http://`,
    /// `https://`, or `s3://BUCKET[/PREFIX]`. Each other value names a
    /// `[remote "<name>"]` section in the config of this repository. The push
    /// address of the section is its `push-url` key. If `push-url` is absent,
    /// a `url` key with an `http://` or `https://` address is the push
    /// address. The `url` key holds no `s3://` address.
    ///
    /// To an ssh address, the push runs the ssh client with the receive
    /// command on the remote side. To an HTTP address, the push sends its
    /// requests to the receive endpoint of `ostrya serve`. To an `s3://`
    /// address, the push writes the bucket repository at that address. A
    /// build without the feature `s3` refuses an `s3://` address.
    remote: Option<String>,
    /// The refspecs, each `SRC[:DST]`. At least one refspec is required,
    /// unless the section of REMOTE has the key `push-branches`.
    ///
    /// SRC is a revision of this repository, and DST is the ref of the server
    /// that takes its commit: a local ref NAME, or @ID:NAME, the ref NAME of
    /// the collection ID. If SRC is a ref, DST defaults to the text of SRC.
    /// A SRC that is a checksum, or that has a `^` suffix, needs a DST. `:DST`
    /// deletes the ref DST of the server. SRC takes no revision chain: the
    /// command refuses a SRC with `#`.
    ///
    /// DST is the last ref of the refspec. If the field before the last `:`
    /// starts with `@`, DST is @ID:NAME, else DST is the text after the last
    /// `:`. So `R:main:dst` sends the remote ref `R:main` to `dst`,
    /// `main:@X:a` sends `main` to `@X:a`, `@X:a:b` sends `@X:a` to `b`, and
    /// `:@X:a` deletes `@X:a`. A refspec with no `@` splits at its last `:`.
    ///
    /// The command refuses a DST that is not NAME or @ID:NAME under the
    /// ref-name rule, which includes a DST with `^`. It also refuses a plain
    /// DST of 64 lowercase hex characters after a SRC, because a revision
    /// reads such a name as a commit checksum. It refuses a DST @OWN:NAME
    /// of that form after a SRC too, where OWN is the collection id of the
    /// server or of the bucket, before it sends an object. A delete of such
    /// a DST passes.
    ///
    /// With --onto, the operand is one REF, a revision of this repository. REF
    /// can be a revision chain.
    refspecs: Vec<String>,
}

/// The options of `push` and `push-tree` that say how the push reaches the
/// remote.
///
/// The ssh options apply to an ssh address, and the other options to an
/// `http://` or `https://` address. An option of the other transport is
/// refused. Each option wins over the key of the remote that has its name.
#[cfg(feature = "push")]
#[derive(Args, Default)]
struct PushConnectArgs {
    /// The ssh command, split at ASCII whitespace.
    ///
    /// It wins over the `OSTRYA_SSH_COMMAND` environment variable and over the
    /// `ssh-command` key of the remote. Without each of the three, the push
    /// runs `ssh`. The split has no quoting rule. The command refuses an empty
    /// value, and refuses this option for an HTTP address.
    #[arg(long, value_name = "CMD")]
    ssh_command: Option<String>,
    /// The command that the remote side runs over ssh.
    ///
    /// The remote shell parses the command. The push adds `--repo=` and the
    /// path of the address in single quotes. This option wins over the
    /// `receive-command` key of the remote. The default is `ostrya receive`.
    /// The command refuses an empty value, and refuses this option for an
    /// HTTP address.
    #[arg(long, value_name = "CMD")]
    receive_command: Option<String>,
    /// The file whose first line is the token of an HTTP push.
    ///
    /// It wins over the `push-token-file` key of the remote. Without
    /// --push-user, the push sends the token as a bearer token. The command
    /// refuses a first line that is empty or longer than 1 MiB. It refuses a
    /// token file for an `http://` address without
    /// --allow-cleartext-credentials, and for an ssh address.
    #[arg(long, value_name = "FILE")]
    push_token_file: Option<PathBuf>,
    /// Send the token as the password of a Basic credential with this name.
    ///
    /// Without this option, the token is a bearer token. The option needs a
    /// token file, from --push-token-file or from the `push-token-file` key of
    /// the remote. It wins over the `push-user` key of the remote. The command
    /// refuses an empty name and a name that holds `:`.
    #[arg(long, value_name = "NAME")]
    push_user: Option<String>,
    /// The PEM file of the client certificate of an HTTPS push.
    ///
    /// It needs a key file: --tls-client-key-path or the `tls-client-key-path`
    /// key of the remote. It wins over the `tls-client-cert-path` key of the
    /// remote. A push to an `http://` address reads no TLS file, and the
    /// command refuses this option for an ssh address.
    #[arg(long, value_name = "FILE")]
    tls_client_cert_path: Option<PathBuf>,
    /// The PEM file of the private key of the client certificate.
    ///
    /// The key must need no passphrase. It needs a certificate file:
    /// --tls-client-cert-path or the `tls-client-cert-path` key of the remote.
    /// It wins over the `tls-client-key-path` key of the remote. The command
    /// refuses this option for an ssh address.
    #[arg(long, value_name = "FILE")]
    tls_client_key_path: Option<PathBuf>,
    /// The PEM file of the CA certificates that verify the server.
    ///
    /// With it, the push does not use the trust store of the host. It wins
    /// over the `tls-ca-path` key of the remote. A push to an `http://`
    /// address reads no TLS file, and the command refuses this option for an
    /// ssh address.
    #[arg(long, value_name = "FILE")]
    tls_ca_path: Option<PathBuf>,
    /// Send the token to an `http://` address.
    ///
    /// Without this switch, the command refuses a token to such an address
    /// before any request. Use it for a server on a loopback address or behind
    /// a proxy that terminates TLS. No key of the remote sets this switch. The
    /// command refuses it for an ssh address. For a `push` or a `push-tree`
    /// to an `s3://` address, the switch permits an `http://` S3 server, to
    /// which the signature of each request goes in cleartext.
    #[arg(long)]
    allow_cleartext_credentials: bool,
}

#[cfg(feature = "push")]
#[derive(Args)]
struct PushTreeArgs {
    /// The branch of the server that the server commit moves. Required.
    ///
    /// The server makes the commit over the tree of DIR. Its parent is the
    /// commit of BRANCH on the server, or none if BRANCH is absent. The
    /// server moves BRANCH to the commit. The client group needs `c` on
    /// BRANCH. A server whose receive hooks take no server commit answers
    /// ref-denied.
    ///
    /// BRANCH is a local ref NAME of the server, or @ID:NAME, the ref NAME of
    /// the collection ID. The command refuses a remote ref, a name that the
    /// ref-name rule refuses, which includes a name with `^`, and a plain name
    /// of 64 lowercase hex characters, because a revision reads such a name
    /// as a commit checksum. It refuses a name @OWN:NAME of that form too,
    /// where OWN is the collection id of the server or of the bucket, before
    /// it sends an object.
    ///
    /// To a bucket repository, the push makes the commit itself, as the
    /// server makes it. The parent is the commit of BRANCH in the bucket,
    /// which the push reads under the writer lock, or none if BRANCH is
    /// absent. The push then writes the ref file of BRANCH. In a bucket
    /// repository with a collection id, the push refuses the BRANCH
    /// `ostree-metadata` in `refs/heads/`. The push signs no commit.
    #[arg(long, value_name = "BRANCH")]
    onto: Option<String>,
    /// Create the ref NAME on the server at the new commit.
    ///
    /// NAME is a local ref NAME of the server, or @ID:NAME, the ref NAME of
    /// the collection ID. The option can occur more than once. The
    /// `ostree.ref-binding` of the commit holds the name part of NAME. A tag
    /// that exists on the server gets ref-mismatch before the push sends an
    /// object. NAME passes the rules of BRANCH, is not BRANCH, and occurs
    /// once. BRANCH and each tag are in one namespace, after the server maps
    /// the refs of its own collection id to its local refs. The push refuses
    /// refs of two namespaces before it sends an object. The client group
    /// needs `t` or `w` on the tag in its namespace. A push to a bucket
    /// repository refuses this option.
    #[arg(long = "tag", value_name = "NAME")]
    tags: Vec<String>,
    /// Bind the commit to NAME, and create no ref.
    ///
    /// The option can occur more than once. The `ostree.ref-binding` of the
    /// commit holds the name parts of BRANCH and of each --tag, and each
    /// NAME, sorted. NAME is a plain name: it passes the ref-name rule and
    /// has no `:`.
    #[arg(long = "bind-ref", value_name = "NAME")]
    bind_refs: Vec<String>,
    /// Make a commit with no parent.
    ///
    /// If BRANCH exists on the server, the client group needs `c` and `d` on
    /// it, else the server answers non-fast-forward. In a bucket repository,
    /// the new commit replaces the commit of BRANCH with no check.
    #[arg(long)]
    orphan: bool,
    /// Write a plain BRANCH and each plain --tag to the refs of the
    /// collection ID on the server.
    ///
    /// A plain BRANCH or tag NAME becomes @ID:NAME. An @ID:NAME operand
    /// stays, and the command refuses an @Y:NAME operand with Y other than
    /// ID. The option does not change --bind-ref. So `--onto a --tag b
    /// --bind-ref c --collection X` is `--onto @X:a --tag @X:b --bind-ref c`.
    ///
    /// The server writes the refs of its own collection id under
    /// `refs/heads/`, and the refs of each other collection under
    /// `refs/mirrors/ID/`. `ostree.collection-binding` of the commit holds
    /// the id of the namespace of BRANCH: ID for @ID:NAME, and the collection
    /// id of the server, if it has one, for a local ref. The command refuses
    /// an ID that fails the collection-id rule or is longer than 255 bytes
    /// before it starts the transport.
    ///
    /// To a bucket repository, the `config` of the bucket takes the role of
    /// the server: a plain BRANCH, or @ID:NAME of the collection id of the
    /// bucket, writes `refs/heads/NAME`, and @ID:NAME of each other ID
    /// writes `refs/mirrors/ID/NAME`, also in a bucket with no collection
    /// id.
    #[arg(long, value_name = "ID")]
    collection: Option<String>,
    /// The commit subject.
    #[arg(short, long)]
    subject: Option<String>,
    /// The commit body.
    ///
    /// If the option occurs more than once, the last value wins.
    #[arg(short = 'm', long, value_name = "BODY", overrides_with = "body")]
    body: Option<String>,
    /// Read the commit body from this file. This option wins over --body.
    ///
    /// The whole file becomes the body, byte for byte. The command refuses a
    /// file that is larger than 128 MiB, is not UTF-8, or holds a NUL byte.
    #[arg(short = 'F', long, value_name = "FILE", overrides_with = "body_file")]
    body_file: Option<PathBuf>,
    /// Add a string-valued key to the commit metadata.
    ///
    /// The command splits KEY=VALUE at the first `=`, and refuses an empty
    /// key. Each occurrence adds one key. The command refuses the keys
    /// `ostree.ref-binding` and `ostree.collection-binding`, which the server
    /// writes.
    #[arg(long, value_name = "KEY=VALUE")]
    add_metadata_string: Vec<String>,
    /// Add a key to the commit metadata, with a value in GVariant text form.
    ///
    /// Each occurrence adds one key. The metadata holds each
    /// --add-metadata-string entry first, then each --add-metadata entry, and
    /// then the ref bindings that the server writes. The command refuses the
    /// keys `ostree.ref-binding` and `ostree.collection-binding`.
    #[arg(long, value_name = "KEY=VALUE")]
    add_metadata: Vec<String>,
    /// Set the timestamp of the commit.
    ///
    /// The value is `@SECONDS` since the Unix epoch, or a date and time with a
    /// UTC offset (`2020-01-02T03:04:05Z`). Without this option, the push
    /// sends the `SOURCE_DATE_EPOCH` environment variable. If that variable is
    /// not set, the push sends no timestamp, and the server takes its own
    /// clock. A push to a bucket repository then takes the clock of this
    /// host. The command refuses a `SOURCE_DATE_EPOCH` that is not a count of
    /// seconds.
    #[arg(long, value_name = "TIMESTAMP")]
    timestamp: Option<String>,
    /// Set the user id of the owner of the committed files.
    ///
    /// The value applies to the root directory too. A negative value keeps
    /// the user id of each file.
    #[arg(long, value_name = "UID", allow_hyphen_values = true)]
    owner_uid: Option<String>,
    /// Set the group id of the owner of the committed files.
    ///
    /// The value applies to the root directory too. A negative value keeps
    /// the group id of each file.
    #[arg(long, value_name = "GID", allow_hyphen_values = true)]
    owner_gid: Option<String>,
    /// Force owner 0:0, canonicalize modes to `perm & 0755`, and drop xattrs.
    ///
    /// The commit then does not depend on the owner or on the host. A symlink
    /// keeps its mode. The command refuses this switch with a non-zero
    /// --owner-uid or --owner-gid.
    #[arg(long)]
    canonical_permissions: bool,
    /// Remove DIR after the push.
    ///
    /// The command first pushes the tree. The server writes the commit and
    /// the refs, or the push writes the ref file of the bucket repository.
    /// The command prints the commit. Then it removes DIR, with all files in
    /// it. If the last component of DIR is `.`, for example `.`, `./`, or
    /// `a/.`, the command removes the contents and keeps the directory. If
    /// the push fails, the command keeps DIR. If the push fails at or after
    /// the write of the refs, the command also writes a warning line that
    /// states that DIR is kept. If the removal fails, the command prints the
    /// path and the error, and exits 1. The commit and the refs stay. If DIR
    /// names a symbolic link, the command keeps it, writes the error, and
    /// exits 1 after the push.
    #[arg(long)]
    consume: bool,
    /// Send the content objects deflated at LEVEL, 1 to 9.
    ///
    /// The value needs the `=` form, and --compress alone gives level 6.
    /// Without this option, the push sends the content objects raw.
    ///
    /// A push to a bucket repository uploads each file as a `.filez`. It
    /// builds the `.filez` at LEVEL, else at the `[archive] zlib-level` of
    /// the `config` of the bucket, else at level 6.
    #[arg(
        long,
        value_name = "LEVEL",
        require_equals = true,
        num_args = 0..=1,
        default_missing_value = "6",
        value_parser = clap::value_parser!(u8).range(1..=9)
    )]
    compress: Option<u8>,
    #[command(flatten)]
    connect: PushConnectArgs,
    #[cfg(feature = "s3")]
    #[command(flatten)]
    s3: S3Args,
    /// Remove the writer lock of another writer of a bucket repository.
    ///
    /// The push reads the lock, deletes it, and then takes its own lock. It
    /// writes the holder of the removed lock to standard error after a push
    /// that succeeds. Use it only when the holder is gone, for example after
    /// a crash: a writer whose lock is removed stops at its next check. The
    /// command refuses this option for an address that is not `s3://`.
    #[cfg(feature = "s3")]
    #[arg(long)]
    break_lock: bool,
    /// The remote: a remote name, or an ssh, HTTP, or `s3://` address.
    /// Required.
    ///
    /// A value with a `:` or a `/` is an address: an ssh, `http://`,
    /// `https://`, or `s3://BUCKET[/PREFIX]` address. An address opens no
    /// repository, and the command ignores --repo for it. Each other value
    /// names a `[remote "<name>"]` section with a push address. The section
    /// is in the config of the repository that --repo, the current directory,
    /// `OSTREE_REPO`, or `/ostree/repo` names.
    ///
    /// To an `s3://` address, the push writes the bucket repository at that
    /// address, which `remote init` created. A build without the feature
    /// `s3` refuses an `s3://` address.
    remote: Option<String>,
    /// The directory to commit. Required.
    dir: Option<PathBuf>,
}

#[derive(Args)]
struct ComposefsImageArgs {
    /// Write the image commit of the commit REV, and name it as the
    /// supplement `composefs` of REV.
    ///
    /// The command refuses a commit that names an image commit as the
    /// attachment `composefs`. It also refuses a commit that carries no
    /// `ostree.composefs.digest.v0`, because the lookup of the image refuses
    /// the supplement of such a commit. The options
    /// `--generate-composefs-metadata` and `--generate-composefs` of
    /// `commit` write a commit with the key. If the supplement `composefs`
    /// names a valid image commit, the command does nothing. Else the
    /// command builds the image of the tree, writes the image commit, and
    /// sets the supplement `composefs` of REV to it. This replaces an entry
    /// that names another image commit, an image commit that the repository
    /// does not hold or holds partial, or an image commit whose tree has a
    /// defect.
    ///
    /// The command does not write again an object that the repository
    /// already holds. If the entry names the image commit that the build
    /// gives, and the object of its `/root.cfs` is changed on disk, the
    /// command writes the same entry and exits 0, and the changed object
    /// stays. A changed object is a defect that `fsck` reports.
    ///
    /// With `[ex-integrity] fsverity=yes`, the command also checks the
    /// fs-verity seal of `/root.cfs`. If the supplement names an image commit
    /// whose `/root.cfs` has no seal, the command hashes the file. If the
    /// digest is the value of `ostree.composefs.digest.v0`, the build gives
    /// the same object, so the command refuses REV. Else it replaces the
    /// entry. After the build, the command refuses REV if the repository
    /// holds the `/root.cfs` of the built image commit with no seal, also a
    /// changed object. Such an object can come from a write before the
    /// repository set `fsverity=yes`. In `archive` mode, the seal checks do
    /// not apply.
    ///
    /// If the fs-verity digest of the built image is not the value of
    /// `ostree.composefs.digest.v0`, the command refuses REV and names both
    /// digests. A refusal writes no object and no supplement. The command
    /// works in each repository mode. It does not refuse a partial commit,
    /// and the build fails if an object of the tree is absent.
    ///
    /// No transfer copies a supplement. A pull of REV copies its detached
    /// metadata, and not the image commit. REV can be a revision chain, as
    /// the REV of `ostrya rev-parse` states.
    #[arg(long, value_name = "REV")]
    add: String,
}

#[derive(Args)]
struct MediaArgs {
    #[command(subcommand)]
    command: MediaCommand,
}

#[derive(Subcommand)]
enum MediaCommand {
    /// Copy the commits of collection refs onto a mounted volume.
    ///
    /// The command writes the media repository `MOUNT/.ostree/repo`. It does
    /// not check that MOUNT is a mount point. A new media repository is an
    /// archive repository. An existing media repository keeps its mode and
    /// its `collection-id`. The command reads the ref files of this
    /// repository alone. It reads no `summary` and no ref under
    /// `refs/remotes/`. The tip commit of each ref must have an
    /// `ostree.collection-binding` that states the collection id of the ref.
    /// If the commit has an `ostree.ref-binding`, the binding must hold the
    /// name of the ref.
    ///
    /// The command copies each commit at depth 0, with its `.commitmeta` and
    /// the full set of its attachments: the attachments in field 2, and the
    /// attachments of each attachment, level by level, each with no parent
    /// and no ref. For an attachment that the media repository holds
    /// complete, it reads field 2 from the commit object of the media
    /// repository, and copies each attachment that field 2 names. It copies
    /// nothing of such an attachment, and reads no tree of it. It copies no
    /// static delta. It writes the
    /// ref NAME of the collection ID to `refs/mirrors/ID/NAME`, or to
    /// `refs/heads/NAME` when ID is the `collection-id` of the media
    /// repository. It moves a ref to an older commit with no error. Then it
    /// sets `[core] indexed-deltas=true`, writes the summary of the media
    /// repository with no `ostree-metadata` commit, and removes
    /// `summary.sig`.
    ///
    /// Before the command creates a file on the volume, it checks and
    /// resolves each REF, and it reads the tip commit of each REF. It also
    /// checks the collection binding and the ref binding of each tip commit.
    /// It refuses a MOUNT whose `.ostree/repo` is this repository.
    /// If one of these checks fails, the command writes nothing on the
    /// volume. A failure after these checks can leave a repository with
    /// objects on the volume. Examples are a tip commit whose tree is not
    /// complete in this repository, and a full volume.
    ///
    /// On success, the first line of standard output is the absolute path of
    /// the media repository. One line `@ID:NAME CHECKSUM` follows for each
    /// exported ref, in the order of the operands. On failure, the command
    /// writes one `error:` line to standard error and nothing to standard
    /// output, and exits 1.
    Export(MediaExportArgs),
    /// Pull collection refs from the media repository on a mounted volume.
    ///
    /// Without --mount, the command reads the mount table of the process and
    /// probes each mount. It skips a mount whose directory any user can
    /// write, such as /tmp or /dev/shm. On each mount, it probes each entry
    /// of `.ostree/repos.d/`, then `.ostree/repo`, `ostree/repo`, and
    /// `var/lib/flatpak/repo`. The media repository of a mount is the first
    /// of these repositories whose summary lists a collection ref. For the
    /// collection id that the summary states, the command does not count the
    /// anchor ref `ostree-metadata`. The command skips a repository on
    /// another file system than the mount, a repository that it cannot read,
    /// and this repository. The command needs exactly one media repository.
    /// On macOS the command reads no mount table, so give --mount. Without
    /// --mount, the command on macOS finds no media repository, prints
    /// `error: no media repository found`, and exits 1.
    ///
    /// A ref @ID:NAME is on the media when the ref files of the media
    /// repository and its summary both list it. For the collection id that
    /// the summary states, the command does not count the ref
    /// `ostree-metadata` as listed, because it is the anchor ref of the media
    /// repository. The commit of the ref is the commit that the summary
    /// lists. The command reads no `summary.sig`.
    /// With no REF and no -c, the command imports each ref on the media whose
    /// collection has a matched remote, and ignores each other collection.
    ///
    /// The matched remote of the collection ID is the first remote, in the
    /// byte order of the names, whose `collection-id` is ID. If no remote has
    /// that `collection-id`, it is the first remote whose
    /// `mirrored-collection-ids` holds ID. The trust of the matched remote
    /// checks the commits of ID: `gpg-verify`, `sign-verify`, and their keys.
    /// If that trust checks no commit signature, the command checks the GPG
    /// signature of each commit with the keyring of the remote.
    ///
    /// The command pulls each ref at depth 0, with its own transaction, and
    /// reads no static delta. It writes the ref @ID:NAME to
    /// `refs/mirrors/ID/NAME`, or to `refs/heads/NAME` when ID is the
    /// `collection-id` of this repository. The current ref is the ref at that
    /// place. A directory at that place, or a path to that place through a
    /// file, fails the read of the current ref. If this repository has no ref
    /// at that place, and the `collection-id` of the matched remote R is ID,
    /// the current ref is `refs/remotes/R/NAME`. A remote ref whose commit
    /// this repository does not store is no current ref. Under the
    /// `collection-id` of this repository, the command reads no ref under
    /// `refs/remotes/`. The command does not pull a ref whose current ref
    /// holds the commit of the media, if this repository holds that commit
    /// with no `state/<commit>.commitpartial` marker. It refuses a commit
    /// that is older than the commit of the current ref, a commit whose
    /// timestamp is not the timestamp that the summary lists for the ref, and
    /// a ref whose current ref it cannot read. If the command pulls a ref
    /// whose current ref is the ref at the place that the command writes, and
    /// this repository does not store the commit of the current ref, the
    /// command refuses the ref.
    ///
    /// For a revision chain REF#ENTRY..., the commit of REF on the media is
    /// the base commit. It gets each check of a ref, and the pull writes
    /// the ref at the base commit. The command pulls the commit object and
    /// the detached metadata of each commit of the path. Then it pulls the
    /// tree of the final commit, and each of its attachments, with their
    /// attachments. The media repository must hold the final commit
    /// complete, unless this repository holds it complete. The base commit
    /// and the commits between stay partial with no tree, and the command
    /// pulls no other attachment. A commit that this repository holds
    /// complete before the pull stays complete. The command does not pull
    /// the ref of a revision chain if the current ref holds the commit of
    /// the media, and this repository holds the final commit of the path
    /// with no `state/<commit>.commitpartial` marker. After a pull of the
    /// ref, `rev-parse '@ID:NAME#ENTRY...'` prints the final commit of the
    /// path. For a ref that it does not pull, the command writes no ref. If
    /// the current ref of such a ref is `refs/remotes/R/NAME`, this
    /// repository has no ref @ID:NAME, and `rev-parse 'R:NAME#ENTRY...'`
    /// prints the final commit. A later import of REF with no entry pulls
    /// each commit of REF complete.
    ///
    /// Before the first pull, the command checks each REF, finds the media
    /// repository, and finds each REF and the matched remote of each
    /// collection. If one of these checks fails, the command changes no ref,
    /// writes one `error:` line to standard error, and exits 1. When it finds
    /// no media repository, one line `PATH: REASON` follows for each
    /// repository that it skipped.
    ///
    /// Standard output has one line `@ID:NAME CHECKSUM` for each pulled ref,
    /// in the order of the import. CHECKSUM is the commit of the ref, also
    /// for a revision chain. A ref that the command does not pull prints no
    /// line. A refused ref does not stop the import.
    /// After the last pull, the command writes one line
    /// `error: @ID:NAME: TEXT` to standard error for each refused ref, then
    /// exits 1.
    ///
    /// After the last pull, if the command wrote a ref, it reads `[core]
    /// auto-update-summary`. If the key is true, the command writes the root
    /// summary and each summary of an item again, after the output lines and
    /// the `error:` lines of the refused refs. The key groups of
    /// `sign-summary` of `[ex-ostrya server]` sign them. The command writes
    /// no new `ostree-metadata` commit. A run that writes no ref does not
    /// read the key. If the command refuses
    /// a ref and writes another ref, it writes the summaries and then exits 1.
    /// After a run that writes a ref, a value that is not a boolean, or a
    /// failed write, makes the command exit 1. The objects and the refs stay.
    Import(MediaImportArgs),
}

#[derive(Args)]
struct MediaExportArgs {
    /// Export this commit as the one REF.
    ///
    /// CHECKSUM is a full commit checksum in lower case. The repository must
    /// hold the commit, and the ref need not exist. The commit can be older
    /// than the commit of the ref on the media. The command refuses an
    /// abbreviated checksum, a ref name, and more than one REF.
    #[arg(long, value_name = "CHECKSUM", value_parser = Checksum::from_hex_lower)]
    commit: Option<Checksum>,
    /// The directory where the volume is mounted.
    mount: PathBuf,
    /// Put each plain REF in the collection ID.
    ///
    /// A plain NAME becomes @ID:NAME, and @ID:NAME stays. The command refuses
    /// @C:NAME with C other than ID.
    #[arg(short = 'c', long, value_name = "ID")]
    collection: Option<String>,
    /// The refs to export.
    ///
    /// NAME is the local ref `refs/heads/NAME`. It goes onto the media as
    /// @OWN:NAME, where OWN is the `collection-id` of this repository, and
    /// a repository with no `collection-id` refuses it. @ID:NAME is the ref
    /// NAME of the collection ID: `refs/heads/NAME` when ID is the
    /// `collection-id` of this repository, and else `refs/mirrors/ID/NAME`.
    /// The command refuses REMOTE:NAME, and NAME with @OWN:NAME in one run.
    /// Without --commit, a REF that occurs two times is exported one time.
    #[arg(value_name = "REF", required = true)]
    refs: Vec<String>,
}

#[derive(Args)]
struct MediaImportArgs {
    /// Probe the directory PATH in place of the mount table.
    ///
    /// PATH need not be a mount point. The command probes PATH also if any
    /// user can write it. The command probes the same paths under PATH, and
    /// the path of each repository must cross no mount point under PATH.
    #[arg(long, value_name = "PATH")]
    mount: Option<PathBuf>,
    /// Put each plain REF in the collection ID.
    ///
    /// A plain NAME becomes @ID:NAME, and @ID:NAME and @ID: stay. The command
    /// refuses @C:NAME and @C: with C other than ID. With no REF, the command
    /// imports each ref of ID on the media.
    #[arg(short = 'c', long, value_name = "ID")]
    collection: Option<String>,
    /// The refs to import.
    ///
    /// NAME is the ref @OWN:NAME, where OWN is the `collection-id` of this
    /// repository, and a repository with no `collection-id` refuses it.
    /// @ID:NAME is the ref NAME of the collection ID. @ID: is each ref of the
    /// collection ID on the media. The command refuses REMOTE:NAME, and NAME
    /// with @OWN:NAME in one run. A REF that occurs two times is imported one
    /// time.
    ///
    /// A REF can also be a revision chain: NAME or @ID:NAME, then one or
    /// more entries, each after a `#`. The forms are NAME#ENTRY... and
    /// @ID:NAME#ENTRY..., and an example is `NAME#release/appliance#role/mp`.
    /// Each entry is the name of an attachment in field 2 of the commit
    /// before it. The text before the first `#` is a ref, also when it is a
    /// run of hex characters. The command refuses a `^`, REMOTE:NAME#ENTRY,
    /// @ID:#ENTRY, and an entry that is empty or is not a valid ref name,
    /// before it reads the media. It also refuses NAME#ENTRY with
    /// @OWN:NAME#ENTRY in one run. Revision chains of one ref count as one
    /// ref with one pull. NAME beside NAME#ENTRY, and @ID: beside
    /// @ID:NAME#ENTRY, import the commit of NAME complete. A shell can read
    /// `#` as the start of a comment, so put a revision chain in quotes.
    #[arg(value_name = "REF")]
    refs: Vec<String>,
}

#[derive(Args)]
#[command(group(
    clap::ArgGroup::new("key_source")
        .args(["remote", "trust"])
        .multiple(true)
))]
struct PullLocalArgs {
    /// Write the pulled refs under this remote name.
    ///
    /// The refs go to `refs/remotes/<remote>/<ref>`. Without this option, they
    /// are local refs. The verification keys of the `[remote "NAME"]` group
    /// apply to the pull, as they apply to `ostrya pull` (see
    /// ostrya-config(1)). If the config has no group for the name, the pull
    /// makes only the checks that its switches ask for. Each switch wins over
    /// its key: --gpg-verify, --gpg-verify-summary, --sign-verify, and
    /// --sign-verify-summary turn a check on, and --no-gpg-verify,
    /// --no-gpg-verify-summary, --no-sign-verify, and --no-sign-verify-summary
    /// turn a configured check off. If the remote has the key `trust`, or if
    /// --trust is given, the keys of the commits come from the trust group.
    /// The command then refuses --gpg-verify and --sign-verify, and
    /// --no-gpg-verify and --no-sign-verify turn off that check of the group.
    #[arg(long)]
    remote: Option<String>,
    /// Take the keys of the commits from the trust group
    /// `[ex-ostrya trust "NAME"]` (see ostrya-config(1)).
    ///
    /// The option wins over the key `trust` of the remote that --remote
    /// names. It needs no --remote, and --remote still names the refs. With
    /// --remote, the summary keys of the remote apply, and the command
    /// refuses a key of the remote that turns on a commit check. Without
    /// --remote, the pull checks no summary, and the command refuses
    /// --gpg-verify-summary. The command refuses --gpg-verify and
    /// --sign-verify, and --no-gpg-verify and --no-sign-verify turn off that
    /// check of the group.
    #[arg(long, value_name = "NAME")]
    trust: Option<String>,
    /// The number of parents of each pulled commit to follow.
    ///
    /// 0 takes the commit alone, and -1 takes the whole ancestry in the
    /// source. The command refuses a value less than -1 before it reads a ref
    /// or an object of the source. A revision chain takes 0 alone.
    #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
    depth: i32,
    /// Import only the commit objects, and mark each commit partial.
    ///
    /// For a revision chain, the pull imports the commit objects of the path
    /// alone.
    #[arg(long)]
    commit_metadata_only: bool,
    /// Verify the checksum of every imported object against its name.
    ///
    /// Without this switch, the pull links or copies an object with no hash.
    /// An object that the pull writes again in another form always gets a
    /// hash. A mismatch fails the pull. The keys of --remote and of --trust
    /// do not make the pull hash an object, so give this switch for a source
    /// that is not trusted.
    #[arg(long)]
    untrusted: bool,
    /// Reject regular files with mode bits outside 0775.
    ///
    /// The switch refuses a world-writable, setuid, setgid, or sticky file. A
    /// symlink is exempt.
    #[arg(long)]
    bareuseronly_files: bool,
    /// Do not check the ref binding of a pulled commit.
    ///
    /// Without this switch, the pull checks that the `ostree.ref-binding` list
    /// of each pulled commit names the ref that it is pulled under. A commit
    /// with no binding key passes.
    #[arg(long)]
    disable_verify_bindings: bool,
    /// Copy every object, and make no hardlink.
    ///
    /// Without this switch, the pull hardlinks an object of the source into
    /// this repository when the link is possible.
    #[arg(long)]
    force_copy: bool,
    /// Look in this repository for the objects that the source does not have.
    ///
    /// The option can occur more than once. The pull reads the source first,
    /// and then each such repository in command-line order. It takes an object
    /// from the first repository that holds it.
    #[arg(short = 'L', long = "localcache-repo")]
    localcache_repo: Vec<PathBuf>,
    /// Do not sync anything that this pull writes.
    ///
    /// This switch changes no byte that the pull writes.
    #[arg(long)]
    disable_fsync: bool,
    /// Sync the file of each content object when the pull stages it.
    ///
    /// The pull does not sync metadata objects or hardlinked objects one by
    /// one. Without this switch, `[core] per-object-fsync` applies.
    /// --disable-fsync and `[core] fsync=false` win over this switch.
    ///
    /// On macOS the switch has no effect, because with fsync on the pull syncs
    /// each regular file that it writes for an object, a metadata object
    /// included. ostrya-config(1) states the key.
    #[arg(long)]
    per_object_fsync: bool,
    /// Require a GPG signature on the commits that the pull carries.
    ///
    /// The pull uses the keys of the remote that --remote names. Without
    /// --remote, the command refuses this switch. The switch takes no value.
    /// The pull checks no signature of an attachment, unless the attachment is
    /// also a target, a parent that --depth takes, or a commit of a chain of
    /// static deltas.
    #[arg(long)]
    gpg_verify: bool,
    /// Require a GPG signature on the summary of the source.
    ///
    /// The pull uses the keys of the remote that --remote names. Without
    /// --remote, the command refuses this switch. The switch takes no value.
    /// The commit of each ref then comes from the summary, and the pull reads
    /// no ref file. A pull whose operands are all commit operands reads no
    /// summary, so the switch has no effect on it.
    #[arg(long)]
    gpg_verify_summary: bool,
    /// Require an ed25519 or spki signature on the commits that the pull
    /// carries.
    ///
    /// The switch selects every engine of this build, and a valid signature of
    /// one engine is sufficient. The trusted keys come from the
    /// `verification-<engine>-key` and `verification-<engine>-file` keys of
    /// the remote that --remote names, and from the system key store. The
    /// switch needs --remote and takes no value. The pull checks no signature
    /// of an attachment, unless the attachment is also a target, a parent that
    /// --depth takes, or a commit of a chain of static deltas.
    #[arg(long, requires = "remote")]
    sign_verify: bool,
    /// Require an ed25519 or spki signature on the summary of the source.
    ///
    /// The switch selects every engine of this build, and takes the keys that
    /// --sign-verify takes. If the source has no `summary` or no
    /// `summary.sig`, the pull fails. The commit of each ref then comes from
    /// the summary, and the pull reads no ref file. A pull whose operands are
    /// all commit operands reads no summary, so the switch has no effect on
    /// it. The switch needs --remote and takes no value.
    #[arg(long, requires = "remote")]
    sign_verify_summary: bool,
    /// Do not require a GPG signature on the commits.
    ///
    /// The switch turns off the `gpg-verify` key of the remote that --remote
    /// names. With --trust, or if the remote has the key `trust`, the switch
    /// turns off the GPG check of the trust group. It needs --remote or
    /// --trust, and conflicts with --gpg-verify.
    #[arg(long, requires = "key_source", conflicts_with = "gpg_verify")]
    no_gpg_verify: bool,
    /// Do not require a GPG signature on the summary of the source.
    ///
    /// The switch turns off the `gpg-verify-summary` key of the remote that
    /// --remote names. It needs --remote and conflicts with
    /// --gpg-verify-summary.
    #[arg(long, requires = "remote", conflicts_with = "gpg_verify_summary")]
    no_gpg_verify_summary: bool,
    /// Do not require an ed25519 or spki signature on the commits.
    ///
    /// The switch turns off the `sign-verify` key of the remote that --remote
    /// names. With --trust, or if the remote has the key `trust`, the switch
    /// turns off the sign-api check of the trust group. It needs --remote or
    /// --trust, and conflicts with --sign-verify.
    #[arg(long, requires = "key_source", conflicts_with = "sign_verify")]
    no_sign_verify: bool,
    /// Do not require an ed25519 or spki signature on the summary of the
    /// source.
    ///
    /// The switch turns off the `sign-verify-summary` key of the remote that
    /// --remote names. It needs --remote and conflicts with
    /// --sign-verify-summary.
    #[arg(long, requires = "remote", conflicts_with = "sign_verify_summary")]
    no_sign_verify_summary: bool,
    /// Apply the static delta that the summary of the source advertises.
    ///
    /// If the source advertises no delta for a commit, the command refuses the
    /// pull. This includes each attachment that the pull imports and that this
    /// repository does not hold complete. The source must be an archive
    /// repository, with a summary unless each operand is a commit operand.
    /// Such a pull reads the delta of a REF@CHECKSUM operand through the
    /// delta index of the commit if the `config` of the source states
    /// `[core] indexed-deltas=true`, else by name. The command refuses a
    /// CHECKSUM operand that this repository does not hold complete, after it
    /// opens the source, before it reads a ref or an object of the source,
    /// unless --commit-metadata-only is given. With this
    /// switch, the statistics line has the form of a pull from a remote. This
    /// switch conflicts with --disable-static-deltas.
    ///
    /// For a revision chain, the switch applies to the final commit and its
    /// attachments alone. The final commit takes the delta from the final
    /// commit of the same entries below the commit that the ref of the value
    /// before the first `#` names before the pull. Without
    /// --commit-metadata-only, a final commit with no delta fails the pull.
    #[arg(long, conflicts_with = "disable_static_deltas")]
    require_static_deltas: bool,
    /// Read no static delta.
    ///
    /// Without --require-static-deltas, the pull reads no static delta, so
    /// this switch changes nothing.
    #[arg(long)]
    disable_static_deltas: bool,
    // ostrya checks this operand after the repository resolves, in the order
    // of the `ostree` command.
    /// The repository to pull from. Required.
    src_repo: Option<PathBuf>,
    /// The refs to pull.
    ///
    /// Each value is a ref NAME or @ID:NAME of the source. The pull reads the
    /// commit of a ref from the summary of the source first, also when the
    /// ref file names a newer commit. If the source has no summary, or the
    /// summary does not list the ref, the pull reads the ref file
    /// `refs/heads/NAME`. For @ID:NAME, the pull reads the summary if it
    /// states the collection id ID, else its collection map, else the ref
    /// file `refs/heads/NAME` if ID is the collection id of the source, else
    /// `refs/mirrors/ID/NAME`. With --gpg-verify-summary or
    /// --sign-verify-summary, or with such a key of the remote that --remote
    /// names, the pull reads no ref file, and a ref that the summary does not
    /// list fails the pull. An abbreviated checksum is a ref name.
    ///
    /// A value can also name a commit by
    /// its checksum, 64 lowercase hex characters. Such a commit operand is
    /// CHECKSUM or REF@CHECKSUM, where REF is NAME, REMOTE:NAME, or @ID:NAME.
    /// The pull reads no ref of the source for it. CHECKSUM writes no ref,
    /// also with --remote, and gets no binding check. REF@CHECKSUM writes the
    /// ref that REF writes. The ref-binding check reads NAME, or REMOTE:NAME
    /// for REMOTE:NAME@CHECKSUM. The commit of NAME@CHECKSUM and of
    /// REMOTE:NAME@CHECKSUM must be bound to the collection id of this
    /// repository, also with --disable-verify-bindings. If this repository
    /// has no collection id, the commit must have no collection binding. With
    /// --remote, the command refuses REMOTE:NAME@CHECKSUM. If each value is a
    /// commit operand, the pull reads no summary of the source.
    ///
    /// The command refuses REMOTE:NAME, a value with a `^` suffix, a value
    /// outside the ref-name rule, and a value with an `@` after its first
    /// character that does not end in `@` and 64 lowercase hex characters,
    /// after it opens the source, before it reads the summary, a ref, or an
    /// object of the source. The pull writes @ID:NAME to
    /// `refs/mirrors/ID/NAME`, or to the local ref NAME if ID is the
    /// collection id of this repository, also with --remote. The commit of
    /// @ID:NAME must hold the `ostree.collection-binding` ID, and
    /// --disable-verify-bindings does not change this. A value named two times
    /// counts one time. The command refuses two different values that write
    /// one ref, also NAME beside NAME@CHECKSUM, after it opens the source,
    /// before it reads a ref or an object of the source.
    /// With none, the pull takes every local ref of the source, under
    /// `refs/heads`, and reads the commit of each one by the same rule.
    ///
    /// A value can also be a revision chain: one of the values above, then
    /// one or more entries, each after a `#`. An example is
    /// `REF#release/appliance#role/mp`. Each entry is the name of an
    /// attachment in field 2 of the commit before it. The base commit gets
    /// the checks of a ref, and the pull writes the ref of the value before
    /// the first `#` at the base commit. The pull reads the commit object of
    /// each commit of the path. It hashes the commit object of each commit
    /// after the base commit that it reads from the source, also without
    /// --untrusted. Then it imports the tree of the final commit, and each of
    /// its attachments, with their attachments, as a pull of a ref does. The
    /// source can hold the base commit and the commits between partial. It
    /// must hold the final commit complete, unless this repository holds it
    /// complete. The base commit and the commits between stay partial with no
    /// tree and no static delta, and the pull imports no other attachment. A
    /// commit that this repository holds complete before the pull stays
    /// complete. With --commit-metadata-only, the pull imports the commit
    /// objects of the path alone, and the source can hold the final commit
    /// partial. After the pull, `rev-parse REF#ENTRY...` prints the final
    /// commit of the path. Values with the same text before the first `#`
    /// count as one ref, and REF beside REF#ENTRY imports the commit of REF
    /// complete. The command refuses a revision chain with a --depth other
    /// than 0, after it opens the source, before it reads a ref or an object
    /// of the source.
    refs: Vec<String>,
}

/// Parses the command line, runs the subcommand, and returns the exit status.
///
/// A parse error prints the message of `clap` and exits 1, and `--help` exits
/// 0. `--version` prints `ostrya` and the version. With no subcommand,
/// [`exit_no_command`] ends the process. A library error prints the line of
/// [`error_line`] and exits 1. A write error of a [`ReportOut`] report on
/// standard output is such an error. A closed pipe is the one exception: the
/// report then exits 0.
fn main() -> std::process::ExitCode {
    let cli = match parse_cli(std::env::args_os()) {
        Ok(cli) => cli,
        Err(err) => {
            err.print().ok();
            let code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp => 0,
                _ => 1,
            };
            return std::process::ExitCode::from(code);
        }
    };
    if cli.version {
        println!("ostrya {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    let Some(command) = cli.command else {
        exit_no_command();
    };
    let remotes_dir = absolute_remotes_dir(cli.remotes_config_dir.as_deref());
    let repo = RepoArgs {
        path: cli.repo.as_deref(),
        remotes_dir: remotes_dir.as_deref(),
    };
    match ostrya_rt::block_on(run(repo, cli.verbose, command)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {}", error_line(&err));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Returns the absolute form of `dir`, the value of `--remotes-config-dir`.
///
/// A relative value is relative to the current directory. The library takes
/// an absolute remotes directory path alone. If the current directory cannot
/// be read, the process ends with an error at exit 1.
fn absolute_remotes_dir(dir: Option<&Path>) -> Option<PathBuf> {
    let dir = dir?;
    match std::path::absolute(dir) {
        Ok(absolute) => Some(absolute),
        Err(err) => exit_error(&format!("--remotes-config-dir {}: {err}", dir.display())),
    }
}

/// Returns the text that [`main`] prints on standard error for a library error.
///
/// If the ref-name rule refuses a refspec, the text uses the words of the
/// `ostree` command. This applies wherever a revision, a NEWREF, or a branch
/// name reaches the library, so one condition has one message. An abbreviated
/// checksum that more than one commit carries gets its text here for the same
/// reason. This error occurs wherever a revision is taken, also at the sites
/// that read a revision through the library without [`resolve`].
///
/// Every other error gets the `Display` text of the `ostrya` library.
fn error_line(err: &Error) -> String {
    match err {
        Error::InvalidRefspec(refspec) => format!("Invalid refspec {refspec}"),
        Error::AmbiguousRefspec(refspec) => format!("Refspec {refspec} not unique"),
        other => other.to_string(),
    }
}

/// The global options that select the repository of a subcommand and its
/// remotes directory.
#[derive(Clone, Copy)]
struct RepoArgs<'a> {
    /// The value of `--repo`.
    path: Option<&'a Path>,
    /// The value of `--remotes-config-dir`.
    remotes_dir: Option<&'a Path>,
}

/// Runs one subcommand with the global options.
async fn run(repo: RepoArgs<'_>, verbose: bool, command: Command) -> Result<()> {
    let name = command.name();
    match command {
        Command::Init(args) => init(repo, verbose, name, args).await,
        Command::Commit(args) => {
            // The `ostree` command reads `--owner-uid` and `--owner-gid` while
            // it parses its options, so an unreadable value is reported before
            // the repository resolves.
            let owner = commit_owner(&args);
            let fsync = fsync_policy(args.fsync.as_deref());
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            commit(repo, args, owner, fsync).await
        }
        Command::Checkout(args) => {
            // `checkout` also reads `--fsync` with its options. The error for a
            // refused value comes before the repository, before the revision,
            // and before the `DESTINATION must be specified` refusal of a batch
            // option. `clap` counts the positionals before this step. If a
            // plain-path command line omits DESTINATION, ostrya reports the
            // missing positional, and `ostree` reports the value.
            let fsync = fsync_policy(args.fsync.as_deref());
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            checkout(repo, args, fsync).await
        }
        Command::Export(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            export(repo, name, args).await
        }
        Command::Refs(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            refs(repo, args).await
        }
        Command::RevParse(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            rev_parse(repo, name, args).await
        }
        Command::Cat(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            cat(repo, name, args).await
        }
        Command::Show(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            show(repo, name, args).await
        }
        Command::Log(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            log(repo, name, args).await
        }
        Command::Ls(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            ls(repo, name, args).await
        }
        Command::Config(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            config(repo, name, args).await
        }
        Command::Remote(args) => {
            // The `ostree` command reports a missing nested subcommand before
            // it resolves the repository. `static-delta` has the same order.
            let Some(sub) = args.command else {
                exit_with_error(name, "No \"remote\" subcommand specified");
            };
            // An init at an address needs no repository. An address holds a
            // `:` or a `/`, and a remote name holds neither.
            #[cfg(feature = "s3")]
            if let RemoteCommand::Init(init) = &sub
                && init.name.as_deref().is_some_and(|n| n.contains([':', '/']))
            {
                let nested = sub.name();
                let RemoteCommand::Init(init) = sub else {
                    unreachable!("the subcommand is init");
                };
                return remote_init(None, nested, init).await;
            }
            // So does a fsck at an address.
            #[cfg(feature = "s3")]
            if let RemoteCommand::Fsck(fsck) = &sub
                && fsck.name.as_deref().is_some_and(|n| n.contains([':', '/']))
            {
                let nested = sub.name();
                let RemoteCommand::Fsck(fsck) = sub else {
                    unreachable!("the subcommand is fsck");
                };
                return remote_fsck(None, nested, fsck).await;
            }
            // So does a prune at an address.
            #[cfg(feature = "s3")]
            if let RemoteCommand::Prune(prune) = &sub
                && prune
                    .name
                    .as_deref()
                    .is_some_and(|n| n.contains([':', '/']))
            {
                let nested = sub.name();
                let RemoteCommand::Prune(prune) = sub else {
                    unreachable!("the subcommand is prune");
                };
                return remote_prune(None, nested, prune).await;
            }
            // So does a summary update at an address.
            #[cfg(feature = "s3")]
            if let RemoteCommand::Summary(summary) = &sub
                && summary.update
                && summary
                    .name
                    .as_deref()
                    .is_some_and(|n| n.contains([':', '/']))
            {
                let nested = sub.name();
                let RemoteCommand::Summary(summary) = sub else {
                    unreachable!("the subcommand is summary");
                };
                return remote_summary_update(None, nested, summary).await;
            }
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            remote(repo, sub).await
        }
        Command::Prune(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            prune(repo, args).await
        }
        Command::Fsck(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            fsck(repo, args).await
        }
        Command::Diff(args) => {
            // `diff` also reads `--owner-uid` and `--owner-gid` with its
            // options, so the error for a refused value comes before the
            // repository resolves.
            let owner = Owner {
                uid: owner_id(args.owner_uid.as_deref(), "--owner-uid"),
                gid: owner_id(args.owner_gid.as_deref(), "--owner-gid"),
            };
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            diff(repo, name, args, owner).await
        }
        Command::Sign(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            sign(repo, name, args).await
        }
        Command::Summary(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            summary(repo, args).await
        }
        Command::StaticDelta(args) => {
            // The `ostree` command reports a missing nested subcommand before
            // it resolves the repository, so this check comes first.
            let Some(sub) = args.command else {
                exit_with_error(name, "No command specified");
            };
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            static_delta(repo, sub).await
        }
        Command::Pull(args) => {
            // The low-speed values are read with the options, so the error for
            // a refused value comes before the repository resolves.
            let low_speed = LowSpeedArgs {
                limit: low_speed_value(
                    args.low_speed_limit_bytes.as_deref(),
                    "--low-speed-limit-bytes",
                ),
                seconds: low_speed_value(
                    args.low_speed_time_seconds.as_deref(),
                    "--low-speed-time-seconds",
                ),
            };
            // `--update-frequency` is read in the same way, at the same step.
            let redraw = update_interval(owner_id(
                args.update_frequency.as_deref(),
                "--update-frequency",
            ));
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            pull(repo, name, args, low_speed, redraw).await
        }
        Command::PullLocal(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            pull_local(repo, name, args).await
        }
        Command::ComposefsImage(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            composefs_image(repo, args).await
        }
        Command::Media(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            match args.command {
                MediaCommand::Export(args) => media_export(repo, args).await,
                MediaCommand::Import(args) => media_import(repo, args).await,
            }
        }
        #[cfg(feature = "receive")]
        Command::Receive(args) => {
            if args.one_way {
                // `receive --one-way` writes nothing on success, also under
                // `--verbose`, and it reads no client name.
                let (repo, _) = resolve_repo(repo, false, name).await;
                return receive_one_way(repo, args).await;
            }
            let client = ssh_client(args.client, name);
            // `receive` writes nothing on success, also under `--verbose`, so
            // `resolve_repo` does not write the repository line of `--verbose`.
            let (repo, _) = resolve_repo(repo, false, name).await;
            receive(repo, client).await
        }
        #[cfg(feature = "push")]
        Command::Push(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            push(repo, name, verbose, args).await
        }
        #[cfg(feature = "push")]
        Command::PushTree(args) => {
            // `push-tree` reads the owner ids first, as `commit` does, so the
            // error for a refused value comes before every other check.
            let owner = Owner {
                uid: owner_id(args.owner_uid.as_deref(), "--owner-uid"),
                gid: owner_id(args.owner_gid.as_deref(), "--owner-gid"),
            };
            push_tree(repo, verbose, name, args, owner).await
        }
        #[cfg(feature = "serve")]
        Command::Serve(args) => {
            let (repo, _) = resolve_repo(repo, verbose, name).await;
            serve(repo, args).await
        }
        #[cfg(feature = "send")]
        Command::Send(args) => {
            #[cfg(feature = "push")]
            if args.one_way {
                if args.refspecs.is_empty() {
                    exit_with_error(name, "REFSPEC must be specified");
                }
                let (repo, _) = resolve_repo(repo, false, name).await;
                return send_one_way(repo, args).await;
            }
            let client = ssh_client(args.client, name);
            // `send` writes nothing on success, also under `--verbose`, so
            // `resolve_repo` does not write the repository line of `--verbose`.
            let (repo, _) = resolve_repo(repo, false, name).await;
            send(repo, client).await
        }
    }
}

/// Serves the repository with the options of `args` until the process ends.
///
/// When all listeners are bound, the URL of each listener goes to standard
/// output, one line for each listener.
///
/// `serve` reads and checks the client groups, the server group, the trust
/// groups, and the key groups of the repository config at start. Each option
/// of `args` replaces the key of `[ex-ostrya server]` with its name, and the
/// checks run on the result. Then `serve` reads the TLS files of the result
/// one time, with
/// [`read_tls_files`](ostrya::access::ServerSettings::read_tls_files). A
/// relative path of a key is relative to the repository root, and a relative
/// path of an option to the working directory. The receive endpoint
/// identifies each client by the client groups. For each session that
/// commits, each warning of its report goes to standard error as one line.
#[cfg(feature = "serve")]
async fn serve(repo: Repo, args: ServeArgs) -> Result<()> {
    use std::io::Write;
    use std::time::Duration;

    let policies = Arc::new(ostrya::ReceivePolicies::from_config(&repo).await?);
    let settings = policies.access().server().overridden_by(&args.settings());
    policies.access().check_server(&settings)?;
    let files = settings.read_tls_files(&repo).await?;
    let mut opts = ostrya_server::ServeOptions::default();
    if let Some(listen) = settings.listen {
        opts.listen = listen;
    }
    if let Some(seconds) = settings.body_timeout {
        opts.body_timeout = Duration::from_secs(seconds);
    }
    if let Some(allow) = settings.allow_cleartext_credentials {
        opts.allow_cleartext_credentials = allow;
    }
    if let Some(seconds) = settings.session_timeout {
        opts.session_idle_timeout = Duration::from_secs(seconds);
    }
    if let Some(n) = settings.max_sessions {
        opts.max_sessions = usize::try_from(n).unwrap_or(usize::MAX);
    }
    if let Some(n) = settings.parallel_uploads {
        opts.parallel_uploads = n;
    }
    if let (Some(cert_chain_pem), Some(key_pem)) = (files.cert, files.key) {
        opts.tls = Some(ostrya_server::ServerTls {
            cert_chain_pem,
            key_pem,
            key_passphrase: None,
        });
    }
    opts.client_ca_pem = files.client_ca;
    opts.trusted_proxies = settings.trusted_proxy.unwrap_or_default();
    opts.trusted_proxy_header = settings.trusted_proxy_header;
    opts.trusted_proxy_client_cert = settings.trusted_proxy_client_cert;
    opts.proxy_protocol = settings.proxy_protocol.unwrap_or(false);
    opts.receive = Some(policies);
    opts.on_report = Some(Arc::new(|report: ostrya::ReceiveReport| {
        for warning in &report.warnings {
            eprintln!(
                "warning: {}: {}",
                receive_step(warning.step),
                warning.message
            );
        }
    }));
    opts.on_event = Some(Arc::new(|event: &ostrya_server::ServerEvent| {
        if event.is_warning() {
            eprintln!("warning: {event}");
        } else {
            eprintln!("error: {event}");
        }
    }));
    let scheme = if opts.tls.is_some() { "https" } else { "http" };
    let server = match ostrya_server::bind(repo, opts).await {
        Ok(server) => server,
        Err(err) => {
            eprintln!("error: {err}");
            exit_process(1);
        }
    };
    let mut stdout = std::io::stdout().lock();
    for addr in server.local_addrs() {
        writeln!(stdout, "{scheme}://{addr}/")?;
    }
    stdout.flush()?;
    drop(stdout);
    if let Err(err) = server.run().await {
        eprintln!("error: {err}");
        exit_process(1);
    }
    Ok(())
}

/// Runs one push session of the client `client` over standard input and
/// standard output.
///
/// The command reads and checks the client groups, the server group, the
/// trust groups, and the key groups of the repository config at start. The
/// session runs under the policy of the client group that carries `client`,
/// with the items of the namespace of each ref. With no such group, `Hello`
/// gets `ref-denied`. Standard output carries the frames of the session alone.
/// Each warning of the report goes to standard error as one line. A failure
/// goes there as the error line of [`main`].
///
/// The command writes nothing else, also under `--verbose`.
#[cfg(feature = "receive")]
async fn receive(repo: Repo, client: ostrya::access::AuthItem) -> Result<()> {
    let policies = ostrya::ReceivePolicies::from_config(&repo).await?;
    let select = || policies.select(&client).map(|(_, policy)| policy.as_ref());
    // The input is read at most 256 KiB ahead of the session. Under the smol
    // backend, the output goes through a blocking-pool pipe of 8 MiB, so up
    // to 8 MiB that the session wrote can wait in the pipe.
    let report = repo
        .receive_selected(stdin_file()?, stdout_file()?, select)
        .await?;
    write_receive_warnings(&report.warnings);
    Ok(())
}

/// Reads one one-way stream from standard input, or from the file of
/// `--input`, into `repo`.
///
/// The policy comes from the options: the default rule for the plain refs,
/// one rule `REMOTE:**` for each `--allow-remote`, the keys of the trust group
/// of `--trust` on each rule, and `--allow-privileged`. The command reads no
/// client group, no server group, and no `LOGNAME`. With `--stop-at-commit`,
/// the receive commits at the `Commit` frame. Each warning of the report goes
/// to standard error as one line. A failure goes there as the error line of
/// [`main`].
///
/// The input is the reader of `ostrya_rt` with no other buffer. Under
/// `--stop-at-commit`, the receive starts no read of the input after the
/// `Commit` frame. Under the smol backend, the reader reads ahead on a pool
/// thread, up to 256 KiB, so it can read bytes after the frame, and a later
/// reader of the channel does not get them.
#[cfg(feature = "receive")]
async fn receive_one_way(repo: Repo, args: ReceiveArgs) -> Result<()> {
    let verify = match &args.trust {
        Some(name) => ostrya::ReceiveVerify::Keys(Arc::new(
            ostrya::TrustedKeys::from_trust_group(&repo, name).await?,
        )),
        None => ostrya::ReceiveVerify::Off,
    };
    // The rules share one `Arc` of the keys. So the commit verifies a commit
    // that the updates of two rules name one time.
    let rule = ostrya::StreamRule {
        verify,
        ..ostrya::StreamRule::default()
    };
    let policy = ostrya::StreamPolicy {
        rules: args
            .allow_remote
            .into_iter()
            .chain(args.allow_collection)
            .map(|pattern| (pattern, rule.clone()))
            .collect(),
        default_rule: rule,
        allow_privileged: args.allow_privileged,
        disable_verify_bindings: args.disable_verify_bindings,
        ..ostrya::StreamPolicy::default()
    };
    let input = match &args.input {
        Some(path) => match std::fs::File::open(path) {
            Ok(file) => ostrya_rt::FileReader::from(file),
            Err(err) => exit_error(&format!("{}: {err}", path.display())),
        },
        None => stdin_file()?,
    };
    let report = if args.stop_at_commit {
        repo.receive_stream_to_commit(input, &policy).await?
    } else {
        repo.receive_stream(input, &policy).await?
    };
    write_receive_warnings(&report.warnings);
    Ok(())
}

/// Writes each warning of a receive report to standard error as one
/// `warning: STEP: MESSAGE` line.
#[cfg(feature = "receive")]
fn write_receive_warnings(warnings: &[ostrya::ReceiveWarning]) {
    for warning in warnings {
        eprintln!(
            "warning: {}: {}",
            receive_step(warning.step),
            warning.message
        );
    }
}

/// Returns the client name of an ssh session of the command `name`.
///
/// The name is `client`, else the value of `LOGNAME`. An empty `LOGNAME` and
/// a value that is not UTF-8 count as absent. With no name, the process ends
/// with an error line and exit 1.
#[cfg(any(feature = "receive", feature = "send"))]
fn ssh_client_name(client: Option<String>, name: &str) -> String {
    let client = client.or_else(|| std::env::var("LOGNAME").ok().filter(|v| !v.is_empty()));
    let Some(client) = client else {
        eprintln!("error: {name} needs a client name: give --client, or set LOGNAME");
        exit_process(1);
    };
    client
}

/// Returns the `ssh:NAME` auth item of the client of an ssh session of the
/// command `name`.
///
/// [`ssh_client_name`] gives NAME. With a name that the item refuses, the
/// process ends with one error line and exit 1. The line shows the name in
/// escaped form, so a control character in the name does not split the line.
#[cfg(any(feature = "receive", feature = "send"))]
fn ssh_client(client: Option<String>, name: &str) -> ostrya::access::AuthItem {
    let client = ssh_client_name(client, name);
    match ostrya::access::AuthItem::parse(&format!("ssh:{client}")) {
        Ok(item) => item,
        Err(_) => {
            eprintln!(
                "error: malformed client name {client:?}: the name is not empty, holds no \
                 control character, and does not start or end with white space"
            );
            exit_process(1);
        }
    }
}

/// Serves one pull session of the client `client` over standard input and
/// standard output.
///
/// The command reads and checks the client groups and the server group of
/// the repository config at start. It reads no key group, because a pull
/// signs nothing. The session serves the refs that the client group of
/// `client` reads. In a config with no client group, the session takes the
/// item `anonymous` of the implicit group. When no client group carries
/// `client`, the process ends with an error line and exit 1 before the
/// session reads its input.
///
/// Standard output carries the frames of the session alone. A failure goes to
/// standard error as the error line of [`main`]. Each
/// [`SendEvent`](ostrya::SendEvent) goes there as one `warning:` line, or as
/// one `error:` line for an event that is no warning. The command takes no
/// lock and writes no file in the repository.
#[cfg(feature = "send")]
async fn send(repo: Repo, client: ostrya::access::AuthItem) -> Result<()> {
    use ostrya::access::{AuthItem, ClientAccess, ReadAccess};

    let access = ClientAccess::from_config(repo.config())?;
    let item = if !access.has_client_groups() {
        AuthItem::Anonymous
    } else if access.groups_of(&client).next().is_none() {
        eprintln!("error: no client group carries the item {client}");
        exit_process(1);
    } else {
        client
    };
    let access = ReadAccess::new(Arc::new(access), item, None);
    // The input is read at most 256 KiB ahead of the session. Under the smol
    // backend, the output goes through a blocking-pool pipe of 8 MiB, and a
    // flush waits until each byte reaches the descriptor. For this reason,
    // the session flushes only if no whole `Get` frame waits in its input
    // buffer.
    let mut opts = ostrya::SendOptions::default();
    opts.on_event = Some(Arc::new(|event: &ostrya::SendEvent| {
        if event.is_warning() {
            eprintln!("warning: {event}");
        } else {
            eprintln!("error: {event}");
        }
    }));
    repo.send_with(stdin_file()?, stdout_file()?, &access, &opts)
        .await
}

/// Writes the commits of the refspecs of `args` to standard output as one
/// one-way stream.
///
/// The refspecs resolve through `Repo::export_updates`, and
/// `Repo::export_stream` writes the stream under the shared repository lock.
/// Standard output carries the stream alone. A failure goes to standard error
/// as the error line of [`main`]. The command writes nothing to standard error
/// on success, also under `--verbose`.
#[cfg(all(feature = "send", feature = "push"))]
async fn send_one_way(repo: Repo, args: SendArgs) -> Result<()> {
    let updates = repo
        .export_updates(&args.refspecs, args.remote.as_deref())
        .await?;
    let opts = ostrya::ExportStreamOptions {
        updates,
        compression: push_compression(args.compress),
        disable_verify_bindings: args.disable_verify_bindings,
    };
    repo.export_stream(stdout_file()?, opts).await?;
    Ok(())
}

/// Pushes the commits that the refspecs name to a remote over ssh or HTTP, or
/// to a bucket repository at an `s3://` address.
///
/// The push updates the refs of the remote in one transaction. Standard output
/// carries one line for each ref, in the order of the refspecs and then of
/// the tags, and nothing else. Under `--verbose`, one statistics line goes to
/// standard error. A failure writes nothing to standard output.
///
/// The S3 options and `--break-lock` are refused for a destination that is
/// not `s3://`, before the remote resolves. If `push-branches` selects no
/// ref, the command makes the refusals of `check_push` and of
/// `RepoPushOptions::check`, which read no file, and then exits 0. A push to
/// a bucket repository goes through `Repo::push_to_bucket`, and a writer lock
/// that `--break-lock` removed gives one warning line on standard error.
///
/// On a terminal, standard error shows the progress bar of [`PushBar`] while
/// the push runs.
#[cfg(feature = "push")]
async fn push(repo: Repo, name: &str, verbose: bool, mut args: PushArgs) -> Result<()> {
    let Some(remote) = args.remote.clone() else {
        exit_with_error(name, "REMOTE must be specified");
    };
    let remote = remote.as_str();
    // With no refspec, `push-branches` of the section of a remote names the
    // refs, and `--collection` keeps the refs of its collection alone. An
    // address has no section, and `--onto` takes one REF.
    let push_branches = if args.refspecs.is_empty() {
        let selector = if args.onto.is_none() && !ostrya::is_push_address(remote) {
            match repo.config().section::<remote::Group>(remote) {
                Some(section) => section.get::<remote::PushBranches>()?,
                None => None,
            }
        } else {
            None
        };
        let Some(selector) = selector else {
            exit_with_error(name, "REFSPEC must be specified");
        };
        Some(selector)
    } else {
        None
    };
    // The id is one name under `refs/mirrors/` on the server, and a file
    // system takes a name of 255 bytes at most.
    if let Some(id) = &args.collection
        && !ostrya::is_valid_collection_id(id)
    {
        exit_error(&format!("Invalid collection ID {id}"));
    }
    #[cfg(feature = "s3")]
    if push_destination_is_s3(&repo, remote) == Some(false) {
        let option = args
            .s3
            .first_set()
            .or(args.break_lock.then_some("--break-lock"));
        if let Some(option) = option {
            exit_error(&format!(
                "{option} applies to an s3:// address, and the push address of '{}' is not \
                 one",
                ostrya::remote::without_userinfo(remote)
            ));
        }
    }
    if let Some(selector) = push_branches {
        // A tag needs one source commit, and the selection can give none or
        // more than one.
        if !args.tags.is_empty() {
            exit_error(&format!(
                "--tag needs a refspec, and [remote \"{remote}\"] push-branches gives none"
            ));
        }
        args.refspecs = push_branch_refspecs(&repo, &selector, args.collection.as_deref()).await?;
        if args.refspecs.is_empty() {
            // The push stops here, so it makes the refusals that read no
            // file before it exits 0.
            let overrides = push_overrides(&mut args);
            let kind = ostrya::endpoint::check_push(Some(repo.config()), remote, overrides)?;
            push_options(args, None)?.check(kind == ostrya::endpoint::PushKind::Bucket)?;
            eprintln!("no ref matches [remote \"{remote}\"] push-branches");
            return Ok(());
        }
    }
    if args.onto.is_some() {
        return push_onto(repo, verbose, args).await;
    }
    let overrides = push_overrides(&mut args);
    let endpoint = ostrya::endpoint::resolve_push(Some(&repo), remote, overrides).await?;
    let (progress, bar) = PushBar::start();
    let opts = push_options(args, progress)?;
    let outcome = match endpoint {
        #[cfg(feature = "s3")]
        ostrya::remote::Endpoint::S3(s3) => {
            let pushed = repo.push_to_bucket(s3, opts).await;
            // The bar is cleared before any line of the result or of the
            // error.
            bar.finish();
            let pushed = pushed?;
            if let Some(holder) = &pushed.broken_lock {
                eprintln!("warning: removed the writer lock of {holder}");
            }
            pushed.outcome
        }
        endpoint => {
            let pushed = repo.push(endpoint, opts).await;
            // The bar is cleared before any line of the result or of the
            // error.
            bar.finish();
            pushed?
        }
    };
    // The remote holds the new refs at this point. If the write to standard
    // output fails, for example on a full device or a closed pipe, `main`
    // prints the error line and exits 1.
    {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        for update in &outcome.refs {
            writeln!(out, "{}", ref_line(update)).map_err(Error::Io)?;
        }
        out.flush().map_err(Error::Io)?;
    }
    if verbose {
        eprintln!("{}", push_statistics_line(&outcome.stats));
    }
    Ok(())
}

/// Returns the options of a push of the refspecs of `args`, with `progress`.
///
/// # Errors
///
/// The errors of [`parse_refs`] for the tags.
#[cfg(feature = "push")]
fn push_options(
    args: PushArgs,
    progress: Option<ostrya::remote::PushProgress>,
) -> Result<ostrya::RepoPushOptions> {
    Ok(ostrya::RepoPushOptions {
        refspecs: args.refspecs,
        depth: args.depth,
        collection: args.collection,
        tags: parse_refs(&args.tags)?,
        disable_verify_bindings: args.disable_verify_bindings,
        compression: push_compression(args.compress),
        force: args.force,
        progress,
        #[cfg(feature = "s3")]
        break_lock: args.break_lock,
        ..Default::default()
    })
}

/// Reads each branch or tag of a push as a ref: `NAME`, `REMOTE:NAME`, or
/// `@ID:NAME`. The push refuses a remote ref itself.
///
/// # Errors
///
/// [`Error::InvalidRefspec`] with the text of the first value that is not a
/// ref.
#[cfg(feature = "push")]
fn parse_refs(texts: &[String]) -> Result<Vec<Ref>> {
    Ok(texts
        .iter()
        .map(|text| text.parse::<Ref>())
        .collect::<std::result::Result<_, _>>()?)
}

/// Returns the refspecs of a push that names no ref: each local ref and each
/// ref under `refs/mirrors/ID/` that `selector` selects.
///
/// With `collection`, the result keeps only the selected refs that the push
/// sends to that collection: each local ref, and each ref of
/// `refs/mirrors/ID/` of that id. It drops each other selected ref with no
/// message.
///
/// Each refspec is `CHECKSUM:NAME` or `CHECKSUM:@ID:NAME`, with the commit
/// that the listing read for the ref. The push then does not resolve the
/// name again, so a name of hex characters is not read as a checksum. The
/// listing reads no ref file that the result drops.
///
/// The local refs come first, by name, and then the collection refs, by id
/// and name. The own collection id and an id that is not valid are skipped.
/// The result names no remote ref.
#[cfg(feature = "push")]
async fn push_branch_refspecs(
    repo: &Repo,
    selector: &ostrya::ReceiveSelector,
    collection: Option<&str>,
) -> Result<Vec<String>> {
    let own = repo.config().collection_id().map(str::to_owned);
    let selector = selector.clone();
    let collection = collection.map(str::to_owned);
    let refs = repo
        .list_refs_where(move |r| {
            let in_collection = match (&collection, r) {
                (None, _) | (Some(_), Ref::Local { .. }) => true,
                (Some(want), Ref::Collection { id, .. }) => id == want,
                (Some(_), Ref::Remote { .. }) => false,
            };
            in_collection && selector.matches(r, own.as_deref())
        })
        .await?;
    Ok(refs
        .into_iter()
        .map(|(r, checksum)| format!("{checksum}:{r}"))
        .collect())
}

/// Pushes the tree of the commit of one revision to a remote over ssh or
/// HTTP, and asks the server to commit it onto the branch of `--onto`.
///
/// The caller checked REMOTE, the presence of a REF, and `--collection`. The
/// command refuses a second REF and a bad `--timestamp` before it resolves
/// the remote. Standard output carries the checksum of the new commit alone.
/// Under `--verbose`, one statistics line goes to standard error. A failure
/// writes nothing to standard output.
#[cfg(feature = "push")]
async fn push_onto(repo: Repo, verbose: bool, mut args: PushArgs) -> Result<()> {
    let (Some(remote), Some(onto)) = (args.remote.take(), args.onto.take()) else {
        unreachable!("the caller checked REMOTE and --onto");
    };
    let remote = remote.as_str();
    let refspecs = std::mem::take(&mut args.refspecs);
    let [rev] = &refspecs[..] else {
        exit_error(&format!(
            "--onto takes one REF, and {} were given",
            refspecs.len()
        ));
    };
    let timestamp = args.timestamp.as_deref().map(|text| {
        parse_timestamp(text).unwrap_or_else(|| exit_error(&format!("Could not parse '{text}'")))
    });
    let overrides = push_overrides(&mut args);
    let endpoint = ostrya::endpoint::resolve_push(Some(&repo), remote, overrides).await?;
    let onto = onto.parse::<Ref>()?;
    let tags = parse_refs(&args.tags)?;
    let (progress, bar) = PushBar::start();
    let opts = ostrya::PushOntoOptions {
        rev: rev.clone(),
        onto,
        collection: args.collection,
        tags,
        bind_refs: args.bind_refs,
        orphan: args.orphan,
        timestamp,
        compression: push_compression(args.compress),
        progress,
    };
    let pushed = repo.push_onto(endpoint, opts).await;
    // The bar is cleared before any line of the result or of the error.
    bar.finish();
    print_server_commit(verbose, pushed?)
}

/// Writes the commit of a server commit to standard output, and under
/// `verbose` the statistics line to standard error.
///
/// The remote holds the new refs at this point. If the write to standard
/// output fails, for example on a full device or a closed pipe, `main` prints
/// the error line and exits 1.
#[cfg(feature = "push")]
fn print_server_commit(verbose: bool, outcome: ostrya::remote::PushOutcome) -> Result<()> {
    use std::io::Write;
    let commit = outcome
        .commit
        .expect("the outcome of a server commit names its commit");
    let mut out = std::io::stdout().lock();
    writeln!(out, "{commit}").map_err(Error::Io)?;
    out.flush().map_err(Error::Io)?;
    drop(out);
    if verbose {
        eprintln!("{}", push_statistics_line(&outcome.stats));
    }
    Ok(())
}

/// Returns the encoding of the content objects that `--compress` selects.
///
/// The encoding is `deflate` at the given level, or `raw` if the option is
/// absent.
#[cfg(feature = "push")]
fn push_compression(level: Option<u8>) -> ostrya::remote::Compression {
    match level {
        Some(level) => ostrya::remote::Compression::Deflate { level },
        None => ostrya::remote::Compression::None,
    }
}

/// Returns `true` if the destination of `push` is an `s3://` address, or
/// `None` if the command cannot tell.
///
/// An address is the destination. For a remote name, the destination is the
/// push address of its section: `push-url`, else `url`. A remote that the
/// config does not describe, a section with neither key, and a key that does
/// not read give `None`, and the resolver then states the refusal.
#[cfg(all(feature = "push", feature = "s3"))]
fn push_destination_is_s3(repo: &Repo, remote: &str) -> Option<bool> {
    if ostrya::is_push_address(remote) {
        return Some(remote.starts_with("s3://"));
    }
    let section = repo.config().section::<remote::Group>(remote)?;
    let address = match section.get::<remote::PushUrl>().ok()? {
        Some(address) => address,
        None => section.get::<remote::Url>().ok()??,
    };
    Some(address.starts_with("s3://"))
}

/// Returns the endpoint overrides of the transport options of `push`.
///
/// The options are those of [`connect_overrides`], and the S3 options, which
/// the call takes out of `args`.
#[cfg(feature = "push")]
#[cfg_attr(not(feature = "s3"), allow(unused_mut))]
fn push_overrides(args: &mut PushArgs) -> ostrya::endpoint::EndpointOverrides {
    let mut overrides = connect_overrides(std::mem::take(&mut args.connect));
    #[cfg(feature = "s3")]
    std::mem::take(&mut args.s3).apply(&mut overrides);
    overrides
}

/// Returns the endpoint overrides of the ssh and HTTP options of a push.
///
/// The options are `--ssh-command`, `--receive-command`, and the HTTP options.
/// Each option goes in the field of its name, so the resolver refuses an
/// option of the other transport. The ssh command is split at ASCII
/// whitespace. Each file option goes to the library as an absolute path: a
/// relative path is relative to the current directory, and a `..` component
/// stays in the path. If the current directory cannot be read, the process
/// ends with an error at exit 1.
#[cfg(feature = "push")]
fn connect_overrides(args: PushConnectArgs) -> ostrya::endpoint::EndpointOverrides {
    let ssh_command = args.ssh_command.map(|command| {
        command
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect()
    });
    ostrya::endpoint::EndpointOverrides {
        ssh_command,
        remote_command: args.receive_command,
        push_token_file: absolute_option("--push-token-file", args.push_token_file),
        push_user: args.push_user,
        tls_ca_path: absolute_option("--tls-ca-path", args.tls_ca_path),
        tls_client_cert_path: absolute_option("--tls-client-cert-path", args.tls_client_cert_path),
        tls_client_key_path: absolute_option("--tls-client-key-path", args.tls_client_key_path),
        allow_cleartext_credentials: args.allow_cleartext_credentials,
        ..Default::default()
    }
}

/// Returns the absolute form of `path`, the value of the option `option`.
///
/// A relative value is relative to the current directory. If the current
/// directory cannot be read, the process ends with an error at exit 1.
#[cfg(any(feature = "push", feature = "serve"))]
fn absolute_option(option: &str, path: Option<PathBuf>) -> Option<PathBuf> {
    let path = path?;
    match std::path::absolute(&path) {
        Ok(absolute) => Some(absolute),
        Err(err) => exit_error(&format!("{option} {}: {err}", path.display())),
    }
}

/// Pushes the directory DIR to a remote over ssh or HTTP, and asks the server
/// to commit it onto the branch of `--onto`, or pushes it to a bucket
/// repository as a new commit.
///
/// The server moves the branch to the new commit and creates each tag at it
/// in one transaction. A push to a bucket repository goes through
/// `BucketRepo::push_tree`, and a writer lock that `--break-lock` removed
/// gives one warning line on standard error.
///
/// # Check order
///
/// 1. [`run`] reads the owner ids.
/// 2. The command checks the operands in the order REMOTE, DIR, and
///    `--onto`, each with the usage text.
/// 3. The command checks the other options that it reads itself, before a
///    repository opens. The body file is not in this step. The timestamp is
///    `--timestamp`, else `SOURCE_DATE_EPOCH`, else none.
/// 4. The command refuses the S3 options and `--break-lock` for a push
///    address that is not an `s3://` address. It resolves the remote. It
///    refuses an option of the other transport and the bad HTTP options. It
///    reads the token file of an HTTP push, and the TLS files of an
///    `https://` push.
/// 5. The command makes the transport ready, or builds the client of the
///    bucket repository.
/// 6. The command reads the body file.
///
/// The push refuses the other bad names and options before the scan. All of
/// these steps come before the ssh client starts or the first HTTP request.
///
/// A remote name is looked up in the repository that `--repo`, the current
/// directory, `OSTREE_REPO`, or `/ostree/repo` gives. An address opens no
/// repository, so the command reads none of these sources for it.
///
/// # Output
///
/// Standard output carries the commit checksum alone. Under `--verbose`, one
/// statistics line goes to standard error. A failure writes nothing to
/// standard output. On a terminal, standard error shows the progress bar of
/// [`PushBar`] while the push runs.
///
/// With `--consume`, the command removes DIR after it prints the commit. If
/// the removal fails, the command prints the path and the error, and exits 1
/// with the commit on standard output. A push that fails keeps DIR. If the
/// push fails at or after the write of the refs, the error line is followed
/// by the line `warning: DIR: kept, because the push can have written the
/// refs`.
/// This occurs when the outcome of the server commit is unknown, or when a
/// push to a bucket repository fails in the phase
/// [`Committing`](ostrya::remote::PushPhase::Committing).
#[cfg(feature = "push")]
async fn push_tree(
    repo: RepoArgs<'_>,
    verbose: bool,
    name: &str,
    args: PushTreeArgs,
    owner: Owner,
) -> Result<()> {
    let Some(remote) = args.remote.as_deref() else {
        exit_with_error(name, "REMOTE must be specified");
    };
    let Some(dir) = args.dir.as_deref() else {
        exit_with_error(name, "DIR must be specified");
    };
    let Some(onto) = args.onto else {
        exit_with_error(name, "A branch must be specified with --onto");
    };
    macro_rules! refuse {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(message) => exit_error(&message),
            }
        };
    }
    if let Some(message) = canonical_owner_conflict(args.canonical_permissions, owner) {
        exit_error(&message);
    }
    // The name rule of the push refuses `:`, a name with `^`, and a bad name.
    // This loop refuses a name that a revision reads as a checksum, with the
    // words of `commit`.
    for branch in std::iter::once(&onto).chain(&args.tags) {
        if let Some(message) = shadowed_branch_name(branch) {
            exit_error(&message);
        }
    }
    let strings = refuse!(metadata_pairs(&args.add_metadata_string));
    let variants = refuse!(parse_added_metadata(&args.add_metadata));
    let metadata = refuse!(user_metadata_entries(&strings, &variants));
    let timestamp = match args.timestamp.as_deref() {
        Some(text) => match parse_timestamp(text) {
            Some(seconds) => Some(seconds),
            None => exit_error(&format!("Could not parse '{text}'")),
        },
        None => refuse!(ostrya::source_date_epoch().map_err(|e| e.to_string())),
    };
    // The transport is made ready before the body file is read. A refusal of
    // the remote or of its options then reads no body file.
    #[cfg(feature = "s3")]
    let s3_set = args
        .s3
        .first_set()
        .or(args.break_lock.then_some("--break-lock"));
    #[cfg_attr(not(feature = "s3"), allow(unused_mut))]
    let mut overrides = connect_overrides(args.connect);
    #[cfg(feature = "s3")]
    args.s3.apply(&mut overrides);
    let endpoint = if ostrya::is_push_address(remote) {
        #[cfg(feature = "s3")]
        refuse_s3_options(remote, Some(remote.starts_with("s3://")), &s3_set);
        ostrya::endpoint::resolve_push(None, remote, overrides).await?
    } else {
        let (repo, _) = resolve_repo(repo, verbose, name).await;
        #[cfg(feature = "s3")]
        refuse_s3_options(remote, push_destination_is_s3(&repo, remote), &s3_set);
        ostrya::endpoint::resolve_push(Some(&repo), remote, overrides).await?
    };
    let target = match endpoint {
        #[cfg(feature = "s3")]
        ostrya::remote::Endpoint::S3(s3) => {
            TreeTarget::Bucket(ostrya::bucket::BucketRepo::open(&s3).await?)
        }
        endpoint => TreeTarget::Session(ostrya::remote::PushSession::prepare(endpoint).await?),
    };
    // The body file can be large, so it is read after the other checks.
    let body = match args.body_file.as_deref() {
        Some(path) => Some(refuse!(read_body_file(path))),
        None => args.body,
    };
    let onto = onto.parse::<Ref>()?;
    let tags = parse_refs(&args.tags)?;
    let (progress, bar) = PushBar::start();
    // After an error, `--consume` reads the phase of a bucket push, so a
    // bucket push with `--consume` always gets a progress handle.
    #[cfg(feature = "s3")]
    let (progress, phase) = if args.consume && matches!(target, TreeTarget::Bucket(_)) {
        let progress = progress.unwrap_or_else(ostrya::remote::PushProgress::new);
        (Some(progress.clone()), Some(progress))
    } else {
        (progress, None)
    };
    let opts = ostrya::remote::TreePushOptions {
        onto,
        tags,
        bind_refs: args.bind_refs,
        orphan: args.orphan,
        collection: args.collection,
        subject: args.subject,
        body,
        metadata,
        timestamp,
        compression: push_compression(args.compress),
        entry_filter: tree_push_filter(owner, args.canonical_permissions),
        hash_jobs: None,
        progress,
    };
    let outcome = match target {
        #[cfg(feature = "s3")]
        TreeTarget::Bucket(bucket) => {
            let write = {
                let mut write = ostrya::bucket::BucketWriteOptions::default();
                write.break_lock = args.break_lock;
                write
            };
            let pushed = bucket.push_tree(dir, opts, write).await;
            // The bar is cleared before any line of the result or of the
            // error.
            bar.finish();
            let pushed = match pushed {
                Ok(pushed) => pushed,
                Err(err) => {
                    // From the phase `Committing` on, the push can have
                    // written the ref file.
                    if phase.is_some_and(|progress| {
                        progress.snapshot().phase == ostrya::remote::PushPhase::Committing
                    }) {
                        exit_keeping_consumed_dir(dir, &err);
                    }
                    return Err(err);
                }
            };
            if let Some(holder) = &pushed.broken_lock {
                eprintln!("warning: removed the writer lock of {holder}");
            }
            pushed.outcome
        }
        TreeTarget::Session(transport) => {
            let pushed = ostrya::remote::push_tree_prepared(transport, dir, opts).await;
            // The bar is cleared before any line of the result or of the
            // error.
            bar.finish();
            match pushed {
                Ok(outcome) => outcome,
                Err(err) => {
                    let unknown = matches!(err, ostrya::remote::Error::CommitOutcomeUnknown { .. });
                    let err = Error::from(err);
                    if args.consume && unknown {
                        exit_keeping_consumed_dir(dir, &err);
                    }
                    return Err(err);
                }
            }
        }
    };
    // If the write of the commit fails, DIR stays.
    print_server_commit(verbose, outcome)?;
    // The output comes first, and then the removal. A failed removal exits 1,
    // and the commit and the refs stay.
    if args.consume && !remove_consumed_sources(&[dir], Arc::default()).await {
        exit_process(1);
    }
    Ok(())
}

/// Prints the error of a `push-tree --consume` that can have written the
/// refs, and the line that states that DIR is kept, then exits 1.
#[cfg(feature = "push")]
fn exit_keeping_consumed_dir(dir: &Path, err: &Error) -> ! {
    eprintln!("error: {}", error_line(err));
    eprintln!(
        "warning: {}: kept, because the push can have written the refs",
        dir.display()
    );
    exit_process(1);
}

/// The destination of `push-tree`: a transport that is ready, or a bucket
/// repository.
#[cfg(feature = "push")]
enum TreeTarget {
    Session(ostrya::remote::PreparedSession),
    #[cfg(feature = "s3")]
    Bucket(ostrya::bucket::BucketRepo),
}

/// Exits with the refusal of the first option of `set` when the push address
/// of `remote` is not an `s3://` address.
///
/// `s3` is `Some(true)` for an `s3://` push address, `Some(false)` for
/// another address, and `None` if the command cannot tell. For `None`, the
/// resolver states its refusal.
#[cfg(all(feature = "push", feature = "s3"))]
fn refuse_s3_options(remote: &str, s3: Option<bool>, set: &Option<&'static str>) {
    if s3 == Some(false)
        && let Some(option) = set
    {
        exit_error(&format!(
            "{option} applies to an s3:// address, and the push address of '{}' is not one",
            ostrya::remote::without_userinfo(remote)
        ));
    }
}

/// Returns the entry filter of the owner and permission options of `push-tree`.
///
/// The options are `--owner-uid`, `--owner-gid`, and
/// `--canonical-permissions`. If none of them is set, the result is `None`.
///
/// The filter keeps every entry, the root included, and applies the rule of
/// `commit` in this order:
///
/// 1. The canonical reduction. It sets the owner to 0:0 and empties the
///    extended attributes. It reduces the mode of each entry other than a
///    symlink to its file type and `perm & 0755`.
/// 2. Each declared id.
#[cfg(feature = "push")]
fn tree_push_filter(owner: Owner, canonical: bool) -> Option<ostrya::remote::tree::EntryFilter> {
    use ostrya::remote::tree::{EntryAction, EntryKind};
    if !canonical && owner == Owner::default() {
        return None;
    }
    Some(Box::new(move |_path, meta| {
        if canonical {
            meta.uid = 0;
            meta.gid = 0;
            meta.xattrs = Xattrs::empty();
            if meta.kind != EntryKind::Symlink {
                meta.mode = (meta.mode & S_IFMT) | (meta.mode & 0o755);
            }
        }
        if let Some(uid) = owner.uid {
            meta.uid = uid;
        }
        if let Some(gid) = owner.gid {
            meta.gid = gid;
        }
        EntryAction::Keep
    }))
}

/// Returns the line that `push` prints for one ref.
///
/// The line holds the name, the commit before the write or `(new)` or
/// `(absent)`, and the commit after the write or `(deleted)` or `(unchanged)`.
#[cfg(feature = "push")]
fn ref_line(outcome: &ostrya::remote::RefOutcome) -> String {
    let name = &outcome.name;
    match (outcome.old, outcome.new) {
        (None, Some(new)) => format!("{name} (new) {new}"),
        (Some(old), Some(new)) if old == new => format!("{name} {new} (unchanged)"),
        (Some(old), Some(new)) => format!("{name} {old} {new}"),
        (Some(old), None) => format!("{name} {old} (deleted)"),
        (None, None) => format!("{name} (absent) (unchanged)"),
    }
}

/// Returns the statistics line that `push --verbose` writes to standard error.
#[cfg(feature = "push")]
fn push_statistics_line(stats: &ostrya::remote::PushStats) -> String {
    format!(
        "{} objects offered, {} needed, {} sent; {} bytes sent in {:.3} seconds",
        stats.objects_total,
        stats.objects_needed,
        stats.objects_sent,
        stats.bytes_sent,
        stats.elapsed.as_secs_f64()
    )
}

/// The progress bar of `push` and `push-tree` on standard error.
///
/// The hook of a [`PushProgress`](ostrya::remote::PushProgress) drives the bar.
/// `indicatif` draws it at most 20 times a second.
///
/// If standard error is not a terminal, or `TERM` is unset or `dumb`, the bar
/// is hidden and the push gets no progress handle. The session then asks its
/// source for no byte total and calls no hook.
///
/// The bar shows these stages:
///
/// - Before the push reaches `Negotiating`, the bar shows nothing, so the
///   prompts of the ssh client and of a signer stay readable.
/// - While the session negotiates, the bar shows a spinner.
/// - While the session uploads, the bar shows the content bytes.
/// - When the push reaches `Committing`, the bar clears and shows nothing more.
///   A line that the server writes on standard error at the commit then starts
///   on a clean line.
#[cfg(feature = "push")]
struct PushBar {
    bar: indicatif::ProgressBar,
    /// The stage that the bar shows, one of the `STAGE_` constants. The stage
    /// only increases.
    stage: std::sync::atomic::AtomicU8,
    /// The object counts of the upload, which the bar reads when it draws.
    objects: Arc<ObjectCounts>,
}

/// The counts of the objects sent and needed in an upload.
///
/// The `{objects}` key of the upload templates writes these counts.
#[cfg(feature = "push")]
#[derive(Default)]
struct ObjectCounts {
    sent: std::sync::atomic::AtomicU64,
    needed: std::sync::atomic::AtomicU64,
}

/// The stage before the push reaches `Negotiating`, in which the bar shows
/// nothing.
#[cfg(feature = "push")]
const STAGE_HIDDEN: u8 = 0;
/// The stage of the negotiation, in which the bar shows a spinner.
#[cfg(feature = "push")]
const STAGE_NEGOTIATING: u8 = 1;
/// The stage of the upload, in which the bar shows the content bytes.
#[cfg(feature = "push")]
const STAGE_UPLOADING: u8 = 2;
/// The stage after the bar clears, in which the bar shows nothing more.
#[cfg(feature = "push")]
const STAGE_DONE: u8 = 3;

/// The bar template of the negotiation.
#[cfg(feature = "push")]
const NEGOTIATING_TEMPLATE: &str = "{spinner} Negotiating";
/// The bar template of the upload with a known byte total.
#[cfg(feature = "push")]
const BAR_TEMPLATE: &str =
    "{objects} [{wide_bar}] {percent:>3}% {bytes}/{total_bytes} {binary_bytes_per_sec} {eta}";
/// The bar template of the upload with no known byte total.
#[cfg(feature = "push")]
const BYTES_TEMPLATE: &str = "{spinner} {objects} {bytes} {binary_bytes_per_sec}";

#[cfg(feature = "push")]
impl PushBar {
    /// Creates a new bar and the progress handle whose hook drives the bar.
    ///
    /// If the bar is hidden, the handle is `None`.
    fn start() -> (Option<ostrya::remote::PushProgress>, Arc<PushBar>) {
        let bar = Arc::new(PushBar {
            bar: indicatif::ProgressBar::with_draw_target(
                None,
                indicatif::ProgressDrawTarget::stderr(),
            ),
            stage: std::sync::atomic::AtomicU8::new(STAGE_HIDDEN),
            objects: Arc::default(),
        });
        if bar.bar.is_hidden() {
            return (None, bar);
        }
        let hooked = Arc::clone(&bar);
        let progress = ostrya::remote::PushProgress::with_hook(Arc::new(move |snapshot| {
            hooked.update(snapshot)
        }));
        (Some(progress), bar)
    }

    /// Shows `snapshot` on the bar.
    ///
    /// The style changes only if the stage changes. A snapshot of an earlier
    /// stage changes nothing.
    fn update(&self, snapshot: &ostrya::remote::PushProgressSnapshot) {
        use ostrya::remote::PushPhase;
        let stage = match snapshot.phase {
            PushPhase::Negotiating => STAGE_NEGOTIATING,
            PushPhase::Uploading => STAGE_UPLOADING,
            PushPhase::Committing => STAGE_DONE,
            _ => return,
        };
        if stage == STAGE_UPLOADING {
            self.objects
                .sent
                .store(snapshot.objects_sent, Ordering::Relaxed);
            self.objects
                .needed
                .store(snapshot.objects_needed, Ordering::Relaxed);
        }
        let before = self.stage.fetch_max(stage, Ordering::Relaxed);
        if before > stage {
            return;
        }
        if before < stage {
            self.enter(before, stage, snapshot.bytes_total);
        }
        if stage == STAGE_UPLOADING {
            self.bar.set_position(snapshot.content_bytes);
        }
    }

    /// Changes the bar from the stage `before` to `stage`.
    fn enter(&self, before: u8, stage: u8, bytes_total: u64) {
        let style = |template: &str| {
            let objects = Arc::clone(&self.objects);
            indicatif::ProgressStyle::with_template(template)
                .expect("the template is valid")
                .with_key(
                    "objects",
                    move |_: &indicatif::ProgressState, w: &mut dyn std::fmt::Write| {
                        let _ = write!(
                            w,
                            "{}/{} objects",
                            objects.sent.load(Ordering::Relaxed),
                            objects.needed.load(Ordering::Relaxed)
                        );
                    },
                )
        };
        match stage {
            STAGE_NEGOTIATING => self.bar.set_style(style(NEGOTIATING_TEMPLATE)),
            STAGE_UPLOADING => {
                // The rate and the time left count from the first object.
                self.bar.reset_elapsed();
                if bytes_total > 0 {
                    self.bar.set_length(bytes_total);
                    self.bar.set_style(style(BAR_TEMPLATE));
                } else {
                    self.bar.unset_length();
                    self.bar.set_style(style(BYTES_TEMPLATE));
                }
            }
            _ => {
                self.clear(before);
                return;
            }
        }
        // The spinner turns between two updates. A hidden bar starts no
        // thread for it.
        if before == STAGE_HIDDEN && !self.bar.is_hidden() {
            self.bar
                .enable_steady_tick(std::time::Duration::from_millis(100));
        }
    }

    /// Clears the bar from the terminal if the stage `before` showed it.
    fn clear(&self, before: u8) {
        if before != STAGE_HIDDEN && before != STAGE_DONE {
            self.bar.disable_steady_tick();
            self.bar.finish_and_clear();
        }
    }

    /// Clears the bar if it shows, and stops all later drawing.
    fn finish(&self) {
        self.clear(self.stage.swap(STAGE_DONE, Ordering::Relaxed));
    }
}

/// Returns the name of a step of the receive report for its warning line.
#[cfg(any(feature = "receive", feature = "serve"))]
fn receive_step(step: ostrya::ReceiveStep) -> &'static str {
    match step {
        ostrya::ReceiveStep::SummaryBuild => "summary-build",
        ostrya::ReceiveStep::SummarySign => "summary-sign",
        ostrya::ReceiveStep::SummaryWrite => "summary-write",
        ostrya::ReceiveStep::PartialMarker => "partial-marker",
        ostrya::ReceiveStep::ReplyNotDelivered => "reply-not-delivered",
    }
}

/// Ends the process with `code`.
///
/// This is the one exit of the CLI that does not return through [`main`].
/// `std::process::exit` runs no destructor. If a subcommand exits while a
/// transaction is live, its staging directory under `tmp/` stays.
///
/// Before the exit, `ostrya::reap_process_staging` removes the staging
/// directory of each live transaction. A refusal at any exit site of any
/// subcommand then writes no object, moves no ref, and leaves `tmp/` as it
/// found it.
fn exit_process(code: i32) -> ! {
    ostrya::reap_process_staging();
    std::process::exit(code);
}

/// Prints the top-level usage text and an error line, then exits 1.
///
/// This is the result of a bare invocation. The error line and the exit are
/// the same as those of the `ostree` command.
fn exit_no_command() -> ! {
    eprint!("{}", <Cli as CommandFactory>::command().render_help());
    eprintln!("error: No command specified");
    exit_process(1);
}

/// Prints the usage text of `subcommand` and `error: {message}`, then exits 1.
///
/// This is the two-line error form of the `ostree` command: the usage block,
/// then an `error: ` line. It applies to a missing repository, a missing
/// required operand, and a missing nested subcommand.
fn exit_with_error(subcommand: &str, message: &str) -> ! {
    let mut top = <Cli as CommandFactory>::command();
    let sub = top
        .find_subcommand_mut(subcommand)
        .expect("subcommand name matches a defined command");
    eprint!("{}", sub.render_help());
    eprintln!("error: {message}");
    exit_process(1);
}

/// Prints the usage text of a nested subcommand and an error, then exits 1.
///
/// The error line is `error: {message}`. The `ostree` command gives this form
/// for a `remote add` or a `remote delete` with a missing operand.
fn exit_with_nested_error(subcommand: &str, nested: &str, message: &str) -> ! {
    let mut top = <Cli as CommandFactory>::command();
    let sub = top
        .find_subcommand_mut(subcommand)
        .and_then(|sub| sub.find_subcommand_mut(nested))
        .expect("the nested subcommand name matches a defined command");
    eprint!("{}", sub.render_help());
    eprintln!("error: {message}");
    exit_process(1);
}

/// Prints `error: {message}` with no usage text, then exits 1.
///
/// The `ostree` command uses this form after a subcommand starts and has its
/// arguments.
fn exit_error(message: &str) -> ! {
    eprintln!("error: {message}");
    exit_process(1);
}

/// Prints the usage text and the error for no repository, then exits 1.
///
/// The usage text is the text of `subcommand`. The `ostree` command gives the
/// same error line and exit if it cannot resolve a repository.
fn exit_requires_repo(subcommand: &str) -> ! {
    exit_with_error(subcommand, "Command requires a --repo argument")
}

/// The path of the system repository of an ostree host.
///
/// This path is the last source of the repository chain of [`find_repo`].
const SYSTEM_REPO: &str = "/ostree/repo";

/// The remotes directory of the system repository.
const SYSTEM_REMOTES_DIR: &str = "/etc/ostree/remotes.d";

/// Returns true if `path` and `system_repo` name one directory.
///
/// The check compares the device and the inode, and it follows symlinks. So a
/// symlink to the system repository and a bind mount of it match. A path that
/// does not stat is not the system repository.
fn is_system_repo(path: &Path, system_repo: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(b) = std::fs::metadata(system_repo) else {
        return false;
    };
    std::fs::metadata(path).is_ok_and(|a| a.dev() == b.dev() && a.ino() == b.ino())
}

/// Returns the options of the open of the repository at `path`.
///
/// The open selects the remotes directory in this order:
///
/// 1. `remotes_dir`, the value of `--remotes-config-dir`;
/// 2. the key `[ex-ostrya] remotes-config-dir` in `config`;
/// 3. [`SYSTEM_REMOTES_DIR`], if `path` is the system repository by
///    [`is_system_repo`];
/// 4. no remotes directory.
///
/// Without `remotes_dir`, the system repository also takes the fallback
/// value `[core] add-remotes-config-dir=true`, so `remote add` writes into
/// its remotes directory when `config` does not set the key. Each other
/// open takes the default `false` of the key.
///
/// `system_repo` is the path of the system repository, [`SYSTEM_REPO`] in
/// production. With `remotes_dir` set, the function does not stat `path`.
fn open_options(path: &Path, remotes_dir: Option<&Path>, system_repo: &Path) -> OpenOptions {
    let opts = OpenOptions::new();
    match remotes_dir {
        Some(dir) => opts.remotes_dir(RemotesDir::path(dir)),
        None if is_system_repo(path, system_repo) => opts
            .default_remotes_dir(RemotesDir::path(SYSTEM_REMOTES_DIR))
            .fallback::<repo::AddRemotesConfigDir>(true),
        None => opts,
    }
}

/// Resolves the repository of a subcommand and the file system path to it.
///
/// # Precedence
///
/// 1. An explicit `--repo`, in either position. If this repository does not
///    open, the process ends with an error.
/// 2. The current directory, if it opens as a repository. If it does not
///    open, the chain goes on to step 3.
/// 3. `OSTREE_REPO`, if it is set and not empty. If this repository does not
///    open, the chain ends with no repository. An empty value counts as unset.
/// 4. [`SYSTEM_REPO`], if `OSTREE_REPO` is not set or is empty, and the
///    command cannot find an entry named `config` in the current directory
///    (a stat of the entry fails). If the stat finds the entry, or if this
///    repository does not open, the chain ends with no repository.
///
/// [`find_repo`] gives steps 2 to 4. Each candidate opens with the options of
/// [`open_options`], which select the remotes directory. A candidate does not
/// open also when its remotes directory fails the open.
///
/// If no source gives a repository, the function prints the usage text of
/// `subcommand` and the error line of `ostree`, then exits.
///
/// `init` uses the same precedence through [`resolve_init_path`]. That function
/// returns a path, because the explicit `--repo` path of `init` does not need
/// to exist.
async fn resolve_repo(repo: RepoArgs<'_>, verbose: bool, subcommand: &str) -> (Repo, PathBuf) {
    let open = |path: &Path| open_options(path, repo.remotes_dir, Path::new(SYSTEM_REPO));
    if let Some(path) = repo.path {
        match open(path).open(path).await {
            Ok(repo) => {
                if verbose {
                    eprintln!("ostrya: using repository {}", path.display());
                }
                return (repo, path.to_owned());
            }
            Err(err) => {
                eprintln!("error: opening repo: {err}");
                exit_process(1);
            }
        }
    }
    let found = find_repo(
        Path::new("."),
        std::env::var_os("OSTREE_REPO").map(PathBuf::from),
        repo.remotes_dir,
        Path::new(SYSTEM_REPO),
    )
    .await;
    let Some((repo, path)) = found else {
        exit_requires_repo(subcommand);
    };
    if verbose {
        eprintln!("ostrya: using repository {}", path.display());
    }
    (repo, path)
}

/// Finds the repository of a command with no `--repo`.
///
/// The function tries these sources in this order:
///
/// 1. `cwd`, if it opens as a repository. If it does not open, the chain
///    goes on to step 2.
/// 2. `env_repo`, the value of `OSTREE_REPO`, if it is set and not empty. If
///    it does not open, the chain ends with no repository. An empty value
///    counts as unset.
/// 3. `system_repo`, if `env_repo` is not set or is empty, and a stat of the
///    entry `config` in `cwd` fails. If the stat finds the entry, or if
///    `system_repo` does not open, the chain ends with no repository.
///
/// Each candidate opens with the options of [`open_options`]. A candidate does
/// not open also when its remotes directory fails the open. The function
/// returns the repository and the path of the source that gave it, or `None`
/// if no source gives a repository.
async fn find_repo(
    cwd: &Path,
    env_repo: Option<PathBuf>,
    remotes_dir: Option<&Path>,
    system_repo: &Path,
) -> Option<(Repo, PathBuf)> {
    if let Ok(repo) = open_options(cwd, remotes_dir, system_repo).open(cwd).await {
        return Some((repo, cwd.to_owned()));
    }
    let path = match env_repo {
        Some(val) if !val.as_os_str().is_empty() => val,
        _ if std::fs::symlink_metadata(cwd.join("config")).is_err() => system_repo.to_owned(),
        _ => return None,
    };
    let repo = open_options(&path, remotes_dir, system_repo)
        .open(&path)
        .await
        .ok()?;
    Some((repo, path))
}

/// Resolves the path at which `init` creates a repository.
///
/// The precedence is the precedence of [`resolve_repo`], with these changes:
///
/// - An explicit `--repo` path is used as given, valid or not, because the new
///   repository does not need to exist there.
/// - The sources of [`find_repo`] apply only if the path opens as a repository
///   with the options of [`open_options`]. `Repo::create` then refuses the
///   path with `Error::RepoExists`.
///
/// `init` never creates a new repository at a path that it did not get
/// explicitly. If no source gives a path, [`exit_requires_repo`] ends the
/// process.
async fn resolve_init_path(repo: RepoArgs<'_>, subcommand: &str) -> PathBuf {
    if let Some(path) = repo.path {
        return path.to_owned();
    }
    let found = find_repo(
        Path::new("."),
        std::env::var_os("OSTREE_REPO").map(PathBuf::from),
        repo.remotes_dir,
        Path::new(SYSTEM_REPO),
    )
    .await;
    match found {
        Some((_, path)) => path,
        None => exit_requires_repo(subcommand),
    }
}

/// Creates a new empty repository at the resolved path.
///
/// `Repo::create` refuses a path that holds an entry `config`, and the
/// command then exits 1.
async fn init(repo: RepoArgs<'_>, verbose: bool, name: &str, args: InitArgs) -> Result<()> {
    let path = resolve_init_path(repo, name).await;
    let mode = parse_init_mode(&args.mode);
    let mut opts = CreateOptions::new(mode);
    if let Some(id) = args.collection_id {
        if !ostrya::is_valid_collection_id(&id) {
            exit_error(&format!("Invalid collection ID {id}"));
        }
        opts = opts.collection_id(id);
    }
    if let Some(dir) = repo.remotes_dir {
        opts = opts.remotes_dir(RemotesDir::path(dir));
    }
    Repo::create(&path, opts).await?;
    if verbose {
        eprintln!("ostrya: using repository {}", path.display());
    }
    Ok(())
}

/// Returns the repository mode for a value of `ostrya init --mode`.
///
/// The accepted set is the set of the `ostree` command for the modes that both
/// commands support. The set also holds `bare-user-shared` and
/// `bare-user-private`, ostrya extensions. An unknown value ends the process
/// with an error.
fn parse_init_mode(mode: &str) -> RepoMode {
    match mode {
        "bare" => RepoMode::Bare,
        "bare-user" => RepoMode::BareUser,
        "bare-user-only" => RepoMode::BareUserOnly,
        "archive" | "archive-z2" => RepoMode::Archive,
        "bare-user-shared" => RepoMode::BareUserShared,
        "bare-user-private" => RepoMode::BareUserPrivate,
        _ => {
            eprintln!("error: Invalid mode '{mode}' in repository configuration");
            exit_process(1);
        }
    }
}

/// The low-speed rule that a `pull` command line names.
///
/// A field is `None` if its option is absent or negative.
struct LowSpeedArgs {
    limit: Option<u32>,
    seconds: Option<u32>,
}

/// Reads one `--low-speed-*` value.
///
/// If the option is absent or its value is negative, the result is `None`. The
/// `ostree` command also keeps the default in this case. The value is read as a
/// C `int` and refused in the words of `--owner-uid`. `ostree` reads and
/// refuses both values in the same way.
fn low_speed_value(value: Option<&str>, flag: &str) -> Option<u32> {
    owner_id(value, flag)
}

/// Returns the redraw interval of the progress line for `--update-frequency`.
///
/// `None` and 0 give the default of 1000 ms.
fn update_interval(frequency: Option<u32>) -> std::time::Duration {
    match frequency {
        None | Some(0) => std::time::Duration::from_millis(1000),
        Some(ms) => std::time::Duration::from_millis(ms.into()),
    }
}

/// Fetches refs and their objects from an HTTP remote, over ssh, from a
/// bucket repository at an `s3://` address, or from a local repository at a
/// `file://` address.
///
/// If standard output is a terminal, it carries a progress line that is
/// redrawn every `redraw`. The statistics line is then drawn over the progress
/// line. A pull from a local repository draws no progress line. Other
/// standard output carries the statistics line alone.
async fn pull(
    repo: Repo,
    name: &str,
    args: PullArgs,
    low_speed: LowSpeedArgs,
    redraw: std::time::Duration,
) -> Result<()> {
    // With `--collection`, each operand is a ref of the collection.
    let (from, refs) = match args.collection {
        Some(id) => {
            let remotes = collection_candidates(&repo, &id)?;
            let refs = args.remote.into_iter().chain(args.refs).collect();
            (PullFrom::Collection { id, remotes }, refs)
        }
        None => match args.remote {
            Some(remote) => (PullFrom::Remote(remote), args.refs),
            None => exit_with_error(name, "REMOTE must be specified"),
        },
    };
    // A pull of one remote reads the kind of its address one time.
    let kind = match &from {
        PullFrom::Remote(remote) => {
            ostrya::endpoint::pull_address_kind(Some(repo.config()), remote, args.url.as_deref())
        }
        PullFrom::Collection { .. } => None,
    };
    // The S3 options apply to a pull from an `s3://` address alone.
    #[cfg(feature = "s3")]
    let base = match &from {
        PullFrom::Collection { remotes, .. } => {
            if let Some(option) = args.s3.s3.first_set() {
                exit_error(&format!(
                    "{option} applies to one remote, and a pull with --collection takes the S3 \
                     settings of each candidate from the config"
                ));
            }
            // A candidate whose address the resolver refuses passes this
            // check, so that the resolver states its refusal.
            let cleartext = args.s3.allow_cleartext_credentials;
            if cleartext
                && let Some(remote) = remotes.iter().find(|remote| {
                    ostrya::endpoint::pull_address_is_s3(Some(repo.config()), remote, None)
                        == Some(false)
                })
            {
                exit_error(&format!(
                    "--allow-cleartext-credentials applies to an s3:// address, and the pull \
                     address of remote '{remote}' is not one"
                ));
            }
            ostrya::endpoint::EndpointOverrides {
                allow_cleartext_credentials: cleartext,
                ..Default::default()
            }
        }
        PullFrom::Remote(remote) => args.s3.pull_overrides(remote, kind),
    };
    #[cfg(not(feature = "s3"))]
    let base = ostrya::endpoint::EndpointOverrides::default();
    let mut localcache_repos = Vec::with_capacity(args.localcache_repo.len());
    for path in &args.localcache_repo {
        localcache_repos.push(Repo::open(path).await?);
    }

    let mut flags = PullFlags::empty();
    if args.mirror {
        flags |= PullFlags::MIRROR;
    }
    if args.commit_metadata_only {
        flags |= PullFlags::COMMIT_ONLY;
    }
    if args.untrusted {
        flags |= PullFlags::UNTRUSTED;
    }
    // `--http-trusted` asks the pull to store a fetched object with no
    // verification of its checksum. ostrya ignores the switch and verifies the
    // checksum of every object.
    let _ = args.http_trusted;
    if args.bareuseronly_files {
        flags |= PullFlags::BAREUSERONLY_FILES;
    }
    if args.disable_verify_bindings {
        flags |= PullFlags::DISABLE_VERIFY_BINDINGS;
    }
    if args.force_copy {
        flags |= PullFlags::FORCE_COPY;
    }

    let timestamp_check = match args.timestamp_check_from_rev.as_deref() {
        Some(rev) => TimestampCheck::Rev(resolve(&repo, rev).await?),
        None if args.timestamp_check => TimestampCheck::CurrentRef,
        None => TimestampCheck::Off,
    };

    // A remote at a `file://` address is a local repository. The pull
    // imports its objects, prints the line of `pull-local`, and counts no
    // progress.
    let local = kind == Some(ostrya::endpoint::AddressKind::Local);
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let progress = (terminal && !local).then(PullProgress::new);
    let overrides = ostrya::endpoint::EndpointOverrides {
        url: args.url,
        http_headers: args.http_header,
        // `--disable-retry-on-network-errors` wins over `--network-retries`,
        // in either order.
        max_retries: if args.disable_retry_on_network_errors {
            Some(0)
        } else {
            args.network_retries
        },
        low_speed_limit_bytes: low_speed.limit,
        low_speed_time: low_speed
            .seconds
            .map(|seconds| std::time::Duration::from_secs(seconds.into())),
        ..base
    };
    let line = progress
        .clone()
        .map(|progress| ProgressLine::start(progress, redraw));
    // A mirror pull of every ref copies the summary of the remote, and the
    // copy lists the refs that the pull wrote. The pull keeps the copy.
    let mirror_all = args.mirror && refs.is_empty() && matches!(from, PullFrom::Remote(_));
    // The list of the changed refs costs a read of each old ref, so the pull
    // makes the list only if the summary update can follow. A value that is
    // not a boolean makes the list, so that the update refuses the value
    // after a change of a listed ref alone.
    let summary_wanted = !mirror_all
        && repo
            .config()
            .get::<repo::AutoUpdateSummary>()
            .unwrap_or(true);
    let opts = PullOptions {
        refs,
        flags,
        depth: args.depth,
        localcache_repos,
        disable_fsync: args.disable_fsync,
        per_object_fsync: args.per_object_fsync,
        subpaths: args.subpath,
        overrides,
        max_outstanding_fetches: args.max_outstanding_fetcher_requests,
        timestamp_check,
        disable_static_deltas: args.disable_static_deltas,
        require_static_deltas: args.require_static_deltas,
        verify: PullVerify {
            gpg: args.gpg_verify,
            gpg_summary: args.gpg_verify_summary,
            sign: args.sign_verify,
            sign_summary: args.sign_verify_summary,
        },
        progress,
        ..PullOptions::default()
    };
    // A pull from a local repository that requires static deltas reads the
    // source as a fetch, as `pull-local` does.
    let source = if local && !args.require_static_deltas {
        PullSource::Local
    } else {
        PullSource::Http
    };
    let pulled = match from {
        PullFrom::Remote(remote) if summary_wanted => repo
            .pull_with_report(&remote, opts)
            .await
            .map(|report| (vec![(report.stats, source)], report.changed_refs)),
        PullFrom::Remote(remote) => repo
            .pull(&remote, opts)
            .await
            .map(|stats| (vec![(stats, source)], Vec::new())),
        PullFrom::Collection { id, remotes } => {
            let remotes: Vec<&str> = remotes.iter().map(String::as_str).collect();
            let mut collection = CollectionPullOptions::default();
            collection.pull = opts;
            collection.on_event = Some(Box::new(|event| eprintln!("warning: {event}")));
            repo.pull_collection(&id, &remotes, collection)
                .await
                .map(|pulled| {
                    (
                        collection_lines(&pulled.stats, &pulled.local),
                        pulled.changed_refs,
                    )
                })
        }
    };
    // With no redraw, the prefix saves the cursor position, as the `ostree`
    // command does when the pull starts.
    let prefix = line.map_or(if terminal { "\x1b7" } else { "" }, ProgressLine::finish);
    let (lines, changed) = match pulled {
        Ok(pulled) => pulled,
        Err(e) => {
            // The error goes to standard error, on a line of its own.
            if terminal {
                println!("{prefix}");
            }
            return Err(e);
        }
    };
    for (index, (stats, source)) in lines.iter().enumerate() {
        let mut text = statistics_line(stats, *source);
        if terminal && index == 0 {
            // The first statistics line is drawn over the progress line and
            // padded as the progress line is.
            pad_line(&mut text, 0);
            println!("{prefix}\x1b8{text}");
        } else {
            println!("{text}");
        }
    }
    // The statistics lines come first, and then the summary. A failed
    // summary exits 1, and the objects and the refs stay.
    if summary_wanted && changed.iter().any(|change| summary_lists(&change.name)) {
        update_summary_if_configured(&repo).await?;
    }
    Ok(())
}

/// What a pull reads from.
enum PullFrom {
    /// One remote, a section of the config.
    Remote(String),
    /// The remotes of the config whose `collection-id` is `id`, or whose
    /// `mirrored-collection-ids` holds `id`, in the order of the config.
    Collection { id: String, remotes: Vec<String> },
}

/// Returns the remotes of the config of `repo` whose `collection-id` is `id`,
/// or whose `mirrored-collection-ids` holds `id`, in the order of the
/// config.
///
/// If no remote has the id, the command ends with an error. A refused id
/// goes on to the pull, which states the refusal. The function reads both
/// keys of each remote. A `collection-id` value with a malformed escape
/// sequence in any remote fails the command, and a value that breaks the
/// collection-id rule does not. A `mirrored-collection-ids` value that
/// breaks a rule of that key in any remote fails the command.
fn collection_candidates(repo: &Repo, id: &str) -> Result<Vec<String>> {
    let config = repo.config();
    let mut candidates = Vec::new();
    for section in config.sections::<remote::Group>() {
        let own = section.get::<remote::CollectionId>()?;
        let mirrored = section.mirrored_collection_ids()?;
        if own.as_deref() == Some(id) || mirrored.iter().any(|m| m == id) {
            candidates.push(section.name().to_owned());
        }
    }
    if candidates.is_empty() && ostrya::is_collection_id(id) {
        exit_error(&format!(
            "no remote has collection-id or mirrored-collection-ids {id}"
        ));
    }
    Ok(candidates)
}

/// The progress line of a pull on a terminal, redrawn on a thread of its own.
///
/// Each redraw restores the cursor position (`ESC 8`) and writes the line
/// padded to [`PROGRESS_COLUMNS`] bytes. The first redraw saves the position
/// (`ESC 7`) in the same write.
struct ProgressLine {
    /// The sender whose drop stops the thread.
    stop: std::sync::mpsc::Sender<()>,
    /// The thread. Its result is `true` if the thread wrote `ESC 7`.
    thread: std::thread::JoinHandle<bool>,
}

impl ProgressLine {
    /// Starts to redraw the counters of `progress` every `redraw`.
    fn start(progress: PullProgress, redraw: std::time::Duration) -> ProgressLine {
        use std::io::Write;
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let started = std::time::Instant::now();
        let thread = std::thread::spawn(move || {
            let mut out = std::io::stdout();
            // One buffer serves every redraw.
            let mut line = String::new();
            let mut saved = false;
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(redraw)
            {
                if !saved {
                    line.push_str("\x1b7");
                    saved = true;
                }
                line.push_str("\x1b8");
                let from = line.len();
                progress_text(&mut line, &progress.snapshot(), started.elapsed());
                pad_line(&mut line, from);
                let _ = out.write_all(line.as_bytes());
                let _ = out.flush();
                line.clear();
            }
            saved
        });
        ProgressLine { stop, thread }
    }

    /// Stops the redraw, waits for the thread, and returns the prefix of the
    /// last write.
    ///
    /// If no redraw saved the cursor position, the prefix is `ESC 7`, because
    /// the `ostree` command saves the position when the pull starts. Otherwise
    /// the prefix is empty.
    fn finish(self) -> &'static str {
        drop(self.stop);
        match self.thread.join() {
            Ok(true) => "",
            _ => "\x1b7",
        }
    }
}

/// The width in bytes to which a line on a terminal is padded with spaces.
///
/// The value is the width of a terminal of 80 columns. ostrya does not read the
/// width of the terminal. A longer line is written whole, and on a wider
/// terminal the padding still stops at 80 bytes.
const PROGRESS_COLUMNS: usize = 80;

/// Pads the text of `line` from byte `from` with spaces to
/// [`PROGRESS_COLUMNS`] bytes.
///
/// A longer text is not cut.
fn pad_line(line: &mut String, from: usize) {
    let width = line.len() - from;
    line.extend(std::iter::repeat_n(
        ' ',
        PROGRESS_COLUMNS.saturating_sub(width),
    ));
}

/// Appends the progress text of a pull to `line`.
///
/// The text comes from the counters of the pull, `elapsed` after it started.
/// It has three forms:
///
/// - the delta parts, while a delta part is still to arrive
/// - the metadata walk, while a commit or a dirtree is queued
/// - the objects, in all other cases
///
/// The rate is the bytes transferred over the whole elapsed time. It reads `-`
/// until a whole second passes.
fn progress_text(line: &mut String, s: &PullProgressSnapshot, elapsed: std::time::Duration) {
    use std::fmt::Write;
    let rate = (elapsed.as_secs() > 0)
        .then(|| (s.bytes_transferred as f64 / elapsed.as_secs_f64()) as u64);
    let rate_text = rate.map_or_else(|| "-".to_owned(), format_size);
    if s.delta_parts_fetched < s.delta_parts_total {
        let _ = write!(
            line,
            "Receiving delta parts: {}/{} {}/{} {rate_text}/s",
            s.delta_parts_fetched,
            s.delta_parts_total,
            format_size(s.delta_bytes_fetched),
            format_size(s.delta_bytes_total),
        );
        if let Some(rate) = rate.filter(|rate| *rate > 0) {
            let left = s.delta_bytes_total.saturating_sub(s.delta_bytes_fetched) / rate;
            let _ = write!(line, " {left} seconds remaining");
        }
        return;
    }
    if s.scanning {
        let _ = write!(
            line,
            "Receiving metadata objects: {}/(estimating) {rate_text}/s {}",
            s.metadata_fetched,
            format_size(s.bytes_transferred)
        );
        return;
    }
    let percent = if s.objects_total == 0 {
        0
    } else {
        u64::from(s.objects_done) * 100 / u64::from(s.objects_total)
    };
    let _ = write!(
        line,
        "Receiving objects: {percent}% ({}/{}) {rate_text}/s {}",
        s.objects_done,
        s.objects_total,
        format_size(s.bytes_transferred)
    );
}
/// Reads a size option in decimal megabytes into bytes.
///
/// The `ostree` command also reads the option in decimal megabytes. ostrya
/// accepts only ASCII digits. It refuses a value that `ostree` reads leniently
/// (`abc`, `1.5`, `-1`, ` 3`, `+3`, `3x`), and a value of more than
/// `u64::MAX` bytes.
fn parse_megabytes(text: &str) -> std::result::Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected a whole number of megabytes".to_owned());
    }
    text.parse::<u64>()
        .ok()
        .and_then(|mb| mb.checked_mul(1_000_000))
        .ok_or_else(|| "the size is past the largest byte count".to_owned())
}

/// Splits a `NAME=VALUE` header argument at its first `=`.
///
/// An empty NAME is refused.
fn parse_http_header(arg: &str) -> std::result::Result<(String, String), String> {
    match arg.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        _ => Err("expected NAME=VALUE".to_owned()),
    }
}

/// The source of the objects of a pull, which selects the statistics line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PullSource {
    /// An HTTP or ssh remote, or another local repository that the pull reads
    /// as a fetch because it requires static deltas.
    Http,
    /// Another local repository.
    Local,
}

/// Returns `true` if a pull fetched an object, a delta part, or a byte.
fn stats_fetched(stats: &PullStats) -> bool {
    stats.metadata_fetched > 0
        || stats.content_fetched > 0
        || stats.delta_parts > 0
        || stats.bytes_transferred > 0
}

/// Returns `true` if a pull imported an object.
fn stats_imported(stats: &PullStats) -> bool {
    stats.metadata_imported > 0 || stats.content_imported > 0
}

/// Returns the statistics lines that a pull of collection refs prints, in
/// order, each as its statistics and its source.
///
/// `total` holds the counts of all pulls, and `local` the part of them that
/// the pulls from local repositories gave. The rules are:
///
/// - A pull that fetched nothing and imported objects gets one line of a
///   local pull, with the counts of `total`.
/// - If the pull fetched objects, and the local pulls fetched nothing and
///   imported objects, it gets two lines: the line of a pull from a remote,
///   and then the line of a local pull with the counts of `local`. The
///   content written of the first line excludes the part of `local`, so the
///   two figures add up to the figure of `total`.
/// - Each other pull gets one line of a pull from a remote, with the counts
///   of `total`.
fn collection_lines(total: &PullStats, local: &PullStats) -> Vec<(PullStats, PullSource)> {
    if !stats_fetched(total) && stats_imported(total) {
        return vec![(*total, PullSource::Local)];
    }
    if stats_fetched(total) && !stats_fetched(local) && stats_imported(local) {
        let remote = PullStats {
            content_bytes_unpacked: total
                .content_bytes_unpacked
                .saturating_sub(local.content_bytes_unpacked),
            ..*total
        };
        return vec![(remote, PullSource::Http), (*local, PullSource::Local)];
    }
    vec![(*total, PullSource::Http)]
}

/// Returns the success line of a pull, in the words of the `ostree` command.
fn statistics_line(stats: &PullStats, source: PullSource) -> String {
    let written = format_size(stats.content_bytes_unpacked);
    if source == PullSource::Local {
        return format!(
            "{} metadata, {} content objects imported; {written} content written",
            stats.metadata_imported, stats.content_imported
        );
    }
    let fetched = if stats.delta_parts > 0 {
        format!(
            "{} delta parts, {} loose fetched",
            stats.delta_parts,
            stats.metadata_fetched + stats.content_fetched
        )
    } else {
        format!(
            "{} metadata, {} content objects fetched",
            stats.metadata_fetched, stats.content_fetched
        )
    };
    // If a pull read no body byte after the summary and the config, the line
    // states no transfer. The line of the `ostree` command does the same.
    if stats.bytes_transferred == 0 {
        return format!("{fetched}; {written} content written");
    }
    format!(
        "{fetched}; {} transferred in {} seconds; {written} content written",
        format_transferred(stats.bytes_transferred),
        stats.elapsed.as_secs()
    )
}

/// Returns a transferred byte count in the words of the `ostree` command.
///
/// A count of less than 1024 is `N B`. A count of 1024 or more is the whole
/// KiB, rounded down.
fn format_transferred(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        format!("{} KiB", bytes / 1024)
    }
}

/// Runs `composefs-image --add`.
///
/// The library refuses a commit with the attachment `composefs` and then a
/// commit with no `ostree.composefs.digest.v0`, both with
/// [`Error::InvalidInput`]. If the commit has neither the attachment nor the
/// key, an [`Error::InvalidInput`] of the call is the refusal of the key. The
/// command then gives a text that names the options of `commit` that write
/// the key.
async fn composefs_image(repo: Repo, args: ComposefsImageArgs) -> Result<()> {
    let commit = resolve(&repo, &args.add).await?;
    let Err(e) = repo.add_composefs_supplement(&commit).await else {
        return Ok(());
    };
    if matches!(e, Error::InvalidInput(_)) {
        let (parsed, _) = repo.load_commit(&commit).await?;
        let attached = parsed
            .related
            .iter()
            .any(|(name, _)| name == COMPOSEFS_RELATION);
        if !attached && parsed.metadata.dict_get(COMPOSEFS_DIGEST_KEY).is_none() {
            return Err(Error::InvalidInput(format!(
                "commit {commit} carries no {COMPOSEFS_DIGEST_KEY}; a supplement is not written \
                 (commit --generate-composefs-metadata or --generate-composefs writes a commit \
                 that carries the key)"
            )));
        }
    }
    Err(e)
}

/// Copies the commits of the refs of `args` onto the volume at the mount
/// directory, and prints the path of the media repository and each exported
/// ref.
async fn media_export(repo: Repo, args: MediaExportArgs) -> Result<()> {
    let refs = media_refs(&args.refs, args.collection.as_deref())?;
    let options = ostrya::MediaExportOptions {
        commit: args.commit,
    };
    let report = repo.export_media(&args.mount, &refs, options).await?;
    let path = std::path::absolute(&report.repo)?;
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", path.display()).map_err(Error::Io)?;
    for (r, commit) in &report.refs {
        writeln!(out, "{r} {commit}").map_err(Error::Io)?;
    }
    out.flush().map_err(Error::Io)?;
    Ok(())
}

/// Reads each REF operand of `media export` as a ref, and puts each local
/// ref in the collection `collection`.
///
/// # Errors
///
/// - [`Error::InvalidRefspec`] if an operand is not a ref.
/// - [`Error::InvalidInput`] if an operand names a collection other than
///   `collection`.
fn media_refs(texts: &[String], collection: Option<&str>) -> Result<Vec<Ref>> {
    texts
        .iter()
        .map(|text| {
            let r = text.parse::<Ref>()?;
            let Some(id) = collection else {
                return Ok(r);
            };
            r.in_collection(id).map_err(|r| {
                Error::InvalidInput(format!("the ref {r} names a collection other than {id}"))
            })
        })
        .collect()
}

/// Pulls the refs of `args` from the media repository, and prints each
/// written ref and the error of each refused ref.
///
/// After the last pull and the output, the command writes the summaries
/// again if it wrote a ref and `[core] auto-update-summary` is true. A run
/// that writes no ref does not read the key. If the run also refused a ref,
/// the command writes the summaries and then exits 1. If the summary write
/// fails too, its error line comes after the error lines of the refused
/// refs. A failed write of standard output returns its error before the
/// summary write.
async fn media_import(repo: Repo, args: MediaImportArgs) -> Result<()> {
    let (refs, collections) = media_import_operands(&args.refs, args.collection.as_deref())?;
    let options = ostrya::MediaImportOptions {
        mount: args.mount,
        refs,
        collections,
        on_step: None,
    };
    let report = match repo.import_media(options).await {
        Ok(report) => report,
        Err(err) => {
            let Error::MediaNotFound { skipped } = &err else {
                return Err(err);
            };
            eprintln!("error: {}", error_line(&err));
            for (path, skip) in skipped {
                eprintln!("{}: {}", path.display(), media_skip_text(skip));
            }
            exit_process(1);
        }
    };
    use std::io::Write;
    let written = {
        let mut out = std::io::stdout().lock();
        report
            .written
            .iter()
            .try_for_each(|(r, commit)| writeln!(out, "{r} {commit}"))
            .and_then(|()| out.flush())
    };
    for (r, err) in &report.refused {
        eprintln!("error: {r}: {}", error_line(err));
    }
    written.map_err(Error::Io)?;
    // The output lines and the error lines come first, and then the summary.
    // A failed summary exits 1, and the refs stay. Each written ref is a
    // collection ref, and a summary lists it. A run that also refused a ref
    // writes the summary before it exits 1, because the written refs stay.
    let summary = if report.written.iter().any(|(r, _)| summary_lists(r)) {
        update_summary_if_configured(&repo).await
    } else {
        Ok(())
    };
    if !report.refused.is_empty() {
        if let Err(err) = &summary {
            eprintln!("error: {}", error_line(err));
        }
        exit_process(1);
    }
    summary
}

/// Returns the reason why the media finder skipped a repository, as
/// `media import` prints it.
fn media_skip_text(skip: &ostrya::MediaSkip) -> String {
    match skip {
        ostrya::MediaSkip::OtherFileSystem => "on another file system than the mount".to_owned(),
        ostrya::MediaSkip::Client => "this repository".to_owned(),
        ostrya::MediaSkip::Unreadable(err) => format!("cannot read: {}", error_line(err)),
        ostrya::MediaSkip::NoCollectionRef => "the summary lists no collection ref".to_owned(),
        _ => "skipped".to_owned(),
    }
}

/// Reads the REF operands of `media import` as revision chains and
/// collections.
///
/// An operand `@ID:` names the collection `ID`. Each other operand is a
/// revision chain, which [`media_import_chain`] reads with `collection`.
/// With no operand, `collection` names the one collection.
///
/// # Errors
///
/// - [`Error::InvalidRefspec`] if the text of an operand before the first
///   `#` is not a ref.
/// - [`Error::InvalidRevChain`] if an entry of an operand is not valid.
/// - [`Error::InvalidInput`] if an operand names a collection other than
///   `collection`.
fn media_import_operands(
    texts: &[String],
    collection: Option<&str>,
) -> Result<(Vec<ostrya::RevChain>, Vec<String>)> {
    let mut collections = Vec::new();
    let mut rest = Vec::new();
    for text in texts {
        match collection_prefix(text) {
            Some((id, "")) => {
                if let Some(c) = collection
                    && c != id
                {
                    return Err(Error::InvalidInput(format!(
                        "the ref {text} names a collection other than {c}"
                    )));
                }
                collections.push(id.to_owned());
            }
            _ => rest.push(text),
        }
    }
    if texts.is_empty() {
        collections.extend(collection.map(str::to_owned));
    }
    let chains = rest
        .into_iter()
        .map(|text| media_import_chain(text, collection))
        .collect::<Result<_>>()?;
    Ok((chains, collections))
}

/// Reads the REF operand `text` of `media import` as a revision chain
/// `REF#ENTRY...`, and puts a local REF in the collection `collection`.
///
/// The text splits at the first `#`. The part before it is a ref, also when
/// it is a run of hex characters. So the base of the revision chain is the
/// ref, and never a checksum.
///
/// # Errors
///
/// - [`Error::InvalidRefspec`] with `text` if the part before the first `#`
///   is not a ref.
/// - [`Error::InvalidInput`] if the ref names a collection other than
///   `collection`.
/// - [`Error::InvalidRevChain`] with `text` if an entry is not valid.
fn media_import_chain(text: &str, collection: Option<&str>) -> Result<ostrya::RevChain> {
    let (head, entries) = match text.split_once('#') {
        Some((head, entries)) => (head, Some(entries)),
        None => (text, None),
    };
    let r = head
        .parse::<Ref>()
        .map_err(|_| Error::InvalidRefspec(text.to_owned()))?;
    let r = match collection {
        Some(id) => r.in_collection(id).map_err(|r| {
            Error::InvalidInput(format!("the ref {r} names a collection other than {id}"))
        })?,
        None => r,
    };
    let mut chain = ostrya::RevChain::from_ref(r)?;
    for entry in entries.into_iter().flat_map(|entries| entries.split('#')) {
        chain = chain.with_entry(entry).map_err(|err| match err {
            Error::InvalidRevChain { reason, .. } => Error::InvalidRevChain {
                chain: text.to_owned(),
                reason,
            },
            other => other,
        })?;
    }
    Ok(chain)
}

/// Imports refs and their objects from another local repository.
async fn pull_local(repo: Repo, name: &str, args: PullLocalArgs) -> Result<()> {
    let Some(src_repo) = args.src_repo.as_deref() else {
        // For this case, the message of the `ostree` command names
        // DESTINATION. This is an observed quirk of `ostree`, and ostrya
        // copies it on purpose.
        exit_with_error(name, "DESTINATION must be specified");
    };
    let src = Repo::open(src_repo).await?;
    let mut localcache_repos = Vec::with_capacity(args.localcache_repo.len());
    for path in &args.localcache_repo {
        localcache_repos.push(Repo::open(path).await?);
    }

    let mut flags = PullFlags::empty();
    if args.commit_metadata_only {
        flags |= PullFlags::COMMIT_ONLY;
    }
    if args.untrusted {
        flags |= PullFlags::UNTRUSTED;
    }
    if args.bareuseronly_files {
        flags |= PullFlags::BAREUSERONLY_FILES;
    }
    if args.disable_verify_bindings {
        flags |= PullFlags::DISABLE_VERIFY_BINDINGS;
    }
    if args.force_copy {
        flags |= PullFlags::FORCE_COPY;
    }

    let opts = PullOptions {
        refs: args.refs,
        remote: args.remote,
        flags,
        depth: args.depth,
        localcache_repos,
        disable_fsync: args.disable_fsync,
        per_object_fsync: args.per_object_fsync,
        require_static_deltas: args.require_static_deltas,
        disable_static_deltas: args.disable_static_deltas,
        // `clap` refuses a switch together with its off switch, so each pair
        // gives one value or none.
        verify: PullVerify {
            gpg: (args.gpg_verify || args.no_gpg_verify).then_some(args.gpg_verify),
            gpg_summary: (args.gpg_verify_summary || args.no_gpg_verify_summary)
                .then_some(args.gpg_verify_summary),
            sign: (args.sign_verify || args.no_sign_verify).then_some(args.sign_verify),
            sign_summary: (args.sign_verify_summary || args.no_sign_verify_summary)
                .then_some(args.sign_verify_summary),
        },
        trust_group: args.trust,
        ..PullOptions::default()
    };
    // The list of the changed refs costs a read of each old ref, so the pull
    // makes the list only if the summary update can follow. A value that is
    // not a boolean makes the list, so that the update refuses the value
    // after a change of a listed ref alone.
    let summary_wanted = repo
        .config()
        .get::<repo::AutoUpdateSummary>()
        .unwrap_or(true);
    let (stats, changed) = if summary_wanted {
        let report = repo.pull_local_with_report(&src, opts).await?;
        (report.stats, report.changed_refs)
    } else {
        (repo.pull_local(&src, opts).await?, Vec::new())
    };
    // A pull that requires static deltas reads the source as a fetch, and the
    // `ostree` command reports it in the words of a fetch.
    let source = if args.require_static_deltas {
        PullSource::Http
    } else {
        PullSource::Local
    };
    println!("{}", statistics_line(&stats, source));
    // The statistics line comes first, and then the summary. A failed
    // summary exits 1, and the objects and the refs stay.
    if changed.iter().any(|change| summary_lists(&change.name)) {
        update_summary_if_configured(&repo).await?;
    }
    Ok(())
}

/// Runs one `static-delta` subcommand.
///
/// The subcommands do these operations:
///
/// - list the static deltas of the repository
/// - apply one delta offline
/// - generate one delta
/// - rebuild the index cache, or the index of one target
/// - show one delta
/// - delete one delta
/// - list the index cache
/// - verify the signatures of one delta
async fn static_delta(repo: Repo, command: StaticDeltaCommand) -> Result<()> {
    match command {
        StaticDeltaCommand::List => {
            let names = repo.list_static_deltas().await?;
            if names.is_empty() {
                println!("(No static deltas)");
            }
            for name in names {
                println!("{name}");
            }
            Ok(())
        }
        StaticDeltaCommand::ApplyOffline(apply) => delta_apply_offline(&repo, apply).await,
        StaticDeltaCommand::Generate(generate) => delta_generate(&repo, generate).await,
        StaticDeltaCommand::Reindex(args) => match args.to {
            None => repo.reindex_static_deltas().await,
            Some(rev) => {
                let to = delta_name_half(&rev).unwrap_or_else(|text| exit_error(&text));
                repo.reindex_static_deltas_to(&to).await
            }
        },
        StaticDeltaCommand::Show { delta } => delta_show(&repo, delta).await,
        StaticDeltaCommand::Delete { delta } => delta_delete(&repo, delta).await,
        StaticDeltaCommand::Indexes => {
            let indexes = repo.list_static_delta_indexes().await?;
            if indexes.is_empty() {
                println!("(No static deltas indexes)");
            }
            for to in indexes {
                println!("{}", to.to_hex());
            }
            Ok(())
        }
        StaticDeltaCommand::Verify(args) => delta_verify(&repo, args).await,
    }
}

/// Reads one half of a delta name: 64 lowercase hex characters.
///
/// `Err` holds the refusal text of the `ostree` command. For a half of the
/// wrong length, the text names at most the first 64 bytes. For a half of the
/// right length, it names the decimal value of the first byte outside
/// `[0-9a-f]`.
fn delta_name_half(half: &str) -> std::result::Result<Checksum, String> {
    let bytes = half.as_bytes();
    if bytes.len() != 64 {
        let shown = String::from_utf8_lossy(&bytes[..bytes.len().min(64)]);
        return Err(format!("Invalid rev {shown}"));
    }
    if let Some(&bad) = bytes
        .iter()
        .find(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("Invalid character '{bad}' in rev '{half}'"));
    }
    Checksum::from_hex_lower(half).map_err(|_| format!("Invalid rev {half}"))
}

/// Reads a delta name, `TO` or `FROM-TO`, split at the first `-`.
fn parse_delta_name(arg: &str) -> std::result::Result<(Option<Checksum>, Checksum), String> {
    match arg.split_once('-') {
        Some((from, to)) => Ok((Some(delta_name_half(from)?), delta_name_half(to)?)),
        None => Ok((None, delta_name_half(arg)?)),
    }
}

/// The files of a `static-delta` argument that is a path, and their names in
/// the refusals.
struct DeltaFiles {
    superblock: PathBuf,
    superblock_shown: String,
    parts: PathBuf,
    parts_shown: String,
}

/// A `static-delta` argument: the path of a superblock file, or the name of a
/// delta in the `deltas/` tree of the repository.
enum DeltaArg {
    /// A superblock file and the directory of its parts.
    Path(DeltaFiles),
    /// A delta of the repository. `shown` is its directory, relative to the
    /// repository root.
    Name {
        from: Option<Checksum>,
        to: Checksum,
        shown: String,
    },
}

impl DeltaArg {
    /// Returns the name of the superblock file in a refusal.
    fn superblock_shown(&self) -> String {
        match self {
            DeltaArg::Path(files) => files.superblock_shown.clone(),
            DeltaArg::Name { shown, .. } => format!("{shown}/superblock"),
        }
    }

    /// Returns the name of the file of part `index` in a refusal.
    fn part_shown(&self, index: usize) -> String {
        match self {
            DeltaArg::Path(files) => format!("{}/{index}", files.parts_shown),
            DeltaArg::Name { shown, .. } => format!("{shown}/{index}"),
        }
    }

    /// Reads and parses the superblock. A delta of the repository is read
    /// with no symlink followed.
    async fn read(&self, repo: &Repo) -> Result<DeltaSuperblock> {
        match self {
            DeltaArg::Path(files) => DeltaSuperblock::read(&files.superblock).await,
            DeltaArg::Name { from, to, .. } => repo.read_static_delta(from.as_ref(), to).await,
        }
    }

    /// Reads the statistics of part `index` of the superblock `sb`.
    async fn part_stats(
        &self,
        repo: &Repo,
        sb: &DeltaSuperblock,
        index: usize,
    ) -> Result<DeltaPartStats> {
        match self {
            DeltaArg::Path(files) => sb.part_stats(index, &files.parts).await,
            DeltaArg::Name { from, to, .. } => {
                repo.static_delta_part_stats(from.as_ref(), to, sb, index)
                    .await
            }
        }
    }
}

/// Resolves a `static-delta` argument.
///
/// An argument that holds `/` is the path of a superblock file. Its parts are
/// read from the directory that holds it. Any other argument is a delta name,
/// read under the `deltas/` tree of the repository. If the parser refuses a
/// name, the result is `Err` with the text of the parser.
fn resolve_delta_arg(arg: &str) -> std::result::Result<DeltaArg, String> {
    if arg.contains('/') {
        let superblock = PathBuf::from(arg);
        let parts = superblock
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_owned();
        return Ok(DeltaArg::Path(DeltaFiles {
            superblock_shown: arg.to_owned(),
            parts_shown: parts.display().to_string(),
            superblock,
            parts,
        }));
    }
    let (from, to) = parse_delta_name(arg)?;
    let shown = ostrya::static_delta_relative_dir(from.as_ref(), &to);
    Ok(DeltaArg::Name { from, to, shown })
}

/// Returns the words of the `ostree` command for a failed delta file read.
///
/// For a system error, the text is `Is a directory` for a directory, and
/// `openat(<path>): <reason>` for every other system error. An absent file of
/// a delta of the repository, which the library gives with no errno, gives
/// `openat(<path>): No such file or directory`. For any other error, the
/// result is `None`.
fn delta_read_text(err: &Error, shown: &str) -> Option<String> {
    match err {
        Error::Io(io) if io.kind() == std::io::ErrorKind::IsADirectory => {
            Some("Is a directory".to_owned())
        }
        Error::Io(io) if io.raw_os_error().is_some() => {
            Some(format!("openat({shown}): {}", io_reason(io)))
        }
        Error::Io(io) if io.kind() == std::io::ErrorKind::NotFound => {
            Some(format!("openat({shown}): No such file or directory"))
        }
        _ => None,
    }
}

/// Returns the error of a failed delta file read, or ends the process.
///
/// If [`delta_read_text`] gives a text, the process exits 1 with this text.
/// Any other error is returned.
fn delta_read_error(err: Error, shown: &str) -> Error {
    match delta_read_text(&err, shown) {
        Some(text) => exit_error(&text),
        None => err,
    }
}

/// Removes one static delta by name.
///
/// A path is read as a name, so the name parser refuses it. The `ostree`
/// command also refuses it.
async fn delta_delete(repo: &Repo, delta: Option<String>) -> Result<()> {
    let Some(arg) = delta else {
        exit_error("DELTA must be specified");
    };
    let (from, to) = parse_delta_name(&arg).unwrap_or_else(|text| exit_error(&text));
    repo.delete_static_delta(from.as_ref(), &to).await
}

/// Prints the superblock fields of a delta and the statistics of each part.
///
/// The command prints one line at a time, so the lines before a refusal reach
/// standard output.
async fn delta_show(repo: &Repo, delta: Option<String>) -> Result<()> {
    let Some(arg) = delta else {
        exit_error("DELTA must be specified");
    };
    let files = resolve_delta_arg(&arg).unwrap_or_else(|text| exit_error(&text));
    let sb = files
        .read(repo)
        .await
        .map_err(|err| delta_read_error(err, &files.superblock_shown()))?;

    println!("Delta: {arg}");
    println!("Signed: {}", if sb.is_signed() { "yes" } else { "no" });
    match sb.from_commit() {
        Some(from) => println!("From: {}", from.to_hex()),
        None => println!("From <scratch>"),
    }
    println!("To: {}", sb.to_commit().to_hex());
    let endianness = match sb.endianness() {
        DeltaEndianness::Little => "little",
        DeltaEndianness::Big => "big",
    };
    println!("Endianness: {endianness}");
    println!("Timestamp: {}", sb.timestamp());
    println!("Number of parents: {}", sb.parent_count());
    println!("Number of fallback entries: {}", sb.fallbacks().len());
    // The sums wrap, as unsigned arithmetic does, if the sizes of a crafted
    // superblock overflow.
    let (mut fallback_size, mut fallback_usize) = (0u64, 0u64);
    for fallback in sb.fallbacks() {
        println!("  {}", fallback.checksum().to_hex());
        fallback_size = fallback_size.wrapping_add(fallback.size());
        fallback_usize = fallback_usize.wrapping_add(fallback.uncompressed_size());
    }
    print_delta_size("Total Fallback Size", fallback_size);
    print_delta_size("Total Fallback Uncompressed Size", fallback_usize);
    println!("Number of parts: {}", sb.parts().len());

    let (mut part_size, mut part_usize) = (0u64, 0u64);
    for (i, part) in sb.parts().iter().enumerate() {
        println!(
            "PartMeta{i}: nobjects={} size={} usize={}",
            part.objects().len(),
            part.size(),
            part.uncompressed_size()
        );
        let stats = files
            .part_stats(repo, &sb, i)
            .await
            .map_err(|err| delta_read_error(err, &files.part_shown(i)))?;
        println!(
            "PartPayload{i}: nmodes={} nxattrs={} blobsize={} opsize={}",
            stats.modes, stats.xattrs, stats.blob_size, stats.ops_size
        );
        let ops = stats.ops;
        println!(
            "PartPayloadOps{i}: openspliceclose={} open={} write={} setread={} unsetread={} \
             close={} bspatch={}",
            ops.open_splice_close,
            ops.open,
            ops.write,
            ops.set_read_source,
            ops.unset_read_source,
            ops.close,
            ops.bspatch
        );
        part_size = part_size.wrapping_add(part.size());
        part_usize = part_usize.wrapping_add(part.uncompressed_size());
    }
    print_delta_size("Total Part Size", part_size);
    print_delta_size("Total Part Uncompressed Size", part_usize);
    print_delta_size("Total Size", part_size.wrapping_add(fallback_size));
    print_delta_size(
        "Total Uncompressed Size",
        part_usize.wrapping_add(fallback_usize),
    );
    Ok(())
}

/// The maximum size of a `--keys-file` for an ed25519 or spki verify.
///
/// The limit applies to `sign --verify`, `summary --verify`, and
/// `static-delta verify`. It is the limit that the key store of the `ostrya`
/// library applies to each of its files.
const VERIFY_KEYS_FILE_LIMIT: u64 = 1024 * 1024;

/// The keys of one engine of a verify.
///
/// The keys are the verifier, and the trusted and revoked keys of an ed25519
/// or spki verifier in load order. The failure line of `static-delta verify`
/// names the keys from these lists. A gpg verifier has empty lists.
struct VerifyKeys {
    verifier: Arc<dyn Verifier>,
    trusted: Vec<Vec<u8>>,
    revoked: Vec<Vec<u8>>,
    /// The subject of each X.509 anchor of an spki verifier, in load order.
    anchors: Vec<String>,
    /// `true` if the run found the engine with no key on the command line,
    /// no `--sign-type`, and no `--remote`. [`skip_unsigned_engines`] can
    /// skip such an engine.
    discovered: bool,
}

impl VerifyKeys {
    /// Returns the keys of a verifier whose key lists the command does not
    /// hold.
    fn of(verifier: Arc<dyn Verifier>) -> VerifyKeys {
        VerifyKeys {
            verifier,
            trusted: Vec::new(),
            revoked: Vec::new(),
            anchors: Vec::new(),
            discovered: false,
        }
    }
}

/// Prints `Verification fails` and `error: {text}`, then exits 1.
///
/// The first line goes to standard output, and the second line goes to
/// standard error. Every failure of `static-delta verify` after the keys load
/// has this form.
fn verification_fails(text: &str) -> ! {
    println!("Verification fails");
    exit_error(text)
}

/// Verifies the signatures of a static delta.
///
/// The checks come in the order of the `ostree` command:
///
/// 1. The argument is present.
/// 2. ostrya supports each sign type, and each `--sign-type` with a key on
///    the command line has a key of its own.
/// 3. The keys of each engine load. A KEY-ID or a `--keys-file` refuses a
///    `--keys-dir`.
/// 4. The argument resolves, and the superblock reads.
/// 5. The signatures verify with each engine, in the order of the engines.
///    [`skip_unsigned_engines`] then skips each engine of the key directories
///    that finds no signature, if another engine finds one.
///
/// Every failure from step 4 on prints `Verification fails` first. The first
/// engine that fails gives the failure line. If each engine passes, the
/// command prints `Verification OK` one time.
async fn delta_verify(repo: &Repo, args: DeltaVerifyArgs) -> Result<()> {
    let Some(arg) = args.delta else {
        exit_error("DELTA must be specified");
    };
    let engines = match args
        .key_types
        .engines(|name| Ok(verify_sign_type(name, true)), true)
    {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    let keys = local_verify_keys(&VerifySources {
        engines: &engines,
        key_id: &args.key_id,
        keys_file: &args.keys_file,
        keys_dir: &args.keys_dir,
        remote: None,
        summary: false,
        gpg: false,
        x509_ca_file: &args.x509_ca_file,
        x509_identity: &args.x509_identity,
        x509_eku: args.x509_eku.as_deref(),
        check: X509Check::Existing,
    })?;
    let files = resolve_delta_arg(&arg).unwrap_or_else(|text| verification_fails(&text));
    let sb = match files.read(repo).await {
        Ok(sb) => sb,
        Err(err) => match delta_read_text(&err, &files.superblock_shown()) {
            Some(text) => verification_fails(&text),
            None => {
                println!("Verification fails");
                return Err(err);
            }
        },
    };
    if !sb.is_signed() {
        verification_fails("no signatures in static-delta");
    }
    let context = crl_context(repo, &keys, sb.signature_dict()).await?;
    let outcomes = match delta_outcomes(&sb, &keys, &context) {
        Ok(outcomes) => outcomes,
        Err(err) => {
            println!("Verification fails");
            return Err(err);
        }
    };
    for (_, _, outcome) in &outcomes {
        report_warnings(outcome);
    }
    for (engine, keys, outcome) in &outcomes {
        if let Some(text) = delta_verify_failure(*engine, keys, outcome) {
            verification_fails(&text);
        }
    }
    println!("Verification OK");
    Ok(())
}

/// Returns the failure text of a verify of static-delta signatures.
///
/// The result is `None` if the outcome is valid.
fn delta_verify_failure(
    engine: SignType,
    keys: &VerifyKeys,
    outcome: &VerifyOutcome,
) -> Option<String> {
    if outcome.valid {
        return None;
    }
    let name = sign_type_name(engine);
    if outcome.signatures.is_empty() {
        return Some(format!(
            "no signature for '{}' in static-delta superblock",
            sign_metadata_key(engine)
        ));
    }
    // The failure line names each trusted key that is not revoked once, at
    // its first place, in reverse order, then each X.509 anchor by its
    // subject.
    let revoked: HashSet<&[u8]> = keys.revoked.iter().map(Vec::as_slice).collect();
    let mut seen = HashSet::new();
    let effective: Vec<&[u8]> = keys
        .trusted
        .iter()
        .map(Vec::as_slice)
        .filter(|key| !revoked.contains(key) && seen.insert(*key))
        .collect();
    if effective.is_empty() && keys.anchors.is_empty() {
        return Some(format!("{name}: no signatures found"));
    }
    let listed: Vec<String> = effective
        .iter()
        .rev()
        .map(|key| {
            let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("key '{hex}'")
        })
        .chain(
            keys.anchors
                .iter()
                .map(|subject| format!("anchor \"{subject}\"")),
        )
        .collect();
    // The details of the blobs with an X.509 chain, at most 4, follow.
    let details: Vec<&str> = outcome
        .signatures
        .iter()
        .filter_map(|info| info.detail.as_deref())
        .take(MAX_REPORTED_DETAILS)
        .collect();
    let mut line = format!(
        "{name}: Signature couldn't be verified with: {}",
        listed.join("; ")
    );
    if !details.is_empty() {
        line.push_str(&format!(": {}", details.join("; ")));
    }
    Some(line)
}

/// The number of details of blobs with an X.509 chain that the failure line
/// of a static-delta verify holds at most. The blobs are unsigned input, so
/// the cap limits the length of the line.
const MAX_REPORTED_DETAILS: usize = 4;

/// Writes each warning of `outcome` to standard error as `warning: TEXT`:
/// the warnings of each signature, then the warnings of the verification.
fn report_warnings(outcome: &VerifyOutcome) {
    for info in &outcome.signatures {
        for warning in &info.warnings {
            eprintln!("warning: {warning}");
        }
    }
    for warning in &outcome.warnings {
        eprintln!("warning: {warning}");
    }
}

/// Reads the sign type of `static-delta verify` and `apply-offline`.
///
/// - `ed25519`, and `spki` in a build that supports it, proceed.
/// - `dummy` is refused in its own words, with nothing on standard output.
/// - Every other name, `gpg` included, is refused as not implemented, as the
///   `ostree` command does. With `report_unsupported`, `Sign-type not
///   supported` goes to standard output first, as `verify` prints it.
fn verify_sign_type(name: &str, report_unsupported: bool) -> SignType {
    match sign_type_from_name(name) {
        Ok(engine @ (SignType::Ed25519 | SignType::Spki)) => engine,
        Err(text) if name == "dummy" => exit_error(&text),
        Ok(SignType::Gpg) | Err(_) => {
            if report_unsupported {
                println!("Sign-type not supported");
            }
            exit_error("Requested signature type is not implemented")
        }
    }
}

/// Applies a static delta offline.
///
/// The steps come in the order of the `ostree` command:
///
/// 1. The path is present.
/// 2. ostrya supports each sign type, and each `--sign-type` has a key of its
///    own.
/// 3. The keys load, if a key source is given. A key source is a KEY-ID, a
///    `--keys-file`, or a `--keys-dir`. A KEY-ID or a `--keys-file` refuses a
///    `--keys-dir`. With a `--keys-dir` and no key, the keys come from the key
///    directories, and a run that finds no engine is refused.
/// 4. [`lexical_path`] applies the `..` components of the path. Then the path
///    resolves, and the superblock reads.
/// 5. The signatures of a signed delta verify with each engine. With no key,
///    [`skip_unsigned_engines`] skips each engine that finds no signature, if
///    another engine finds one. The X.509 check of the spki engine reads the
///    CRL cache of the repository, and the command writes the CRLs that the
///    check selects to the cache, also when the check fails.
/// 6. The delta applies. First the fallback objects of the delta are present.
///    Then the entries of field 2 of the target are valid, and the
///    attachments of the target are complete. The `ostree` command has no
///    check of field 2. Then the parts apply.
///
/// The superblock is read once, so the verified bytes are the applied bytes.
/// Nothing is printed on success.
async fn delta_apply_offline(repo: &Repo, args: DeltaApplyArgs) -> Result<()> {
    let Some(path) = args.path else {
        exit_error("PATH must be specified");
    };
    let engines = match args
        .key_types
        .engines(|name| Ok(verify_sign_type(name, false)), false)
    {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    let key_source = engines.has_key()
        || !args.keys_dir.is_empty()
        || !args.x509_identity.is_empty()
        || args.x509_eku.is_some();
    let keys = if key_source {
        local_verify_keys(&VerifySources {
            engines: &engines,
            key_id: &args.key_id,
            keys_file: &args.keys_file,
            keys_dir: &args.keys_dir,
            remote: None,
            summary: false,
            gpg: false,
            x509_ca_file: &args.x509_ca_file,
            x509_identity: &args.x509_identity,
            x509_eku: args.x509_eku.as_deref(),
            check: X509Check::Admission,
        })?
    } else {
        Vec::new()
    };
    let path = lexical_path(&path);
    let meta = std::fs::metadata(&path)
        .unwrap_or_else(|err| exit_error(&format!("openat(O_DIRECTORY): {}", io_reason(&err))));
    let (superblock, parts, shown) = if meta.is_dir() {
        (
            path.join("superblock"),
            path.clone(),
            "superblock".to_owned(),
        )
    } else {
        let parts = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .to_owned();
        let shown = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned();
        (path, parts, shown)
    };
    let sb = DeltaSuperblock::read(&superblock)
        .await
        .map_err(|err| delta_read_error(err, &shown))?;
    if sb.is_signed() {
        let context = crl_context(repo, &keys, sb.signature_dict()).await?;
        let outcomes = delta_outcomes(&sb, &keys, &context)?;
        // The CRLs that the check selects go to the cache before a failure
        // exits.
        let crls: Vec<ostrya::sign::X509KeptCrl> = outcomes
            .iter()
            .flat_map(|(_, _, outcome)| outcome.crls.iter().cloned())
            .collect();
        cache_crls(repo, &crls).await?;
        for (engine, keys, outcome) in &outcomes {
            if let Some(text) = delta_verify_failure(*engine, keys, outcome) {
                exit_error(&text);
            }
        }
    }
    repo.apply_static_delta(sb, &parts).await?;
    Ok(())
}

/// Returns `path` with its `..` components applied as text.
///
/// This step comes before the kernel resolves the path. The `ostree` command
/// reads the `apply-offline` PATH in the same way. The rules:
///
/// - Empty and `.` components and a trailing `/` are dropped.
/// - Each `..` removes the component before it.
/// - A `..` at the start of a relative path stays.
/// - A `..` at the root of an absolute path stays at the root.
/// - A path that becomes empty is `.`.
fn lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut kept: Vec<Component> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match kept.last() {
                Some(Component::Normal(_)) => {
                    kept.pop();
                }
                Some(Component::RootDir) => {}
                _ => kept.push(component),
            },
            _ => kept.push(component),
        }
    }
    if kept.is_empty() {
        PathBuf::from(".")
    } else {
        kept.iter().collect()
    }
}

/// The key sources of a verify run: `sign --verify`, `summary --verify`,
/// `static-delta verify`, or `static-delta apply-offline`.
struct VerifySources<'a> {
    /// The engine of each key of the command line.
    engines: &'a KeyEngines,
    /// The positional keys.
    key_id: &'a [String],
    /// The `--keys-file` paths.
    keys_file: &'a [std::ffi::OsString],
    /// The `--keys-dir` paths.
    keys_dir: &'a [std::ffi::OsString],
    /// The `--remote` value.
    remote: Option<&'a str>,
    /// `true` if `--remote` gives the keys of the summary, and `false` if it
    /// gives the keys of the commits.
    summary: bool,
    /// `true` if the command has the gpg engine.
    gpg: bool,
    /// The `--x509-ca-file` paths.
    x509_ca_file: &'a [PathBuf],
    /// The `--x509-identity` values.
    x509_identity: &'a [String],
    /// The `--x509-eku` value.
    x509_eku: Option<&'a str>,
    /// The check of the X.509 chains: existing for a verify, and admission
    /// for `static-delta apply-offline`.
    check: X509Check,
}

impl VerifySources<'_> {
    /// Returns `true` if the run has an X.509 option of a verify.
    fn has_x509(&self) -> bool {
        !self.x509_ca_file.is_empty() || !self.x509_identity.is_empty() || self.x509_eku.is_some()
    }
}

/// Loads the keys of each engine of a verify run, in the order of the
/// reports.
///
/// With `--remote`, the keys come from the remote, as
/// [`remote_verify_keys`] reads them. The command refuses `--remote` with a
/// key on the command line and with a `--keys-dir`. Without `--remote`,
/// [`local_verify_keys`] reads the keys, and refuses a `--keys-dir` with a key
/// on the command line.
async fn verify_keys(
    repo: &Repo,
    sources: &VerifySources<'_>,
) -> Result<Vec<(SignType, VerifyKeys)>> {
    let Some(remote) = sources.remote else {
        return local_verify_keys(sources);
    };
    if sources.engines.has_key() || sources.has_x509() {
        return Err(Error::Signature(
            "--remote verifies with the keys of the remote; it takes no KEY-ID, no \
             --keys-file, and no --x509-* option"
                .into(),
        ));
    }
    if !sources.keys_dir.is_empty() {
        return Err(Error::Signature(
            "--remote verifies with the keys of the remote; it reads no --keys-dir".into(),
        ));
    }
    remote_verify_keys(repo, remote, sources.summary, &sources.engines.filter).await
}

/// Loads the keys of each engine that the config of `remote` turns on, from
/// the keys of the remote alone.
///
/// The engines are the GPG engine, then the sign-api engines in the order that
/// [`RemoteKeys::sign`](ostrya::verify::RemoteKeys::sign) gives. With a
/// `filter`, the engines are the engines of the filter, in the order of the
/// filter. [`RemoteKeys`](ostrya::verify::RemoteKeys) then reads the keys of
/// these engines alone, and refuses an engine that the config does not turn
/// on.
async fn remote_verify_keys(
    repo: &Repo,
    remote: &str,
    summary: bool,
    filter: &[SignType],
) -> Result<Vec<(SignType, VerifyKeys)>> {
    let names: Vec<&str> = filter
        .iter()
        .map(|engine| sign_type_name(*engine))
        .collect();
    let selection = (!names.is_empty()).then_some(names.as_slice());
    let keys = if summary {
        ostrya::verify::RemoteKeys::summary(repo, remote, selection).await?
    } else {
        ostrya::verify::RemoteKeys::commits(repo, remote, selection).await?
    };
    let mut found: Vec<(SignType, VerifyKeys)> = Vec::new();
    if let Some(gpg) = keys.gpg() {
        found.push((SignType::Gpg, VerifyKeys::of(Arc::clone(gpg))));
    }
    for verifier in keys.sign() {
        let key = verifier.metadata_key();
        let Some(engine) = [SignType::Ed25519, SignType::Spki]
            .into_iter()
            .find(|engine| sign_metadata_key(*engine) == key)
        else {
            return Err(Error::Signature(format!(
                "remote '{remote}' turns on the signature key '{key}', which this command \
                 does not verify"
            )));
        };
        found.push((engine, VerifyKeys::of(Arc::clone(verifier))));
    }
    // With a filter, the keys hold each engine of the filter and no other
    // engine. Each engine has a different position in the filter, so the sort
    // gives the order of the filter. With no filter, each position is `None`,
    // and the stable sort keeps the order of `found`, with the GPG engine
    // first.
    found.sort_by_key(|(engine, _)| filter.iter().position(|held| held == engine));
    Ok(found)
}

/// Loads the keys of each engine of a verify run with no `--remote`.
///
/// With a key on the command line, the engines are the engines of the keys,
/// in the order of the first key of each engine:
///
/// - An ed25519 or spki engine trusts its KEY-IDs, then the keys of its last
///   `--keys-file`.
/// - The gpg engine trusts the keyrings of each of its `--keys-file` values.
///   Each value must name a regular file. A gpg KEY-ID is refused.
///
/// The call refuses a `--keys-dir`, because the run reads no key directory.
///
/// With no key, the engines are the engines of the `--sign-type` values, or
/// else ed25519, spki, and gpg. The call refuses `--x509-identity` and
/// `--x509-eku` if the `--sign-type` values do not select spki. An ed25519 or spki engine reads the system
/// key directories and then each `--keys-dir`, and the revoked keys of each
/// directory apply to the trusted keys of each directory. The gpg engine
/// reads the system trust. An engine is found if it has a trusted key before
/// revocation. The call skips an engine that it does not find, and refuses an
/// engine of a `--sign-type` that it does not find. A run that finds no
/// engine is refused. With no `--sign-type`, each engine that the call finds
/// is marked as discovered, and [`skip_unsigned_engines`] can skip it.
///
/// An ed25519 or spki key that is not valid refuses the run. A build without
/// an engine does not read keys for it.
fn local_verify_keys(sources: &VerifySources<'_>) -> Result<Vec<(SignType, VerifyKeys)>> {
    let engines = sources.engines;
    if sources.has_x509() && !cfg!(feature = "spki") {
        return Err(x509_verify_unsupported());
    }
    if engines.has_key() {
        if !sources.keys_dir.is_empty() {
            return Err(Error::Signature(
                "a KEY-ID or a --keys-file gives the keys of the verify; it reads no --keys-dir"
                    .into(),
            ));
        }
        let key_engines = engines.of("key_id");
        let file_engines = engines.of("keys_file");
        if engines
            .of("x509_ca_file")
            .iter()
            .any(|engine| *engine != SignType::Spki)
        {
            return Err(Error::Signature(
                "--x509-ca-file is a key of the spki engine; it follows --sign-type=spki".into(),
            ));
        }
        if key_engines.contains(&SignType::Gpg) {
            return Err(Error::Signature(
                "a gpg verify takes its keyrings from --keys-file, --remote, or the system \
                 trust; it takes no KEY-ID"
                    .into(),
            ));
        }
        // A run with a key reads the anchors of --x509-ca-file alone.
        let anchors = read_x509_anchor_files(sources.x509_ca_file)?;
        let mut loaded = Vec::new();
        for engine in engines.order() {
            let mut files = sources
                .keys_file
                .iter()
                .zip(&file_engines)
                .filter(|(_, held)| **held == engine)
                .map(|(path, _)| Path::new(path));
            if engine == SignType::Gpg {
                loaded.push((engine, gpg_keyring_keys(files)?));
                continue;
            }
            let last_file = files.next_back();
            let mut trusted: Vec<Vec<u8>> = sources
                .key_id
                .iter()
                .zip(&key_engines)
                .filter(|(_, held)| **held == engine)
                .map(|(key, _)| verify_key_bytes(engine, key.as_bytes()))
                .collect();
            if let Some(path) = last_file {
                trusted.extend(read_verify_keys_file(engine, path)?);
            }
            let x509 = if engine == SignType::Spki {
                VerifyX509::of(sources, anchors.clone())?
            } else {
                VerifyX509::default()
            };
            if trusted.is_empty() && x509.is_empty() {
                return Err(no_keys_loaded(engine));
            }
            let verifier = build_sign_api_verifier(engine, &trusted, &[], &x509, sources.check)?;
            loaded.push((
                engine,
                VerifyKeys {
                    verifier,
                    trusted,
                    revoked: Vec::new(),
                    anchors: x509.subjects(&[])?,
                    discovered: false,
                },
            ));
        }
        if !engines.order().contains(&SignType::Spki) {
            VerifyX509::of(sources, anchors)?;
        }
        return Ok(loaded);
    }

    let mut candidates = vec![
        SignType::Ed25519,
        #[cfg(feature = "spki")]
        SignType::Spki,
    ];
    let sign_api = candidates.len();
    if cfg!(feature = "gpg") && sources.gpg {
        candidates.push(SignType::Gpg);
    }
    let filtered = !engines.filter.is_empty();
    if filtered {
        if sources.has_x509() && !engines.filter.contains(&SignType::Spki) {
            return Err(Error::Signature(
                "--x509-identity and --x509-eku are options of the spki engine; no --sign-type \
                 selects spki"
                    .into(),
            ));
        }
        candidates = engines.filter.clone();
    }
    let dirs: Vec<&Path> = sources.keys_dir.iter().map(Path::new).collect();
    // A run with no key reads the anchors of the key directories with
    // --x509-identity alone.
    let anchors = if sources.x509_identity.is_empty() {
        Vec::new()
    } else {
        read_x509_anchor_dirs(&dirs)?
    };
    let x509 = VerifyX509::of(sources, anchors)?;
    let mut loaded = Vec::new();
    for engine in candidates {
        let keys = if engine == SignType::Gpg {
            gpg_system_keys()?
        } else {
            let name = sign_type_name(engine);
            let mut keys = load_sign_keys(name)?;
            if !dirs.is_empty() {
                let more = load_sign_keys_from(&dirs, name)?;
                keys.trusted.extend(more.trusted);
                keys.revoked.extend(more.revoked);
            }
            let x509 = if engine == SignType::Spki {
                x509.clone()
            } else {
                VerifyX509::default()
            };
            if keys.trusted.is_empty() && x509.is_empty() {
                None
            } else {
                Some(VerifyKeys {
                    verifier: build_sign_api_verifier(
                        engine,
                        &keys.trusted,
                        &keys.revoked,
                        &x509,
                        sources.check,
                    )?,
                    anchors: x509.subjects(&keys.revoked)?,
                    trusted: keys.trusted,
                    revoked: keys.revoked,
                    discovered: false,
                })
            }
        };
        match keys {
            Some(mut keys) => {
                keys.discovered = !filtered;
                loaded.push((engine, keys));
            }
            None if filtered => return Err(no_keys_loaded(engine)),
            None => {}
        }
    }
    if loaded.is_empty() {
        let probed = if sign_api > 1 {
            "ed25519 or spki"
        } else {
            "ed25519"
        };
        let gpg = if cfg!(feature = "gpg") && sources.gpg {
            ", and the system trust holds no gpg key"
        } else {
            ""
        };
        return Err(Error::Signature(format!(
            "no keys loaded: the key directories hold no {probed} key{gpg}"
        )));
    }
    Ok(loaded)
}

/// The X.509 trust of the spki engine of a verify run: the anchors of the
/// run with `--x509-identity` and `--x509-eku`, or no trust.
#[derive(Clone, Default)]
struct VerifyX509 {
    /// The trust, if the run has an anchor.
    #[cfg(feature = "spki")]
    trust: Option<X509Trust>,
}

impl VerifyX509 {
    /// Returns the trust of the anchors `anchors` and the X.509 options of
    /// `sources`.
    ///
    /// The call refuses `--x509-ca-file` with no `--x509-identity`,
    /// `--x509-eku` with no anchor source, and `--x509-identity` with no
    /// anchor.
    ///
    /// The trust holds the CRLs of `crl.x509` and of the files of
    /// `crl.x509.d/` in the system key directories, and, in a run with no
    /// key, in each `--keys-dir`.
    #[cfg(feature = "spki")]
    fn of(sources: &VerifySources<'_>, anchors: Vec<Vec<u8>>) -> Result<VerifyX509> {
        if !sources.x509_ca_file.is_empty() && sources.x509_identity.is_empty() {
            return Err(Error::Signature(
                "--x509-ca-file needs --x509-identity: an anchor needs an identity".into(),
            ));
        }
        if sources.x509_eku.is_some()
            && sources.x509_ca_file.is_empty()
            && sources.x509_identity.is_empty()
        {
            return Err(Error::Signature(
                "--x509-eku needs an anchor source: --x509-ca-file or --x509-identity".into(),
            ));
        }
        if sources.x509_identity.is_empty() {
            return Ok(VerifyX509::default());
        }
        if anchors.is_empty() {
            let sources_text = if sources.engines.has_key() {
                "a run with a key reads the anchors of --x509-ca-file alone, and it has none"
            } else {
                "no key directory holds a trusted.x509 anchor"
            };
            return Err(Error::Signature(format!(
                "--x509-identity needs an anchor: {sources_text}"
            )));
        }
        let mut trust = X509Trust::new(anchors, sources.x509_identity)?;
        if let Some(eku) = sources.x509_eku {
            trust = trust.with_eku(eku)?;
        }
        // Each run reads the CRLs of the system key directories. A run with
        // no key also reads the CRLs of each key directory.
        trust = ostrya::sign::load_x509_crls(trust)?;
        if !sources.engines.has_key() {
            let dirs: Vec<&Path> = sources.keys_dir.iter().map(Path::new).collect();
            trust = ostrya::sign::load_x509_crls_from(trust, &dirs)?;
        }
        Ok(VerifyX509 { trust: Some(trust) })
    }

    /// Returns no trust, because this build has no spki engine. The caller
    /// refuses each X.509 option first.
    #[cfg(not(feature = "spki"))]
    fn of(_sources: &VerifySources<'_>, _anchors: Vec<Vec<u8>>) -> Result<VerifyX509> {
        Ok(VerifyX509::default())
    }

    /// Returns `true` if the run has no anchor.
    fn is_empty(&self) -> bool {
        #[cfg(feature = "spki")]
        return self.trust.is_none();
        #[cfg(not(feature = "spki"))]
        true
    }

    /// Returns the subject of each anchor that no key of `revoked` removes.
    fn subjects(&self, revoked: &[Vec<u8>]) -> Result<Vec<String>> {
        #[cfg(feature = "spki")]
        if let Some(trust) = &self.trust {
            let verifier = SpkiVerifier::new(Vec::<Vec<u8>>::new(), revoked)?
                .with_x509(trust.clone(), X509Check::Existing);
            return Ok(verifier.anchor_subjects().map(str::to_owned).collect());
        }
        #[cfg(not(feature = "spki"))]
        let _ = revoked;
        Ok(Vec::new())
    }
}

/// Reads the anchors of each `--x509-ca-file` of `paths`.
///
/// Each file is a regular file of at most 1 MiB, which
/// `x509_certificates` reads. A message names the file as
/// `--x509-ca-file PATH`.
#[cfg(feature = "spki")]
fn read_x509_anchor_files(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    let mut anchors = Vec::new();
    for path in paths {
        let subject = format!("--x509-ca-file {}", path.display());
        let bytes = read_x509_file(path, &subject, ostrya::sign::MAX_KEY_FILE)?;
        anchors.extend(x509_certificates(&bytes, &subject)?);
    }
    Ok(anchors)
}

/// Reads no anchor, because this build has no spki engine. The caller
/// refuses each X.509 option first.
#[cfg(not(feature = "spki"))]
fn read_x509_anchor_files(_paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    Ok(Vec::new())
}

/// Reads the anchors of the system key directories and of the key
/// directories `dirs`: `trusted.x509` and the files of `trusted.x509.d/`.
#[cfg(feature = "spki")]
fn read_x509_anchor_dirs(dirs: &[&Path]) -> Result<Vec<Vec<u8>>> {
    let mut anchors = ostrya::sign::load_x509_anchors()?;
    anchors.extend(ostrya::sign::load_x509_anchors_from(dirs)?);
    Ok(anchors)
}

/// Reads no anchor, because this build has no spki engine. The caller
/// refuses each X.509 option first.
#[cfg(not(feature = "spki"))]
fn read_x509_anchor_dirs(_dirs: &[&Path]) -> Result<Vec<Vec<u8>>> {
    Ok(Vec::new())
}

/// Returns the refusal of the X.509 options of a verify in a build without
/// the feature `spki`.
fn x509_verify_unsupported() -> Error {
    Error::Unsupported(
        "--x509-ca-file, --x509-identity, and --x509-eku require building ostrya-cli with the \
         'spki' feature"
            .into(),
    )
}

/// Returns the refusal of the X.509 options of a verify in a run that does
/// not verify.
///
/// A build without the feature `spki` refuses the options in each run with
/// the refusal of [`x509_verify_unsupported`].
fn x509_verify_without_verify() -> Error {
    if cfg!(feature = "spki") {
        Error::Signature(
            "--x509-ca-file, --x509-identity, and --x509-eku apply to a verify run alone".into(),
        )
    } else {
        x509_verify_unsupported()
    }
}

/// Returns the refusal of an engine of a verify run that has no trusted key.
fn no_keys_loaded(engine: SignType) -> Error {
    Error::Signature(format!("{}: no keys loaded", sign_type_name(engine)))
}

/// Returns the keys of a gpg verify over the keyrings `files`.
///
/// Each path must name a regular file. [`require_verify_keys_file`] checks
/// every path before the first keyring loads. The library loader skips a
/// path that names no file, because the keyrings of a remote and of the
/// system trust are optional. A path on the command line is not optional.
#[cfg(feature = "gpg")]
fn gpg_keyring_keys<'a>(files: impl Iterator<Item = &'a Path>) -> Result<VerifyKeys> {
    let files: Vec<&Path> = files.collect();
    for path in &files {
        require_verify_keys_file(path);
    }
    let verifier = GpgVerifier::from_keyring_files(files)?;
    Ok(VerifyKeys::of(Arc::new(verifier)))
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
fn gpg_keyring_keys<'a>(_: impl Iterator<Item = &'a Path>) -> Result<VerifyKeys> {
    Err(unsupported_type("gpg"))
}

/// Returns the keys of a gpg verify over the system trust, or `None` if the
/// system trust holds no certificate.
#[cfg(feature = "gpg")]
fn gpg_system_keys() -> Result<Option<VerifyKeys>> {
    let verifier = GpgVerifier::from_system_trust()?;
    Ok((!verifier.is_empty()).then(|| VerifyKeys::of(Arc::new(verifier))))
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
fn gpg_system_keys() -> Result<Option<VerifyKeys>> {
    Err(unsupported_type("gpg"))
}

/// Decodes one public key of an ed25519 or spki verify.
///
/// The decoder is [`lenient_base64`], the lenient base64 reader of the
/// `ostree` command. It skips each character outside the base64 alphabet, so
/// an spki key can hold the line breaks of a PEM body. Text that is not UTF-8
/// decodes to no byte. An ed25519 key with a length other than 32 bytes
/// refuses the run in the words of `ostree`. The spki engine checks its own
/// keys when the verifier is built: a key that is not a SubjectPublicKeyInfo
/// DER, for example a SEC1 point, refuses the run.
fn verify_key_bytes(engine: SignType, text: &[u8]) -> Vec<u8> {
    let key = match std::str::from_utf8(text) {
        Ok(_) => lenient_base64(text),
        Err(_) => Vec::new(),
    };
    if engine == SignType::Ed25519 && key.len() != 32 {
        exit_error(&format!(
            "Invalid ed25519 public key: Ill-formed input: expected 32 bytes, got {} bytes",
            key.len()
        ));
    }
    key
}

/// Refuses a `--keys-file` of a verify that does not name a regular file.
///
/// The path must stat as a regular file, with symlinks followed. A missing
/// path, a dangling symlink, an empty value, a directory, and a FIFO are
/// refused. The check reads no byte, so it does not wait on a FIFO. A refusal
/// prints `error: File object '<path>' is not a regular file` and exits 1.
fn require_verify_keys_file(path: &Path) {
    if !std::fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
        exit_error(&format!(
            "File object '{}' is not a regular file",
            path.display()
        ));
    }
}

/// Reads the public keys of a `--keys-file` for an ed25519 or spki verify.
///
/// The rules for each engine:
///
/// - The path must name a regular file, with symlinks followed. This check
///   comes before the open, so the command refuses a FIFO and does not wait
///   on it.
/// - The file is read up to [`VERIFY_KEYS_FILE_LIMIT`] bytes. A larger file is
///   refused.
///
/// An spki file holds PEM `PUBLIC KEY` blocks, which `spki_public_keys` of
/// the `ostrya` crate reads. An empty file, or a file of white space only,
/// adds no keys.
///
/// An ed25519 file holds one key on each line:
///
/// - Each line is read as bytes, with a trailing `\r` removed.
/// - A line that is then empty is skipped. Every other line, also a line of
///   whitespace, is decoded as a key.
/// - A file with no key line is refused.
fn read_verify_keys_file(engine: SignType, path: &Path) -> Result<Vec<Vec<u8>>> {
    use std::io::Read;
    require_verify_keys_file(path);
    let shown = path.display();
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(VERIFY_KEYS_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > VERIFY_KEYS_FILE_LIMIT {
        return Err(Error::Signature(format!(
            "the key file '{shown}' is over the {VERIFY_KEYS_FILE_LIMIT}-byte ceiling"
        )));
    }
    #[cfg(feature = "spki")]
    if engine == SignType::Spki {
        return Ok(spki_public_keys(
            &bytes,
            &format!("the key file '{shown}'"),
        )?);
    }
    let keys: Vec<Vec<u8>> = bytes
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .map(|line| verify_key_bytes(engine, line))
        .collect();
    if keys.is_empty() {
        return Err(Error::Signature(format!(
            "{}: no valid keys in file '{shown}'",
            sign_type_name(engine)
        )));
    }
    Ok(keys)
}

/// Prints one `<label>: <n> (<size wording>)` line of `static-delta show`.
fn print_delta_size(label: &str, n: u64) {
    println!("{label}: {n} ({})", format_delta_size(n));
}

/// Returns a byte count in the words of the `ostree` command.
///
/// - A count of 1 is `1 byte`.
/// - Any other count of less than 1000 is `N bytes`.
/// - A count of 1000 or more is divided by the largest power of 1000 that it
///   reaches. The text is this value to one decimal place, with ties to even
///   on the exact double, then U+00A0 and the unit.
fn format_delta_size(n: u64) -> String {
    const UNITS: [(u64, &str); 6] = [
        (1_000_000_000_000_000_000, "EB"),
        (1_000_000_000_000_000, "PB"),
        (1_000_000_000_000, "TB"),
        (1_000_000_000, "GB"),
        (1_000_000, "MB"),
        (1_000, "kB"),
    ];
    match UNITS.iter().find(|(factor, _)| n >= *factor) {
        // Each factor is exact as a double, because 5^18 is less than 2^53.
        Some((factor, unit)) => format!("{:.1}\u{a0}{unit}", n as f64 / *factor as f64),
        None if n == 1 => "1 byte".to_owned(),
        None => format!("{n} bytes"),
    }
}

/// Generates a static delta and prints the commits that it goes from and to.
///
/// If signing keys are given, the delta is signed. The `--sign-type` values
/// are read first.
async fn delta_generate(repo: &Repo, args: DeltaGenerateArgs) -> Result<()> {
    let engines = match args.key_types.engines(sign_type_from_name, false) {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    // The reindex rebuilds the cache from the deltas under the `deltas/` tree
    // of the repository. A delta written to another location is not in this
    // tree, so the combination indexes nothing and gives no message.
    if args.reindex && (args.output_dir.is_some() || args.filename.is_some()) {
        return Err(Error::InvalidFormat(
            "--reindex covers the deltas under the repository's deltas/ tree, so it \
             cannot be combined with --output-dir or --filename"
                .into(),
        ));
    }
    let Some(to_rev) = args.to.as_deref().or(args.to_positional.as_deref()) else {
        exit_error("TO revision must be specified");
    };
    if args.empty && args.from.is_some() {
        exit_error("Cannot specify both --empty and --from=REV");
    }
    let to = resolve(repo, to_rev).await?;
    let from = match (&args.from, args.empty) {
        (Some(rev), _) => Some(resolve(repo, rev).await?),
        (None, true) => None,
        (None, false) => Some(resolve(repo, &format!("{}^", to.to_hex())).await?),
    };

    // The `ostree` command reads the superblock of the delta in the
    // repository, at any output location of the run.
    if args.if_not_exists && repo.has_static_delta(from.as_ref(), &to).await? {
        let name = match &from {
            Some(from) => format!("{}-{}", from.to_hex(), to.to_hex()),
            None => to.to_hex(),
        };
        println!("Delta {name} already exists.");
        return Ok(());
    }

    // The byte order starts from the host order, as the byte order of the
    // `ostree` command does. It is checked after `-n` and the default parent,
    // and before the block.
    let endianness = match args.set_endianness.as_deref() {
        None if cfg!(target_endian = "big") => DeltaEndianness::Big,
        None => DeltaEndianness::Little,
        Some("l") => DeltaEndianness::Little,
        Some("B") => DeltaEndianness::Big,
        Some(other) => exit_error(&format!("Invalid endianness '{other}'")),
    };
    let endianness = match (args.swap_endianness, endianness) {
        (false, endianness) => endianness,
        (true, DeltaEndianness::Little) => DeltaEndianness::Big,
        (true, DeltaEndianness::Big) => DeltaEndianness::Little,
    };

    // The block is printed before the keys are read and before any write, as
    // the `ostree` command prints it. A run that fails later also prints the
    // block.
    println!("Generating static delta:");
    println!(
        "  From: {}",
        from.as_ref()
            .map_or_else(|| "empty".to_owned(), Checksum::to_hex)
    );
    println!("  To:   {}", to.to_hex());

    let opts = DeltaOptions {
        min_fallback_size: args.min_fallback_size,
        max_bsdiff_size: args.max_bsdiff_size,
        max_chunk_size: args.max_chunk_size,
        bsdiff: !args.disable_bsdiff,
        timestamp: args.timestamp,
        output_dir: args.output_dir.clone(),
        superblock_file: args.filename.clone(),
        signers: delta_signers(&args, &engines).await?,
        inline: args.inline,
        endianness,
    };
    repo.generate_static_delta(from.as_ref(), &to, &opts)
        .await?;
    if args.reindex {
        repo.reindex_static_deltas().await?;
    }
    Ok(())
}

/// Returns the signers of a `static-delta generate` run.
///
/// There is one signer for each `--sign` value, then one for each key of each
/// `--keys-file`, in command-line order. Each key takes its engine from
/// `engines`. The gpg engine refuses `--keys-file`. The command reads every
/// file before it decodes a `--sign` value. An ed25519 file holds one base64
/// key on each line, and [`delta_spki_key_lines`] reads an spki file. If no
/// key is given, the list is empty. Each gpg key is looked up in the GnuPG
/// home directory before the delta is written, so a refused key writes no
/// part of the delta.
async fn delta_signers(
    args: &DeltaGenerateArgs,
    engines: &KeyEngines,
) -> Result<Vec<Arc<dyn Signer>>> {
    let file_engines = engines.of("keys_file");
    if file_engines.contains(&SignType::Gpg) {
        return Err(Error::Signature(
            "gpg signing takes --sign KEY-ID arguments; --keys-file serves the other engines"
                .into(),
        ));
    }
    /// The keys of one `--keys-file`, read before a `--sign` value decodes.
    enum FileKeys {
        /// The base64 lines of an ed25519 file.
        Ed25519(Vec<String>),
        /// The signers of an spki file.
        Spki(Vec<Arc<dyn Signer>>),
    }
    let mut x509 = X509Run::read(&args.x509_chain, &args.x509_crl)?;
    let mut files = Vec::with_capacity(args.keys_file.len());
    for (path, engine) in args.keys_file.iter().zip(file_engines) {
        files.push(match engine {
            SignType::Spki => FileKeys::Spki(delta_spki_signers(path, &mut x509)?),
            _ => FileKeys::Ed25519(read_key_lines(path)?),
        });
    }
    let homedir = args.gpg_homedir.as_deref();
    let mut decode = |engine: SignType, key: &str| match sign_api_signer(
        engine,
        key.as_bytes(),
        homedir,
        &mut x509,
    ) {
        Ok(signer) => Arc::from(signer),
        Err(message) => exit_error(&message),
    };
    let mut signers: Vec<Arc<dyn Signer>> = Vec::with_capacity(args.sign.len());
    for (key, engine) in args.sign.iter().zip(engines.of("sign")) {
        if engine == SignType::Gpg {
            let key = std::slice::from_ref(key);
            match resolve_gpg_selectors(key, homedir).await? {
                Ok(found) => signers.extend(found.into_iter().map(Arc::from)),
                Err(message) => exit_error(&message),
            }
        } else {
            signers.push(decode(engine, key));
        }
    }
    for keys in files {
        match keys {
            FileKeys::Ed25519(lines) => {
                signers.extend(lines.iter().map(|key| decode(SignType::Ed25519, key)))
            }
            FileKeys::Spki(file_signers) => signers.extend(file_signers),
        }
    }
    if signers.is_empty() && !args.keys_file.is_empty() {
        return Err(Error::Signature(
            "no signing key given; pass --sign or --keys-file".into(),
        ));
    }
    x509.finish()?;
    Ok(signers)
}

/// Returns one spki signer for each line of the `static-delta generate`
/// `--keys-file` at `path`, as [`delta_spki_key_lines`] reads the file, with
/// the chains and the CRLs of `x509` that it takes.
#[cfg(feature = "spki")]
fn delta_spki_signers(path: &Path, x509: &mut X509Run) -> Result<Vec<Arc<dyn Signer>>> {
    delta_spki_key_lines(path)?
        .into_iter()
        .map(|signer| x509.attach(signer).map(Arc::from))
        .collect()
}

/// Returns an error, because this build has no spki engine.
#[cfg(not(feature = "spki"))]
fn delta_spki_signers(_: &Path, _: &mut X509Run) -> Result<Vec<Arc<dyn Signer>>> {
    Err(unsupported_type("spki"))
}

/// Returns one spki signer for each line of a `static-delta generate`
/// `--keys-file`.
///
/// The file is read as [`read_signing_key_file`] reads it.
/// `spki_secret_key_lines` of the `ostrya` crate reads the lines and states
/// the rules of the file.
#[cfg(feature = "spki")]
fn delta_spki_key_lines(path: &Path) -> Result<Vec<SpkiSigner>> {
    let bytes = read_signing_key_file(path)?;
    Ok(spki_secret_key_lines(bytes, &key_file_subject(path))?)
}

/// The literal `--parent` value that asks for a root commit.
///
/// It is the one `--parent` value that is not read as a revision. Only the
/// lowercase spelling has this meaning.
const NO_PARENT: &str = "none";

/// Writes one commit from the tree sources of a `commit` command line.
///
/// On success, the command prints the commit checksum, or the
/// `--table-output` block. The `--sign-type` values are read first.
async fn commit(repo: Repo, args: CommitArgs, owner: Owner, fsync: Option<bool>) -> Result<()> {
    // Each `--sign-type` value is read first, so a refused name, or a name with
    // no key of its own, stops the command before the tree is read. The keys
    // are read in the signing step.
    if let Err(message) = args.key_types.engines(sign_type_from_name, false) {
        exit_error(&message);
    }

    // The two walk-control files are read next. The `ostree` command reports a
    // file that it cannot open or read at this step. The step comes before the
    // missing-branch check, `--parent`, the metadata options, the tree, and the
    // timestamp.
    let walk = match WalkOptions::read(&args) {
        Ok(walk) => walk,
        Err(message) => exit_error(&message),
    };

    // A commit names the branch that it moves, or states that it writes no
    // ref. This check comes before `--parent`, the tree, and any object
    // publication, in the order of the `ostree` command.
    if args.branch.is_none() && !args.orphan {
        exit_error("A branch must be specified with --branch, or use --orphan");
    }

    // The names of `--tag` are checked before the repository lock. A tag
    // whose ref path has an entry is refused here, and again before the
    // transaction publishes.
    let own = repo.config().collection_id();
    if let Some(message) = tag_name_refusal(args.branch.as_deref(), &args.tags, own) {
        exit_error(&message);
    }
    for tag in &args.tags {
        if let Some(message) = existing_tag_refusal(&repo, tag).await {
            exit_error(&message);
        }
    }

    // The `ostree` command refuses `--canonical-permissions` with a non-zero
    // owner id after the branch check and before the tree.
    if let Some(message) = canonical_owner_conflict(args.canonical_permissions, owner) {
        exit_error(&message);
    }

    // Each refusal from this point to the transaction comes before the
    // repository lock. At that point, there is no transaction to abort and no
    // staging directory to reap. The process exits with no object and no ref
    // written.
    macro_rules! refuse_unlocked {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(message) => exit_error(&message),
            }
        };
    }

    // The `[core]` keys that the transaction reads are parsed here, before the
    // edit, because the transaction opens after the editor returns. The
    // `ostree` command reads them when it opens the repository. In both
    // commands, the error for a refused value then comes before `--parent`, the
    // metadata options, and the editor. The first four keys are the set that
    // the transaction open reads. The fsync pair is the set that its write
    // paths read. It is also parsed here, so `--fsync` does not change the
    // place of a refusal.
    let config = repo.config();
    config.get::<repo::Locking>()?;
    config.get::<repo::LockTimeoutSecs>()?;
    config.get::<repo::TmpExpirySecs>()?;
    config.min_free_space()?;
    config.get::<repo::Fsync>()?;
    config.get::<repo::PerObjectFsync>()?;

    // `--parent` takes a revision, so its errors use the resolution words of
    // each subcommand that takes a revision.
    let parent = match args.parent.as_deref() {
        Some(NO_PARENT) => None,
        Some(rev) => match repo.resolve_rev(rev, false).await {
            Ok(found) => found,
            Err(err) => return Err(report_resolution_failure(err)),
        },
        // `--orphan` suppresses only the implicit parent, so an explicit
        // `--parent` with it still gives the commit a parent.
        None if args.orphan => None,
        // The implicit parent is the branch name resolved as a revision. A name
        // of lowercase hex that prefixes one commit gives that commit, and a
        // name that prefixes more than one commit is refused. Any other name
        // gives the tip from the ref file, and its commit object is not loaded.
        // A branch that names no ref and prefixes no commit then gives a root
        // commit, and the commit inherits a ref over an absent object with no
        // read. If the match guard refuses a name, its tip is not read. The
        // checksum guard and the ref-name rule refuse such a name after the
        // commit is written.
        None => match args.branch.as_deref() {
            Some(branch)
                if shadowed_branch_name(branch).is_none() && branch.parse::<Ref>().is_ok() =>
            {
                match repo.resolve_rev(branch, true).await {
                    Ok(found) => found,
                    Err(err) => return Err(report_resolution_failure(err)),
                }
            }
            _ => None,
        },
    };

    // The metadata options are read next, each group in the order of the
    // code. The refusal of a group comes before the body file, the editor, the
    // tree, and the timestamp. An empty key is refused when the dict is
    // assembled, so this refusal comes after all four.
    if !args.keep_metadata.is_empty() && parent.is_none() {
        refuse_unlocked!(Err(
            "Either --branch or --parent must be specified when using --keep-metadata".to_owned()
        ));
    }
    let added_strings = refuse_unlocked!(metadata_pairs(&args.add_metadata_string));
    let added_variants = refuse_unlocked!(parse_added_metadata(&args.add_metadata));
    let detached_pairs = refuse_unlocked!(metadata_pairs(&args.add_detached_metadata_string));
    let mut related = refuse_unlocked!(related_pairs(&args.related));
    let replaced = refuse_unlocked!(related_pairs(&args.replace_related));
    let generated = generated_attachments(&args);
    if let Some(message) =
        attachment_edit_refusal(&related, &replaced, &args.drop_related, &generated)
    {
        exit_error(&message);
    }
    if let Some(rev) = args.inherit_relateds.as_deref() {
        let source = resolve(&repo, rev).await?;
        let inherited = repo.read_commit_relations(&source).await?.attachments;
        related = refuse_unlocked!(edited_attachments(
            &source,
            inherited,
            related,
            replaced,
            &args.drop_related,
            &generated,
        ));
    }
    let kept = match parent.as_ref() {
        Some(parent) => refuse_unlocked!(kept_metadata(&repo, parent, &args.keep_metadata).await?),
        None => Vec::new(),
    };
    // A pipe gives its bytes one time, so the read comes after the checks of
    // the attachment options that need no repository lock.
    #[cfg(feature = "oci")]
    let oci_config = args
        .oci_config
        .as_deref()
        .map(|path| refuse_unlocked!(read_oci_config_file(path)));

    // `-e` replaces the subject and the body, so if it is given, neither `-m`
    // nor `-F` is read. `-F` wins over `-m` in either order.
    let body = match (args.editor, args.body_file.as_deref()) {
        (true, _) => None,
        (false, Some(path)) => Some(refuse_unlocked!(read_body_file(path))),
        (false, None) => args.body.clone(),
    };

    // The editor runs after the metadata options are read and before the tree
    // opens. A tree path that does not open and a refused timestamp are then
    // both reported after the edit. The result of the editor replaces the
    // subject and the body.
    let (subject, body) = if args.editor {
        let edited = refuse_unlocked!(
            run_commit_editor(
                args.branch.as_deref().filter(|_| !args.orphan),
                args.subject.as_deref(),
            )
            .await
        );
        (Some(edited.0), Some(edited.1))
    } else {
        (args.subject.clone(), body)
    };

    // The message is final, so the repository lock is taken now. An edit
    // session holds no lock, so an exclusive operation on the same repository
    // can run while the user writes the message. The `ostree` command takes
    // its lock at the same point.
    let mut txn = repo.transaction().await?;
    // `--fsync` can narrow the configured policy and never widens it. A
    // repository with `[core] fsync=false` syncs nothing under `--fsync=true`.
    // Only `false` reaches the transaction, and with `true` the config applies.
    if fsync == Some(false) {
        txn.set_fsync(false);
    }
    // `--generate-sizes` covers both ingest paths, the tar stream included, so
    // the request goes to the transaction. The commit modifier of the walk
    // does not get it. Outside archive mode, the request changes nothing. If a
    // skip list names the walk root, no source is read. Then no object is
    // counted, and the commit has no `ostree.sizes` key.
    txn.set_generate_sizes(args.generate_sizes && !walk.root_pruned);
    // The attachments are checked before the tree is read, so a refused
    // attachment stops the command before the ingest and the composefs build.
    // The commit write takes the checked list and does not check it again.
    let mut checked = match txn.check_attachments(&related).await {
        Ok(checked) => checked,
        Err(err) => {
            txn.abort().await?;
            return Err(err);
        }
    };

    // From this point, a refusal first aborts the transaction. `exit_error`
    // runs no destructor, so the abort reaps the staging directory before the
    // exit.
    macro_rules! refuse {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(message) => {
                    txn.abort().await?;
                    exit_error(&message);
                }
            }
        };
    }

    // `--base` is the bottom layer of the source list at any position on the
    // command line. It resolves before the tree specifications. The error for a
    // base that does not resolve then comes before a source that does not open.
    let base = match args.base.as_deref() {
        Some(rev) => match repo.resolve_rev(rev, false).await {
            Ok(found) => found,
            Err(err) => {
                txn.abort().await?;
                return Err(report_resolution_failure(err));
            }
        },
        None => None,
    };

    // The cache is built from the loose objects of this repository, so a
    // source tree that an earlier process checked out resolves through it.
    // `-I` implies `--link-checkout-speedup`.
    let devino = if args.link_checkout_speedup || args.devino_canonical {
        Some(repo.devino_cache().await?)
    } else {
        None
    };
    let mut modifier = commit_modifier(&args, owner, &walk, devino);
    let mut mtree = MutableTree::new();
    // The sources are read before `--timestamp`, one at a time and in order.
    // The error for a source that does not open then comes at the step of the
    // `ostree` command. `--consume` removes the sources only after the commit,
    // so a failure of a later source leaves each source in place.
    let specs = refuse!(tree_specs(&args));
    // The base is the bottom layer, and no modifier applies to it. Each entry
    // that no later source changes keeps the mode, the owner, and the extended
    // attributes of the base. A pruned walk root adds nothing over the base, so
    // then the commit holds the base alone.
    if let Some(base) = base {
        let (commit, _) = repo.load_commit(&base).await?;
        txn.overlay_tree_to_mtree(&commit.root_dirtree, &commit.root_dirmeta, &mut mtree, None)
            .await?;
    }
    let mut consumed: Vec<PathBuf> = Vec::new();
    for spec in specs {
        let source = refuse!(open_tree_source(&repo, spec).await?);
        // The path is kept before the test for a pruned walk root. The
        // removal keeps each entry that the skip list names, so a pruned walk
        // root keeps the whole source.
        if args.consume
            && let OpenSource::Dir(_, path) = &source
        {
            consumed.push(path.clone());
        }
        // If a skip list names the walk root, it prunes the whole walk. The
        // source is opened, so a source that does not open is reported here.
        // The filter gets no entry under the root, so every other entry of
        // each control file stays unmatched.
        if walk.root_pruned {
            continue;
        }
        // An OR-form `--statoverride` entry for a directory under the walk
        // root applies only to a member of an archive. All sources share one
        // modifier, so the source kind is set before the overlay reads it.
        walk.source_is_tar
            .store(matches!(source, OpenSource::Tar(_)), Ordering::Relaxed);
        // `ostree.sizes` covers the objects of the last source and the
        // directory objects that the serialization writes. For this reason,
        // each source opens its own scope for the count. A run that writes no
        // key opens no scope, because the scope records each object.
        if args.generate_sizes {
            txn.begin_tree_source();
        }
        refuse!(overlay_source(&repo, &txn, &args, source, &mut mtree, modifier.as_mut()).await?);
    }
    // Both control files are checked after all sources are read, the
    // statoverride file first. An entry in a pruned directory is unmatched,
    // because the walk did not reach it.
    refuse!(report_unmatched(
        "statoverride",
        &walk.unmatched_statoverride()
    ));
    refuse!(report_unmatched("skip-list", &walk.unmatched_skip_list()));
    // If the source list gives no root directory, and `--base` gives none,
    // the tree has no metadata to write. This occurs for an empty archive, an
    // archive with no root member, or a walk that the skip list pruned at the
    // root.
    if mtree.metadata_checksum().is_none() {
        refuse!(Err("Can't commit an empty tree".to_owned()));
    }
    let root = txn.write_mtree(&mut mtree).await?;

    let timestamp = match args.timestamp.as_deref() {
        Some(text) => match parse_timestamp(text) {
            Some(seconds) => Some(seconds),
            None => {
                txn.abort().await?;
                exit_error(&format!("Could not parse '{text}'"));
            }
        },
        None => None,
    };

    let metadata = refuse!(commit_metadata_dict(
        &repo,
        &args,
        &added_strings,
        &added_variants,
        &kept,
    ));
    let detached = detached_metadata_dict(&detached_pairs);

    // The OCI config commit is an attachment of the new commit, so its
    // checksum takes part in the compare of `--skip-if-unchanged`. It is staged
    // one time, for the compare and for the write.
    #[cfg(feature = "oci")]
    let oci_commit = match oci_config {
        Some(text) => {
            let commit = txn.write_oci_config_commit(&text).await?;
            related.push((OCI_CONFIG_RELATION.to_owned(), commit));
            Some(commit)
        }
        None => None,
    };

    // `--skip-if-unchanged` compares the walked tree and the attachments with
    // the resolved parent: the root contents, the root metadata, and field 2.
    // The metadata of the commit is not compared, so a new subject or a new
    // metadata key alone is still skipped. With no parent, there is nothing to
    // compare, and the commit is written.
    let mut image = None;
    if args.skip_if_unchanged
        && let Some(parent) = parent
    {
        let (previous, _) = repo.load_commit(&parent).await?;
        if previous.root_dirtree == *root.dirtree_checksum()
            && previous.root_dirmeta == *root.dirmeta_checksum()
        {
            // The image commit is an attachment of the new commit, so its
            // checksum takes part in the compare. A skip aborts the
            // transaction, which drops the staged image.
            if args.generate_composefs {
                let built = txn.write_composefs_commit(&root, None).await?;
                related.push((COMPOSEFS_RELATION.to_owned(), built.0));
                image = Some(built);
            }
            if same_attachments(&previous.related, &related) {
                // No commit is written, so `--consume` removes no source.
                txn.abort().await?;
                if args.table_output {
                    print_skipped_commit_table(&parent);
                } else {
                    println!("{}", parent.to_hex());
                }
                return Ok(());
            }
        }
    }
    // The check of the new attachment refuses an OCI config commit that the
    // repository marks partial.
    #[cfg(feature = "oci")]
    if let Some(commit) = &oci_commit {
        checked.add(OCI_CONFIG_RELATION, commit).await?;
    }

    // The two derived keys come from the committed tree, so they come after the
    // walk, the control-file reports, the empty-tree refusal, and
    // `--skip-if-unchanged`.
    let mut metadata = metadata;
    if args.bootable {
        let version = refuse!(kernel_version(&txn, &root).await?);
        // The derived pair replaces a given value for each of the two keys. As
        // a result, a commit with `--add-metadata-string=ostree.linux=...` and
        // `--bootable` gives the same object as a commit with `--bootable`
        // alone.
        drop_metadata_keys(&mut metadata, &[LINUX_KEY, BOOTABLE_KEY])?;
        let mut pair = DictBuilder::new();
        pair.insert_bootable(&version);
        let Value::Array(entries) = pair.build() else {
            unreachable!("DictBuilder builds an a{{sv}} array")
        };
        prepend_metadata_entries(&mut metadata, entries)?;
    }
    // The composefs digest comes after the binding keys, and the library
    // appends `ostree.sizes` after the digest. A value of the command line
    // under the same key gets the derived digest in its slot. This applies to
    // `--add-metadata-string`, `--add-metadata`, and `--keep-metadata`. A
    // repeated key becomes that one entry.
    //
    // Under `--generate-composefs`, the one build of the image gives the
    // digest. If the compare of `--skip-if-unchanged` built the image, that
    // build is used. The image commit is staged in this transaction, and the
    // commit names it as the attachment `composefs`. The check of the new
    // attachment refuses an image commit that the repository marks partial.
    let digest = if args.generate_composefs {
        let (image_commit, digest) = match image {
            Some(built) => built,
            None => txn.write_composefs_commit(&root, None).await?,
        };
        checked.add(COMPOSEFS_RELATION, &image_commit).await?;
        Some(digest)
    } else if args.generate_composefs_metadata {
        Some(txn.composefs_digest(&root).await?)
    } else {
        None
    };
    if let Some(digest) = digest {
        let entry = Value::Tuple(vec![
            Value::Str(COMPOSEFS_DIGEST_KEY.to_owned()),
            Value::variant(Type::array(Type::Byte), Value::Bytes(digest.to_vec())),
        ]);
        set_metadata_entry(&mut metadata, COMPOSEFS_DIGEST_KEY, entry)?;
    }

    let opts = CommitOptions {
        parent,
        subject,
        body,
        timestamp,
        metadata: Some(metadata),
        attachments: Vec::new(),
    };
    let checksum = txn.write_commit_checked(opts, checked, &root).await?;
    // A branch name that the revision syntax shadows is reported after the
    // commit is written and before the signing step. A name that the refspec
    // grammar refuses is reported at the same step. The `ostree` command
    // reports each of them in this order, before a key that it cannot use. The
    // refspec grammar is the ref-name rule of `ostree`, so a name with a space
    // or a caret gets `Invalid refspec <name>`.
    //
    // The refusal comes at the ref write, after the tree is read, so an error
    // of the tree can come first. `exit_error` runs no destructor, so the
    // abort reaps the staging directory before the exit.
    if let Some(branch) = args.branch.as_deref() {
        let branch_ref = commit_ref(branch, own);
        if let Some(message) = branch_ref.as_ref().and_then(shadowed_ref_name) {
            txn.abort().await?;
            exit_error(&message);
        }
        if branch_ref.is_none() {
            txn.abort().await?;
            exit_error(&format!("Invalid refspec {branch}"));
        }
    }
    // `--add-detached-metadata-string` replaces all stored detached metadata,
    // and the signing engines append to the current metadata. For this reason,
    // the dict is queued before the signatures. A run with both writes the user
    // keys first and the signature keys after them. It also drops each
    // signature that an earlier run left on the same checksum.
    // The check of the X.509 chains of the signers reads the dict that the
    // signatures append to: this dict, or else the stored dict.
    let replaced = detached.clone();
    if let Some(detached) = detached {
        txn.set_commit_detached_metadata(&checksum, detached);
    }
    // The signatures are made before the ref is written and before the
    // transaction publishes. If a key cannot sign, `objects/` then gets no
    // object and the ref does not move.
    refuse!(sign_staged_commit(&repo, &txn, &checksum, &args, replaced).await?);
    // A ref can appear at the path of a tag while the command reads the tree.
    // The second check refuses it, and the abort publishes no staged object.
    // Each tag is queued with the expectation of no ref. So `txn.commit` also
    // refuses an entry that another writer creates during the commit, with
    // the same text. At the path of the tag, this entry is a ref, an alias, a
    // directory, or a special file. Above the path, it is a ref file, a
    // special file, or a symbolic link, also a symbolic link at `refs`,
    // `refs/heads`, `refs/mirrors`, or `refs/mirrors/ID`. The objects of the
    // refused commit are then published and stay until a prune. The branch
    // does not move, because `txn.commit` refuses such an entry when it
    // checks the whole ref queue, before it writes a ref.
    for tag in &args.tags {
        if let Some(message) = existing_tag_refusal(&repo, tag).await {
            txn.abort().await?;
            exit_error(&message);
        }
    }
    if let Some(branch) = args.branch.as_deref() {
        txn.set_ref(&branch.parse::<Ref>()?, Some(&checksum));
    }
    for tag in &args.tags {
        txn.set_ref_expecting(&tag.parse::<Ref>()?, None, Some(&checksum));
    }
    let stats = match txn.commit().await {
        Ok(stats) => stats,
        Err(err) => match refused_tag(&err, &args.tags, own) {
            Some(tag) => exit_error(&tag_exists_refusal(tag)),
            None => return Err(err),
        },
    };

    if args.table_output {
        print_commit_table(&checksum, &stats);
    } else {
        println!("{}", checksum.to_hex());
    }
    // The output comes first, then the removal, and then the summary. A
    // failed removal or a failed summary exits 1, and the commit and the refs
    // stay. A tag is a local ref or a collection ref, and a summary lists
    // both. A remote branch alone changes no ref that a summary lists.
    let keep = Arc::new(walk.skip_list.iter().cloned().collect());
    let removed = remove_consumed_sources(&consumed, keep).await;
    let listed = !args.tags.is_empty()
        || args
            .branch
            .as_deref()
            .is_some_and(|branch| branch.parse::<Ref>().as_ref().map_or(true, summary_lists));
    let summary = if listed {
        update_summary_if_configured(&repo).await
    } else {
        Ok(())
    };
    if !removed {
        if let Err(err) = &summary {
            eprintln!("error: {}", error_line(err));
        }
        exit_process(1);
    }
    summary
}

/// Returns the refusal of the `--tag` names of a commit, or `None` if each
/// name is good.
///
/// `own` is the `[core] collection-id` of the repository. Each `--tag` and
/// `--branch` value is read as a ref, and `@OWN:NAME` is the local ref NAME. A
/// tag is a local ref or a collection ref, so a remote ref is refused. A name
/// that is not a ref, and a local ref of 64 lowercase hex characters, are
/// refused with the words of a refused branch. A tag that is the branch, and
/// a tag named twice, are also refused. Two values name the same ref if they
/// read as the same ref.
///
/// After these checks, the refs of the branch and of the tags must be in one
/// namespace ([`commit_namespace`]). Then a ref that is a path below another
/// ref of the same directory is refused, because the ref file of the outer
/// ref blocks the directory of the inner ref. The checks of the namespace and
/// of the paths cover each tag and the branch. They skip a branch that the
/// ref write refuses with its own message.
fn tag_name_refusal(branch: Option<&str>, tags: &[String], own: Option<&str>) -> Option<String> {
    let branch_ref = branch
        .and_then(|branch| commit_ref(branch, own))
        .filter(|r| shadowed_ref_name(r).is_none());
    let mut seen = HashSet::new();
    let mut names: Vec<(&str, &str, Ref)> = Vec::new();
    if let (Some(branch), Some(r)) = (branch, &branch_ref) {
        names.push(("--branch", branch, r.clone()));
    }
    for tag in tags {
        let Some(r) = commit_ref(tag, own) else {
            return Some(format!("Invalid refspec {tag}"));
        };
        if matches!(r, Ref::Remote { .. }) {
            return Some(format!(
                "--tag {tag} names a remote ref, and a tag is a local ref or a collection ref"
            ));
        }
        if let Some(message) = shadowed_ref_name(&r) {
            return Some(message);
        }
        if branch_ref.as_ref() == Some(&r) {
            return Some(format!("--tag {tag} is also the --branch name"));
        }
        if !seen.insert(r.clone()) {
            return Some(format!("--tag {tag} is given more than once"));
        }
        names.push(("--tag", tag.as_str(), r));
    }
    if let Some((first_option, first, first_ref)) = names.first() {
        for (option, text, r) in &names[1..] {
            if collection_of(r) != collection_of(first_ref) {
                return Some(format!(
                    "{option} {text} and {first_option} {first} name refs of two \
                     namespaces, and the refs of a commit are in one namespace"
                ));
            }
        }
    }
    for (inner_option, inner, inner_ref) in &names {
        for (outer_option, outer, outer_ref) in &names {
            if inner_ref.same_namespace(outer_ref)
                && inner_ref
                    .name()
                    .starts_with(&format!("{}/", outer_ref.name()))
            {
                return Some(format!(
                    "{inner_option} {inner} names a path below {outer_option} {outer}"
                ));
            }
        }
    }
    None
}

/// Reads a `--branch` or `--tag` value of a commit as a ref of a repository
/// whose `[core] collection-id` is `own`. `@OWN:NAME` gives the local ref
/// NAME. Returns `None` if the value is not the text of a ref.
fn commit_ref(text: &str, own: Option<&str>) -> Option<Ref> {
    text.parse::<Ref>().ok().map(|r| r.canonical(own))
}

/// Returns the refusal of a local ref whose name the revision syntax
/// shadows, as [`shadowed_branch_name`] states. Each other ref gives `None`.
fn shadowed_ref_name(r: &Ref) -> Option<String> {
    match r {
        Ref::Local { name } => shadowed_branch_name(name),
        _ => None,
    }
}

/// Returns the collection id of the namespace of a ref of a commit, as
/// [`commit_ref`] reads it: the id of a collection ref, and `None` for the
/// local namespace. A remote ref is in the local namespace.
fn collection_of(r: &Ref) -> Option<&str> {
    match r.namespace() {
        RefNamespace::Collection(id) => Some(id),
        _ => None,
    }
}

/// Returns the collection id of the namespace of the refs of a commit, or
/// `None` for the local namespace.
///
/// The namespace is the collection X of each `@X:NAME` value of `--branch`
/// and `--tag` whose X is not `own`, the `[core] collection-id` of the
/// repository. A commit with no such value is in the local namespace.
/// [`tag_name_refusal`] refuses the values of two namespaces.
fn commit_namespace(branch: Option<&str>, tags: &[String], own: Option<&str>) -> Option<String> {
    branch
        .into_iter()
        .chain(tags.iter().map(String::as_str))
        .filter_map(|text| commit_ref(text, own))
        .find_map(|r| match r {
            Ref::Collection { id, .. } => Some(id),
            _ => None,
        })
}

/// Returns the refusal of a `--tag` value `tag` whose ref path has an entry.
fn tag_exists_refusal(tag: &str) -> String {
    format!("--tag specified but ref {tag} already exists")
}

/// Returns the `--tag` value whose ref `err` of `Transaction::commit`
/// refuses, or `None` if `err` refuses no tag. `own` is the
/// `[core] collection-id` of the repository.
///
/// `Error::RefMismatch` is a ref at the path of the tag.
/// `Error::RefNotWritable` is an alias, a directory, or a special file at the
/// path, or a ref file, a special file, or an alias above the path. Both get
/// the text of `existing_tag_refusal`, which refuses the same entries before
/// the publish.
fn refused_tag<'a>(err: &Error, tags: &'a [String], own: Option<&str>) -> Option<&'a str> {
    let (Error::RefMismatch { name, .. } | Error::RefNotWritable { name, .. }) = err else {
        return None;
    };
    tags.iter()
        .map(String::as_str)
        .find(|tag| commit_ref(tag, own).is_some_and(|r| r.to_string() == *name))
}

/// Returns the refusal of a `--tag` name that has an entry at its ref path,
/// or `None` if the path is absent.
///
/// The check is [`Repo::ref_path_has_entry`]. It refuses a ref file, an alias
/// (also a dangling one), a directory, or a special file at the path, and a
/// file, a special file, or a symlink at a component above the path, for
/// example at `refs/heads` or `refs/mirrors/X`. A check error is also a
/// refusal. The caller checks the names with [`tag_name_refusal`] first.
async fn existing_tag_refusal(repo: &Repo, tag: &str) -> Option<String> {
    let r = match tag.parse::<Ref>() {
        Ok(r) => r,
        Err(err) => return Some(format!("Cannot read ref {tag}: {err}")),
    };
    match repo.ref_path_has_entry(&r).await {
        Ok(false) => None,
        Ok(true) => Some(tag_exists_refusal(tag)),
        Err(err) => Some(format!("Cannot read ref {tag}: {err}")),
    }
}

/// Returns the refusal of `--canonical-permissions` with a non-zero owner id.
///
/// The result is `None` if the options agree. Canonical ingest gives every
/// object the owner 0:0, so a declared non-zero id contradicts it. The refusal
/// names the option whose id was read, uid first.
fn canonical_owner_conflict(canonical: bool, owner: Owner) -> Option<String> {
    if !canonical {
        return None;
    }
    [(owner.uid, "--owner-uid"), (owner.gid, "--owner-gid")]
        .into_iter()
        .find(|(id, _)| id.is_some_and(|id| id != 0))
        .map(|(_, flag)| format!("Cannot specify both --canonical-permissions and non-zero {flag}"))
}

/// The length in bytes of an ed25519 secret key.
///
/// The key is the 32-byte seed, then the 32-byte public key.
const ED25519_SECRET_LEN: usize = 64;

/// The maximum length in bytes of the first line that `--sign-from-file` reads.
///
/// A base64 ed25519 secret is 88 characters, and a GPG key id is shorter. The
/// limit is far more than any key, and it bars an unbounded read. A longer
/// first line is refused. The line is never cut.
const SIGN_KEY_FILE_LIMIT: u64 = 64 * 1024;

/// Signs the staged commit with each key that the signing options name.
///
/// The order is the order of [`collect_signers`]. The step runs after the
/// commit object is staged, and before the ref write and the publication. A
/// refusal at this step leaves no object in `objects/` and does not move the
/// ref. A run with several keys is all or nothing.
///
/// `replaced` is the dict of `--add-detached-metadata-string`, if the run has
/// one. Before the first signature, [`check_x509_appends`] checks the X.509
/// chains and CRLs of the signers against that dict, or else against the
/// dict that the repository stores for the commit.
async fn sign_staged_commit(
    repo: &Repo,
    txn: &Transaction,
    checksum: &Checksum,
    args: &CommitArgs,
    replaced: Option<Value>,
) -> Result<std::result::Result<(), String>> {
    let signers = match collect_signers(args).await? {
        Ok(signers) => signers,
        Err(message) => return Ok(Err(message)),
    };
    if carries_x509(&signers) {
        let base = match replaced {
            Some(dict) => Some(dict),
            None => repo.read_commit_detached_metadata(checksum).await?,
        };
        check_x509_appends(base, &signers)?;
    }
    for signer in &signers {
        txn.sign_commit(checksum, signer.as_ref()).await?;
    }
    Ok(Ok(()))
}

/// Returns one signer for each key that the signing options name.
///
/// All signers are built before the first signature.
///
/// # Order
///
/// The order is fixed and does not follow the command line:
///
/// 1. every `--sign` key
/// 2. every `--sign-from-file` key
/// 3. every `--gpg-sign` key
///
/// Each key of the first two groups takes the engine of the nearest
/// `--sign-type` before it, and the ed25519 engine if no `--sign-type` comes
/// before it.
///
/// # Refusals
///
/// The function refuses these inputs, so each refusal comes before the first
/// signature:
///
/// - a `--sign-type` value that names no engine, in command-line order
/// - a `--sign-type` with no key of its own
/// - a key that does not decode
/// - a key file that does not read
/// - an spki key file of more than one `PRIVATE KEY` block
/// - a gpg selector that does not name exactly one secret key
/// - a `--x509-chain` or `--x509-crl` file that [`X509Run`] refuses
///
/// A gpg selector is a `--gpg-sign` key, or a `--sign` or `--sign-from-file`
/// key under the gpg engine.
///
/// [`commit`] reads the `--sign-type` values as its first step, so in a
/// `commit` run the first two refusals come before the tree is read.
async fn collect_signers(
    args: &CommitArgs,
) -> Result<std::result::Result<Vec<Box<dyn Signer>>, String>> {
    macro_rules! refuse {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(message) => return Ok(Err(message)),
            }
        };
    }
    let homedir = args.gpg_homedir.as_deref();
    let engines = refuse!(args.key_types.engines(sign_type_from_name, false));
    let mut x509 = X509Run::read(&args.x509_chain, &args.x509_crl)?;
    let mut signers =
        Vec::with_capacity(args.sign.len() + args.sign_from_file.len() + args.gpg_sign.len());
    for (key, engine) in args.sign.iter().zip(engines.of("sign")) {
        if engine == SignType::Gpg {
            let key = std::slice::from_ref(key);
            signers.extend(refuse!(resolve_gpg_selectors(key, homedir).await?));
        } else {
            signers.push(refuse!(sign_api_signer(
                engine,
                key.as_bytes(),
                homedir,
                &mut x509
            )));
        }
    }
    for (path, engine) in args.sign_from_file.iter().zip(engines.of("sign_from_file")) {
        let path = Path::new(path);
        match engine {
            SignType::Spki => signers.push(refuse!(sign_from_file_spki(path, &mut x509))),
            SignType::Gpg => {
                let key = refuse!(read_sign_key_file(path));
                let key = [String::from_utf8_lossy(&key).into_owned()];
                signers.extend(refuse!(resolve_gpg_selectors(&key, homedir).await?));
            }
            SignType::Ed25519 => {
                let key = refuse!(read_sign_key_file(path));
                signers.push(refuse!(sign_api_signer(engine, &key, homedir, &mut x509)));
            }
        }
    }
    signers.extend(refuse!(
        resolve_gpg_selectors(&args.gpg_sign, homedir).await?
    ));
    x509.finish()?;
    Ok(Ok(signers))
}

/// The minimum length in bytes of a `--gpg-sign` selector for the key lookup.
///
/// A shorter selector is refused with no lookup.
#[cfg(feature = "gpg")]
const GPG_SIGN_SELECTOR_MIN: usize = 8;

/// Resolves the `--gpg-sign` selectors to signers, in command-line order.
///
/// There is one signer for each selector. Each selector is resolved in the
/// GnuPG home directory that `homedir` names, or in the directory that gpg
/// resolves for itself. It must name exactly one secret key.
///
/// - A selector of less than [`GPG_SIGN_SELECTOR_MIN`] bytes is refused with
///   no lookup.
/// - A selector that names no key, and a selector that names several keys,
///   each get a refusal of their own.
///
/// Every selector is resolved before the caller makes a signature. Each signer
/// is bound to the fingerprint from the lookup, so the key that signs is the
/// key that the lookup named.
#[cfg(feature = "gpg")]
async fn resolve_gpg_selectors(
    selectors: &[String],
    homedir: Option<&Path>,
) -> Result<std::result::Result<Vec<Box<dyn Signer>>, String>> {
    let mut signers: Vec<Box<dyn Signer>> = Vec::with_capacity(selectors.len());
    for key in selectors {
        if key.len() < GPG_SIGN_SELECTOR_MIN {
            return Ok(Err(format!(
                "Unable to lookup key ID {key}: GPGME: Invalid value"
            )));
        }
        let lookup = gpg_signer(key, homedir);
        let homedir_text = gpg_homedir_text(&lookup);
        let found = lookup.secret_key_fingerprints().await?;
        let [fingerprint] = found.as_slice() else {
            return Ok(Err(if found.is_empty() {
                format!("No gpg key found with ID {key} (homedir: {homedir_text})")
            } else {
                format!(
                    "gpg key id {key} ambiguous (homedir: {homedir_text}). Try the fingerprint \
                     instead"
                )
            }));
        };
        signers.push(Box::new(gpg_signer(fingerprint, homedir)));
    }
    Ok(Ok(signers))
}

/// Refuses each `--gpg-sign` selector, because this build has no gpg engine.
///
/// An empty selector list gives no signer and no refusal.
#[cfg(not(feature = "gpg"))]
async fn resolve_gpg_selectors(
    selectors: &[String],
    _: Option<&Path>,
) -> Result<std::result::Result<Vec<Box<dyn Signer>>, String>> {
    if selectors.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    // A build without the engine refuses through the same channel as every
    // other signing refusal, so the line is the same at every site.
    Ok(Err("Requested signature type is not implemented".to_owned()))
}

/// Returns the gpg signer for one key selector, bound to `homedir` if given.
#[cfg(feature = "gpg")]
fn gpg_signer(key: &str, homedir: Option<&Path>) -> GpgSigner {
    let signer = GpgSigner::new(key);
    match homedir {
        Some(dir) => signer.with_homedir(dir),
        None => signer,
    }
}

/// Returns the GnuPG home directory that a key-lookup refusal names.
///
/// This is the home directory of the signer, or the literal `<default>` if
/// the signer has none and gpg resolves the directory for itself.
#[cfg(feature = "gpg")]
fn gpg_homedir_text(signer: &GpgSigner) -> String {
    match signer.homedir() {
        Some(dir) => dir.display().to_string(),
        None => "<default>".to_owned(),
    }
}

/// Reads `--sign-type` into the engine that it names.
///
/// A name that no engine has is refused in the words of the `ostree` command.
/// The match is exact and case sensitive, with no trim, so `ED25519` and a name
/// with whitespace around it each name no engine. `dummy` is a registered
/// engine that the command line does not reach, and it has a refusal of its
/// own.
fn sign_type_from_name(name: &str) -> std::result::Result<SignType, String> {
    match name {
        "ed25519" => Ok(SignType::Ed25519),
        #[cfg(feature = "spki")]
        "spki" => Ok(SignType::Spki),
        #[cfg(feature = "gpg")]
        "gpg" => Ok(SignType::Gpg),
        "dummy" => Err("dummy signature type is only for ostree testing".to_owned()),
        _ => Err("Requested signature type is not implemented".to_owned()),
    }
}

/// Returns the signer of one `--sign` or `--sign-from-file` key under `engine`.
///
/// The key arrives as bytes, because `--sign-from-file` reads a line of a
/// file, and the `ostree` command sets no encoding requirement on it. The
/// ed25519 engine reads the bytes directly. The engines whose key is a text
/// selector read the same bytes, with each invalid UTF-8 sequence replaced.
///
/// `gpg_homedir` applies to the gpg engine alone. An spki signer goes through
/// [`X509Run::attach`].
fn sign_api_signer(
    engine: SignType,
    key: &[u8],
    gpg_homedir: Option<&Path>,
    x509: &mut X509Run,
) -> std::result::Result<Box<dyn Signer>, String> {
    match engine {
        SignType::Ed25519 => {
            let secret = ed25519_secret_key(key)?;
            Ed25519Signer::from_secret_key(&secret)
                .map(|signer| Box::new(signer) as Box<dyn Signer>)
                .map_err(|err| err.to_string())
        }
        SignType::Spki => sign_api_signer_spki(&String::from_utf8_lossy(key), x509),
        SignType::Gpg => sign_api_signer_gpg(&String::from_utf8_lossy(key), gpg_homedir),
    }
}

/// Returns the spki signer of one base64 secret key, with the chains and the
/// CRLs of `x509` that it takes.
#[cfg(feature = "spki")]
fn sign_api_signer_spki(
    key: &str,
    x509: &mut X509Run,
) -> std::result::Result<Box<dyn Signer>, String> {
    let signer = SpkiSigner::from_base64(key).map_err(|err| err.to_string())?;
    x509.attach(signer).map_err(|err| err.to_string())
}

/// Returns an error, because this build has no spki engine.
#[cfg(not(feature = "spki"))]
fn sign_api_signer_spki(_: &str, _: &mut X509Run) -> std::result::Result<Box<dyn Signer>, String> {
    Err("Requested signature type is not implemented".to_owned())
}

/// Returns the spki signer of one `--sign-from-file` file, which holds one
/// `PRIVATE KEY` block.
///
/// The command reads the whole file, as [`read_signing_key_file`] reads it.
/// An empty path, and a missing file, give the refusals of
/// [`read_sign_key_file`]. A file of more than one block is refused.
#[cfg(feature = "spki")]
fn sign_from_file_spki(
    path: &Path,
    x509: &mut X509Run,
) -> std::result::Result<Box<dyn Signer>, String> {
    if path.as_os_str().is_empty() {
        return Err("Operation not supported".to_owned());
    }
    let mut signers = match spki_key_file_signers(path) {
        Ok(signers) => signers,
        Err(Error::Io(err)) => {
            return Err(format!(
                "Error opening file {}: {}",
                path.display(),
                io_reason(&err)
            ));
        }
        Err(err) => return Err(err.to_string()),
    };
    match (signers.pop(), signers.is_empty()) {
        (Some(signer), true) => x509.attach(signer).map_err(|err| err.to_string()),
        _ => Err(Error::Signature(format!(
            "{} holds more than one PEM PRIVATE KEY block",
            key_file_subject(path)
        ))
        .to_string()),
    }
}

/// Returns an error, because this build has no spki engine.
#[cfg(not(feature = "spki"))]
fn sign_from_file_spki(_: &Path, _: &mut X509Run) -> std::result::Result<Box<dyn Signer>, String> {
    Err("Requested signature type is not implemented".to_owned())
}

/// Returns the gpg signer of one key selector, bound to `homedir` if given.
#[cfg(feature = "gpg")]
fn sign_api_signer_gpg(
    key: &str,
    homedir: Option<&Path>,
) -> std::result::Result<Box<dyn Signer>, String> {
    Ok(Box::new(gpg_signer(key, homedir)))
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
fn sign_api_signer_gpg(_: &str, _: Option<&Path>) -> std::result::Result<Box<dyn Signer>, String> {
    Err("Requested signature type is not implemented".to_owned())
}

/// Reads an ed25519 secret key from its base64 text.
///
/// A value with a length other than [`ED25519_SECRET_LEN`] is refused in the
/// words of the `ostree` command.
///
/// The decode ([`lenient_base64`]) is lenient: each byte outside the base64
/// alphabet is skipped. Whitespace around the key, a newline in it, and a line
/// of prose then all decode to some byte count. The length check gives the
/// refusal. For this reason, `--sign=not-base64!!!` reports six bytes and no
/// decoder error.
fn ed25519_secret_key(key: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let secret = lenient_base64(key);
    if secret.len() != ED25519_SECRET_LEN {
        return Err(format!(
            "Invalid ed25519 secret key: Ill-formed input: expected {ED25519_SECRET_LEN} bytes, \
             got {} bytes",
            secret.len()
        ));
    }
    Ok(secret)
}

/// Decodes base64 text in the same way as the decoder of the `ostree` command.
///
/// # Rules
///
/// - Each byte outside the alphabet is skipped, so whitespace and prose
///   characters add nothing.
/// - A padding character has the value zero and counts toward its group.
/// - Each complete group of four characters gives three bytes. Each of the
///   last two characters of the group that is a padding character removes one
///   of these bytes.
/// - A trailing group of less than four characters adds nothing.
///
/// # Padding
///
/// Padding acts for each group and each position:
///
/// - `AAAA=` decodes to three bytes, because the padding character starts an
///   incomplete group.
/// - `AA=A` decodes to two bytes, because the padding character is third in a
///   complete group.
/// - `AA==AA==` decodes to two bytes, one byte from each of its two groups.
/// - An argument of three characters decodes to zero bytes, and an argument of
///   nine characters decodes to six bytes.
fn lenient_base64(text: &[u8]) -> Vec<u8> {
    let value = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut group: u32 = 0;
    let mut held = 0usize;
    let mut dropped = 0usize;
    for &byte in text {
        let Some(six) = value(byte) else { continue };
        if held >= 2 && byte == b'=' {
            dropped += 1;
        }
        group = (group << 6) | u32::from(six);
        held += 1;
        if held == 4 {
            out.push((group >> 16) as u8);
            out.push((group >> 8) as u8);
            out.push(group as u8);
            out.truncate(out.len() - dropped);
            group = 0;
            held = 0;
            dropped = 0;
        }
    }
    out
}

/// Reads the key that one `--sign-from-file` occurrence names.
///
/// The key is the first line of the file. The rest of the file is ignored. An
/// empty path gets a refusal of its own.
///
/// The line is read as bytes with no encoding requirement. A byte sequence that
/// is not UTF-8 then reaches the engine, and the length check of the engine
/// gives the outcome. A NUL byte ends the line before the newline, so
/// `AAAA\0BBBB` is the key `AAAA`.
///
/// # Divergences
///
/// Each item is a recorded divergence from the `ostree` command:
///
/// - If a path does not open, the message names the path as the command line
///   gives it. `ostree` names the absolute path.
/// - An empty file, and a file whose first line is empty, give an empty key.
///   The length check of the engine refuses it. `ostree` dies on a signal for
///   each of the two.
/// - A first line longer than [`SIGN_KEY_FILE_LIMIT`] is refused, never cut.
///   The length that the engine reports is then always the length in the file.
///   `ostree` reads a line of any length.
fn read_sign_key_file(path: &Path) -> std::result::Result<Vec<u8>, String> {
    if path.as_os_str().is_empty() {
        return Err("Operation not supported".to_owned());
    }
    let fail =
        |err: &std::io::Error| format!("Error opening file {}: {}", path.display(), io_reason(err));
    let file = std::fs::File::open(path).map_err(|err| fail(&err))?;
    // One byte more than the limit tells a line that fills the limit from a
    // longer line.
    let mut reader = std::io::BufReader::new(std::io::Read::take(file, SIGN_KEY_FILE_LIMIT + 1));
    let mut line = Vec::new();
    std::io::BufRead::read_until(&mut reader, b'\n', &mut line).map_err(|err| fail(&err))?;
    let end = line
        .iter()
        .position(|&byte| byte == 0 || byte == b'\n')
        .unwrap_or(line.len());
    line.truncate(end);
    if line.len() as u64 > SIGN_KEY_FILE_LIMIT {
        return Err(format!(
            "Error reading file {}: the first line is longer than {SIGN_KEY_FILE_LIMIT} bytes",
            path.display()
        ));
    }
    Ok(line)
}

/// Prints the `--table-output` block for a skipped `--skip-if-unchanged` run.
///
/// The block holds the checksum of the parent, and zero for each of the six
/// counters.
///
/// The `ostree` command prints uninitialized counter values here, which differ
/// between two identical runs. ostrya prints the counts of the work that it
/// did. This is a recorded divergence.
fn print_skipped_commit_table(parent: &Checksum) {
    print_commit_table(parent, &TransactionStats::default());
}

/// Prints the `--table-output` block.
///
/// The block is seven `KEY: VALUE` lines in a fixed order, with one space after
/// each colon and no padding.
///
/// `Content Bytes Written` reports `content_bytes_unpacked`, the content byte
/// count of the regular files written. The `ostree` command prints this
/// number. `TransactionStats::content_bytes_written` holds the size of the
/// objects in the repository.
///
/// For an `archive` repository, `content_bytes_written` is the compressed
/// size, which `PullStats` reports. The two values differ for every
/// compressed object.
fn print_commit_table(checksum: &Checksum, stats: &TransactionStats) {
    println!("Commit: {}", checksum.to_hex());
    println!("Metadata Total: {}", stats.metadata_total);
    println!("Metadata Written: {}", stats.metadata_written);
    println!("Content Total: {}", stats.content_total);
    println!("Content Written: {}", stats.content_written);
    println!("Content Cache Hits: {}", stats.devino_cache_hits);
    println!("Content Bytes Written: {}", stats.content_bytes_unpacked);
}

/// Reads a `--fsync=POLICY` value into the policy that it names.
///
/// The accepted values are `true`, `yes`, `1`, `false`, `no`, and `0`, in any
/// case. Any other value is refused in the words of the `ostree` command, at
/// the same step as `ostree`. This step is the read of the options, before the
/// repository and before every check of the subcommand.
fn fsync_policy(value: Option<&str>) -> Option<bool> {
    let text = value?;
    match text.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Some(true),
        "false" | "no" | "0" => Some(false),
        _ => exit_error(&format!("Invalid boolean argument '{text}'")),
    }
}

/// The owner that a `commit` command line declares with its owner options.
///
/// The options are `--owner-uid` and `--owner-gid`. A field is `None` if the
/// option is absent or has a negative id, which declares nothing. The default
/// of the `ostree` command for both options is `-1`, so every negative value
/// keeps the owner of the source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Owner {
    uid: Option<u32>,
    gid: Option<u32>,
}

/// Reads `--owner-uid` and `--owner-gid` of `commit`.
///
/// A value that neither option can hold is reported in the words of the
/// `ostree` command, at the same step as `ostree`. This step is the read of
/// the options, before the repository and before every check of `commit`.
fn commit_owner(args: &CommitArgs) -> Owner {
    Owner {
        uid: owner_id(args.owner_uid.as_deref(), "--owner-uid"),
        gid: owner_id(args.owner_gid.as_deref(), "--owner-gid"),
    }
}

/// Reads one `--owner-*` id.
///
/// If the option is absent or its value is negative, the result is `None`. The
/// value is read as a C `int` ([`parse_c_int`]), as the option parser of the
/// `ostree` command reads it. Both commands then accept and refuse the same
/// text.
fn owner_id(value: Option<&str>, flag: &str) -> Option<u32> {
    let text = value?;
    match parse_c_int(text) {
        Ok(id) if id >= 0 => Some(id as u32),
        Ok(_) => None,
        Err(IntError::Syntax) => exit_error(&format!(
            "Cannot parse integer value \u{201c}{text}\u{201d} for {flag}"
        )),
        Err(IntError::Range) => exit_error(&format!(
            "Integer value \u{201c}{text}\u{201d} for {flag} out of range"
        )),
    }
}

/// The reason for the refusal of a C `int` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntError {
    /// The text is not an integer in any accepted base.
    Syntax,
    /// The text is an integer outside the range of a C `int`.
    Range,
}

/// Reads `text` as a C `int`, as `strtol` with base 0 does.
///
/// The text is optional leading whitespace, an optional sign, then a
/// `0x`-prefixed hexadecimal, a `0`-prefixed octal, or a decimal run. The whole
/// text must be read, so a trailing space or letter is refused. The value must
/// fit an `i32`.
fn parse_c_int(text: &str) -> std::result::Result<i32, IntError> {
    let body = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (negative, body) = match body.as_bytes().first() {
        Some(b'-') => (true, &body[1..]),
        Some(b'+') => (false, &body[1..]),
        _ => (false, body),
    };
    let (radix, digits) = match body.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &body[2..]),
        [b'0', ..] => (8, &body[1..]),
        _ => (10, body),
    };
    // A lone `0` reaches here as an empty octal tail and is the value zero.
    if digits.is_empty() {
        return if radix == 8 {
            Ok(0)
        } else {
            Err(IntError::Syntax)
        };
    }
    let mut value: i64 = 0;
    for byte in digits.bytes() {
        let digit = (byte as char).to_digit(radix).ok_or(IntError::Syntax)?;
        value = value
            .checked_mul(i64::from(radix))
            .and_then(|v| v.checked_add(i64::from(digit)))
            .ok_or(IntError::Range)?;
        if value > i64::from(u32::MAX) {
            return Err(IntError::Range);
        }
    }
    let value = if negative { -value } else { value };
    i32::try_from(value).map_err(|_| IntError::Range)
}

/// The file-type mask of an `st_mode`.
const S_IFMT: u32 = 0o170000;
/// The regular-file type value of an `st_mode`.
const S_IFREG: u32 = 0o100000;
/// The directory type value of an `st_mode`.
const S_IFDIR: u32 = 0o040000;
/// The three execute bits, which `--mode-ro-executables` checks.
const EXEC_BITS: u32 = 0o111;
/// The three write bits, which `--mode-ro-executables` clears.
const WRITE_BITS: u32 = 0o222;

/// One `--statoverride` entry.
#[derive(Debug, Clone)]
struct StatOverride {
    /// `true` if the value replaces the permission bits of the entry (an `=`
    /// prefix). If `false`, the value is ORed into the mode of the entry.
    assign: bool,
    /// The mode value, read in base 10.
    value: u32,
    /// The text after the first space. It is the in-tree path that the entry
    /// matches, and the text that an unmatched report names.
    path: String,
}

/// The `commit` options that reach the file system walk.
///
/// They come from the two control files, before any other step of the
/// subcommand. Each control file holds at most one entry for each path. The
/// statoverride file holds at most one entry for each path and form.
///
/// If one form names a path more than once, the path takes the value of the
/// last line that names it. The entry keeps the position of the first line that
/// names it.
#[derive(Debug, Default)]
struct WalkOptions {
    /// The OR-form `--statoverride` entries, one for each path.
    statoverride_or: Vec<(String, u32)>,
    /// The `=`-form `--statoverride` entries, one for each path.
    statoverride_assign: Vec<(String, u32)>,
    /// The `--skip-list` paths, each path once.
    skip_list: Vec<String>,
    /// `true` if the skip list names the walk root, which prunes everything.
    root_pruned: bool,
    /// The OR-form `--statoverride` paths that the walk reached, one flag for
    /// each path. A path that the skip list prunes is reached, because the
    /// walk offers the entry before the prune. A path under a pruned directory
    /// is not reached.
    statoverride_matched: Arc<Mutex<Vec<bool>>>,
    /// The `--skip-list` paths that the walk reached, one flag for each path.
    skip_list_matched: Arc<Mutex<Vec<bool>>>,
    /// The OR-form `--statoverride` entries whose value a source took, one
    /// flag for each path. An entry applies to one entry of the tree in each
    /// run, so the mode callback reads this field. It does not read
    /// [`statoverride_matched`](WalkOptions::statoverride_matched), because a
    /// path that the skip list prunes counts as reached with no source that
    /// takes the value.
    statoverride_spent: Arc<Mutex<Vec<bool>>>,
    /// `true` if the source of the current overlay is an archive.
    ///
    /// All sources of a run share one modifier. An OR-form `--statoverride`
    /// entry for a directory under the walk root applies to a member of an
    /// archive. It does not apply to a file system walk or a `ref` source. For
    /// this reason, the caller sets the source kind in this field before each
    /// source is read.
    source_is_tar: Arc<AtomicBool>,
}

/// The in-tree path of the walk root, which both control files write as `/`.
const WALK_ROOT: &str = "/";

impl WalkOptions {
    /// Reads both control files, in the order of the `ostree` command.
    fn read(args: &CommitArgs) -> std::result::Result<WalkOptions, String> {
        let statoverride = match args.statoverride.as_deref() {
            Some(path) => read_statoverride(path)?,
            None => Vec::new(),
        };
        let skip_list = match args.skip_list.as_deref() {
            Some(path) => fold_paths(read_skip_list(path)?),
            None => Vec::new(),
        };
        // The filter never gets the walk root, so this step handles a skip
        // list that names it. Then the whole tree is pruned, every other entry
        // of each file stays unmatched, and the commit has nothing to write.
        let root_pruned = skip_list.iter().any(|path| path == WALK_ROOT);
        // One flag for each path. A root entry is marked here, because the
        // filter never gets it.
        let skip_seen: Vec<bool> = skip_list.iter().map(|path| path == WALK_ROOT).collect();
        let statoverride_or = fold_overrides(&statoverride, false);
        // The walk root counts as reached, also if the skip list prunes it. If
        // the root is pruned, the walk runs over nothing and the mode callback
        // never gets the root. For this reason, an OR entry that names the root
        // is also marked here.
        let override_seen: Vec<bool> = statoverride_or
            .iter()
            .map(|(path, _)| root_pruned && path == WALK_ROOT)
            .collect();
        let spent = vec![false; statoverride_or.len()];
        Ok(WalkOptions {
            statoverride_matched: Arc::new(Mutex::new(override_seen)),
            skip_list_matched: Arc::new(Mutex::new(skip_seen)),
            statoverride_spent: Arc::new(Mutex::new(spent)),
            statoverride_assign: fold_overrides(&statoverride, true),
            statoverride_or,
            skip_list,
            root_pruned,
            source_is_tar: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns `true` if an option of this set changes a mode.
    fn shapes_modes(&self) -> bool {
        !self.statoverride_or.is_empty() || !self.statoverride_assign.is_empty()
    }

    /// Returns the `--statoverride` paths that the walk did not reach.
    ///
    /// The list has one entry for each path. An `=` entry is not checked, so
    /// an `=` entry that matches nothing is ignored. A path that both forms
    /// name is checked once, through its OR-form entry. A path that the skip
    /// list prunes is reached, and a path under a pruned directory is not
    /// reached.
    fn unmatched_statoverride(&self) -> Vec<String> {
        let matched = self.statoverride_matched.lock().unwrap();
        self.statoverride_or
            .iter()
            .zip(matched.iter())
            .filter(|(_, hit)| !**hit)
            .map(|((path, _), _)| path.clone())
            .collect()
    }

    /// Returns the `--skip-list` paths that the walk did not reach.
    ///
    /// The list has one entry for each path. Every path is checked.
    fn unmatched_skip_list(&self) -> Vec<String> {
        let matched = self.skip_list_matched.lock().unwrap();
        self.skip_list
            .iter()
            .zip(matched.iter())
            .filter(|(_, hit)| !**hit)
            .map(|(path, _)| path.clone())
            .collect()
    }
}

/// Prints the `Unmatched <kind> path:` lines of one control file.
///
/// The lines go to standard error, one line for each path that the walk did
/// not reach. The error is the summary line after these lines. The caller
/// reports it and exits 1. An empty list gives `Ok`.
fn report_unmatched(kind: &str, unmatched: &[String]) -> std::result::Result<(), String> {
    if unmatched.is_empty() {
        return Ok(());
    }
    for path in unmatched {
        eprintln!("Unmatched {kind} path: {path}");
    }
    Err(format!("Unmatched {kind} paths"))
}

/// The maximum size in bytes of a `--statoverride` or `--skip-list` file.
///
/// It is the same limit as the limit of `-F/--body-file`, and it bars an
/// unbounded read.
const CONTROL_FILE_LIMIT: u64 = 128 * 1024 * 1024;

/// Reads a control file as bytes.
///
/// If a path does not open, the error has the form of the `ostree` command and
/// names the path as the command line gives it. A directory gets an error with
/// no path. The read stops at [`CONTROL_FILE_LIMIT`], and a larger file is
/// refused.
fn read_control_bytes(path: &Path) -> std::result::Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("openat({}): {}", path.display(), io_reason(&err)))?;
    let mut bytes = Vec::new();
    let mut bounded = std::io::Read::take(file, CONTROL_FILE_LIMIT + 1);
    std::io::Read::read_to_end(&mut bounded, &mut bytes).map_err(|err| match err.kind() {
        std::io::ErrorKind::IsADirectory => "Is a directory".to_owned(),
        _ => io_reason(&err),
    })?;
    if bytes.len() as u64 > CONTROL_FILE_LIMIT {
        return Err(format!(
            "Control file larger than {CONTROL_FILE_LIMIT} bytes"
        ));
    }
    Ok(bytes)
}

/// Reads a control file as text.
///
/// All bytes must be UTF-8, and a NUL byte counts as invalid. One invalid byte
/// at any position refuses the command with `Invalid UTF-8`, as the `ostree`
/// command does. An accepted file holds text alone.
///
/// The walk compares the bytes of each entry with the bytes of the walk path. A
/// replacement character in the file then names that character and nothing
/// else.
fn read_control_file(path: &Path) -> std::result::Result<String, String> {
    let bytes = read_control_bytes(path)?;
    if bytes.contains(&0) {
        return Err("Invalid UTF-8".to_owned());
    }
    String::from_utf8(bytes).map_err(|_| "Invalid UTF-8".to_owned())
}

/// Reads a `--statoverride` file.
///
/// Each line is `[=]<decimal mode> <path>`. Blank lines are ignored, and all
/// text after the first space is the path. A line with no space is refused.
fn read_statoverride(path: &Path) -> std::result::Result<Vec<StatOverride>, String> {
    let text = read_control_file(path)?;
    let mut entries = Vec::new();
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        let Some((mode, rest)) = line.split_once(' ') else {
            return Err("Malformed statoverride file (no space found)".to_owned());
        };
        let (assign, digits) = match mode.strip_prefix('=') {
            Some(digits) => (true, digits),
            None => (false, mode),
        };
        entries.push(StatOverride {
            assign,
            value: leading_u32(digits),
            path: rest.to_owned(),
        });
    }
    Ok(entries)
}

/// Reads a `--skip-list` file: one path on each line, blank lines ignored.
fn read_skip_list(path: &Path) -> std::result::Result<Vec<String>, String> {
    Ok(read_control_file(path)?
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Reduces the `--statoverride` entries of one form to one entry per path.
///
/// The entry has the value of the last line that names the path, at the
/// position of the first line that names it. The two forms are reduced
/// separately, so a path that both forms name keeps a value under each form.
fn fold_overrides(entries: &[StatOverride], assign: bool) -> Vec<(String, u32)> {
    let mut at: HashMap<&str, usize> = HashMap::new();
    let mut folded: Vec<(String, u32)> = Vec::new();
    for entry in entries.iter().filter(|entry| entry.assign == assign) {
        match at.get(entry.path.as_str()) {
            Some(&index) => folded[index].1 = entry.value,
            None => {
                at.insert(entry.path.as_str(), folded.len());
                folded.push((entry.path.clone(), entry.value));
            }
        }
    }
    folded
}

/// Reduces the `--skip-list` paths to one entry for each path.
///
/// Each entry stays at the position of the first line that names it.
fn fold_paths(paths: Vec<String>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    paths
        .into_iter()
        .filter(|path| seen.insert(path.clone()))
        .collect()
}

/// Reads the leading decimal run of a `--statoverride` mode field.
///
/// The field is an optional sign, then digits. The value is truncated to 32
/// bits. Text with no digit is the value zero, so under the OR form, an entry
/// with a mode that cannot be read changes nothing.
///
/// # Divergence
///
/// The `ostree` command reads the field as a C `double` and converts it. As a
/// result, `ostree` also accepts a hexadecimal literal, a decimal point, and an
/// exponent. It turns a value out of the 32-bit range into `0x80000000`.
///
/// These forms are outside the documented format, which is a mode in decimal.
/// Their conversion out of range depends on the platform. ostrya reads decimal
/// alone. This is a recorded divergence.
fn leading_u32(text: &str) -> u32 {
    let (negative, body) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let digits: String = body.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return 0;
    }
    let value: u64 = digits.parse().unwrap_or(u64::MAX);
    (if negative {
        value.wrapping_neg()
    } else {
        value
    }) as u32
}

/// One tree source that a `commit` command line names.
enum TreeSpec {
    /// `--tree=dir=PATH`, and the positional `PATH`. The path is kept as the
    /// command line gives it, because the removal of `--consume` tests the
    /// last component of that text.
    Dir(PathBuf),
    /// `--tree=tar=PATH`. The `ostree` command writes standard input as `-`,
    /// and also reaches it through `/dev/stdin`.
    Tar(PathBuf),
    /// `--tree=ref=REV`.
    Ref(String),
    /// The default source of ostrya: a tar stream on standard input. The
    /// `ostree` command walks the current working directory. This is a
    /// recorded divergence.
    Stdin,
}

/// One tree source, opened or resolved.
enum OpenSource {
    /// A directory, and the path that named it.
    Dir(std::fs::File, PathBuf),
    /// A tar stream.
    Tar(ostrya_rt::FileReader),
    /// A committed tree, by its root dirtree and dirmeta checksums.
    Ref(Checksum, Checksum),
}

/// The `ENOTDIR` error number for a source that is not a directory.
///
/// ostrya reads the metadata of the source with no symlink follow. It refuses
/// each source that this read does not show as a directory. A symlink that
/// names a directory is then also refused, as `opendir` of the `ostree` command
/// refuses it.
const ENOTDIR: i32 = 20;

/// Returns the source list of a `commit` command line, in overlay order.
///
/// The `--tree` values come in command-line order. With no `--tree`, the
/// positional `PATH` is the one source. With neither, ostrya reads a tar stream
/// from standard input. A positional `PATH` with any `--tree` is ignored and
/// not read, and the exit status stays 0.
fn tree_specs(args: &CommitArgs) -> std::result::Result<Vec<TreeSpec>, String> {
    if args.tree.is_empty() {
        return Ok(vec![match args.path.first() {
            Some(path) => TreeSpec::Dir(path.clone()),
            None => TreeSpec::Stdin,
        }]);
    }
    args.tree
        .iter()
        .map(|value| match value.split_once('=') {
            Some(("dir", path)) => Ok(TreeSpec::Dir(PathBuf::from(path))),
            Some(("tar", path)) => Ok(TreeSpec::Tar(PathBuf::from(path))),
            Some(("ref", rev)) => Ok(TreeSpec::Ref(rev.to_owned())),
            Some((kind, _)) => Err(format!("Invalid tree type specification '{kind}'")),
            None => Err(format!("Missing type in tree specification '{value}'")),
        })
        .collect()
}

/// Opens or resolves one tree source.
///
/// The caller opens and overlays the sources one at a time and in order. The
/// error for a source that does not open then comes after every earlier source
/// is read. The timestamp is read after the last source is overlaid, so this
/// error comes before the error for a refused timestamp.
///
/// If a `dir=` or a `tar=` source does not open, the function returns the
/// message and does not exit. The caller holds an open transaction, and its
/// staging directory must be reaped first.
///
/// A metadata read with no symlink follow shows that a `dir=` source is a
/// directory, and the open comes after that read. The path can change between
/// the two calls. For this reason, the walk opens the descriptor again with
/// `OFlags::DIRECTORY | OFlags::NOFOLLOW` (`ostrya::ingest::open_walk_root`).
/// The walk then refuses a replacement from a race that is not a directory.
async fn open_tree_source(
    repo: &Repo,
    spec: TreeSpec,
) -> Result<std::result::Result<OpenSource, String>> {
    Ok(Ok(match spec {
        TreeSpec::Dir(path) => {
            let opened = std::fs::symlink_metadata(&path).and_then(|meta| {
                if meta.is_dir() {
                    std::fs::File::open(&path)
                } else {
                    Err(std::io::Error::from_raw_os_error(ENOTDIR))
                }
            });
            match opened {
                Ok(dfd) => OpenSource::Dir(dfd, path),
                Err(err) => {
                    return Ok(Err(format!(
                        "opendir({}): {}",
                        path.display(),
                        io_reason(&err)
                    )));
                }
            }
        }
        TreeSpec::Stdin => OpenSource::Tar(stdin_file()?),
        TreeSpec::Tar(path) if path == Path::new("-") || path == Path::new("/dev/stdin") => {
            OpenSource::Tar(stdin_file()?)
        }
        TreeSpec::Tar(path) => {
            let Ok(file) = std::fs::File::open(&path) else {
                return Ok(Err(format!(
                    "archive_read_open_filename: Failed to open '{}'",
                    path.display()
                )));
            };
            OpenSource::Tar(ostrya_rt::FileReader::from(file))
        }
        TreeSpec::Ref(rev) => {
            let checksum = match repo.resolve_rev(&rev, false).await {
                Ok(Some(checksum)) => checksum,
                Ok(None) => return Err(report_resolution_failure(Error::RefNotFound(rev))),
                Err(err) => return Err(report_resolution_failure(err)),
            };
            let (commit, _) = repo.load_commit(&checksum).await?;
            OpenSource::Ref(commit.root_dirtree, commit.root_dirmeta)
        }
    }))
}

/// Overlays one tree source onto `mtree`.
///
/// The directory metadata of a later source replaces the metadata of an
/// earlier source. Its files replace files of the same name. A name that is a
/// directory in one source and a file in the other source is refused.
///
/// A refusal comes back as the message, with no exit, because the caller
/// holds an open transaction. Its staging directory must be reaped first.
async fn overlay_source(
    repo: &Repo,
    txn: &Transaction,
    args: &CommitArgs,
    source: OpenSource,
    mtree: &mut MutableTree,
    modifier: Option<&mut CommitModifier>,
) -> Result<std::result::Result<(), String>> {
    match source {
        OpenSource::Dir(dfd, _) => {
            txn.write_dfd_to_mtree(dfd.as_fd(), Path::new("."), mtree, modifier)
                .await?;
            Ok(Ok(()))
        }
        OpenSource::Ref(dirtree, dirmeta) => {
            txn.overlay_tree_to_mtree(&dirtree, &dirmeta, mtree, modifier)
                .await?;
            Ok(Ok(()))
        }
        OpenSource::Tar(input) => {
            let opts = match tar_import_options(args) {
                Ok(opts) => opts,
                Err(message) => return Ok(Err(message)),
            };
            repo.import_tar_into(txn, opts, input, mtree, modifier)
                .await?;
            Ok(Ok(()))
        }
    }
}

/// Removes each source of `commit --consume`, in order, after the commit, or
/// DIR of `push-tree --consume` after the push.
///
/// A path is read against the working directory. The removal of each path
/// keeps the entries whose in-tree paths `keep` names, and the directories
/// that hold them. If a removal fails, the function prints the path and the
/// error, and goes on with the next path. It returns `false` if a removal
/// failed.
async fn remove_consumed_sources<P: AsRef<Path>>(paths: &[P], keep: Arc<HashSet<String>>) -> bool {
    if paths.is_empty() {
        return true;
    }
    let mut removed = true;
    for path in paths {
        let path = path.as_ref();
        if let Err(err) = ostrya::remove_source_tree(rustix::fs::CWD, path, Arc::clone(&keep)).await
        {
            eprintln!("error: {}: {}", path.display(), error_line(&err));
            removed = false;
        }
    }
    removed
}

/// The PCRE2 start-of-pattern option for the `any` newline convention.
///
/// GLib `GRegex` compiles under this convention.
const NEWLINE_ANY: &str = "(*ANY)";

/// Returns the tar import options of a `commit` command line.
///
/// The pathname filter is read when a tar source loads, so a refused value is
/// reported only where an archive is read. A command line that names no tar
/// source accepts a malformed filter with exit 0, as the `ostree` command does.
fn tar_import_options(args: &CommitArgs) -> std::result::Result<TarImportOptions, String> {
    let mut opts = TarImportOptions::new();
    opts.skip_xattrs = args.no_xattrs;
    opts.autocreate_parents = args.tar_autocreate_parents;

    let Some(value) = args.tar_pathname_filter.as_deref() else {
        return Ok(opts);
    };
    let Some((pattern, replacement)) = value.split_once(',') else {
        return Err("Missing ',' in --tar-pathname-filter".to_owned());
    };
    // The `ostree` command compiles this value as a PCRE2 pattern through GLib
    // `GRegex`, with UTF and UCP on and every other compile option at its
    // default. Probes of `ostree` show these options. The JIT stays off. The
    // interpreter and the JIT differ in how they count the match limits, and
    // they match the same text.
    //
    // `GRegex` also sets the newline convention to `any`. Under this
    // convention, each of these ends a line: a carriage return, a line feed,
    // and the pair. A vertical tab, a form feed, `U+0085`, `U+2028`, and
    // `U+2029` also end a line. The convention sets where `$`, `\Z`, and
    // `(?m)^` match, and which characters `.` and `\N` exclude. The rename of a
    // name that holds one of these characters then follows the convention.
    //
    // The `pcre2` crate has no option for the convention. For this reason, the
    // compiled pattern has the PCRE2 start-of-pattern option `(*ANY)` before
    // the value. If the value states a convention itself, that convention
    // follows `(*ANY)` and wins, in both commands.
    let regex = RegexBuilder::new()
        .utf(true)
        .ucp(true)
        .build(&format!("{NEWLINE_ANY}{pattern}"))
        .map_err(|err| {
            // PCRE2 counts the offset in the compiled pattern, and the line of
            // the `ostree` command counts it in the value that the caller
            // wrote. Both counts are in code units, so the result of the
            // subtraction is a byte count. `ostree` writes a character offset
            // here. This is a recorded divergence.
            let at = match err.offset() {
                Some(offset) => {
                    format!(" at char {}", offset.saturating_sub(NEWLINE_ANY.len()))
                }
                None => String::new(),
            };
            format!(
                "--tar-pathname-filter: Error while compiling regular expression \
                 \u{2018}{pattern}\u{2019}{at}: {}",
                pcre2_reason(&err)
            )
        })?;
    let replacement = parse_replacement(replacement).map_err(|reason| {
        format!(
            "--tar-pathname-filter: Error while reading the replacement \
             \u{2018}{replacement}\u{2019}: {reason}"
        )
    })?;
    // If the filter makes the name of a member empty, the member names the
    // tree root, as in the `ostree` command. A directory member mapped to the
    // empty string gives the metadata of the root, so `^dir1/(.*)$,\1`
    // removes a prefix. A file member mapped to the empty string names the
    // root as a file, which the tar importer refuses. This is a recorded
    // divergence.
    let pattern = pattern.to_owned();
    let mut locs = regex.capture_locations();
    opts.rename = Some(Box::new(move |name: &str| {
        let subject = name.as_bytes();
        let mut out = Vec::with_capacity(subject.len());
        // The replacement is global, so the loop splices one match at a time.
        // `held` is the start of the unchanged tail, and `search` is the start
        // of the next attempt. The two differ after an empty match. The search
        // then moves past one whole character, and that character stays in the
        // tail. A move of one byte can start an attempt inside a character, and
        // PCRE2 gives no meaning to such an attempt.
        let mut held = 0;
        let mut search = 0;
        while search <= subject.len() {
            let found = regex
                .captures_read_at(&mut locs, subject, search)
                .map_err(|err| {
                    Error::Tar(format!(
                        "--tar-pathname-filter: Error while matching regular expression \
                         \u{2018}{pattern}\u{2019}: {}",
                        pcre2_reason(&err)
                    ))
                })?;
            let Some(found) = found else { break };
            out.extend_from_slice(&subject[held..found.start()]);
            expand_replacement(
                &replacement,
                subject,
                regex.capture_names(),
                &locs,
                &mut out,
            );
            held = found.end();
            search = if found.end() > found.start() {
                found.end()
            } else {
                next_character(name, found.end())
            };
        }
        out.extend_from_slice(&subject[held..]);
        // `\C` matches one byte, so a rewrite can split a character. ostrya
        // stores a pathname as text and refuses such a result. The `ostree`
        // command ends the run on a GLib assertion in the same case. This is a
        // recorded divergence.
        String::from_utf8(out).map_err(|_| {
            Error::Tar(format!(
                "--tar-pathname-filter: the rewritten name of \u{2018}{name}\u{2019} is \
                 not valid UTF-8"
            ))
        })
    }));
    Ok(opts)
}

/// Returns the reason of a PCRE2 error, without the prefix text of the crate.
///
/// Each refusal line names the operation and the character offset at the
/// positions of the line of the `ostree` command. For this reason, the text of
/// the crate is dropped. The kind of the error gives the form of that text:
///
/// - A compile error names the operation, and an offset clause that the crate
///   writes for some errors only.
/// - Every other kind names the operation up to the first `": "`.
///
/// Text of another form is returned whole.
fn pcre2_reason(err: &pcre2::Error) -> String {
    let text = err.to_string();
    let reason = match err.kind() {
        pcre2::ErrorKind::Compile => text
            .strip_prefix("PCRE2: error compiling pattern")
            .map(|rest| match rest.strip_prefix(" at offset ") {
                Some(after) => after.trim_start_matches(|c: char| c.is_ascii_digit()),
                None => rest,
            })
            .and_then(|rest| rest.strip_prefix(": ")),
        _ => text
            .strip_prefix("PCRE2: error ")
            .and_then(|rest| rest.split_once(": "))
            .map(|(_, reason)| reason),
    };
    reason.unwrap_or(text.as_str()).to_owned()
}

/// Returns the offset of the character after the character at `at`.
///
/// An empty match moves the search in this way, so no attempt starts inside a
/// character. For an offset at the end of the name, the result is one past the
/// end, which ends the loop.
fn next_character(name: &str, at: usize) -> usize {
    let mut next = at + 1;
    while next < name.len() && !name.is_char_boundary(next) {
        next += 1;
    }
    next
}

/// One piece of a parsed replacement template.
enum ReplacementPiece {
    /// Literal text.
    Text(String),
    /// The text that a group matched, by number.
    Index(usize),
    /// The text that a group matched, by name.
    Name(String),
}

/// Reads the replacement half of `--tar-pathname-filter`.
///
/// The syntax is the syntax of `g_regex_replace`. ostrya keeps it because an
/// operator writes this syntax:
///
/// - `\0` to `\9`, `\g<name>`, and `\g<number>` name a group.
/// - `\\` is a backslash.
/// - `\n`, `\t`, `\r`, `\a`, `\b`, `\f`, and `\v` are the control characters.
/// - Any other escape is refused.
/// - `$` has no meaning.
///
/// A group that is unset, or that the expression does not declare, adds
/// nothing.
fn parse_replacement(replacement: &str) -> std::result::Result<Vec<ReplacementPiece>, String> {
    let text: Vec<char> = replacement.chars().collect();
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut at = 0;
    while at < text.len() {
        if text[at] != '\\' {
            literal.push(text[at]);
            at += 1;
            continue;
        }
        at += 1;
        let Some(c) = text.get(at).copied() else {
            return Err("trailing backslash".to_owned());
        };
        at += 1;
        let piece = match c {
            '0'..='9' => ReplacementPiece::Index(c as usize - '0' as usize),
            'g' => {
                if text.get(at) != Some(&'<') {
                    return Err("expected < after \\g".to_owned());
                }
                at += 1;
                let mut name = String::new();
                loop {
                    match text.get(at) {
                        Some('>') => {
                            at += 1;
                            break;
                        }
                        Some(c) => {
                            name.push(*c);
                            at += 1;
                        }
                        None => return Err("unterminated \\g<...>".to_owned()),
                    }
                }
                match name.parse::<usize>() {
                    Ok(index) => ReplacementPiece::Index(index),
                    Err(_) => ReplacementPiece::Name(name),
                }
            }
            '\\' => {
                literal.push('\\');
                continue;
            }
            'n' => {
                literal.push('\n');
                continue;
            }
            't' => {
                literal.push('\t');
                continue;
            }
            'r' => {
                literal.push('\r');
                continue;
            }
            'a' => {
                literal.push('\u{7}');
                continue;
            }
            'b' => {
                literal.push('\u{8}');
                continue;
            }
            'f' => {
                literal.push('\u{c}');
                continue;
            }
            'v' => {
                literal.push('\u{b}');
                continue;
            }
            other => return Err(format!("unknown replacement escape \\{other}")),
        };
        if !literal.is_empty() {
            pieces.push(ReplacementPiece::Text(std::mem::take(&mut literal)));
        }
        pieces.push(piece);
    }
    if !literal.is_empty() {
        pieces.push(ReplacementPiece::Text(literal));
    }
    Ok(pieces)
}

/// Appends the replacement text of one match.
///
/// `names` holds the capture names of the expression by group number. A
/// `\g<name>` reference reaches its group through this list. `(?J)` lets
/// several groups have one name. The reference then resolves to the first
/// group, by number, that has the name and that the match set.
///
/// A reference that reaches no set group, and a name that the expression does
/// not declare, add nothing.
fn expand_replacement(
    pieces: &[ReplacementPiece],
    subject: &[u8],
    names: &[Option<String>],
    locs: &CaptureLocations,
    out: &mut Vec<u8>,
) {
    for piece in pieces {
        match piece {
            ReplacementPiece::Text(text) => out.extend_from_slice(text.as_bytes()),
            ReplacementPiece::Index(index) => push_group(subject, locs, *index, out),
            ReplacementPiece::Name(name) => {
                let group = names.iter().enumerate().find_map(|(group, held)| {
                    (held.as_deref() == Some(name.as_str()) && locs.get(group).is_some())
                        .then_some(group)
                });
                if let Some(group) = group {
                    push_group(subject, locs, group, out);
                }
            }
        }
    }
}

/// Appends the text that one capture group matched.
fn push_group(subject: &[u8], locs: &CaptureLocations, group: usize, out: &mut Vec<u8>) {
    if let Some((start, end)) = locs.get(group) {
        out.extend_from_slice(&subject[start..end]);
    }
}

/// Returns the commit modifier that the tree-shaping options ask for.
///
/// The result is `None` if they ask for nothing. `--canonical-permissions`
/// implies the xattr skip, because canonical ingest records no extended
/// attributes.
fn commit_modifier(
    args: &CommitArgs,
    owner: Owner,
    walk: &WalkOptions,
    devino: Option<DevInoCache>,
) -> Option<CommitModifier> {
    let mut flags = CommitModifierFlags::empty();
    if args.canonical_permissions {
        flags |= CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS;
    }
    if args.no_xattrs {
        flags |= CommitModifierFlags::SKIP_XATTRS;
    }
    if args.devino_canonical {
        flags |= CommitModifierFlags::DEVINO_CANONICAL;
    }
    let shapes_modes = args.mode_ro_executables || walk.shapes_modes();
    // An empty cache resolves nothing, so it asks for no modifier of its own.
    // An `archive` repository stores every content object compressed and adds
    // no entry to the cache. A modifier over that empty cache makes a `ref`
    // source lose the checksum-copy overlay path, with no gain.
    if flags == CommitModifierFlags::empty()
        && owner == Owner::default()
        && !shapes_modes
        && walk.skip_list.is_empty()
        && devino.as_ref().is_none_or(DevInoCache::is_empty)
    {
        return None;
    }
    let mut modifier = CommitModifier::new(flags);
    modifier.owner_uid = owner.uid;
    modifier.owner_gid = owner.gid;
    modifier.devino_cache = devino;

    if !walk.skip_list.is_empty() {
        let entries = walk.skip_list.clone();
        let matched = walk.skip_list_matched.clone();
        // A pruned entry never reaches the mode callback, so the OR-form
        // `--statoverride` entry for the same path is marked here. The walk
        // reached the path and pruned it there, which counts as reached. A path
        // under a pruned directory is never offered and stays unmatched.
        let or_entries: Vec<String> = walk
            .statoverride_or
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect();
        let or_matched = walk.statoverride_matched.clone();
        modifier.filter = Some(Box::new(move |path, _meta| {
            let name = path.as_os_str().as_bytes();
            match entries.iter().position(|entry| entry.as_bytes() == name) {
                Some(index) => {
                    matched.lock().unwrap()[index] = true;
                    if let Some(index) = or_entries.iter().position(|e| e.as_bytes() == name) {
                        or_matched.lock().unwrap()[index] = true;
                    }
                    FilterResult::Skip
                }
                None => FilterResult::Allow,
            }
        }));
    }

    if shapes_modes {
        let or_entries = walk.statoverride_or.clone();
        let assign_entries = walk.statoverride_assign.clone();
        let matched = walk.statoverride_matched.clone();
        let spent_entries = walk.statoverride_spent.clone();
        let source_is_tar = walk.source_is_tar.clone();
        let ro_executables = args.mode_ro_executables;
        modifier.mode_callback = Some(Box::new(move |path, meta| {
            let mut mode = meta.mode;
            // `--mode-ro-executables` applies first, so a `--statoverride`
            // entry for the same path sets the final mode of the entry.
            if ro_executables && mode & S_IFMT == S_IFREG && mode & EXEC_BITS != 0 {
                mode &= !WRITE_BITS;
            }
            let name = path.as_os_str().as_bytes();
            // The OR form comes before the `=` form. If a path has an entry of
            // each form, only the OR value reaches the mode. The order of the
            // two lines in the file does not change this.
            if let Some(index) = or_entries.iter().position(|(e, _)| e.as_bytes() == name) {
                matched.lock().unwrap()[index] = true;
                // An OR entry applies to one tree entry in each run. The first
                // entry that a source offers at its path spends it. A later
                // source at that path keeps its own mode.
                let spent = std::mem::replace(&mut spent_entries.lock().unwrap()[index], true);
                // A directory under the walk root spends the entry and takes no
                // value from it. Its mode then comes from the `=` form, or from
                // the walk if there is no `=` entry. A member of an archive is
                // the exception, because there the OR value applies to a
                // directory.
                if !spent
                    && (name == WALK_ROOT.as_bytes()
                        || mode & S_IFMT != S_IFDIR
                        || source_is_tar.load(Ordering::Relaxed))
                {
                    return mode | or_entries[index].1;
                }
            }
            // An `=` entry sets only the permission bits. The file-type bits of
            // the entry stay, so a value with type bits of its own changes the
            // type in the mode.
            match assign_entries.iter().find(|(e, _)| e.as_bytes() == name) {
                Some((_, value)) => (mode & S_IFMT) | value,
                None => mode,
            }
        }));
    }
    Some(modifier)
}

/// Reads a `--timestamp` value.
///
/// The value is `@SECONDS` since the Unix epoch, or a date and time with an
/// explicit UTC offset. Whitespace around the value is ignored. For a value
/// that this reader does not accept, the result is `None`. `commit` then
/// reports it in the words of the `ostree` command.
///
/// # Divergence
///
/// `ostree` reads a superset:
///
/// - a wall-clock time with no offset, in the local time of `ostree`
/// - a relative expression, for example `now` or `yesterday`
/// - an empty value, which is midnight of the current day
///
/// These forms need a time-zone database or a natural-language date reader.
/// ostrya refuses them. This is a recorded divergence.
fn parse_timestamp(text: &str) -> Option<u64> {
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    match text.strip_prefix('@') {
        Some(seconds) => parse_epoch(seconds),
        None => parse_datetime(text),
    }
}

/// Reads the `@SECONDS` form of a `--timestamp` value.
///
/// The form is an optional sign, a decimal run, and an optional fractional
/// part. The fractional part names a sub-second that the commit timestamp
/// cannot hold, so it is dropped. A value before the epoch is recorded as the
/// two's-complement form of the unsigned field, as the `ostree` command
/// records it.
fn parse_epoch(text: &str) -> Option<u64> {
    let text = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (negative, body) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    let (whole, fraction) = match body.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (body, None),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(fraction) = fraction
        && (fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let seconds: i64 = whole.parse().ok()?;
    Some(if negative {
        seconds.checked_neg()? as u64
    } else {
        seconds as u64
    })
}

/// Reads the absolute form of a `--timestamp` value.
///
/// The form is `YYYY-MM-DD`, a `T` or a space, `HH:MM[:SS]`, an optional
/// fractional second, and a UTC offset. The offset is `Z`, or `+HH`,
/// `+HH:MM`, `+HHMM`, and their negatives. The offset is required. Without an
/// offset, the value names a wall-clock time in a zone that this reader does
/// not resolve.
fn parse_datetime(text: &str) -> Option<u64> {
    let (year, rest) = take_digits(text, 4)?;
    let (month, rest) = take_digits(rest.strip_prefix('-')?, 2)?;
    let (day, rest) = take_digits(rest.strip_prefix('-')?, 2)?;
    let rest = rest
        .strip_prefix('T')
        .or_else(|| rest.strip_prefix('t'))
        .or_else(|| rest.strip_prefix(' '))?
        .trim_start_matches(' ');
    let (hour, rest) = take_digits(rest, 2)?;
    let (minute, rest) = take_digits(rest.strip_prefix(':')?, 2)?;
    let (second, rest) = match rest.strip_prefix(':') {
        Some(rest) => take_digits(rest, 2)?,
        None => (0, rest),
    };
    let rest = match rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        Some(rest) => {
            let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            if after.len() == rest.len() {
                return None;
            }
            after
        }
        None => rest,
    };
    let offset = parse_offset(rest.trim_start_matches(' '))?;

    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    // A leap second is written as :60 and becomes the next second, which an
    // unsigned epoch count can hold.
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset;
    Some(seconds as u64)
}

/// Reads a UTC offset in seconds, to subtract from the stated wall clock.
fn parse_offset(text: &str) -> Option<i64> {
    if text == "Z" || text == "z" {
        return Some(0);
    }
    let (negative, body) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => return None,
    };
    let (hours, rest) = take_digits(body, 2)?;
    let minutes = match rest {
        "" => 0,
        rest => {
            let rest = rest.strip_prefix(':').unwrap_or(rest);
            let (minutes, tail) = take_digits(rest, 2)?;
            if !tail.is_empty() {
                return None;
            }
            minutes
        }
    };
    if hours > 23 || minutes > 59 {
        return None;
    }
    let offset = hours * 3_600 + minutes * 60;
    Some(if negative { -offset } else { offset })
}

/// Reads exactly `count` decimal digits from the front of `text`.
///
/// The result is the value and the rest of the text.
fn take_digits(text: &str, count: usize) -> Option<(i64, &str)> {
    let (head, rest) = text.split_at_checked(count)?;
    if !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((head.parse().ok()?, rest))
}

/// Returns the number of days in `month` of `year`.
///
/// The calendar is the proleptic Gregorian calendar of the epoch count.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Returns the days from `1970-01-01` to a proleptic Gregorian date.
///
/// The value is negative before the epoch. The era arithmetic counts 400-year
/// cycles of 146097 days each, so the function needs no table and no loop.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Returns a refspec record without its line terminator.
///
/// One trailing `\n` is dropped, then one trailing `\r`. A subpath record
/// keeps all its bytes.
fn batch_refspec(record: &[u8]) -> &[u8] {
    let record = record.strip_suffix(b"\n").unwrap_or(record);
    record.strip_suffix(b"\r").unwrap_or(record)
}

/// Returns the `(refspec, subpath)` pairs of a batch stream.
///
/// The records are separated by NUL, and they are read two at a time:
///
/// - An empty record in the refspec position ends the stream.
/// - A trailing refspec with no record after it has no subpath, which names
///   the whole tree.
/// - An empty record in the subpath position is a subpath value of its own.
///
/// A final record with no terminator counts. An empty segment with nothing
/// after it is then the terminator of the record before it. A stream that ends
/// in NUL has no trailing empty record.
///
/// The scan stops at the record that ends the stream, so the segments after it
/// cost nothing. The walk holds only the pairs of the stream.
fn batch_pairs(bytes: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
    let mut records = bytes.split(|byte| *byte == 0).peekable();
    let mut pairs = Vec::new();
    while let Some(refspec) = records.next() {
        if refspec.is_empty() {
            break;
        }
        let subpath = match records.next() {
            Some(record) if !(record.is_empty() && records.peek().is_none()) => Some(record),
            _ => None,
        };
        pairs.push((batch_refspec(refspec), subpath));
    }
    pairs
}

/// Returns one batch refspec record as text.
///
/// A record that is not UTF-8 names no revision that ostrya resolves, so the
/// record is refused. It is not read with a replacement character.
fn batch_refspec_str(record: &[u8]) -> &str {
    match std::str::from_utf8(record) {
        Ok(refspec) => refspec,
        Err(_) => exit_error(&format!(
            "Invalid refspec {}",
            String::from_utf8_lossy(record)
        )),
    }
}

/// Reads the batch stream of a `checkout` command line.
///
/// If the command line names neither source, the result is `None`. Standard
/// input wins over a file, in any command-line order.
fn read_batch(args: &CheckoutArgs) -> std::result::Result<Option<Vec<u8>>, String> {
    if args.from_stdin {
        return read_batch_stdin().map(Some);
    }
    match args.from_file.as_deref() {
        Some(path) => read_control_bytes(path).map(Some),
        None => Ok(None),
    }
}

/// Reads the batch stream from standard input.
///
/// A batch of checkouts is control input, so the read is bounded by
/// [`CONTROL_FILE_LIMIT`], as every other control input is.
fn read_batch_stdin() -> std::result::Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut bounded = std::io::Read::take(std::io::stdin().lock(), CONTROL_FILE_LIMIT + 1);
    std::io::Read::read_to_end(&mut bounded, &mut bytes).map_err(|err| io_reason(&err))?;
    if bytes.len() as u64 > CONTROL_FILE_LIMIT {
        return Err(format!(
            "Control file larger than {CONTROL_FILE_LIMIT} bytes"
        ));
    }
    Ok(bytes)
}

/// The `--skip-list` paths, split by the form of each line in the file.
///
/// The library calls the filter with the path of the entry from the checkout
/// root, with no trailing slash, and with the root as `/`. The file writes a
/// directory under the root with a trailing slash.
///
/// A line with a trailing slash is kept under the name without the slash. Every
/// other line is kept as the file writes it. The filter looks up both sets with
/// the path from the library, which allocates nothing for each entry.
struct SkipPaths {
    /// The lines that name a directory under the root, each without its
    /// trailing slash.
    dirs: HashSet<String>,
    /// Every other line, the `/` of the root among them.
    files: HashSet<String>,
}

/// Reads the `--skip-list` paths for all checkouts of the command line.
///
/// If the command line names no list, nothing is read. `checkout` reports no
/// unmatched entry, so the sets have no order, and a duplicate line changes
/// nothing.
fn read_skip_paths(path: Option<&Path>) -> Option<Arc<SkipPaths>> {
    let path = path?;
    let lines = match read_skip_list(path) {
        Ok(lines) => lines,
        Err(message) => exit_error(&message),
    };
    let mut paths = SkipPaths {
        dirs: HashSet::new(),
        files: HashSet::new(),
    };
    for line in lines {
        // The root is written `/`, and the strip of its slash leaves nothing.
        // For this reason, the root stays with the lines that the path itself
        // matches.
        match line.strip_suffix('/') {
            Some(dir) if !dir.is_empty() => paths.dirs.insert(dir.to_owned()),
            _ => paths.files.insert(line),
        };
    }
    Some(Arc::new(paths))
}

/// Returns the checkout filter of a `--skip-list`.
fn skip_list_filter(paths: Arc<SkipPaths>) -> CheckoutFilterFn {
    Box::new(move |path: &Path, meta: &FileMeta| {
        let path = path.to_string_lossy();
        let skipped = if meta.mode & S_IFMT == S_IFDIR && path != "/" {
            paths.dirs.contains(path.as_ref())
        } else {
            paths.files.contains(path.as_ref())
        };
        if skipped {
            FilterResult::Skip
        } else {
            FilterResult::Allow
        }
    })
}

/// Returns the library options of one checkout of a `checkout` command line.
///
/// Each checkout of a batch takes its own options, because the filter is a
/// callback that the options own.
///
/// `-U` applies no owner and no xattrs, and reduces the mode of a regular file
/// to `perm & 0777`. The metadata of a `--subpath` directory becomes the
/// metadata of the destination root. A `--subpath` file or symlink goes inside
/// a new destination directory.
///
/// `enable_fsync` is the policy that the caller resolved from `[core] fsync`
/// of the repository and `--fsync`. Every checkout of a batch uses this one
/// value.
fn checkout_options(
    args: &CheckoutArgs,
    filter: Option<CheckoutFilterFn>,
    enable_fsync: bool,
) -> CheckoutOptions {
    let mode = if args.user_mode {
        CheckoutMode::User
    } else {
        CheckoutMode::None
    };
    let mut opts = CheckoutOptions::new(mode);
    opts.force_copy = args.force_copy;
    opts.require_hardlinks = args.require_hardlinks;
    opts.bareuseronly_dirs = args.bareuseronly_dirs;
    opts.process_whiteouts = args.whiteouts;
    opts.process_passthrough_whiteouts = args.process_passthrough_whiteouts;
    opts.enable_fsync = enable_fsync;
    opts.overwrite = if args.union {
        OverwriteMode::UnionFiles
    } else if args.union_add {
        OverwriteMode::AddFiles
    } else if args.union_identical {
        OverwriteMode::UnionIdentical
    } else {
        OverwriteMode::None
    };
    opts.filter = filter;
    opts
}

/// Writes the composefs image of one commit to `destination`.
///
/// The library serializes the image while it builds it, so a refusal or a
/// failed write comes after part of the file is on disk. The export writes to
/// a temporary file in the directory of the destination. When the image is
/// complete, a rename moves the temporary file over the destination.
///
/// If the export does not complete, it writes no destination, and a
/// destination that already exists stays as it was. If the export completes,
/// it replaces the destination in one step. The temporary file is in the
/// directory of the destination, so the rename stays in one file system for
/// each destination name.
async fn export_composefs(
    repo: &Repo,
    opts: &ComposefsOptions,
    commit: &Checksum,
    destination: &Path,
) -> Result<()> {
    let dir = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let temp = dir.join(format!(".ostrya-composefs-{}.tmp", std::process::id()));
    let out = std::fs::File::create(&temp).map_err(Error::Io)?;
    // The `ostree` command writes the image with mode 0644 for each umask.
    // `File::create` opens with 0666 reduced by the umask, so the code sets
    // the mode on the open descriptor. `fchmod` ignores the umask, and the
    // rename keeps the mode on the destination.
    if let Err(err) = out.set_permissions(std::fs::Permissions::from_mode(0o644)) {
        let _ = std::fs::remove_file(&temp);
        return Err(Error::Io(err));
    }
    let written = repo
        .export_composefs_to(commit, opts, None, out.as_fd())
        .await
        .and_then(|_| std::fs::rename(&temp, destination).map_err(Error::Io));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// Checks out a commit, or each pair of a batch, into the destination.
async fn checkout(repo: Repo, args: CheckoutArgs, fsync: Option<bool>) -> Result<()> {
    // The `ostree` command opens a `--from-file` before each other check of
    // the subcommand. If the file does not open, that error comes before the
    // union pair, the composefs incompatibility, and the revision.
    let batch = match read_batch(&args) {
        Ok(batch) => batch,
        Err(message) => exit_error(&message),
    };

    let pairs = batch.as_deref().map(batch_pairs);

    // The `ostree` command makes each command-line refusal of `checkout` in
    // the scope of one checkout. The prefix of each refusal under a batch
    // option shows this. A stream with no pair enters no such scope and
    // reaches none of the refusals, so it exits 0 for each command line. Each
    // refusal reads only the command line, which no pair changes, so one pass
    // over the refusals covers all pairs of the stream.
    let in_scope = pairs.as_ref().is_none_or(|pairs| !pairs.is_empty());

    // The plain path resolves its own COMMIT. Under a batch option, the first
    // positional is the destination and each revision comes from the record
    // stream, so this code resolves no revision.
    let commit = if batch.is_some() {
        None
    } else {
        Some(resolve(&repo, &args.commit).await?)
    };

    // The three union options are mutually exclusive. If the command line holds
    // more than one pair, ostrya reports the first pair in this order. The
    // check is in this function because the `ostree` command makes it after the
    // repository opens and the revision resolves. A rule of the `clap`
    // definition runs before both steps. The check also comes before the
    // composefs export, so ostrya refuses such a pair whatever else the command
    // line holds.
    if in_scope {
        if args.union && args.union_add {
            exit_error("Cannot specify both --union and --union-add");
        }
        if args.union && args.union_identical {
            exit_error("Cannot specify both --union and --union-identical");
        }
        if args.union_add && args.union_identical {
            exit_error("Cannot specify both --union-add and --union-identical");
        }
    }

    // Under a batch option, the destination is the first positional and the
    // second positional is ignored. This is the arity of the `ostree` command.
    // A destination value of no bytes names no path, so ostrya refuses it. It
    // does not stand for the working directory. `clap` refuses the same value
    // on the plain path.
    let destination = match &batch {
        Some(_) => {
            if in_scope && args.commit.is_empty() {
                exit_error("DESTINATION must be specified");
            }
            PathBuf::from(&args.commit)
        }
        None => args
            .destination
            .clone()
            .expect("clap requires DESTINATION where no batch option is given"),
    };

    if args.composefs || args.composefs_noverity {
        // A whiteout switch changes the tree that a checkout writes, and a
        // skip list removes paths from it. `--require-hardlinks`,
        // `--force-copy`, `--bareuseronly-dirs`, and `--disable-cache` decide
        // how a checkout writes an entry. A composefs export writes an image
        // of the commit tree, so none of these options applies to it. The
        // `ostree` command refuses each combination and writes no image.
        // ostrya refuses it with the same words. The two batch options are
        // not refused: `ostree` exports one image for each pair, from the
        // revision of the pair.
        if in_scope
            && (args.whiteouts
                || args.process_passthrough_whiteouts
                || args.skip_list.is_some()
                || args.require_hardlinks
                || args.force_copy
                || args.bareuseronly_dirs
                || args.disable_cache)
        {
            exit_error("Specified options are incompatible with --composefs");
        }
        let opts = ComposefsOptions {
            verity: if args.composefs_noverity {
                VerityPolicy::Disabled
            } else {
                VerityPolicy::Computed
            },
        };
        let Some(pairs) = pairs else {
            let commit = commit.expect("the plain path resolved its own COMMIT");
            return export_composefs(&repo, &opts, &commit, &destination).await;
        };
        // The subpath of a pair has no effect, as `--subpath` has no effect on
        // the plain path. A composefs export writes the image of the full
        // commit tree.
        for (refspec, _) in pairs {
            let commit = resolve(&repo, batch_refspec_str(refspec)).await?;
            export_composefs(&repo, &opts, &commit, &destination).await?;
        }
        return Ok(());
    }

    // The `-H` check comes after the composefs export, which makes no
    // hardlink and has no use for the switch.
    //
    // The hardlink establishes identity, so the `ostree` command accepts
    // `--union-identical` only with `-H`, for each repository mode. The
    // library has the same pairing as its own guard. The library decides at
    // the entry which mode pairs can hardlink.
    if in_scope && args.union_identical && !args.require_hardlinks {
        exit_error("--union-identical requires --require-hardlinks");
    }

    // ostrya keeps no uncompressed object cache, so a checkout writes none
    // and reads none. The switch asks for the behavior that ostrya already
    // has, so ostrya accepts it and it has no effect.
    let _ = args.disable_cache;

    // The checkout path takes the fsync policy as a plain value, so the code
    // reads the configured `[core] fsync` here, where it is used. The option
    // narrows the policy and never widens it. A repository with
    // `[core] fsync=false` syncs nothing under `--fsync=true`. The read comes
    // after the composefs export, which applies no such policy, and before
    // each checkout. One read covers the plain path and each pair of a batch.
    let enable_fsync = repo.config().get::<repo::Fsync>()? && fsync != Some(false);

    let dest_dir = std::fs::File::open(".").map_err(Error::Io)?;
    let Some(pairs) = pairs else {
        let commit = commit.expect("the plain path resolved its own COMMIT");
        let mut opts = checkout_options(
            &args,
            read_skip_paths(args.skip_list.as_deref()).map(skip_list_filter),
            enable_fsync,
        );
        opts.subpath = args.subpath.clone();
        return match repo
            .checkout_at(&mut opts, dest_dir.as_fd(), &destination, &commit)
            .await
        {
            // `--allow-noent` suppresses exactly one refusal: a `--subpath`
            // that names nothing. An unresolvable COMMIT is refused before
            // this call. A subpath through an entry that is not a directory
            // keeps its refusal. The `ostree` command does both of these.
            Err(Error::SubpathNotFound(_)) if args.allow_noent => Ok(()),
            other => other,
        };
    };

    // Each pair writes into the one destination with the overwrite mode of
    // the command line. `--subpath` is dropped, and the second record of the
    // pair gives the subpath. The `ostree` command opens the skip list in the
    // scope of each pair, so a stream with no pair never reads the file.
    let skip = if pairs.is_empty() {
        None
    } else {
        read_skip_paths(args.skip_list.as_deref())
    };
    for (refspec, subpath) in pairs {
        let commit = resolve(&repo, batch_refspec_str(refspec)).await?;
        let mut opts = checkout_options(&args, skip.clone().map(skip_list_filter), enable_fsync);
        opts.subpath = subpath.map(|bytes| PathBuf::from(std::ffi::OsStr::from_bytes(bytes)));
        match repo
            .checkout_at(&mut opts, dest_dir.as_fd(), &destination, &commit)
            .await
        {
            // `--allow-noent` acts on each pair, and the stream continues.
            // Each other refusal ends the run. The pairs that are already
            // written stay in place.
            Err(Error::SubpathNotFound(_)) if args.allow_noent => {}
            Err(err) => return Err(err),
            Ok(()) => {}
        }
    }
    Ok(())
}

/// Writes the tree of a commit as a tar stream to standard output or to
/// `--output`.
///
/// The destination opens before the revision resolves, in the order of the
/// `ostree` command. An existing destination is truncated in place, so it
/// keeps its inode and its mode. A refusal after the open leaves it
/// truncated. A destination that the open creates gets mode `0o666` reduced
/// by the umask.
async fn export(repo: Repo, name: &str, args: ExportArgs) -> Result<()> {
    let Some(rev) = args.commit.as_deref() else {
        exit_with_error(name, "A COMMIT argument is required");
    };
    let out = match &args.output {
        Some(path) => {
            let file = std::fs::File::create(path).map_err(Error::Io)?;
            ostrya_rt::File::from(OwnedFd::from(file))
        }
        None => stdout_file()?,
    };
    let commit = resolve(&repo, rev).await?;
    let opts = TarExportOptions {
        subpath: args.subpath,
        prefix: args.prefix,
        skip_xattrs: args.no_xattrs,
    };
    repo.export_tar(&commit, opts, out).await
}

/// Lists, creates, or deletes refs.
///
/// `--create` wins over `--delete`, and `--collections` wins over `--alias`.
/// This is the precedence of the `ostree` command.
///
/// After `--create` writes a ref that a summary lists, the command writes the
/// summaries again if `[core] auto-update-summary` is true. A remote ref
/// writes no summary. `--delete` follows the rule of [`refs_delete`].
async fn refs(repo: Repo, args: RefsArgs) -> Result<()> {
    if let Some(newref) = args.create.as_deref() {
        // The write comes first, and then the summary. A failed summary exits
        // 1, and the ref stays. The command does not compare the old value,
        // so a `--force` write to the same commit writes the summary too.
        let written = refs_create(&repo, newref, &args).await?;
        if summary_lists(&written) {
            update_summary_if_configured(&repo).await?;
        }
        Ok(())
    } else if args.delete {
        refs_delete(&repo, &args).await
    } else if args.collections {
        refs_list_collections(&repo, &args).await
    } else if args.alias {
        refs_list_aliases(&repo, &args).await
    } else {
        refs_list(&repo, &args).await
    }
}

/// Points a new ref, collection ref, or alias at the revision of PREFIX, and
/// returns the written ref.
///
/// The command line must give exactly one PREFIX. `-c` wins over `-A`, as in
/// a listing.
async fn refs_create(repo: &Repo, newref: &str, args: &RefsArgs) -> Result<Ref> {
    let existing = match args.prefix.len() {
        1 => args.prefix[0].as_str(),
        0 => exit_error("You must specify a revision when creating a new ref"),
        _ => exit_error("You must specify only 1 existing ref when creating a new ref"),
    };
    // A NEWREF with `#` is refused before the existence check, with -A and
    // with -c too. The existence check reads `#` as the start of an entry of
    // a revision chain, and no ref name holds `#`. The message names NEWREF
    // without its trailing `^` characters, as the tool does.
    if newref.contains('#') {
        exit_error(&format!("Invalid refspec {}", newref.trim_end_matches('^')));
    }
    // The existence check resolves NEWREF as a revision in each case.
    // `--force` suppresses only the refusal for a NEWREF that resolves. The
    // resolution itself still runs. If the base of NAME is a root commit,
    // `--create=NAME^ --force` stops at this point with `Commit <checksum> has
    // no parent`. These are the words that `report_resolution_failure` gives
    // for that failure.
    let resolved = resolve_optional(repo, newref).await?;
    if !args.force && resolved.is_some() {
        exit_error(&format!(
            "--create specified but ref {newref} already exists"
        ));
    }
    // ostrya checks NEWREF as a ref name after the existence check and before
    // the positional resolves. This is the order of the `ostree` command. A
    // `^` fails the ref-name rule, so a name with an ancestry suffix is
    // refused at this step. With -c, NEWREF is `<collection-id>:<ref>`, which
    // the refspec rule reads. Without -c, NEWREF is a ref: NAME, REMOTE:NAME,
    // or @ID:NAME.
    let valid = if args.collections {
        validate_refspec(newref).is_ok()
    } else {
        newref.parse::<Ref>().is_ok()
    };
    if !valid {
        exit_error(&format!("Invalid refspec {newref}"));
    }
    if args.collections {
        return refs_create_collection(repo, newref, existing).await;
    }
    if args.alias {
        // An alias is a local ref. `@OWN:NAME`, where OWN is the collection id
        // of the repository, is the local ref NAME, as NEWREF and as the
        // target. A collection ref of another id is refused as NEWREF and as
        // the target, next to the refusal of a remote NEWREF.
        let own = repo.config().collection_id();
        let newref = own_local_name(newref, own);
        let existing = own_local_name(existing, own);
        if newref.starts_with('@') {
            exit_error(&format!("Cannot create alias as collection ref: {newref}"));
        }
        // An alias is under `refs/heads`, so a NEWREF that names a remote is
        // refused. The message names only the remote half, for a remote that
        // exists and for one that does not. This step comes after the three
        // NEWREF checks and before the positional resolves. As a result,
        // `--create=origin:al nosuch` reports the remote and not the
        // positional, and `--force` keeps the refusal.
        if let Some((remote, _)) = newref.split_once(':') {
            exit_error(&format!("Cannot create alias to remote ref: {remote}"));
        }
        if existing.starts_with('@') {
            exit_error(&format!(
                "Cannot create alias to collection ref: {existing}"
            ));
        }
        // An alias records a name, so its target must be a ref. A checksum and
        // an ancestry suffix each name a commit and no ref file.
        if !names_a_ref(repo, existing).await? {
            exit_error(&format!(
                "Cannot create alias to non-existent ref: {existing}"
            ));
        }
        // Both names parsed as refs at the checks above.
        let alias = newref.parse::<Ref>()?;
        repo.set_ref_alias_immediate(&alias, &existing.parse::<Ref>()?)
            .await?;
        return Ok(alias);
    }
    let commit = resolve(repo, existing).await?;
    let written = newref.parse::<Ref>()?;
    repo.set_ref_immediate(&written, Some(&commit)).await?;
    Ok(written)
}

/// Writes a collection ref for `-c` from a `<collection-id>:<ref>` NEWREF, and
/// returns the written ref.
///
/// The pair names `refs/mirrors/<collection-id>/<ref>`, or `refs/heads/<ref>`
/// if `<collection-id>` is the `collection-id` of the repository. The steps
/// run in the order of the `ostree` command:
///
/// 1. the shape of the pair
/// 2. the revision
/// 3. the collection id
///
/// The ref-name check of each NEWREF refuses an empty half one step earlier.
/// If NEWREF holds no `:`, it names no ref. The full argument is then read as
/// the collection id, and if that id is valid, the missing name is reported.
async fn refs_create_collection(repo: &Repo, newref: &str, existing: &str) -> Result<Ref> {
    let pair = match newref.split_once(':') {
        // A second `:` gets the message for the pair at this step. A `^` never
        // reaches this step, because the ref-name rule refuses it earlier.
        Some((_, ref_name)) if ref_name.contains(':') => {
            exit_error(&format!("Invalid refspec {newref}"))
        }
        pair => pair,
    };
    let commit = resolve(repo, existing).await?;
    let Some((collection_id, ref_name)) = pair else {
        if !ostrya::is_valid_collection_id(newref) {
            exit_error(&format!("Invalid collection ID {newref}"));
        }
        exit_error("Invalid ref name (null)");
    };
    if !ostrya::is_valid_collection_id(collection_id) {
        exit_error(&format!("Invalid collection ID {collection_id}"));
    }
    let written = Ref::collection(collection_id, ref_name);
    repo.set_ref_immediate(&written, Some(&commit)).await?;
    Ok(written)
}

/// Returns the local name NAME of `@OWN:NAME`, where OWN is the
/// `[core] collection-id` `own` of the repository and NAME is a local ref
/// name. Each other text is returned as given, so `@OWN:REMOTE:NAME` stays a
/// collection ref.
fn own_local_name<'a>(text: &'a str, own: Option<&str>) -> &'a str {
    match collection_prefix(text) {
        Some((id, name))
            if Some(id) == own && matches!(name.parse::<Ref>(), Ok(Ref::Local { .. })) =>
        {
            name
        }
        _ => text,
    }
}

/// Returns the commit of a ref name, or `None` if the name names no ref.
///
/// These names name no ref:
///
/// - A full checksum and a name with an ancestry suffix. Each names a commit
///   and no ref file.
/// - A name that no ref file can carry. The alias refusal reports this
///   answer, as the `ostree` command does for `..` and for an empty target.
///
/// An abbreviated checksum, a run of 1 to 63 lowercase hex characters, is
/// also revision syntax. `refs -A --create` and the prefix selection of
/// `refs -A` take the name as written and match it against no commit. A
/// prefix with no ref in the ref store names no ref. An ambiguous prefix and
/// a unique prefix are the same here, because neither names a ref.
///
/// A name that is a directory, a FIFO, a socket, or a device file, an alias
/// that breaks the alias rule of [`Repo::resolve_ref_tip`], and a path through
/// a ref file name no ref. If another error occurs on the ref file, the
/// function returns it, for example for a path below a symlink.
///
/// The lookup reads only the ref store ([`Repo::resolve_ref_tip`]), so no
/// revision syntax applies here. An alias target is a refspec, so a name that
/// does not parse as a local or a remote ref names no ref.
async fn resolve_ref_name(repo: &Repo, rev: &str) -> Result<Option<Checksum>> {
    // A 64-character name is a checksum only in lowercase hex, as the split
    // resolution reads it. An uppercase one is looked up as a ref name, and an
    // alias to it is written.
    if rev.ends_with('^') || Checksum::from_hex_lower(rev).is_ok() {
        return Ok(None);
    }
    match rev.parse::<Ref>() {
        Ok(r) if !matches!(r, Ref::Collection { .. }) => match repo.resolve_ref_tip(&r).await {
            Err(ostrya::Error::NotARef { .. }) => Ok(None),
            other => other,
        },
        _ => Ok(None),
    }
}

/// Returns `true` if `rev` names a ref file, by the rules of
/// [`resolve_ref_name`].
async fn names_a_ref(repo: &Repo, rev: &str) -> Result<bool> {
    Ok(resolve_ref_name(repo, rev).await?.is_some())
}

/// Deletes each ref that the prefixes match.
///
/// A prefix that matches nothing is not an error. The parent directories that
/// a removal empties stay in place, as in the `ostree` command.
///
/// # Whole-remote prefixes
///
/// If a whole-remote prefix matches one or more refs, the command ends with
/// exit 1, and the prefix removes none of its matches. This is the outcome of
/// `ostree`. `ostree` names each ref that it deletes as the ref half of the
/// prefix joined with the name under it. The `.` in that join gives a refspec
/// that the rule of `ostree` refuses. A prefix `@ID:` with an empty rest takes
/// the same refusal, for each ID. See "Collection refs".
///
/// The prefixes before it keep their effect. A whole-remote prefix that
/// matches no ref exits 0. The two commands use different words for the
/// refusal. This is a recorded divergence.
///
/// # Alias guard
///
/// If an alias names a ref under `refs/heads`, the deletion of that ref is
/// refused with exit 1, and the prefix that matched it removes nothing. The
/// guard runs for each prefix, after the whole-remote refusal.
/// `refs --delete deep test` removes the matches of `deep` and then reports
/// the refusal for `test`. `-c` has no alias guard. The guard reads the
/// aliases under `refs/heads` alone. An alias under `refs/remotes` or
/// `refs/mirrors` guards no ref.
///
/// # Prefix order
///
/// Each prefix reads the ref set and the alias set as the prior prefixes left
/// them. `refs -A --delete alal test/al` removes the alias `alal` and then the
/// alias `test/al` that it named. If a prefix removes the last ref of a
/// remote, a later whole-remote prefix matches nothing, and both commands
/// exit 0.
///
/// # Aliases (`-A`)
///
/// With `-A`, each prefix selects the set that a `-A` listing prints: the ref
/// that the prefix names exactly, or the aliases under it. `-c` wins over
/// `-A`. The prefix rules, the whole-remote refusal, and the alias guard apply
/// to the set that the prefix selected. The command removes each selected
/// alias with [`Repo::remove_ref_alias_immediate`], and each selected ref
/// file as a ref.
///
/// Without `-c`, the command reads the aliases with
/// [`Repo::list_ref_aliases`] before the first prefix, and keeps the local and
/// the remote aliases alone. That listing also reads `refs/mirrors/`. If it
/// fails, for example on a symlink directly under `refs/mirrors`, the command
/// fails and removes no ref.
///
/// # Collection refs
///
/// Without `-c`, a prefix `@X:` selects each ref under `refs/mirrors/X/`, and
/// `@X:PREFIX` selects the ref `@X:PREFIX` and each ref below it. The command
/// checks each selected collection ref with [`Ref::validate`] before it
/// removes the first ref of the prefix. A prefix `@OWN:PREFIX`, where OWN is
/// the collection id of the repository and PREFIX is a local ref name, is the
/// prefix PREFIX, and `@OWN:` selects each local ref. The alias guard applies
/// to these local refs. The command refuses each other `@OWN:REST`.
/// A prefix `@X:` or `@X:PREFIX` of another id runs no alias guard.
/// With `-A`, the command refuses a prefix `@X:` or `@X:PREFIX` of another id.
///
/// Each selected name of a plain, a remote, or a `-A` prefix must parse as a
/// local or a remote ref before the command removes the first ref of the
/// prefix. If one name fails, the command fails with
/// [`Error::InvalidRefspec`], and the prefix removes no ref.
///
/// Without `-A`, the command removes the refs of each prefix with one call of
/// [`Repo::remove_refs_immediate`], after the alias guard. The ref store
/// checks each ref of the prefix before it removes the first ref, and refuses
/// an alias with [`Error::RefNotWritable`]. The prefix then removes no ref.
/// The `ostree` command removes the alias. This is a recorded divergence. A
/// prefix `@X:` or `@X:PREFIX` of another id selects an alias under
/// `refs/mirrors/X/` only after a write of the library or an out-of-band
/// write. The `ostrya` command writes no such alias. The refs that an
/// earlier prefix removed stay removed.
///
/// If a prefix `@X:` or `@OWN:` with an empty rest selects one or more refs
/// or aliases, the command fails with [`Error::InvalidRefspec`], and the
/// prefix removes none of them. This is the rule of a whole-remote prefix.
/// The command reads the prefix as given for this check. A prefix `@X:` that
/// selects nothing exits 0.
///
/// # Collection ids (`-c`)
///
/// With `-c`, the prefixes are collection ids. The id that is equal to the
/// `collection-id` of the repository removes only the refs under
/// `refs/heads`. The `-c` listing ignores the mirror refs with that id, so
/// they stay. The command removes the selected refs of all ids in one call of
/// [`Repo::remove_refs_immediate`], which checks each ref with
/// [`Ref::validate`] before it removes the first ref. A ref under
/// `refs/heads` is a [`Ref::Local`] and takes the ref-name rule, so a name
/// with `:` fails. A mirror ref takes the collection-id rule and the ref-name
/// rule. If one selected ref fails, the command fails with
/// [`Error::InvalidRefspec`] and removes no ref. The command checks no ref of
/// a remote and removes no file under `refs/remotes`. If a selected ref under
/// `refs/heads` or `refs/mirrors` is an alias, the command fails with
/// [`Error::RefNotWritable`] before the first removal, and removes no ref.
/// This applies also with `-A`.
/// An alias under `refs/mirrors` comes from a write of the library or from an
/// out-of-band write. The `ostrya` command writes none. The `ostree` command
/// removes both aliases. This is a recorded divergence.
///
/// # Summary
///
/// After the last prefix that runs, the command writes the summaries again if
/// a prefix removed a ref that a summary lists and `[core]
/// auto-update-summary` is true. A ref or an alias under `refs/heads/` or
/// `refs/mirrors/` counts. A remote ref does not count. A removal call counts
/// if it returns `Ok` or [`Error::Io`]. The ref store checks each ref before
/// the first removal, so an error other than an `Io` error comes before any
/// removal, unless the tree changes out of band. An `Io` error can come after
/// a removal.
///
/// If a prefix fails after an earlier prefix removed such a ref, the command
/// prints the error line, writes the summaries, and exits 1. If the summary
/// write fails too, its error line comes second. The refs that the run
/// removed stay removed.
async fn refs_delete(repo: &Repo, args: &RefsArgs) -> Result<()> {
    if args.prefix.is_empty() {
        exit_error("At least one PREFIX is required when deleting refs");
    }
    let mut listed = false;
    let outcome = delete_prefixes(repo, args, &mut listed).await;
    match &outcome {
        Err(DeleteFailure::Error(err)) => eprintln!("error: {}", error_line(err)),
        Err(DeleteFailure::Refusal(text)) => eprintln!("error: {text}"),
        Ok(()) => {}
    }
    let summary = if listed {
        update_summary_if_configured(repo).await
    } else {
        Ok(())
    };
    if outcome.is_err() {
        if let Err(err) = &summary {
            eprintln!("error: {}", error_line(err));
        }
        exit_process(1);
    }
    summary
}

/// The failure of a `refs --delete` prefix.
enum DeleteFailure {
    /// An error of the library.
    Error(Error),
    /// A refusal of the command, with the text of its `error:` line.
    Refusal(String),
}

impl From<Error> for DeleteFailure {
    fn from(err: Error) -> Self {
        Self::Error(err)
    }
}

/// Returns `true` if a removal call that gave `result` can have removed a
/// ref. The ref store checks each ref before the first removal, so only an
/// [`Error::Io`] comes after it, unless the tree changes out of band.
fn removal_counts(result: &Result<()>) -> bool {
    matches!(result, Ok(()) | Err(Error::Io(_)))
}

/// Removes the refs that each prefix of [`refs_delete`] matches.
///
/// `listed` becomes `true` when a removal call that counts by
/// [`removal_counts`] names a ref that a summary lists.
async fn delete_prefixes(
    repo: &Repo,
    args: &RefsArgs,
    listed: &mut bool,
) -> std::result::Result<(), DeleteFailure> {
    if args.collections {
        // An id that is equal to the `collection-id` of the repository removes
        // only the refs under `refs/heads`: the listing holds no mirror ref of
        // that id. A foreign id removes the mirror refs that it names. A ref
        // of a remote is in the listing only if no mirror ref has its name, so
        // its mirror path holds no ref file. The command skips it: it checks
        // no ref of a remote and removes no file under `refs/remotes`.
        let selected = select_collection_refs(repo, &args.prefix).await?;
        // The refs to remove. A ref under `refs/heads` has no id.
        let removed: Vec<Ref> = selected
            .into_iter()
            .filter(|entry| entry.remote.is_none())
            .map(|entry| {
                if entry.local {
                    Ref::local(entry.name)
                } else {
                    Ref::collection(entry.collection, entry.name)
                }
            })
            .collect();
        // The ref store checks each ref to remove before the first removal,
        // in one batch over all ids. A ref under `refs/heads` takes the
        // ref-name rule, so a name with `:` fails. A mirror ref takes the
        // collection-id rule and the ref-name rule. An alias is refused, local
        // or mirror: only `-A --delete` removes an alias.
        let result = repo.remove_refs_immediate(&removed).await;
        *listed = *listed || (removal_counts(&result) && removed.iter().any(summary_lists));
        return result.map_err(DeleteFailure::from);
    }
    let all_aliases = listed_aliases(repo.list_ref_aliases().await?);
    let mut aliases = active_aliases(&all_aliases);
    // All aliases, local and remote. A `-A` prefix filters this set, and a
    // `-A --delete` removes from it.
    let mut alias_names: Vec<String> = all_aliases.into_iter().map(|(name, _)| name).collect();
    let own = repo.config().collection_id();
    let mut all = if !args.alias && needs_all_refs(&args.prefix, own) {
        all_refs(repo).await?
    } else {
        Vec::new()
    };
    for given in prefixes(&args.prefix) {
        let (prefix, local_only) = own_prefix(given, own);
        if args.alias
            && let Some(refusal) = collection_alias_prefix_refusal(prefix)
        {
            return Err(DeleteFailure::Refusal(refusal));
        }
        check_prefix(repo, prefix).await?;
        let selected: Vec<String> = if args.alias {
            select_aliases(repo, &alias_names, prefix)
                .await?
                .into_iter()
                .filter(|name| !local_only || !name.contains(':'))
                .collect()
        } else {
            prefix_candidates(repo, &all, prefix, local_only)
                .await?
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        // The refusal reads the prefix as given, so `@OWN:` is refused as
        // `@X:` is.
        if let Some(given) = given
            && (whole_remote(given).is_some() || whole_collection(given))
            && !selected.is_empty()
        {
            return Err(Error::InvalidRefspec(given.to_owned()).into());
        }
        for refspec in &selected {
            // A ref under `refs/remotes` is removed also if an alias names it,
            // so the guard reads only the refs under `refs/heads`. These are
            // the refspecs with no `:`. If more than one guarded ref matches,
            // ostrya names the first in refspec order. The `ostree` command
            // names the first that its enumeration reaches. This is a recorded
            // divergence.
            if refspec.contains(':') {
                continue;
            }
            if let Some((alias, _)) = aliases.iter().find(|(_, named)| named == refspec) {
                return Err(DeleteFailure::Refusal(format!(
                    "Ref '{refspec}' has an active alias: '{alias}'"
                )));
            }
        }
        if prefix.and_then(collection_prefix).is_some() {
            // Each selected name is `@X:NAME` of a ref under `refs/mirrors/X/`.
            // The ref store checks each ref before the first removal of the
            // prefix, and refuses an alias.
            let removed: Vec<Ref> = selected
                .iter()
                .filter_map(|name| collection_prefix(name))
                .map(|(id, name)| Ref::collection(id, name))
                .collect();
            let result = repo.remove_refs_immediate(&removed).await;
            *listed = *listed || (removal_counts(&result) && removed.iter().any(summary_lists));
            result?;
        } else {
            // Each selected name parses before the first removal.
            let mut removed: Vec<Ref> = Vec::new();
            for refspec in &selected {
                // A listed name is a refspec. A name with `@` from outside
                // Ostrya fails here, and it is not read as a collection ref.
                let r = refspec.parse::<Ref>().map_err(Error::from)?;
                if matches!(r, Ref::Collection { .. }) {
                    return Err(Error::InvalidRefspec(refspec.clone()).into());
                }
                removed.push(r);
            }
            if args.alias {
                // A `-A` prefix that names a ref file exactly removes that ref.
                for (refspec, r) in selected.iter().zip(&removed) {
                    let result = if alias_names.contains(refspec) {
                        repo.remove_ref_alias_immediate(r).await
                    } else {
                        repo.set_ref_immediate(r, None).await
                    };
                    *listed = *listed || (removal_counts(&result) && summary_lists(r));
                    result?;
                }
            } else {
                // The ref store checks each ref before the first removal of
                // the prefix, and refuses an alias.
                let result = repo.remove_refs_immediate(&removed).await;
                *listed = *listed || (removal_counts(&result) && removed.iter().any(summary_lists));
                result?;
            }
        }
        all.retain(|(name, _)| !selected.contains(name));
        aliases.retain(|(alias, _)| !selected.contains(alias));
        alias_names.retain(|alias| !selected.contains(alias));
    }
    Ok(())
}

/// Returns the aliases that one `-A --delete` prefix removes.
///
/// This is the set that a `-A` listing prints for the prefix. The set is the
/// ref or the alias that the prefix names exactly, or the aliases under it. An
/// alias that the prefix names exactly is in the set also when it names no
/// ref, for example an alias to an alias.
///
/// # Divergence
///
/// In the `ostree` command, only a prefix that names a remote alias exactly
/// removes it. `ostree` deletes each nested alias by the name that it prints
/// for it. For a remote alias, this name drops the remote and names no ref of
/// that remote. ostrya removes each alias that its listing names, so the
/// result for a remote prefix that holds an alias is a recorded divergence.
async fn select_aliases(
    repo: &Repo,
    aliases: &[String],
    prefix: Option<&str>,
) -> Result<Vec<String>> {
    if let Some(prefix) = prefix
        && (aliases.iter().any(|alias| alias == prefix)
            || resolve_ref_name(repo, prefix).await?.is_some())
    {
        return Ok(vec![prefix.to_owned()]);
    }
    Ok(aliases
        .iter()
        .filter(|refspec| nested_under_prefix(refspec, prefix))
        .cloned()
        .collect())
}

/// Returns the aliases that can name a local ref, sorted by alias refspec.
///
/// Each pair is `(alias refspec, the ref name of its link body)`.
///
/// An alias names a ref under `refs/heads` by the name of that ref. This name
/// is the link body with its leading `../` components removed. The name is
/// relative to the `refs/heads` root, also for an alias in a subdirectory.
///
/// For example, an alias at `refs/heads/test/al2` with the body `other` names
/// the ref `other`. The link itself resolves to `refs/heads/test/other`.
///
/// An alias under `refs/remotes` names no ref here. A body that reaches
/// outside `refs/heads` also names the ref of the body with its leading `../`
/// components removed: the body `../remotes/origin/x` names the local ref
/// `remotes/origin/x`.
fn active_aliases(listed: &[(String, String)]) -> Vec<(String, String)> {
    listed
        .iter()
        .filter(|(refspec, _)| !refspec.contains(':'))
        .map(|(refspec, body)| (refspec.clone(), alias_body_name(body).to_owned()))
        .collect()
}

/// Returns the local and the remote aliases of a listing of
/// [`Repo::list_ref_aliases`], sorted by alias refspec.
///
/// Each pair is `(alias refspec, link body)`. An alias under `refs/mirrors`
/// is not in the result, so the `-A` listing and the `--delete` guard read
/// the aliases under `refs/heads` and `refs/remotes` alone.
fn listed_aliases(listed: Vec<RefAlias>) -> Vec<(String, String)> {
    listed
        .into_iter()
        .filter(|alias| !matches!(alias.name, Ref::Collection { .. }))
        .map(|alias| (alias.name.to_string(), alias.body))
        .collect()
}

/// Prints the local and remote refs that the prefixes match, one on each line.
///
/// Under `-r`, a tab and the commit checksum follow the name. If two prefixes
/// match a ref, the ref is printed once for each match. The prefix that
/// selected a row strips the name of that row: `refs test test/main` prints
/// `main` and then `test/main`.
///
/// A prefix `@X:` or `@X:PREFIX` lists the collection refs of X by the same
/// rules, each as `@X:NAME`. A prefix `@OWN:PREFIX`, where OWN is the
/// collection id of the repository and PREFIX is a local ref name, is the
/// prefix PREFIX, and `@OWN:` lists each local ref. The command refuses each
/// other `@OWN:REST`.
async fn refs_list(repo: &Repo, args: &RefsArgs) -> Result<()> {
    let own = repo.config().collection_id();
    let all = if needs_all_refs(&args.prefix, own) {
        all_refs(repo).await?
    } else {
        Vec::new()
    };
    for given in prefixes(&args.prefix) {
        let (prefix, local_only) = own_prefix(given, own);
        check_prefix(repo, prefix).await?;
        for (refspec, commit) in &prefix_candidates(repo, &all, prefix, local_only).await? {
            let name = if args.list {
                refspec.clone()
            } else {
                strip_prefix_from(refspec, prefix)
            };
            if args.revision {
                println!("{name}\t{}", commit.to_hex());
            } else {
                println!("{name}");
            }
        }
    }
    Ok(())
}

/// Prints the aliases that the prefixes match, as `name -> target`.
///
/// If a `PREFIX` names a ref, the output is that one ref, with the commit
/// checksum as the target. Each other prefix keeps the aliases under it. The
/// name is never stripped, and `-r` adds nothing, as in the `ostree` command.
/// An alias is a local ref, so the command refuses a prefix `@X:` or
/// `@X:PREFIX` of an id X that is not the collection id of the repository.
/// `@OWN:` selects each local alias.
async fn refs_list_aliases(repo: &Repo, args: &RefsArgs) -> Result<()> {
    let aliases = listed_aliases(repo.list_ref_aliases().await?);
    let own = repo.config().collection_id();
    for given in prefixes(&args.prefix) {
        let (prefix, local_only) = own_prefix(given, own);
        if let Some(refusal) = collection_alias_prefix_refusal(prefix) {
            exit_error(&refusal);
        }
        check_prefix(repo, prefix).await?;
        if let Some(prefix) = prefix
            && let Some(commit) = resolve_ref_name(repo, prefix).await?
        {
            println!("{prefix} -> {}", commit.to_hex());
            continue;
        }
        for (refspec, body) in &aliases {
            if (!local_only || !refspec.contains(':')) && nested_under_prefix(refspec, prefix) {
                println!("{refspec} -> {}", alias_target(refspec, body));
            }
        }
    }
    Ok(())
}

/// Prints the collection refs as `(collection-id, ref)`.
///
/// Under `-r`, a tab and the commit checksum follow the pair.
async fn refs_list_collections(repo: &Repo, args: &RefsArgs) -> Result<()> {
    for entry in select_collection_refs(repo, &args.prefix).await? {
        let pair = format!("({}, {})", entry.collection, entry.name);
        if args.revision {
            println!("{pair}\t{}", entry.commit.to_hex());
        } else {
            println!("{pair}");
        }
    }
    Ok(())
}

/// Returns each local and remote ref, sorted by refspec.
///
/// This is the order of a listing and the set that each prefix filters.
async fn all_refs(repo: &Repo) -> Result<Vec<(String, Checksum)>> {
    let mut all = repo.list_refs(None).await?;
    all.extend(repo.list_remote_refs().await?);
    all.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(all)
}

/// Returns the collection refs that the collection ids select.
///
/// The ids group the refs as a listing groups ref-name prefixes. The
/// `collection-id` of the repository qualifies its local refs. The mirror
/// refs carry their id in the path. The `collection-id` of a remote
/// qualifies the refs of the remote.
async fn select_collection_refs(repo: &Repo, ids: &[String]) -> Result<Vec<CollectionRefEntry>> {
    let all = repo.list_collection_refs().await?;
    let mut out = Vec::new();
    for id in prefixes(ids) {
        out.extend(
            all.iter()
                .filter(|entry| id.is_none_or(|id| entry.collection == id))
                .cloned(),
        );
    }
    Ok(out)
}

/// Returns the collection id and the rest of a PREFIX `@ID:` or `@ID:REST`,
/// or `None` for each other PREFIX. The rest of `@ID:` is empty.
fn collection_prefix(prefix: &str) -> Option<(&str, &str)> {
    ostrya::split_collection(prefix)
}

/// Reads a PREFIX of `refs` in a repository whose `[core] collection-id` is
/// `own`.
///
/// `@OWN:PREFIX`, where PREFIX is a local ref name, is the prefix PREFIX.
/// `@OWN:` gives no prefix and `true`: it selects each local ref. Each other
/// PREFIX is returned as given, with `false`. So [`check_prefix_name`]
/// refuses `@OWN:REMOTE:NAME` and `@OWN:@X:` as given.
fn own_prefix<'a>(prefix: Option<&'a str>, own: Option<&str>) -> (Option<&'a str>, bool) {
    match prefix.and_then(collection_prefix) {
        Some((id, "")) if Some(id) == own => (None, true),
        Some((id, rest))
            if Some(id) == own && matches!(rest.parse::<Ref>(), Ok(Ref::Local { .. })) =>
        {
            (Some(rest), false)
        }
        _ => (prefix, false),
    }
}

/// Returns the refusal text of a PREFIX `@X:` or `@X:PREFIX` of `-A`, or
/// `None` for each other PREFIX. An alias is a local ref, so a collection ref
/// of another id is no alias. [`own_prefix`] read the PREFIX before the call.
fn collection_alias_prefix_refusal(prefix: Option<&str>) -> Option<String> {
    prefix
        .filter(|prefix| collection_prefix(prefix).is_some())
        .map(|prefix| format!("-A takes no collection prefix: {prefix}"))
}

/// Returns the refs that a PREFIX selects, as `(name, commit)` pairs.
///
/// For a prefix `@X:` or `@X:REST`, the candidates are the refs under
/// `refs/mirrors/X/`, each named `@X:NAME`. The call reads no other
/// directory. For each other prefix, they are `all`, or its local refs alone
/// if `local_only` is `true`. The prefix then selects from the candidates by
/// [`matches_prefix`].
async fn prefix_candidates(
    repo: &Repo,
    all: &[(String, Checksum)],
    prefix: Option<&str>,
    local_only: bool,
) -> Result<Vec<(String, Checksum)>> {
    if let Some((id, _)) = prefix.and_then(collection_prefix) {
        return Ok(repo
            .list_collection_refs_in(id, &RefSelector::parse([])?)
            .await?
            .into_iter()
            .map(|(name, commit)| (format!("@{id}:{name}"), commit))
            .filter(|(name, _)| matches_prefix(name, prefix))
            .collect());
    }
    Ok(all
        .iter()
        .filter(|(name, _)| (!local_only || !name.contains(':')) && matches_prefix(name, prefix))
        .cloned()
        .collect())
}

/// Returns `true` if a prefix of `given` is no collection prefix after
/// [`own_prefix`] reads it. Only such a prefix selects from [`all_refs`].
fn needs_all_refs(given: &[String], own: Option<&str>) -> bool {
    prefixes(given).into_iter().any(|prefix| {
        own_prefix(prefix, own)
            .0
            .and_then(collection_prefix)
            .is_none()
    })
}

/// Returns the prefixes to iterate: each given prefix, or one `None` for all
/// refs.
fn prefixes(given: &[String]) -> Vec<Option<&str>> {
    if given.is_empty() {
        return vec![None];
    }
    given.iter().map(|prefix| Some(prefix.as_str())).collect()
}

/// Refuses a PREFIX that no ref name can hold or that goes through a ref file.
///
/// The `ostree` command refuses both before the prefix filters anything. The
/// check runs when each prefix is taken. The rows that an earlier prefix
/// printed and the refs that it deleted stay, as in `ostree`.
/// `refs test 'bad/'` prints the `test` rows and then reports the refusal.
///
/// The refspec rule comes first. If a prefix breaks both rules, for example
/// `plain/x/` over the ref file `plain`, both commands give the refspec
/// message.
///
/// The path probe reads the prefix under `refs/` as the directory that a
/// listing enumerates. `ostree` reads the same path. `ENOTDIR` ends the
/// command. ostrya gives one message for that condition, and `ostree` names the
/// path and the syscall. This is a recorded divergence. A symlink at a
/// component before the last one also ends the command, with the message
/// `<path> passes through a symlink`. `ostree` follows the symlink.
///
/// A path that names nothing continues, because a prefix that matches no ref
/// exits 0 in both commands. The probe is [`Repo::check_refs_path`], one
/// fd-relative call inside the repository that the handle holds open.
async fn check_prefix(repo: &Repo, prefix: Option<&str>) -> Result<()> {
    let Some(prefix) = prefix else {
        return Ok(());
    };
    check_prefix_name(prefix)?;
    repo.check_refs_path(&prefix_path(prefix)).await
}

/// Checks a PREFIX against the refspec rule, and reports it as given.
///
/// A whole-remote prefix passes the rule. The rule refuses an empty ref name,
/// so [`whole_remote`] gives it only the remote name. This is one component,
/// which the rule reads as a name with no `/`.
///
/// Each component of a prefix, and the remote of a prefix, obeys the ref-name
/// rule. It is not empty and does not start with `-` or `.`. It holds ASCII
/// alphanumerics, `-`, `.`, `_`, and alphanumeric characters that are not
/// ASCII.
///
/// A prefix `@ID:` or `@ID:REST` passes if ID is a collection id of at most
/// 255 bytes and REST is empty or a valid ref name. This is the collection-id
/// rule of the ref store.
fn check_prefix_name(prefix: &str) -> Result<()> {
    if let Some((id, rest)) = collection_prefix(prefix) {
        let valid = ostrya::is_valid_collection_id(id)
            && (rest.is_empty() || matches!(rest.parse::<Ref>(), Ok(Ref::Local { .. })));
        return if valid {
            Ok(())
        } else {
            Err(Error::InvalidRefspec(prefix.to_owned()))
        };
    }
    let checked = whole_remote(prefix).unwrap_or(prefix);
    validate_refspec(checked).map_err(|_| Error::InvalidRefspec(prefix.to_owned()))
}

/// Returns the path under `refs/` that a PREFIX names.
///
/// This is the ref file or directory that a listing enumerates. A whole-remote
/// prefix names the directory of the remote, and its ref half stands for the
/// root of the remote. A prefix `@ID:` names `mirrors/ID`, and `@ID:REST`
/// names `mirrors/ID/REST`.
fn prefix_path(prefix: &str) -> String {
    if let Some((id, rest)) = collection_prefix(prefix) {
        return match rest {
            "" => format!("mirrors/{id}"),
            rest => format!("mirrors/{id}/{rest}"),
        };
    }
    match whole_remote(prefix) {
        Some(remote) => format!("remotes/{remote}"),
        None => ref_path(prefix).join("/"),
    }
}

/// Returns the remote that a whole-remote prefix names.
///
/// A whole-remote prefix is a `<remote>:` prefix with an empty ref half or the
/// ref half `.`, and it names each ref of that remote. A remote name holds no
/// `/`, so a prefix such as `or/igin:` is not a whole-remote prefix. The full
/// prefix goes to the refspec rule. A prefix that starts with `@` names
/// collection refs, and it is not a whole-remote prefix.
fn whole_remote(prefix: &str) -> Option<&str> {
    if prefix.starts_with('@') {
        return None;
    }
    match prefix.split_once(':') {
        Some((remote, "" | ".")) if !remote.contains('/') => Some(remote),
        _ => None,
    }
}

/// Returns `true` if a prefix is `@ID:`, a collection prefix with an empty
/// rest. It names each ref of the id, and `refs --delete` refuses it as it
/// refuses a whole-remote prefix.
fn whole_collection(prefix: &str) -> bool {
    matches!(collection_prefix(prefix), Some((_, "")))
}

/// Returns `true` if a refspec is the prefix or is nested under it.
///
/// The prefix `None` matches each refspec.
fn matches_prefix(refspec: &str, prefix: Option<&str>) -> bool {
    prefix == Some(refspec) || nested_under_prefix(refspec, prefix)
}

/// Returns `true` if a refspec is nested under the prefix and is not equal to
/// it.
///
/// The prefix `None` matches each refspec. This is the `-A` filter. A prefix
/// that is equal to the name of an alias resolves that name, so the filter
/// reads a prefix only as a directory. A whole-remote prefix keeps each ref of
/// its remote, because its ref half stands for the root of the remote. A
/// prefix `@ID:` keeps each `@ID:NAME` in the same way.
fn nested_under_prefix(refspec: &str, prefix: Option<&str>) -> bool {
    let Some(prefix) = prefix else {
        return true;
    };
    if let Some((_, "")) = collection_prefix(prefix) {
        return refspec.len() > prefix.len() && refspec.starts_with(prefix);
    }
    match whole_remote(prefix) {
        Some(remote) => refspec
            .strip_prefix(remote)
            .is_some_and(|rest| rest.starts_with(':')),
        None => refspec
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/')),
    }
}

/// Returns the name that a listing prints for a refspec that a prefix selected.
///
/// The name is the part under the prefix. The name is the full refspec if the
/// match is exact, if the prefix names a full remote, or if no prefix applies.
/// The refspec of a remote keeps its `remote:` part, because the `ostree`
/// command strips in the ref name and then writes the refspec again.
/// `refs origin:rr` prints `origin:x` for `origin:rr/x`.
fn strip_prefix_from(refspec: &str, prefix: Option<&str>) -> String {
    let nested = prefix
        .and_then(|prefix| refspec.strip_prefix(prefix))
        .and_then(|rest| rest.strip_prefix('/'));
    match (prefix, nested) {
        (Some(prefix), Some(nested)) => match prefix.split_once(':') {
            Some((remote, _)) => format!("{remote}:{nested}"),
            None => nested.to_owned(),
        },
        _ => refspec.to_owned(),
    }
}

/// Returns the target that an alias listing prints.
///
/// The target is the symlink body with its leading `../` components removed,
/// which is the form that the `ostree` command prints. If the link leaves the
/// ref root of the alias, the target is the refspec of the target ref. The
/// ref root is `refs/heads` for a local alias and `refs/remotes/<remote>` for
/// a remote alias.
///
/// # Divergence
///
/// `refs -A --create=xal origin:rr/x` writes `../remotes/origin/rr/x`. The
/// listing prints `origin:rr/x`, a name that ostrya resolves, in place of the
/// path under `refs/`. This is a recorded divergence.
fn alias_target(refspec: &str, target: &str) -> String {
    let path = ref_path(refspec);
    let root = path_refspec(&path).map(|(root, _)| root);
    let crossed = link_path(&path[..path.len() - 1], target)
        .and_then(|path| path_refspec(&path))
        .filter(|(target_root, _)| Some(target_root) != root.as_ref())
        .map(|(_, refspec)| refspec);
    crossed.unwrap_or_else(|| alias_body_name(target).to_owned())
}

/// Returns the ref name that the link body of an alias gives.
///
/// This is the body with its leading `../` components removed. An `-A`
/// listing prints this form, and the `--delete` guard reads this name.
fn alias_body_name(target: &str) -> &str {
    let mut rest = target;
    while let Some(stripped) = rest.strip_prefix("../") {
        rest = stripped;
    }
    rest
}

/// Returns the components under `refs/` of the file that one refspec names.
///
/// For a local refspec, these are `heads` and the ref name. For a remote
/// refspec, these are `remotes`, the remote, and the ref name.
fn ref_path(refspec: &str) -> Vec<&str> {
    let (mut path, name) = match refspec.split_once(':') {
        Some((remote, name)) => (vec!["remotes", remote], name),
        None => (vec!["heads"], refspec),
    };
    path.extend(name.split('/'));
    path
}

/// Returns the ref root of a path under `refs/` and the refspec of the path.
///
/// If the path names no ref file, the result is `None`. This is the case for a
/// root with no name under it and for a path under neither `refs/heads` nor
/// `refs/remotes`.
fn path_refspec(path: &[&str]) -> Option<(String, String)> {
    match path {
        ["heads", name @ ..] if !name.is_empty() => Some(("heads".to_owned(), name.join("/"))),
        ["remotes", remote, name @ ..] if !name.is_empty() => Some((
            format!("remotes/{remote}"),
            format!("{remote}:{}", name.join("/")),
        )),
        _ => None,
    }
}

/// Returns the path under `refs/` that a symlink body names, read from `dir`.
///
/// `dir` is the directory that holds the link, and each `..` drops one
/// component. If the body reaches out of `refs/`, the result is `None`.
fn link_path<'a>(dir: &[&'a str], body: &'a str) -> Option<Vec<&'a str>> {
    let mut path = dir.to_vec();
    for part in body.split('/') {
        match part {
            ".." => {
                path.pop()?;
            }
            "." | "" => {}
            name => path.push(name),
        }
    }
    Some(path)
}

/// Prints the commit of each revision, or under `-S`, the single commit.
///
/// Under `-S`, the repository must hold exactly one commit object.
async fn rev_parse(repo: Repo, name: &str, args: RevParseArgs) -> Result<()> {
    if args.single {
        if !args.rev.is_empty() {
            exit_with_error(name, "Cannot specify arguments with --single");
        }
        let mut commits: Vec<Checksum> = repo
            .list_objects()
            .await?
            .into_iter()
            .filter(|object| object.ty == ObjectType::Commit)
            .map(|object| object.checksum)
            .collect();
        match commits.len() {
            0 => exit_error("No commit objects found"),
            1 => {
                println!("{}", commits.pop().expect("one commit").to_hex());
                return Ok(());
            }
            _ => exit_error("Multiple commit objects found"),
        }
    }
    if args.rev.is_empty() {
        exit_with_error(name, "REV must be specified");
    }
    for rev in &args.rev {
        println!("{}", resolve(&repo, rev).await?.to_hex());
    }
    Ok(())
}

/// The maximum number of symlinks that one `cat` path follows.
///
/// A chain of this length resolves, and a chain with one more link is
/// refused. The `ostree` command has no such limit. 20000 links resolve, and
/// a link that names itself recurses until the process dies. This is a
/// recorded divergence.
const CAT_SYMLINK_LIMIT: usize = 256;

/// The reason that a `cat` path wrote nothing.
///
/// The reason is a refusal or a library error. ostrya reports a refusal in
/// the words of the `ostree` command and exits 1. The top-level renderer
/// prints a library error. Both go back to [`cat`] as values, so the stdout
/// writer settles before the process leaves the command.
enum CatFailure {
    Refused(String),
    Failed(Error),
}

impl From<Error> for CatFailure {
    fn from(err: Error) -> Self {
        Self::Failed(err)
    }
}

/// Writes the content of each named file to stdout, in order, as a stream.
async fn cat(repo: Repo, name: &str, args: CatArgs) -> Result<()> {
    let Some(rev) = args.commit.as_deref().filter(|_| !args.path.is_empty()) else {
        exit_with_error(name, "A COMMIT and at least one PATH argument are required");
    };
    let commit = resolve(&repo, rev).await?;
    let (root, _) = repo.read_commit(&commit.to_hex()).await?;
    let mut stdout = stdout_file()?;
    let written = cat_paths(&repo, &root, &args.path, &mut stdout).await;
    // The async writer over the duplicated stdout descriptor holds the bytes
    // that its blocking worker has not taken. If the writes do not settle
    // before the process exits, the tail of a large payload is lost. A refusal
    // and an I/O error also leave the command through this point, so each one
    // settles the bytes already written before it is reported.
    let settled = stdout.flush().await.map_err(Error::Io);
    // If a path failed and the flush also failed, the path failure is the one
    // reported. It names the condition that the command is measured on. For
    // this reason, the two failure branches drop `settled`.
    match written {
        Ok(()) => settled,
        Err(CatFailure::Refused(message)) => exit_error(&message),
        Err(CatFailure::Failed(err)) => Err(err),
    }
}

/// Writes the content of each path to `out` in order, up to the first failure.
async fn cat_paths(
    repo: &Repo,
    root: &RepoTree,
    paths: &[String],
    out: &mut ostrya_rt::File,
) -> std::result::Result<(), CatFailure> {
    for path in paths {
        let file = cat_lookup(repo, root, path).await?;
        file.write_to(out).await?;
    }
    Ok(())
}

/// Resolves one `cat` path to the regular file that it names.
///
/// The path is split on `/`, and each component is looked up separately. As a
/// result, `.`, `..`, and an empty component each name nothing, as in the
/// `ostree` command.
///
/// A symlink in the final position is followed, and its target is read
/// relative to the directory of the link. A symlink in each other position is
/// not followed. It reports `Not a directory`, as `ostree` does.
///
/// An empty argument reaches no component and reports the commit root as
/// absent, as `ostree` does. `/` reaches the root and is refused as a
/// directory.
async fn cat_lookup(
    repo: &Repo,
    root: &RepoTree,
    path: &str,
) -> std::result::Result<FileObject, CatFailure> {
    if path.is_empty() {
        return Err(cat_refusal("No such file or directory: /"));
    }
    let mut components = split_cat_path(path);
    // One iteration for each link that is followed, plus the iteration that
    // reads the file that the last link names.
    for _ in 0..=CAT_SYMLINK_LIMIT {
        let file = match lookup_components(root, &components).await? {
            TreeEntry::File { checksum, .. } => repo.load_file(&checksum).await?,
            TreeEntry::Dir { .. } => return Err(cat_refusal("Can't open directory")),
        };
        match &file.kind {
            FileKind::Symlink { target } => components = follow_link(&components, target),
            FileKind::Regular { .. } => return Ok(file),
        }
    }
    Err(cat_refusal("Too many levels of symbolic links"))
}

/// Returns one `cat` refusal as a value, held until the stdout writer settles.
fn cat_refusal(message: &str) -> CatFailure {
    CatFailure::Refused(message.to_owned())
}

/// Walks `components` from `root` one at a time to the entry that they name.
///
/// An empty component list names the commit root. The root is a directory, so
/// it gets the refusal of a directory path.
async fn lookup_components(
    root: &RepoTree,
    components: &[String],
) -> std::result::Result<TreeEntry, CatFailure> {
    let mut current = root.clone();
    for (index, component) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        match current.lookup(Path::new(component)).await? {
            Some(TreeEntry::Dir { name, tree }) => {
                if last {
                    return Ok(TreeEntry::Dir { name, tree });
                }
                current = tree;
            }
            Some(entry @ TreeEntry::File { .. }) => {
                if last {
                    return Ok(entry);
                }
                return Err(cat_refusal("Not a directory"));
            }
            None => {
                return Err(cat_refusal(&format!(
                    "No such file or directory: /{}",
                    components[..=index].join("/")
                )));
            }
        }
    }
    Err(cat_refusal("Can't open directory"))
}

/// Splits a `cat` path into the components to look up.
///
/// One optional leading `/` is dropped, and the rest is split on `/`. Each
/// other component stays as written, so `.`, `..`, and an empty component are
/// looked up and not found.
fn split_cat_path(path: &str) -> Vec<String> {
    let rest = path.strip_prefix('/').unwrap_or(path);
    if rest.is_empty() {
        return Vec::new();
    }
    rest.split('/').map(str::to_owned).collect()
}

/// Returns the components that the target of a symlink names.
///
/// A relative target is relative to the directory of the link. An absolute
/// target is relative to the commit root.
fn follow_link(components: &[String], target: &str) -> Vec<String> {
    let mut out = if target.starts_with('/') {
        Vec::new()
    } else {
        components[..components.len() - 1].to_vec()
    };
    out.extend(split_cat_path(target));
    out
}

// --- show, log, ls, config ---------------------------------------------------

/// The GVariant signature of a commit object, for the parse of the raw report.
const COMMIT_SIGNATURE: &str = "(a{sv}aya(say)sstayay)";

/// Parses a GVariant type signature, with a codec refusal as a format error.
///
/// If the user types a bad signature, ostrya reports it and does not panic.
fn parse_type(signature: &str) -> Result<Type> {
    Type::parse(signature).map_err(|err| Error::InvalidFormat(err.to_string()))
}

/// Formats a value as GVariant text, with a type mismatch as a format error.
fn variant_text(ty: &Type, value: &Value) -> Result<String> {
    to_text(ty, value).map_err(|err| Error::InvalidFormat(err.to_string()))
}

/// Reports one object.
///
/// The report modes are mutually exclusive. Each pair given to the `ostree`
/// command showed this fixed precedence:
///
/// 1. the detached metadata key
/// 2. the metadata key
/// 3. the detached key listing
/// 4. the key listing
/// 5. the related commits
/// 6. the variant file
/// 7. the sizes
/// 8. the report of the object itself
async fn show(repo: Repo, name: &str, args: ShowArgs) -> Result<()> {
    let Some(object) = args.object.as_deref() else {
        exit_with_error(name, "An object argument is required");
    };
    if let Some(key) = args.print_detached_metadata_key.as_deref() {
        return show_detached_key(&repo, object, key, &args).await;
    }
    if let Some(key) = args.print_metadata_key.as_deref() {
        return show_metadata_key(&repo, object, key, &args).await;
    }
    if args.list_detached_metadata_keys {
        return show_detached_keys(&repo, object).await;
    }
    if args.list_metadata_keys {
        return show_metadata_keys(&repo, object).await;
    }
    if args.print_related {
        return show_related(&repo, object).await;
    }
    if let Some(signature) = args.print_variant_type.as_deref() {
        return show_variant_file(signature, Path::new(object)).await;
    }
    if args.print_sizes {
        return show_sizes(&repo, object).await;
    }
    show_object(&repo, object, &args).await
}

/// Returns the commit metadata dict of the revision that `object` names.
///
/// The dict is the first member of the commit. If `-B` is not given, its byte
/// order is converted.
async fn commit_metadata(repo: &Repo, object: &str, args: &ShowArgs) -> Result<Value> {
    let checksum = resolve(repo, object).await?;
    let commit = repo.load_variant(ObjectType::Commit, &checksum).await?;
    let commit = maybe_byteswap(commit, args);
    commit
        .as_tuple()
        .and_then(|members| members.first())
        .cloned()
        .ok_or_else(|| Error::InvalidFormat("commit object is not a tuple".into()))
}

/// Returns a loaded variant with the big-endian fields on disk converted.
///
/// `-B` suppresses the conversion, so the numbers show as they are stored.
fn maybe_byteswap(value: Value, args: &ShowArgs) -> Value {
    if args.no_byteswap {
        value
    } else {
        value.byteswapped()
    }
}

/// Prints the value of one commit metadata key.
async fn show_metadata_key(repo: &Repo, object: &str, key: &str, args: &ShowArgs) -> Result<()> {
    use std::io::Write;
    let metadata = commit_metadata(repo, object, args).await?;
    let Some(value) = metadata.dict_get(key) else {
        exit_error(&format!("No such metadata key '{key}'"));
    };
    let mut out = ReportOut::lock();
    print_metadata_value(&mut out, value, args.print_hex)?;
    Ok(out.flush()?)
}

/// Prints the value of one detached metadata key.
async fn show_detached_key(repo: &Repo, object: &str, key: &str, args: &ShowArgs) -> Result<()> {
    use std::io::Write;
    let dict = detached_metadata(repo, object, args).await?;
    let Some(value) = dict.dict_get(key) else {
        exit_error(&format!("No such metadata key '{key}'"));
    };
    let mut out = ReportOut::lock();
    print_metadata_value(&mut out, value, args.print_hex)?;
    Ok(out.flush()?)
}

/// Returns the detached metadata dict of the commit.
///
/// If `-B` is not given, its byte order is converted. A commit with no
/// `.commitmeta` is reported in the words of the `ostree` command.
async fn detached_metadata(repo: &Repo, object: &str, args: &ShowArgs) -> Result<Value> {
    let checksum = resolve(repo, object).await?;
    let Some(dict) = repo.read_commit_detached_metadata(&checksum).await? else {
        exit_error(&format!(
            "No detached metadata for commit {}",
            checksum.to_hex()
        ));
    };
    Ok(maybe_byteswap(dict, args))
}

/// Prints a metadata value, which is a `v` that holds the value itself.
///
/// With `--print-hex`, a byte-array value prints as unquoted lowercase hex.
/// Each other type ignores the switch.
fn print_metadata_value(out: &mut impl std::io::Write, value: &Value, hex: bool) -> Result<()> {
    let (ty, inner) = match value.as_variant() {
        Some((ty, inner)) => (ty.clone(), inner),
        None => (Type::Str, value),
    };
    if hex && ty == Type::array(Type::Byte) {
        let bytes = inner.as_bytes().unwrap_or_default();
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            text.push_str(&format!("{byte:02x}"));
        }
        writeln!(out, "{text}")?;
        return Ok(());
    }
    writeln!(out, "{}", variant_text(&ty, inner)?)?;
    Ok(())
}

/// Prints the commit metadata keys in sort order.
async fn show_metadata_keys(repo: &Repo, object: &str) -> Result<()> {
    use std::io::Write;
    let checksum = resolve(repo, object).await?;
    let (commit, _) = repo.load_commit(&checksum).await?;
    let mut out = ReportOut::lock();
    print_sorted_keys(&mut out, &commit.metadata)?;
    Ok(out.flush()?)
}

/// Prints the detached metadata keys in sort order.
async fn show_detached_keys(repo: &Repo, object: &str) -> Result<()> {
    use std::io::Write;
    let checksum = resolve(repo, object).await?;
    let Some(dict) = repo.read_commit_detached_metadata(&checksum).await? else {
        exit_error(&format!(
            "No detached metadata for commit {}",
            checksum.to_hex()
        ));
    };
    let mut out = ReportOut::lock();
    print_sorted_keys(&mut out, &dict)?;
    Ok(out.flush()?)
}

/// Prints the keys of an `a{sv}` dict in sort order, one on each line.
///
/// The output order does not depend on the order in which the dict stores
/// the keys.
fn print_sorted_keys(out: &mut impl std::io::Write, dict: &Value) -> Result<()> {
    let mut keys: Vec<&str> = dict
        .as_array()
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| entry.as_tuple()?.first()?.as_str())
        .collect();
    keys.sort_unstable();
    for key in keys {
        writeln!(out, "{key}")?;
    }
    Ok(())
}

/// Prints the related-objects array of the commit as `name checksum` lines.
///
/// The array is empty on each commit that the `ostree` command writes.
/// `ostrya commit --related` writes entries into it. A commit with no related
/// objects prints nothing and exits 0.
async fn show_related(repo: &Repo, object: &str) -> Result<()> {
    let checksum = resolve(repo, object).await?;
    let (commit, _) = repo.load_commit(&checksum).await?;
    for (refspec, target) in &commit.related {
        let target = Checksum::from_ay(target)?;
        println!("{refspec} {}", target.to_hex());
    }
    Ok(())
}

/// The maximum size of a GVariant file that `--print-variant-type` reads.
///
/// A metadata object of the format is much smaller. The full file is parsed
/// in memory, so a larger file is refused by name and is not read.
const MAX_VARIANT_FILE: u64 = 16 * 1024 * 1024;

/// Reads `path` as a serialized value of the named type and prints it.
///
/// The numeric fields are byte-order converted. The `ostree` command does this
/// on this path, with `-B` and without it.
async fn show_variant_file(signature: &str, path: &Path) -> Result<()> {
    let ty = parse_type(signature)?;
    let owned = path.to_owned();
    let bytes = match ostrya_rt::unblock(move || read_bounded(&owned, MAX_VARIANT_FILE)).await {
        Ok(bytes) => bytes,
        Err(message) => exit_error(&message),
    };
    let value = from_bytes(&ty, &bytes).map_err(|err| Error::InvalidFormat(err.to_string()))?;
    println!("{}", variant_text(&ty, &value.byteswapped())?);
    Ok(())
}

/// Reads a full file, and refuses a file longer than `limit`.
///
/// A refusal comes back as the line that reports it. For a path that does not
/// open, the line has the `openat(<path>): <reason>` shape of the `ostree`
/// command.
fn read_bounded(path: &Path, limit: u64) -> std::result::Result<Vec<u8>, String> {
    let opened = |err: &std::io::Error| format!("openat({}): {}", path.display(), io_reason(err));
    let meta = std::fs::metadata(path).map_err(|err| opened(&err))?;
    if meta.len() > limit {
        return Err(format!(
            "{} is {} bytes, over the {limit}-byte ceiling for a variant file",
            path.display(),
            meta.len()
        ));
    }
    std::fs::read(path).map_err(|err| opened(&err))
}

/// Returns the reason text of the system for an I/O error.
///
/// The `(os error N)` tail that Rust adds is removed, because the messages of
/// the `ostree` command carry this form.
fn io_reason(err: &std::io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error ") {
        Some(cut) => text[..cut].to_owned(),
        None => text,
    }
}

/// Prints the recorded sizes of the commit and the part that is absent locally.
async fn show_sizes(repo: &Repo, object: &str) -> Result<()> {
    let checksum = resolve(repo, object).await?;
    let Some(sizes) = repo.commit_sizes(&checksum).await? else {
        exit_error("No metadata key ostree.sizes in commit");
    };
    println!(
        "Compressed size (needed/total): {} bytes/{} bytes",
        sizes.compressed_needed, sizes.compressed_total
    );
    println!(
        "Unpacked size (needed/total): {} bytes/{} bytes",
        sizes.unpacked_needed, sizes.unpacked_total
    );
    println!(
        "Number of objects (needed/total): {}/{}",
        sizes.objects_needed, sizes.objects_total
    );
    Ok(())
}

/// Reports the object that `object` names.
///
/// A metadata object reports its type and checksum. A commit also gets its own
/// report, and a file object reports its header.
///
/// A bare checksum names no type. The code probes the store for the object type
/// in this order: commit, dirtree, dirmeta, and a file object. If no object of
/// that checksum is present, the failure for the absent file object is
/// reported.
async fn show_object(repo: &Repo, object: &str, args: &ShowArgs) -> Result<()> {
    let checksum = resolve(repo, object).await?;
    for ty in [ObjectType::Commit, ObjectType::DirTree, ObjectType::DirMeta] {
        if !repo.has_object(ty, &checksum).await? {
            continue;
        }
        println!("{} {}", object_type_name(ty), checksum.to_hex());
        if args.raw || args.no_byteswap {
            let value = repo.load_variant(ty, &checksum).await?;
            let value = maybe_byteswap(value, args);
            let signature = parse_type(metadata_signature(ty))?;
            println!("{}", variant_text(&signature, &value)?);
        }
        // `--raw` alone reports the variant and stops. `-B` reports the variant
        // and then gives the report of the commit itself.
        if ty == ObjectType::Commit && (!args.raw || args.no_byteswap) {
            report_commit(repo, &checksum, args, &mut None).await?;
        }
        return Ok(());
    }
    match repo.load_file(&checksum).await {
        Ok(file) => report_file(&checksum, &file),
        Err(Error::ObjectNotFound { .. }) => {
            // In each mode that stores the payload in the object file itself,
            // the line for an absent object has a prefix that names the open.
            // In `archive` mode, the header is read separately, so the line has
            // no prefix.
            let hex = checksum.to_hex();
            let refusal = format!("Couldn't find file object '{hex}'");
            if repo.mode() == RepoMode::Archive {
                exit_error(&refusal);
            }
            exit_error(&format!("Opening content object {hex}: {refusal}"));
        }
        Err(err) => Err(err),
    }
}

/// Returns the name that the `ostree` command prints for an object type.
fn object_type_name(ty: ObjectType) -> &'static str {
    match ty {
        ObjectType::Commit => "commit",
        ObjectType::DirTree => "dirtree",
        ObjectType::DirMeta => "dirmeta",
        ObjectType::File => "file",
        ObjectType::CommitMeta => "commitmeta",
        ObjectType::PayloadLink => "payload-link",
        ObjectType::TombstoneCommit => "tombstone-commit",
        _ => ty.type_str(),
    }
}

/// Returns the GVariant signature of a metadata object type, for the raw
/// report.
fn metadata_signature(ty: ObjectType) -> &'static str {
    match ty {
        ObjectType::DirTree => "(a(say)a(sayay))",
        ObjectType::DirMeta => "(uuua(ayay))",
        _ => COMMIT_SIGNATURE,
    }
}

/// The GPG verifier of the commit reports, which the first report of a
/// signed commit builds.
///
/// `log` keeps one value over the walk, so the keyrings are read one time.
/// A build without the gpg engine has no verifier.
#[cfg(feature = "gpg")]
type ReportVerifier = Option<GpgVerifier>;
#[cfg(not(feature = "gpg"))]
type ReportVerifier = Option<std::convert::Infallible>;

/// Prints the report of a commit, and returns the parent of the commit.
///
/// The report holds the parent, the content checksum, and the date. Then come
/// the `version` metadata key if the commit has one, the subject, and the
/// body. If the commit has GPG signatures, the signature report follows.
///
/// The commit object is read one time. The signature report verifies the same
/// bytes with `verifier`. If `verifier` is `None` at the first signed commit,
/// the report builds it from the keyrings of `args`.
async fn report_commit(
    repo: &Repo,
    checksum: &Checksum,
    args: &ShowArgs,
    verifier: &mut ReportVerifier,
) -> Result<Option<Checksum>> {
    let (commit, _, data) = repo.load_commit_with_bytes(checksum).await?;
    if let Some(parent) = &commit.parent {
        println!("Parent:  {}", parent.to_hex());
    }
    println!("ContentChecksum:  {}", commit.content_checksum().to_hex());
    println!("Date:  {}", format_utc(commit.timestamp));
    if let Some(version) =
        commit
            .metadata
            .dict_get("version")
            .and_then(|value| match value.as_variant() {
                Some((_, inner)) => inner.as_str(),
                None => value.as_str(),
            })
    {
        println!("Version: {version}");
    }
    if commit.subject.is_empty() {
        println!("(no subject)");
    } else {
        println!();
        print_indented(&commit.subject);
    }
    if !commit.body.is_empty() {
        println!();
        print_indented(&commit.body);
    }
    println!();
    report_commit_signatures(repo, checksum, &data, args, verifier).await?;
    Ok(commit.parent)
}

/// Prints each line of `text` indented by four spaces.
///
/// This is the shape that the commit report gives a subject and a body.
fn print_indented(text: &str) {
    for line in text.split('\n') {
        println!("    {line}");
    }
}

/// Prints the GPG signature report for the `ostree.gpgsigs` of a commit.
///
/// If the commit has no GPG signatures, the function prints nothing.
#[cfg(feature = "gpg")]
async fn report_commit_signatures(
    repo: &Repo,
    checksum: &Checksum,
    data: &[u8],
    args: &ShowArgs,
    verifier: &mut ReportVerifier,
) -> Result<()> {
    let signatures = stored_signatures(repo, checksum, "ostree.gpgsigs").await?;
    if signatures.is_empty() {
        return Ok(());
    }
    let verifier = match verifier {
        Some(verifier) => verifier,
        None => verifier.insert(show_gpg_verifier(repo, args).await?),
    };
    let outcome = verifier.verify(data, &signatures)?;
    println!();
    let plural = if outcome.signatures.len() == 1 {
        ""
    } else {
        "s"
    };
    println!("Found {} signature{plural}:", outcome.signatures.len());
    for sig in &outcome.signatures {
        println!();
        let made = sig.created.map(format_utc).unwrap_or_default();
        let algorithm = sig.pubkey_algorithm.as_deref().unwrap_or("unknown");
        let key_id = sig
            .fingerprint
            .as_deref()
            .map(short_key_id)
            .unwrap_or_default();
        println!("  Signature made {made} using {algorithm} key ID {key_id}");
        if sig.key_missing {
            println!("  Can't check signature: public key not found");
        } else if sig.valid {
            println!("  Good signature from \"{}\"", signer_uid(sig));
        } else {
            println!("  BAD signature from \"{}\"", signer_uid(sig));
        }
    }
    Ok(())
}

/// Prints nothing, because a build without the gpg engine has no signatures.
///
/// The two GPG options are accepted and have no effect.
#[cfg(not(feature = "gpg"))]
async fn report_commit_signatures(
    _: &Repo,
    _: &Checksum,
    _: &[u8],
    _: &ShowArgs,
    _: &mut ReportVerifier,
) -> Result<()> {
    Ok(())
}

/// Returns the GPG verifier with the keyrings that `show` uses.
///
/// Under `--gpg-verify-remote`, the keyrings are the full trusted set of that
/// remote, in this load order:
///
/// - `<remote>.trustedkeys.gpg` in the repository, or, only when that file is
///   absent, in the remotes directory of the repository. It must be a binary
///   OpenPGP packet stream.
/// - The global trusted set, only when neither keyring of the remote exists.
///   Each of its files must be a binary OpenPGP packet stream.
/// - Each `gpgkeypath` entry of the remote.
///
/// Otherwise, the keyrings are the `gpgkeys.gpg` of the repository, which
/// [`FromOstreeKeyrings::for_repo_in`] reads, and each `*.gpg` file in a
/// `--gpg-homedir`.
///
/// Under `--gpg-verify-remote`, the call refuses a name that
/// [`valid_remote_name`] refuses with [`Error::InvalidInput`]. If the config
/// holds no section of the remote, the process exits with the refusal of the
/// `ostree` command. A `gpgkeypath` entry that cannot be read gives
/// [`Error::Signature`].
#[cfg(feature = "gpg")]
async fn show_gpg_verifier(repo: &Repo, args: &ShowArgs) -> Result<GpgVerifier> {
    if let Some(remote) = args.gpg_verify_remote.as_deref() {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        require_remote(repo, remote);
        let repo = repo.clone();
        let remote = remote.to_owned();
        return ostrya_rt::unblock(move || GpgVerifier::for_remote_in(&repo, &remote)).await;
    }
    let repo = repo.clone();
    let homedir = args.gpg_homedir.clone();
    ostrya_rt::unblock(move || {
        let mut verifier = GpgVerifier::for_repo_in(&repo)?;
        if let Some(homedir) = homedir {
            let mut found: Vec<PathBuf> = std::fs::read_dir(&homedir)
                .map_err(Error::Io)?
                .filter_map(|entry| {
                    let path = entry.ok()?.path();
                    (path.extension()? == "gpg").then_some(path)
                })
                .collect();
            found.sort();
            verifier.add_keyring_files(found)?;
        }
        Ok(verifier)
    })
    .await
}

/// Returns the last 16 hex digits of a fingerprint.
///
/// The signature report names a key in this form.
#[cfg(feature = "gpg")]
fn short_key_id(fingerprint: &str) -> &str {
    let start = fingerprint.len().saturating_sub(16);
    &fingerprint[start..]
}

/// Returns the user id of the signer as one string, `Name <email>`.
///
/// The parts come from the report of the engine.
#[cfg(feature = "gpg")]
fn signer_uid(sig: &SignatureInfo) -> String {
    match (&sig.user_name, &sig.user_email) {
        (Some(name), Some(email)) => format!("{name} <{email}>"),
        (Some(name), None) => name.clone(),
        (None, Some(email)) => format!("<{email}>"),
        (None, None) => String::new(),
    }
}

/// Prints the header report of a file object.
fn report_file(checksum: &Checksum, file: &FileObject) -> Result<()> {
    println!("Object: {}", checksum.to_hex());
    println!("Type: file");
    match &file.kind {
        FileKind::Regular { size } => {
            println!("File Type: regular");
            println!("Size: {size}");
        }
        FileKind::Symlink { target } => {
            println!("File Type: symlink");
            println!("Target: {target}");
        }
    }
    println!("Mode: 0{:o}", file.mode);
    println!("Uid: {}", file.uid);
    println!("Gid: {}", file.gid);
    println!("Extended Attributes: {}", xattrs_text(&file.xattrs)?);
    Ok(())
}

/// Returns the xattr set in the `{ <a(ayay) text> }` form.
///
/// The file report and `ls -X` both print this form.
fn xattrs_text(xattrs: &Xattrs) -> Result<String> {
    let ty = parse_type("a(ayay)")?;
    let entries: Vec<Value> = xattrs
        .iter()
        .map(|(name, value)| {
            Value::Tuple(vec![
                Value::Bytes(name.to_vec()),
                Value::Bytes(value.to_vec()),
            ])
        })
        .collect();
    Ok(format!(
        "{{ {} }}",
        variant_text(&ty, &Value::Array(entries))?
    ))
}

/// Walks the parent chain of a commit, newest first, and reports each commit.
///
/// If the commit object of a parent is absent, the walk ends with the note of
/// the `ostree` command and exits 0. As a result, a partial history reports
/// what it holds.
///
/// The start revision obeys the stricter rule of each other read command. A
/// checksum that names no commit is refused, and does not count as an empty
/// history.
async fn log(repo: Repo, name: &str, args: LogArgs) -> Result<()> {
    let Some(rev) = args.rev.as_deref() else {
        exit_with_error(name, "A rev argument is required");
    };
    let show = ShowArgs {
        raw: args.raw,
        ..ShowArgs::default()
    };
    let start = resolve(&repo, rev).await?;
    if !repo.has_object(ObjectType::Commit, &start).await? {
        return Err(Error::ObjectNotFound {
            checksum: start,
            ty: ObjectType::Commit,
        });
    }
    // The verifier is built at the first signed commit of the walk, and each
    // later commit reuses it.
    let mut verifier = None;
    let mut current = Some(start);
    while let Some(checksum) = current {
        if !repo.has_object(ObjectType::Commit, &checksum).await? {
            println!("<< History beyond this commit not fetched >>");
            return Ok(());
        }
        println!("commit {}", checksum.to_hex());
        current = if args.raw {
            let (commit, _, data) = repo.load_commit_with_bytes(&checksum).await?;
            let ty = parse_type(COMMIT_SIGNATURE)?;
            let value = from_bytes(&ty, &data).map_err(|err| Error::Core(err.into()))?;
            println!("{}", variant_text(&ty, &value.byteswapped())?);
            commit.parent
        } else {
            report_commit(&repo, &checksum, &show, &mut verifier).await?
        };
    }
    Ok(())
}

/// The facts of one `ls` line, collected before the line is written.
///
/// Each column of the line has one source.
struct LsEntry {
    kind: char,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    checksums: Vec<Checksum>,
    xattrs: Xattrs,
    path: String,
    target: Option<String>,
}

/// Lists the paths of a commit.
async fn ls(repo: Repo, name: &str, args: LsArgs) -> Result<()> {
    let Some(rev) = args.commit.as_deref() else {
        exit_with_error(name, "An COMMIT argument is required");
    };
    // The revision resolves through the shared reader. A name that no ref
    // holds is reported in the words of the `ostree` command, as in each other
    // command.
    let checksum = resolve(&repo, rev).await?;
    let (root, _) = repo.read_commit(&checksum.to_hex()).await?;
    if args.path.is_empty() {
        return ls_directory(&repo, &root, "/", &args).await;
    }
    for given in &args.path {
        let path = normalize_ls_path(given);
        // An empty argument names the root and is still refused, as in the
        // `ostree` command.
        if path == "/" && !given.is_empty() {
            ls_directory(&repo, &root, "/", &args).await?;
            continue;
        }
        match root.lookup(Path::new(&path)).await? {
            Some(TreeEntry::Dir { tree, .. }) => {
                ls_directory(&repo, &tree, &path, &args).await?;
            }
            Some(TreeEntry::File { checksum, .. }) => {
                let entry = ls_file_entry(&repo, &checksum, &path).await?;
                print_ls_entry(&entry, &args);
            }
            None => exit_error(&format!(
                "Inspecting path '{given}': No such file or directory: {path}"
            )),
        }
    }
    Ok(())
}

/// Returns the path that an `ls` argument names, with exactly one leading `/`.
fn normalize_ls_path(given: &str) -> String {
    let trimmed = given.trim_start_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Prints a directory and, if `-d` is not given, its children.
///
/// With `-R`, the contents of each child directory follow its line.
async fn ls_directory(repo: &Repo, tree: &RepoTree, path: &str, args: &LsArgs) -> Result<()> {
    let entry = ls_dir_entry(repo, tree, path).await?;
    print_ls_entry(&entry, args);
    if args.dironly {
        return Ok(());
    }
    ls_children(repo, tree, path, args).await
}

/// Prints the children of a directory, and recurses if `-R` is given.
///
/// The stack holds single entries. When the line of a directory is printed,
/// its children go on the stack at once, before the siblings that are still
/// pending. The next line popped is always the first child of that directory.
/// As a result, the contents of a directory come directly after its own line,
/// before the lines of its later siblings at the same level.
async fn ls_children(repo: &Repo, tree: &RepoTree, path: &str, args: &LsArgs) -> Result<()> {
    // The recursion is a work list with no recursive calls, so a deep tree
    // cannot make the future larger with its depth.
    let mut pending: Vec<(TreeEntry, String)> = Vec::new();
    queue_children(&mut pending, tree, path).await?;
    while let Some((child, base)) = pending.pop() {
        match child {
            TreeEntry::File { name, checksum } => {
                let child_path = join_ls_path(&base, &name);
                let entry = ls_file_entry(repo, &checksum, &child_path).await?;
                print_ls_entry(&entry, args);
            }
            TreeEntry::Dir { name, tree } => {
                let child_path = join_ls_path(&base, &name);
                let entry = ls_dir_entry(repo, &tree, &child_path).await?;
                print_ls_entry(&entry, args);
                if args.recursive {
                    queue_children(&mut pending, &tree, &child_path).await?;
                }
            }
        }
    }
    Ok(())
}

/// Pushes the entries of `tree` onto `pending` in reverse order.
///
/// The stack then pops them in the order of `read_dir`: files, then
/// subdirectories, each in name order.
async fn queue_children(
    pending: &mut Vec<(TreeEntry, String)>,
    tree: &RepoTree,
    base: &str,
) -> Result<()> {
    let mut children = tree.read_dir().await?;
    children.reverse();
    pending.extend(children.into_iter().map(|child| (child, base.to_owned())));
    Ok(())
}

/// Returns the path of `name` in the directory at `base`.
fn join_ls_path(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{base}/{name}")
    }
}

/// Collects the `ls` facts of a directory from its dirmeta.
async fn ls_dir_entry(repo: &Repo, tree: &RepoTree, path: &str) -> Result<LsEntry> {
    let meta = repo.load_dirmeta(tree.dirmeta_checksum()).await?;
    Ok(LsEntry {
        kind: 'd',
        mode: meta.mode,
        uid: meta.uid,
        gid: meta.gid,
        size: 0,
        checksums: vec![*tree.dirtree_checksum(), *tree.dirmeta_checksum()],
        xattrs: meta.xattrs,
        path: path.to_owned(),
        target: None,
    })
}

/// Collects the `ls` facts of a file from its object header.
async fn ls_file_entry(repo: &Repo, checksum: &Checksum, path: &str) -> Result<LsEntry> {
    let file = repo.load_file(checksum).await?;
    let (kind, size, target) = match &file.kind {
        FileKind::Regular { size } => ('-', *size, None),
        FileKind::Symlink { target } => ('l', 0, Some(target.clone())),
    };
    Ok(LsEntry {
        kind,
        mode: file.mode,
        uid: file.uid,
        gid: file.gid,
        size,
        checksums: vec![*checksum],
        xattrs: file.xattrs,
        path: path.to_owned(),
        target,
    })
}

/// Writes one `ls` line, or under `--nul-filenames-only`, only the path.
fn print_ls_entry(entry: &LsEntry, args: &LsArgs) {
    use std::io::Write;
    if args.nul_filenames_only {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(entry.path.as_bytes());
        let _ = out.write_all(b"\0");
        return;
    }
    let mut line = format!(
        "{}{:05o} {} {} {:>6}",
        entry.kind,
        entry.mode & 0o7777,
        entry.uid,
        entry.gid,
        entry.size
    );
    if args.checksum {
        for checksum in &entry.checksums {
            line.push(' ');
            line.push_str(&checksum.to_hex());
        }
    }
    if args.xattrs {
        // The xattr set comes from a parsed object, so it renders. A printer
        // failure here is a codec bug, and not an error in the input of the
        // user.
        let text = xattrs_text(&entry.xattrs).unwrap_or_else(|_| "{ }".to_owned());
        line.push(' ');
        line.push_str(&text);
    }
    line.push(' ');
    line.push_str(&entry.path);
    if let Some(target) = &entry.target {
        line.push_str(" -> ");
        line.push_str(target);
    }
    println!("{line}");
}

/// Reads, sets, or removes a repository configuration value.
async fn config(repo: Repo, name: &str, args: ConfigArgs) -> Result<()> {
    let Some(operation) = args.operation.as_deref() else {
        exit_with_error(name, "OPERATION must be specified");
    };
    // The operand count is checked before the operation name. `set` takes a
    // key and a value. Each other operation takes only a key. This includes a
    // name that the `ostree` command does not know.
    let allowed = if operation == "set" { 2 } else { 1 };
    if args.args.len() > allowed {
        exit_with_error(name, "Too many arguments given");
    }
    if args.effective && operation != "get" {
        exit_error("--effective applies to get alone");
    }
    match operation {
        "get" => config_get(&repo, &args),
        "set" => config_set(&repo, &args).await,
        "unset" => config_unset(&repo, &args).await,
        other => exit_error(&format!("Unknown operation {other}")),
    }
}

/// Returns the group and the key that one `config` operand names.
///
/// The operand is `section.key`, split on its first `.`. If `--group` names
/// the section, the operand is a bare key name. A missing operand is reported
/// in the words of the `ostree` command. If `--group` is given, the message
/// names the group.
fn config_target(args: &ConfigArgs) -> (&str, &str) {
    let Some(key) = args.args.first() else {
        if args.group.is_some() {
            exit_error("Group name and key must be specified");
        }
        exit_error("KEY must be specified");
    };
    match args.group.as_deref() {
        Some(group) => (group, key.as_str()),
        None => match key.split_once('.') {
            Some((group, key)) => (group, key),
            None => exit_error("Key must be of the form \"sectionname.keyname\""),
        },
    }
}

/// Prints one configuration value.
fn config_get(repo: &Repo, args: &ConfigArgs) -> Result<()> {
    let (group, key) = config_target(args);
    if args.effective {
        return config_get_effective(repo, group, key);
    }
    let keyfile = repo.config().keyfile();
    if !keyfile.has_group(group) {
        exit_no_config_group(group);
    }
    match keyfile.get_string(group, key)? {
        Some(value) => println!("{value}"),
        None => exit_no_config_key(group, key),
    }
    Ok(())
}

/// Exits with the error of `config get` for the absent group `group`.
fn exit_no_config_group(group: &str) -> ! {
    exit_error(&format!(
        "Key file does not have group \u{201c}{group}\u{201d}"
    ))
}

/// Exits with the error of `config get` for the absent key `key` of the
/// group `group`.
fn exit_no_config_key(group: &str, key: &str) -> ! {
    exit_error(&format!(
        "Key file does not have key \u{201c}{key}\u{201d} in group \u{201c}{group}\u{201d}"
    ))
}

/// The value in effect of one key, as `config get --effective` prints it.
#[derive(Debug, PartialEq, Eq)]
enum Shown {
    /// The decoded text of the value.
    Text(String),
    /// A path. Its bytes need not be UTF-8.
    Path(PathBuf),
    /// The group holds no value of the key.
    NoKey,
    /// The configuration holds no such group.
    NoGroup,
}

/// Prints the value in effect of the key `key` of the group `group`.
fn config_get_effective(repo: &Repo, group: &str, key: &str) -> Result<()> {
    match config_value_in_effect(repo, group, key)? {
        Shown::Text(value) => println!("{value}"),
        Shown::Path(path) => {
            use std::io::Write;
            let mut line = path.into_os_string().into_vec();
            line.push(b'\n');
            let mut out = std::io::stdout().lock();
            out.write_all(&line).map_err(Error::Io)?;
            out.flush().map_err(Error::Io)?;
        }
        Shown::NoKey => exit_no_config_key(group, key),
        Shown::NoGroup => exit_no_config_group(group),
    }
    Ok(())
}

/// Returns the value in effect of the key `key` of the group `group`.
///
/// `ex-ostrya.remotes-config-dir` gives the remotes directory of the handle.
/// A directory that the handle holds as a descriptor has no path, so it
/// gives [`Shown::NoKey`], as a handle with no remotes directory does. Each
/// other key gives the value of [`RepoConfig::text_in_effect`], decoded as
/// `config get` decodes the text of the file. `gpgkeypath` of a remote is
/// the exception: its reader decodes no escape, so the text is not decoded.
fn config_value_in_effect(repo: &Repo, group: &str, key: &str) -> Result<Shown> {
    if group == "ex-ostrya" && key == "remotes-config-dir" {
        return Ok(match repo.remotes_dir() {
            Some(RemotesDir::Path(path) | RemotesDir::InRepo(path)) => Shown::Path(path.clone()),
            Some(RemotesDir::Fd(_)) | None => Shown::NoKey,
        });
    }
    let verbatim = key == "gpgkeypath"
        && (ostrya::config::remote_group_name(group).is_some()
            || ostrya::config::trust_group_name(group).is_some());
    Ok(match repo.config().text_in_effect(group, key)? {
        TextInEffect::Value(raw) if verbatim => Shown::Text(raw),
        TextInEffect::Value(raw) => Shown::Text(KeyFile::decode_string(&raw)?),
        TextInEffect::NoKey => Shown::NoKey,
        TextInEffect::NoGroup => Shown::NoGroup,
    })
}

/// Refuses a `config` operation on the group `[remote "NAME"]` when `NAME`
/// is a remote of a `.conf` file of the remotes directory. A write of the
/// group into `config` defines the remote in two sources, and the `ostree`
/// command refuses `config set` in the same case.
fn refuse_remotes_dir_group(config: &RepoConfig, group: &str) {
    let Some(name) = ostrya::config::remote_group_name(group) else {
        return;
    };
    if let Some(remote) = config.section::<remote::Group>(name)
        && matches!(remote.source(), RemoteSource::File(_))
    {
        exit_error(&remotes_dir_group_refusal(name));
    }
}

/// Returns the refusal of a `config` operation on the group of the remote
/// `name` of the remotes directory, in the words of the `ostree` command.
fn remotes_dir_group_refusal(name: &str) -> String {
    format!("Reloading remotes: Multiple specifications found for remote \"{name}\"")
}

/// Checks `keyfile`, an edited `config` document, before a `config` command
/// writes it: the checks of [`RepoConfig::from_keyfile`] and of
/// [`RepoConfig::check`]. Gives the checked configuration, which holds the
/// document.
fn check_config_document(keyfile: KeyFile) -> Result<RepoConfig> {
    let config = RepoConfig::from_keyfile(keyfile)?;
    config.check()?;
    Ok(config)
}

/// Sets one configuration value and writes the document back.
///
/// If the group is new, the command creates it. The value is escaped as the
/// `ostree` command escapes a value on write. As a result, a value with a
/// newline or leading whitespace is stored in a form that reads back
/// complete.
///
/// The command checks the edited document with [`check_config_document`]
/// and refuses it with no write if the check fails.
///
/// The edit and the check are made first on the configuration read at open,
/// so a refusal takes no lock. The command then takes one update guard, reads
/// the document from disk, makes the edit and the check again, and writes the
/// document. As a result, an edit that another writer made before the guard
/// is kept.
///
/// The command refuses a key of the group of a remote of the remotes
/// directory, as [`refuse_remotes_dir_group`] states, before it takes a lock,
/// and again if the write under the guard refuses the group.
async fn config_set(repo: &Repo, args: &ConfigArgs) -> Result<()> {
    if args.args.len() < 2 {
        if args.group.is_some() {
            exit_error("GROUP name, KEY and VALUE must be specified");
        }
        exit_error("KEY and VALUE must be specified");
    }
    let (group, key) = config_target(args);
    refuse_remotes_dir_group(repo.config(), group);
    let value = &args.args[1];
    let edit = |config: &RepoConfig| -> Result<_> {
        let mut keyfile = config.keyfile().clone();
        keyfile.set_string(group, key, value)?;
        check_config_document(keyfile)
    };
    edit(repo.config())?;
    let guard = repo.begin_update().await?;
    let edited = async {
        let checked = edit(&guard.read_config_file().await?)?;
        guard.write_config(checked.keyfile()).await
    }
    .await;
    let finished = guard.finish().await;
    if let Err(Error::RemoteExists(name)) = &edited {
        finished?;
        exit_error(&remotes_dir_group_refusal(name));
    }
    edited.and(finished)
}

/// Removes one configuration value and writes the document back.
///
/// The command checks the edited document with [`check_config_document`]
/// and refuses it with no write if the check fails.
///
/// If the document does not hold the key or the group, the command checks
/// the document as it is. If the check passes, the result is success and the
/// file does not change. The `ostree` command also succeeds in this case.
///
/// The key is looked up and the document is checked first in the
/// configuration read at open, so an absent key and a refusal take no lock.
/// Otherwise, the document is read from disk, edited, checked, and written
/// under one update guard, as in [`config_set`]. If the key is not in the
/// document on disk, the result is success with no write.
///
/// The command refuses a key of the group of a remote of the remotes
/// directory, as [`config_set`] does, before it takes a lock.
async fn config_unset(repo: &Repo, args: &ConfigArgs) -> Result<()> {
    let (group, key) = config_target(args);
    refuse_remotes_dir_group(repo.config(), group);
    let edit = |config: &RepoConfig| -> Result<_> {
        let mut keyfile = config.keyfile().clone();
        let removed = keyfile.remove_key(group, key);
        let checked = check_config_document(keyfile)?;
        Ok(removed.then_some(checked))
    };
    if edit(repo.config())?.is_none() {
        return Ok(());
    }
    let guard = repo.begin_update().await?;
    let edited = async {
        match edit(&guard.read_config_file().await?)? {
            Some(checked) => guard.write_config(checked.keyfile()).await,
            None => Ok(()),
        }
    }
    .await;
    let finished = guard.finish().await;
    edited.and(finished)
}

// --- remote ------------------------------------------------------------------

/// The GVariant signature of the summary, for the parse of the raw report.
const SUMMARY_SIGNATURE: &str = "(a(s(taya{sv}))a{sv})";

/// The summary metadata keys that get their own label in the report.
const SUMMARY_LABELS: &[(&str, &str)] = &[
    ("ostree.summary.mode", "Repository Mode"),
    ("ostree.summary.last-modified", "Last-Modified"),
    ("ostree.summary.tombstone-commits", "Has Tombstone Commits"),
    ("ostree.static-deltas", "Static Deltas"),
    ("ostree.summary.collection-map", "Collection Map"),
    ("ostree.summary.collection-id", "Collection ID"),
    ("ostree.summary.expires", "Expires"),
];

/// The metadata keys of each ref that the report labels in the same way.
const REF_LABELS: &[(&str, &str)] = &[
    ("ostree.commit.version", "Version"),
    ("ostree.commit.timestamp", "Timestamp"),
];

/// Runs one `remote` subcommand.
async fn remote(repo: Repo, sub: RemoteCommand) -> Result<()> {
    let nested = sub.name();
    match sub {
        RemoteCommand::Add(args) => remote_add(&repo, nested, args).await,
        #[cfg(feature = "s3")]
        RemoteCommand::Init(args) => remote_init(Some(&repo), nested, args).await,
        #[cfg(feature = "s3")]
        RemoteCommand::Fsck(args) => remote_fsck(Some(&repo), nested, args).await,
        #[cfg(feature = "s3")]
        RemoteCommand::Prune(args) => remote_prune(Some(&repo), nested, args).await,
        RemoteCommand::Delete(args) => remote_delete(&repo, nested, args).await,
        RemoteCommand::List(args) => remote_list(&repo, &args),
        RemoteCommand::ShowUrl(args) => remote_show_url(&repo, nested, &args),
        RemoteCommand::Refs(args) => remote_refs(&repo, nested, args).await,
        #[cfg(feature = "s3")]
        RemoteCommand::Summary(args) if args.update => {
            remote_summary_update(Some(&repo), nested, args).await
        }
        RemoteCommand::Summary(args) => remote_summary(&repo, nested, args).await,
        RemoteCommand::GpgImport(args) => remote_gpg_import(&repo, nested, args).await,
        RemoteCommand::GpgListKeys(args) => remote_gpg_list_keys(&repo, nested, &args).await,
    }
}

/// Returns the operand that names the remote.
///
/// If the operand is missing, the process exits with the refusal of the
/// `ostree` command.
fn remote_operand<'a>(nested: &str, name: Option<&'a str>) -> &'a str {
    match name {
        Some(name) => name,
        None => exit_with_nested_error("remote", nested, "NAME must be specified"),
    }
}

/// Returns the configuration section of the remote that a read subcommand
/// names.
///
/// If the section does not exist, the process exits with the refusal of the
/// `ostree` command. The lookup does not apply the name rule of `add`. An
/// empty name and a name that holds `"` name no section.
fn remote_section<'a>(repo: &'a Repo, name: &str) -> Section<'a, remote::Group> {
    match repo.config().section::<remote::Group>(name) {
        Some(section) => section,
        None => exit_error(&format!("Remote \"{name}\" not found")),
    }
}

/// Refuses a remote that the configuration does not describe.
///
/// This is for a subcommand that reads nothing from the section itself.
fn require_remote(repo: &Repo, name: &str) {
    remote_section(repo, name);
}

/// Returns the URL that a remote publishes.
///
/// If the section states no `url`, the process exits with the refusal of the
/// `ostree` command. A remote that a metalink describes states no `url`, so
/// `show-url` and `list -u` refuse it.
fn remote_url(section: &Section<'_, remote::Group>, name: &str) -> Result<String> {
    match section.get::<remote::Url>()? {
        Some(url) => Ok(url),
        None => exit_error(&format!("No \"url\" option in remote \"{name}\"")),
    }
}

/// Adds the configuration section of a remote.
///
/// If `--gpg-import` names a keyring, the command imports it into the trusted
/// keys of the remote. The keys are written in the order of the `ostree`
/// command:
///
/// 1. the URL or the metalink
/// 2. the branch list
/// 3. for an `s3://` address, `pull-url` and `push-url` in place of the URL
/// 4. the content URL
/// 5. the custom backend
/// 6. the `--set` pairs, in the order of the command line
/// 7. the GPG switch
/// 8. the verification keys of the ed25519 and spki engines
/// 9. the collection id
///
/// The library selects the file of a new remote: a `.conf` file of the
/// remotes directory, or `config`. `--force` replaces the remote in the file
/// that holds it.
///
/// # Locks
///
/// The command first decides on the configuration read at open, and checks
/// the keys. As a result, no refusal takes a lock, and a remote that
/// `--if-not-exists` leaves as it is takes no lock. The command then takes
/// one update guard, decides again on the files on disk, and adds or
/// replaces the remote. As a result, an edit that another writer made before
/// the guard is kept.
///
/// The command imports the keyring of `--gpg-import` only if it wrote the
/// remote. The import comes after the guard is finished, because the import
/// takes the locks itself.
async fn remote_add(repo: &Repo, nested: &str, args: RemoteAddArgs) -> Result<()> {
    let (Some(name), Some(url)) = (args.name.as_deref(), args.url.as_deref()) else {
        exit_with_nested_error("remote", nested, "NAME and URL must be specified");
    };
    if args.if_not_exists && args.force {
        exit_with_nested_error(
            "remote",
            nested,
            "Can only specify one of --if-not-exists and --force",
        );
    }
    if !args.sign_verify.is_empty() && args.no_sign_verify {
        exit_error("Cannot specify both --sign-verify and --no-sign-verify");
    }
    if !ostrya::valid_remote_name(name) {
        exit_error(&format!("Invalid remote name {name}"));
    }

    /// The step of the command for the remote.
    enum Step {
        /// `--if-not-exists` leaves the remote as it is.
        Keep,
        Add,
        /// `--force` replaces the remote.
        Replace,
    }
    let step = |config: &RepoConfig| -> Step {
        let Some(remote) = config.section::<remote::Group>(name) else {
            return Step::Add;
        };
        if args.if_not_exists {
            return Step::Keep;
        }
        if !args.force {
            let place = match remote.source() {
                RemoteSource::Config => "(in config)".to_owned(),
                RemoteSource::File(file) => remote_file_path(repo, file),
            };
            exit_error(&format!(
                "Remote configuration for \"{name}\" already exists: {place}"
            ));
        }
        Step::Replace
    };
    if matches!(step(repo.config()), Step::Keep) {
        return Ok(());
    }
    let keys = remote_add_keys(&args, name, url)?;
    let keys: Vec<(&str, &str)> = keys
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let guard = repo.begin_update().await?;
    let edited = async {
        match step(&guard.read_config().await?) {
            Step::Keep => Ok(false),
            Step::Add => guard.add_remote(name, &keys).await.map(|()| true),
            Step::Replace => guard.replace_remote(name, &keys).await.map(|()| true),
        }
    }
    .await;
    let finished = guard.finish().await;
    let written = edited?;
    finished?;
    if !written {
        return Ok(());
    }

    if let Some(path) = &args.gpg_import {
        let keys = read_keyrings(false, std::slice::from_ref(path))?;
        let streams: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        report_gpg_import(gpg_import(repo, name, &streams, &[]).await?, name);
    }
    Ok(())
}

/// The key of a remote that lists the collections that it mirrors.
const MIRRORED_KEY: &str = "mirrored-collection-ids";

/// Returns the keys of the section that `remote add` writes for the remote
/// `name`, in the order of the `ostree` command.
///
/// The call sets each key in an empty key file, so a key name that a key file
/// cannot hold is refused before the command takes a lock. A later key of one
/// name replaces the value of the earlier key and keeps its position.
fn remote_add_keys(args: &RemoteAddArgs, name: &str, url: &str) -> Result<Vec<(String, String)>> {
    let group = ostrya::config::remote_group(name);
    let mut keyfile = KeyFile::default();
    let mut set = |key: &str, value: &str| keyfile.set_string(&group, key, value);

    // The `ostree` command also reads `url`, and it reads no ssh address and
    // no `s3://` address, so these addresses go to the keys of Ostrya
    // alone.
    let metalink = url.strip_prefix("metalink=");
    let ostrya_only = metalink.is_none()
        && matches!(
            ostrya::endpoint::address_kind(url),
            ostrya::endpoint::AddressKind::Ssh | ostrya::endpoint::AddressKind::S3
        );
    match metalink {
        Some(metalink) => set("metalink", metalink)?,
        None if ostrya_only => {}
        None => set("url", url)?,
    }
    if !args.branches.is_empty() {
        // The separator follows each branch, also the last one. This is
        // the list form that the `ostree` command writes.
        let mut list = String::new();
        for branch in &args.branches {
            list.push_str(branch);
            list.push(';');
        }
        set("branches", &list)?;
    }
    if ostrya_only {
        set("pull-url", url)?;
        set("push-url", url)?;
    }
    if let Some(contenturl) = &args.contenturl {
        set("contenturl", contenturl)?;
    }
    if let Some(backend) = &args.custom_backend {
        set("custom-backend", backend)?;
    }
    for pair in &args.set {
        let Some((key, value)) = pair.split_once('=') else {
            exit_error("Missing '=' in KEY=VALUE for --set");
        };
        set(key, value)?;
    }
    // `--no-sign-verify` also turns the GPG check off. The `ostree`
    // command writes the same for it.
    if args.no_gpg_verify || args.no_sign_verify {
        set("gpg-verify", "false")?;
    }
    if args.no_sign_verify {
        set("sign-verify", "false")?;
    }
    if !args.sign_verify.is_empty() {
        let mut engines: Vec<&str> = Vec::new();
        for spec in &args.sign_verify {
            let (engine, key, from_file) = parse_sign_verify_spec(spec);
            let suffix = if from_file { "file" } else { "key" };
            set(&format!("verification-{engine}-{suffix}"), key)?;
            engines.push(engine);
        }
        set("sign-verify", &engines.join(","))?;
    }
    if let Some(collection_id) = &args.collection_id {
        set("collection-id", collection_id)?;
    }
    if !args.mirrored_collection_id.is_empty() {
        keyfile.set_string_list(&group, MIRRORED_KEY, &args.mirrored_collection_id)?;
    }
    // The key comes from the option or from --set. Its final value takes the
    // rules of the key against the final `collection-id`, and the command
    // writes it again with each id one time.
    if let Some(raw) = keyfile.get_value(&group, MIRRORED_KEY) {
        let refuse = |reason: String| -> ! {
            exit_error(
                &Error::InvalidFormat(format!("[{group}] {MIRRORED_KEY} {reason}")).to_string(),
            )
        };
        let ids = <ostrya::config::CollectionIdList as ostrya::config::Value>::parse(raw)
            .unwrap_or_else(|e| refuse(e.to_string()))
            .into_ids();
        if let Some(own) = keyfile.get_string(&group, "collection-id")?
            && let Some(id) = ids.iter().find(|id| **id == own)
        {
            refuse(format!("holds '{id}', the collection-id of the remote"));
        }
        keyfile.set_string_list(&group, MIRRORED_KEY, &ids)?;
    }
    keyfile
        .keys(&group)
        .map(|key| {
            let value = keyfile.get_string(&group, key)?.unwrap_or_default();
            Ok((key.to_owned(), value))
        })
        .collect()
}

/// Returns the path that names the `.conf` file `file` of the remotes
/// directory of `repo` in a message: the path of the directory joined with
/// the file name, or the file name alone for a directory given by
/// descriptor.
fn remote_file_path(repo: &Repo, file: &str) -> String {
    match repo.remotes_dir() {
        Some(RemotesDir::Path(dir) | RemotesDir::InRepo(dir)) => {
            dir.join(file).display().to_string()
        }
        _ => file.to_owned(),
    }
}

/// Reads one `--sign-verify` engine spec.
///
/// The spec is `KEYTYPE=inline:PUBKEY` or `KEYTYPE=file:PATH`. A malformed
/// spec is refused in the words of the `ostree` command. The engine name must
/// be one that this build supports. At this step, `ostree` reports a type
/// that it does not implement.
fn parse_sign_verify_spec(spec: &str) -> (&str, &str, bool) {
    let malformed = || {
        exit_error(&format!(
            "Failed to parse KEYTYPE=[inline|file]:DATA in {spec}"
        ))
    };
    let Some((engine, source)) = spec.split_once('=') else {
        malformed()
    };
    if engine.is_empty() {
        malformed()
    }
    let known = match engine {
        "ed25519" => true,
        #[cfg(feature = "spki")]
        "spki" => true,
        _ => false,
    };
    if !known {
        exit_error("Requested signature type is not implemented");
    }
    if let Some(key) = source.strip_prefix("inline:") {
        (engine, key, false)
    } else if let Some(path) = source.strip_prefix("file:") {
        (engine, path, true)
    } else {
        malformed()
    }
}

/// Writes the `config` of a new bucket repository.
///
/// The operand is a remote of the config of `repo`, or an `s3://` address,
/// for which `repo` can be `None`. The endpoint comes from
/// `ostrya::endpoint::resolve_bucket`, and the init from
/// `BucketRepo::init`. A writer lock that `--break-lock` removed gives one
/// warning line on standard error.
#[cfg(feature = "s3")]
async fn remote_init(repo: Option<&Repo>, nested: &str, args: RemoteInitArgs) -> Result<()> {
    let target = remote_operand(nested, args.name.as_deref());
    let endpoint = ostrya::endpoint::resolve_bucket(repo, target, args.s3.into_overrides()).await?;
    let bucket = ostrya::bucket::BucketRepo::open(&endpoint).await?;
    let broken = bucket
        .init(
            args.collection_id.as_deref(),
            args.zlib_level,
            args.break_lock,
        )
        .await?;
    if let Some(holder) = broken {
        eprintln!("warning: removed the writer lock of {holder}");
    }
    Ok(())
}

/// Checks the bucket repository of a remote or of an address, and with
/// `--delete` repairs it, for `ostrya remote fsck`.
///
/// `repo` is `None` for an address. With a remote name, the summary keys
/// come from `PullTrust::from_remote` with the commit checks off, so the
/// command reads no commit keyring. The report goes to standard output and
/// standard error as the help text states, and a report with an error exits
/// 1.
#[cfg(feature = "s3")]
async fn remote_fsck(repo: Option<&Repo>, nested: &str, args: RemoteFsckArgs) -> Result<()> {
    use std::io::Write;
    let target = remote_operand(nested, args.name.as_deref());
    let endpoint = ostrya::endpoint::resolve_bucket(repo, target, args.s3.into_overrides()).await?;
    let mut opts = ostrya::bucket::BucketFsckOptions::default();
    opts.delete = args.delete;
    opts.break_lock = args.break_lock;
    if let Some(repo) = repo {
        let verify = ostrya::PullVerify {
            gpg: Some(false),
            sign: Some(false),
            ..ostrya::PullVerify::default()
        };
        let trust = ostrya::verify::PullTrust::from_remote(repo, target, &verify).await?;
        opts.summary_keys = trust.summary_keys().cloned();
        opts.x509_crl_cache = Some(repo.clone());
    }
    let bucket = ostrya::bucket::BucketRepo::open(&endpoint).await?;
    // A repair that failed after its first change gives the report of the
    // markers and the deletes that completed, then the error line.
    let report = match bucket.fsck(&opts).await {
        Ok(report) => report,
        Err(e) => {
            if let Error::BucketRepairIncomplete { report, .. } = &e {
                print_bucket_fsck(report, args.quiet)?;
            }
            return Err(e);
        }
    };
    print_bucket_fsck(&report, args.quiet)?;
    if report.has_errors() {
        eprintln!("error: Bucket repository corruption encountered");
        exit_process(1);
    }
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "fsck of the bucket repository {}: no errors found",
        bucket.address()
    )
    .and_then(|()| out.flush())
    .map_err(Error::Io)?;
    Ok(())
}

/// Prunes the bucket repository of a remote or of an address, for `ostrya
/// remote prune`.
///
/// `repo` is `None` for an address. The `--keep-younger-than` value is read
/// before any request. Each defective field 2 entry that the walk read gives
/// one warning line on standard error before the lines on standard output.
/// The lines go to standard output as the help text states, and a writer
/// lock that `--break-lock` removed gives one warning line on standard error
/// after them.
#[cfg(feature = "s3")]
async fn remote_prune(repo: Option<&Repo>, nested: &str, args: RemotePruneArgs) -> Result<()> {
    use std::io::Write;
    let target = remote_operand(nested, args.name.as_deref());
    let keep_younger_than = match args.keep_younger_than.as_deref() {
        Some(text) => match parse_timestamp(text) {
            Some(seconds) => Some(seconds),
            None => exit_error(&format!("Could not parse '{text}'")),
        },
        None => None,
    };
    let endpoint = ostrya::endpoint::resolve_bucket(repo, target, args.s3.into_overrides()).await?;
    let opts = PruneOptions {
        refs_only: args.refs_only,
        depth: args.depth,
        no_prune: args.no_prune,
        keep_younger_than,
        ..PruneOptions::default()
    };
    let mut bucket_opts = ostrya::bucket::BucketPruneOptions::default();
    bucket_opts.break_lock = args.break_lock;
    let bucket = ostrya::bucket::BucketRepo::open(&endpoint).await?;
    let report = bucket.prune(&opts, &bucket_opts).await?;
    for warning in &report.stats.warnings {
        eprintln!("warning: {warning}");
    }
    let stats = &report.stats;
    let mut out = std::io::stdout().lock();
    writeln!(out, "Total objects: {}", stats.total_objects).map_err(Error::Io)?;
    if stats.pruned_objects == 0 {
        writeln!(out, "No unreachable objects")
    } else if args.no_prune {
        writeln!(
            out,
            "Would delete: {} objects, freeing {}",
            stats.pruned_objects,
            format_size(stats.freed_bytes)
        )
    } else {
        writeln!(
            out,
            "Deleted {} objects, {} freed",
            stats.pruned_objects,
            format_size(stats.freed_bytes)
        )
    }
    .map_err(Error::Io)?;
    let (delete, abort) = if args.no_prune {
        ("Would delete", "Would abort")
    } else {
        ("Deleted", "Aborted")
    };
    for (verb, count, what) in [
        (delete, report.deleted_deltas.len(), "static deltas"),
        (
            delete,
            report.deleted_markers.len(),
            "partial-commit markers",
        ),
        (
            abort,
            report.aborted_uploads.len(),
            "incomplete multipart uploads",
        ),
    ] {
        if count != 0 {
            writeln!(out, "{verb} {count} {what}").map_err(Error::Io)?;
        }
    }
    out.flush().map_err(Error::Io)?;
    if let Some(holder) = &report.broken_lock {
        eprintln!("warning: removed the writer lock of {holder}");
    }
    Ok(())
}

/// Prints the report of a fsck of a bucket repository: the counts unless
/// `quiet` is set, and each action of the repair, on standard output, and
/// each finding on standard error.
///
/// A failed write, for example on a full device, gives [`Error::Io`], and
/// `main` prints the error line and exits 1.
#[cfg(feature = "s3")]
fn print_bucket_fsck(report: &ostrya::bucket::BucketFsckReport, quiet: bool) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if !quiet {
        writeln!(out, "Listed {} objects", report.objects_listed).map_err(Error::Io)?;
        writeln!(
            out,
            "Checked {} commits and {} objects, {} bytes",
            report.commits_checked, report.objects_checked, report.bytes_read
        )
        .map_err(Error::Io)?;
        writeln!(
            out,
            "{} objects not reached by a commit",
            report.objects_unreached
        )
        .map_err(Error::Io)?;
        if !report.commits_partial.is_empty() {
            writeln!(out, "{} partial commits", report.commits_partial.len()).map_err(Error::Io)?;
        }
    }
    out.flush().map_err(Error::Io)?;
    {
        // One buffer for all the lines: standard error has no buffer of its
        // own.
        let mut err = std::io::BufWriter::new(std::io::stderr().lock());
        for finding in &report.findings {
            if finding.error {
                writeln!(err, "{finding}")
            } else {
                writeln!(err, "note: {finding}")
            }
            .map_err(Error::Io)?;
        }
        err.flush().map_err(Error::Io)?;
    }
    let with_refs = |commit: &ostrya::Checksum, refs: &[String]| {
        if refs.is_empty() {
            commit.to_string()
        } else {
            format!("{commit} ({})", refs.join(", "))
        }
    };
    for (commit, refs) in &report.marked_partial {
        writeln!(
            out,
            "Marking commit as partial: {}",
            with_refs(commit, refs)
        )
        .map_err(Error::Io)?;
    }
    for commit in &report.cleared_partial {
        writeln!(out, "Deleted the partial-commit marker of commit {commit}").map_err(Error::Io)?;
    }
    for key in &report.deleted {
        writeln!(out, "Deleted {key}").map_err(Error::Io)?;
    }
    for (commit, refs) in &report.deleted_ref_targets {
        writeln!(
            out,
            "Deleted the commit object of a ref: {}",
            with_refs(commit, refs)
        )
        .map_err(Error::Io)?;
    }
    out.flush().map_err(Error::Io)?;
    if let Some(holder) = &report.broken_lock {
        eprintln!("warning: removed the writer lock of {holder}");
    }
    Ok(())
}

/// Deletes the trusted keyring and then the configuration section of a remote.
///
/// Both steps run under one update guard. The section is looked up first in
/// the configuration read at open, so an absent section takes no lock. When
/// the guard is taken, the library looks up the section again in the files on
/// disk, and removes it from the file that holds it. A failure between the
/// two steps leaves the section with no keyring, and never a keyring with no
/// section.
async fn remote_delete(repo: &Repo, nested: &str, args: RemoteDeleteArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    if !ostrya::valid_remote_name(name) {
        exit_error(&format!("Invalid remote name {name}"));
    }
    let absent = || -> Result<()> {
        if args.if_exists {
            return Ok(());
        }
        exit_error(&format!("Remote \"{name}\" not found"));
    };
    if repo.config().section::<remote::Group>(name).is_none() {
        return absent();
    }
    let guard = repo.begin_update().await?;
    let deleted = guard.delete_remote(name).await;
    let finished = guard.finish().await;
    match deleted {
        Err(Error::RemoteNotFound(_)) => {
            finished?;
            absent()
        }
        deleted => deleted.and(finished),
    }
}

/// Lists the configured remote names, sorted by name.
///
/// Under `-u`, the URL follows each name. The names are padded to the length
/// of the longest name in the list plus two, counted in bytes, so the URLs
/// line up. A remote that states no `url` stops the listing at its turn. The
/// names before it stay printed.
fn remote_list(repo: &Repo, args: &RemoteListArgs) -> Result<()> {
    let config = repo.config();
    let mut sections: Vec<(&str, Section<'_, remote::Group>)> = config
        .sections::<remote::Group>()
        .map(|section| (section.name(), section))
        .collect();
    sections.sort_unstable_by_key(|(name, _)| *name);
    let width = sections
        .iter()
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or(0)
        + 2;
    for (name, section) in sections {
        if !args.show_urls {
            println!("{name}");
            continue;
        }
        let padding = " ".repeat(width - name.len());
        println!("{name}{padding}{}", remote_url(&section, name)?);
    }
    Ok(())
}

/// Prints the URL of one remote.
fn remote_show_url(repo: &Repo, nested: &str, args: &RemoteNameArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    let section = remote_section(repo, name);
    println!("{}", remote_url(&section, name)?);
    Ok(())
}

/// Returns the summary that a remote publishes, with the endpoint overrides
/// `overrides`.
///
/// The caller checked that the remote exists. If the remote publishes no
/// summary, the process exits with the refusal of the `ostree` command.
/// `absent` is the message for the subcommand that asks.
async fn fetch_remote_summary(
    repo: &Repo,
    name: &str,
    absent: &str,
    overrides: ostrya::endpoint::EndpointOverrides,
) -> Result<Summary> {
    let (bytes, _signature) = repo.remote_fetch_summary_with(name, overrides).await?;
    let Some(bytes) = bytes else {
        exit_error(absent);
    };
    Summary::parse(&bytes)
}

/// Lists the refs in the summary of a remote, each with the prefix of the
/// remote.
async fn remote_refs(repo: &Repo, nested: &str, args: RemoteRefsArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    require_remote(repo, name);
    #[cfg(feature = "s3")]
    let overrides = args.s3.pull_overrides(
        name,
        ostrya::endpoint::pull_address_kind(Some(repo.config()), name, None),
    );
    #[cfg(not(feature = "s3"))]
    let overrides = ostrya::endpoint::EndpointOverrides::default();
    let summary = fetch_remote_summary(
        repo,
        name,
        "Remote refs not available; server has no summary file",
        overrides,
    )
    .await?;
    for entry in &summary.refs {
        if args.revision {
            println!("{name}:{}\t{}", entry.name, entry.commit.to_hex());
        } else {
            println!("{name}:{}", entry.name);
        }
    }
    Ok(())
}

/// Writes the summary of the bucket repository of a remote or of an address,
/// for `ostrya remote summary -u`.
///
/// `repo` is `None` for an address. The signers come from the signing
/// options, with the checks of `ostrya summary -u`, before any request. The
/// refusal of `--keys-file` under the gpg engine and the refusal of a key
/// file with no key name the options of this command. A writer lock that `--break-lock` removed gives one warning
/// line on standard error, also before the error of a signed update whose
/// `summary` and `summary.sig` can fail to match.
#[cfg(feature = "s3")]
async fn remote_summary_update(
    repo: Option<&Repo>,
    nested: &str,
    args: RemoteSummaryArgs,
) -> Result<()> {
    let target = remote_operand(nested, args.name.as_deref());
    let signers = summary_signers(&SummarySigning {
        gpg_sign: &args.gpg_sign,
        sign: &args.sign,
        key_types: &args.key_types,
        keys_file: &args.keys_file,
        key_id: &[],
        gpg_homedir: args.gpg_homedir.as_deref(),
        x509_chain: &args.x509_chain,
        x509_crl: &args.x509_crl,
        remote: true,
    })
    .await?;
    let endpoint = ostrya::endpoint::resolve_bucket(repo, target, args.s3.into_overrides()).await?;
    let mut opts = ostrya::bucket::BucketSummaryOptions::default();
    opts.summary_signers = signers.into_iter().map(Arc::from).collect();
    opts.last_modified = args.last_modified;
    opts.break_lock = args.break_lock;
    let bucket = ostrya::bucket::BucketRepo::open(&endpoint).await?;
    // A signed update whose summary and summary.sig can fail to match gives
    // the warning of a removed lock, then the error line.
    let report = match bucket.update_summary(&opts).await {
        Ok(report) => report,
        Err(e) => {
            if let Error::BucketSummaryIncomplete { report, .. } = &e
                && let Some(holder) = &report.broken_lock
            {
                eprintln!("warning: removed the writer lock of {holder}");
            }
            return Err(e);
        }
    };
    if let Some(holder) = &report.broken_lock {
        eprintln!("warning: removed the writer lock of {holder}");
    }
    Ok(())
}

/// Reports the summary of a remote.
///
/// The output is the raw variant, the metadata keys, one metadata value, or
/// the summary report.
async fn remote_summary(repo: &Repo, nested: &str, args: RemoteSummaryArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    require_remote(repo, name);
    #[cfg(feature = "s3")]
    let overrides = args.s3.pull_overrides(
        name,
        ostrya::endpoint::pull_address_kind(Some(repo.config()), name, None),
    );
    #[cfg(not(feature = "s3"))]
    let overrides = ostrya::endpoint::EndpointOverrides::default();
    let (bytes, _) = repo.remote_fetch_summary_with(name, overrides).await?;
    let Some(bytes) = bytes else {
        exit_error("Remote server has no summary file");
    };
    print_summary_document(
        &bytes,
        args.raw,
        // `remote summary` has no view switch, and the report is its fallback.
        false,
        args.list_metadata_keys,
        args.print_metadata_key.as_deref(),
    )
}

/// Reports one summary document under the read options.
///
/// The options take the precedence of the `ostree` command: the raw variant,
/// the report, the metadata keys, and then one metadata value. With none of
/// them, the command writes the report.
///
/// The output goes through one [`ReportOut`], so a closed pipe ends the output
/// with exit 0. Each other write error, also one at the last flush, gives
/// [`Error::Io`].
fn print_summary_document(
    bytes: &[u8],
    raw: bool,
    view: bool,
    list_metadata_keys: bool,
    print_metadata_key: Option<&str>,
) -> Result<()> {
    use std::io::Write;
    let mut out = ReportOut::lock();
    if raw {
        let ty = parse_type(SUMMARY_SIGNATURE)?;
        let value = from_bytes(&ty, bytes).map_err(|err| Error::InvalidFormat(err.to_string()))?;
        // The text form renders the converted tree, so the code drops the
        // source tree before it builds the text.
        let converted = value.byteswapped();
        drop(value);
        writeln!(out, "{}", variant_text(&ty, &converted)?)?;
        return Ok(out.flush()?);
    }
    if !view {
        // The key listing and one value by name report only the metadata
        // dict, so the ref list stays undecoded.
        if list_metadata_keys {
            print_sorted_keys(&mut out, &Summary::parse_metadata(bytes)?)?;
            return Ok(out.flush()?);
        }
        if let Some(key) = print_metadata_key {
            let metadata = Summary::parse_metadata(bytes)?;
            let Some(value) = metadata.dict_get(key) else {
                exit_error(&format!("No such metadata key '{key}'"));
            };
            // The raw reports convert the big-endian fields as stored, so a
            // value read by name shows the number that the field states. The
            // lookup comes before the conversion, so only one value is
            // converted, and not the full dict.
            print_metadata_value(&mut out, &value.byteswapped(), false)?;
            return Ok(out.flush()?);
        }
    }
    print_summary_report(&mut out, &Summary::parse(bytes)?)?;
    Ok(out.flush()?)
}

/// Reports a summary as the `ostree` command does.
///
/// The report holds:
///
/// 1. each ref of field 0
/// 2. the refs of each collection in the collection map
/// 3. the global metadata, in the order of the summary
fn print_summary_report(out: &mut impl std::io::Write, summary: &Summary) -> Result<()> {
    let collection_id = summary
        .metadata_value("ostree.summary.collection-id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    for entry in &summary.refs {
        print_summary_ref(
            out,
            collection_id.as_deref(),
            &entry.name,
            entry.commit_size,
            &entry.commit.to_hex(),
            &entry.metadata,
        )?;
    }
    print_collection_map_refs(out, summary)?;
    for entry in summary.metadata.as_array().unwrap_or_default() {
        let Some((key, value)) = dict_entry(entry) else {
            continue;
        };
        print_summary_metadata(out, key, value)?;
    }
    Ok(())
}

/// The type of the `ostree.summary.collection-map` value.
const COLLECTION_MAP_TYPE: &str = "a{sa(s(taya{sv}))}";

/// Reports the refs that `ostree.summary.collection-map` lists.
///
/// The report reads the map as the `ostree` command reads it for its report.
/// A value of a different type lists no refs. If a commit checksum is not 32
/// bytes, the report names its length in place of the hex. The map reaches a
/// summary through `summary -m` in both commands, so the report does not
/// refuse a map of a different shape.
fn print_collection_map_refs(out: &mut impl std::io::Write, summary: &Summary) -> Result<()> {
    let Some((ty, map)) = summary
        .metadata
        .dict_get("ostree.summary.collection-map")
        .and_then(Value::as_variant)
    else {
        return Ok(());
    };
    if *ty != parse_type(COLLECTION_MAP_TYPE)? {
        return Ok(());
    }
    for collection in map.as_array().unwrap_or_default() {
        let Some([Value::Str(id), Value::Array(refs)]) = collection.as_tuple() else {
            continue;
        };
        for entry in refs {
            let Some([Value::Str(name), Value::Tuple(inner)]) = entry.as_tuple() else {
                continue;
            };
            let [Value::U64(size), Value::Bytes(checksum), metadata] = inner.as_slice() else {
                continue;
            };
            let commit = match <[u8; 32]>::try_from(checksum.as_slice()) {
                Ok(raw) => Checksum::from_bytes(raw).to_hex(),
                Err(_) => format!("Invalid checksum of length {} expected 32", checksum.len()),
            };
            print_summary_ref(out, Some(id), name, *size, &commit, metadata)?;
        }
    }
    Ok(())
}

/// Reports one ref of a summary.
///
/// The report gives the name, the commit size, the commit checksum, and the
/// metadata of the ref in the summary. If a repository states a collection id,
/// each of its refs shows as a `(collection, ref)` pair.
fn print_summary_ref(
    out: &mut impl std::io::Write,
    collection_id: Option<&str>,
    name: &str,
    commit_size: u64,
    commit: &str,
    metadata: &Value,
) -> Result<()> {
    match collection_id {
        Some(collection) => writeln!(out, "* ({collection}, {name})")?,
        None => writeln!(out, "* {name}")?,
    }
    writeln!(out, "    Latest Commit ({commit_size} bytes):")?;
    writeln!(out, "      {commit}")?;
    for member in metadata.as_array().unwrap_or_default() {
        let Some((key, value)) = dict_entry(member) else {
            continue;
        };
        let label = label_for(REF_LABELS, key);
        match (key, value.as_variant()) {
            ("ostree.commit.timestamp", Some((_, inner))) => {
                let seconds = inner.as_u64().unwrap_or_default().swap_bytes();
                writeln!(out, "    {label}: {}", format_iso_utc(seconds))?;
            }
            (_, Some((_, Value::Str(text)))) => writeln!(out, "    {label}: {text}")?,
            (_, Some((ty, inner))) => {
                writeln!(out, "    {label}: {}", unannotated_text(ty, inner)?)?;
            }
            (_, None) => {}
        }
    }
    writeln!(out)?;
    Ok(())
}

/// Reports one global metadata entry.
///
/// Each key that the format defines has a label and its own form. Each other
/// key prints its name and its value in the text form, with no type
/// annotation.
fn print_summary_metadata(out: &mut impl std::io::Write, key: &str, value: &Value) -> Result<()> {
    let labeled = SUMMARY_LABELS.iter().any(|(name, _)| *name == key);
    let label = label_for(SUMMARY_LABELS, key);
    let Some((ty, inner)) = value.as_variant() else {
        return Ok(());
    };
    match key {
        "ostree.summary.last-modified" | "ostree.summary.expires" => {
            let seconds = inner.as_u64().unwrap_or_default().swap_bytes();
            writeln!(out, "{label}: {}", format_iso_utc(seconds))?;
        }
        "ostree.summary.tombstone-commits" => {
            let yes = inner.as_bool().unwrap_or(false);
            writeln!(out, "{label}: {}", if yes { "Yes" } else { "No" })?;
        }
        // The refs of the map come earlier in the report, with the other refs.
        "ostree.summary.collection-map" => writeln!(out, "{label}: (printed above)")?,
        _ => match inner {
            // A labeled string prints bare. An unlabeled string keeps the
            // quotes of the text form. The delta map is read as a full value,
            // so a string stored under its key also keeps the quotes.
            Value::Str(text) if labeled && key != "ostree.static-deltas" => {
                writeln!(out, "{label}: {text}")?
            }
            _ => writeln!(out, "{label}: {}", unannotated_text(ty, inner)?)?,
        },
    }
    Ok(())
}

/// Returns the label that a report gives `key`.
///
/// If the format defines no label, the label is the key itself. A labeled key
/// has its name in parentheses after the label.
fn label_for(labels: &[(&str, &str)], key: &str) -> String {
    match labels.iter().find(|(name, _)| *name == key) {
        Some((_, label)) => format!("{label} ({key})"),
        None => key.to_owned(),
    }
}

/// Returns one `a{sv}` entry as a key and the variant that it holds.
fn dict_entry(entry: &Value) -> Option<(&str, &Value)> {
    let fields = entry.as_tuple()?;
    Some((fields.first()?.as_str()?, fields.get(1)?))
}

/// Formats a value in the GVariant text form with no type annotation.
///
/// A report that names the value itself uses this form.
fn unannotated_text(ty: &Type, value: &Value) -> Result<String> {
    to_text_unannotated(ty, value).map_err(|err| Error::InvalidFormat(err.to_string()))
}

/// The first and the last second that a summary report shows as a date.
///
/// These are the start of year 1 and the end of year 9999, in seconds from
/// the Unix epoch.
const REPORT_INSTANT_RANGE: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;

/// Formats a timestamp as a summary report shows it.
///
/// The form is UTC, `YYYY-MM-DDTHH:MM:SS+00`, with no padding on the year.
/// The field is read as a signed count of seconds. An instant outside the
/// years 1 to 9999 shows as `invalid`.
///
/// # Divergence
///
/// The `ostree` command shows the same instant in the time zone of the host.
/// This is a recorded divergence.
fn format_iso_utc(timestamp: u64) -> String {
    let seconds = timestamp as i64;
    if !REPORT_INSTANT_RANGE.contains(&seconds) {
        return "invalid".to_owned();
    }
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);
    format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00")
}

/// Reads the key streams of an import: standard input if `stdin` is set, and
/// else each file of `paths`. Each source is one stream.
///
/// The streams together are at most [`MAX_KEYRING`] bytes. Each read stops
/// one byte after the limit, and a larger input is refused before the import
/// takes a lock.
#[cfg(feature = "gpg")]
fn read_keyrings(stdin: bool, paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    if stdin {
        let mut stream = Vec::new();
        let mut bounded = std::io::Read::take(std::io::stdin().lock(), MAX_KEYRING + 1);
        std::io::Read::read_to_end(&mut bounded, &mut stream)?;
        if stream.len() as u64 > MAX_KEYRING {
            return Err(keyring_over_ceiling());
        }
        return Ok(vec![stream]);
    }
    let mut remaining = MAX_KEYRING;
    let mut keys = Vec::new();
    for path in paths {
        let stream = read_keyring_file(path, remaining)?;
        remaining -= stream.len() as u64;
        keys.push(stream);
    }
    Ok(keys)
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
fn read_keyrings(_: bool, _: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    Err(unsupported_type("gpg"))
}

/// Reads a keyring file of at most `remaining` bytes.
///
/// A file that does not open or read is refused in the words of the `ostree`
/// command. The read stops one byte after `remaining`, and a larger file is
/// refused.
#[cfg(feature = "gpg")]
fn read_keyring_file(path: &Path, remaining: u64) -> Result<Vec<u8>> {
    let refuse = |err: std::io::Error| -> Error {
        exit_error(&format!(
            "Error opening file {}: {}",
            path.display(),
            io_reason(&err)
        ))
    };
    let file = std::fs::File::open(path).map_err(refuse)?;
    let size = file
        .metadata()
        .map_or(0, |meta| meta.len())
        .min(remaining + 1);
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let mut bounded = std::io::Read::take(file, remaining + 1);
    std::io::Read::read_to_end(&mut bounded, &mut bytes).map_err(refuse)?;
    if bytes.len() as u64 > remaining {
        return Err(keyring_over_ceiling());
    }
    Ok(bytes)
}

/// Returns the refusal of key input over [`MAX_KEYRING`], in the words of the
/// library.
#[cfg(feature = "gpg")]
fn keyring_over_ceiling() -> Error {
    Error::Signature(format!(
        "the keyring to import is over the {MAX_KEYRING}-byte ceiling"
    ))
}

/// Imports keys into the trusted keyring of a remote.
async fn remote_gpg_import(repo: &Repo, nested: &str, args: RemoteGpgImportArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    if !args.keyring.is_empty() && args.stdin {
        exit_with_nested_error(
            "remote",
            nested,
            "--keyring and --stdin are mutually exclusive",
        );
    }
    // The key sources are read before the remote is looked up, in the order
    // of the `ostree` command. A `--keyring` that names no file is reported
    // also for a remote that the configuration does not describe.
    let keys = read_keyrings(args.stdin, &args.keyring)?;
    // Only this subcommand prefixes its refusal of an unknown remote. The
    // message of the `ostree` command has the same prefix.
    if repo.config().section::<remote::Group>(name).is_none() {
        exit_error(&format!("GPG: Remote \"{name}\" not found"));
    }
    if keys.iter().all(Vec::is_empty) {
        exit_error("No keys to import; pass --keyring or --stdin");
    }
    let streams: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    let imported = gpg_import(repo, name, &streams, &args.key_ids).await?;
    report_gpg_import(imported, name);
    Ok(())
}

/// Prints what an import added, in the words of the `ostree` command.
///
/// The count is the number of keys that the keyring did not already hold.
fn report_gpg_import(imported: usize, remote: &str) {
    let keys = if imported == 1 { "key" } else { "keys" };
    println!("Imported {imported} GPG {keys} to remote \"{remote}\"");
}

/// Lists the keys in the trusted keyring of a remote.
async fn remote_gpg_list_keys(repo: &Repo, nested: &str, args: &RemoteNameArgs) -> Result<()> {
    let name = remote_operand(nested, args.name.as_deref());
    require_remote(repo, name);
    for key in gpg_list_keys(repo, name).await? {
        println!("Key: {}", key.fingerprint);
        if let Some(created) = key.created {
            println!("  Created: {}", format_utc(created));
        }
        for uid in &key.user_ids {
            println!("  UID: {uid}");
        }
    }
    Ok(())
}

/// Imports the streams of `keys` into the trusted keyring of `remote`.
///
/// The result is the number of new keys.
#[cfg(feature = "gpg")]
async fn gpg_import(
    repo: &Repo,
    remote: &str,
    keys: &[&[u8]],
    key_ids: &[String],
) -> Result<usize> {
    repo.gpg_import_keys(remote, keys, key_ids).await
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
async fn gpg_import(_: &Repo, _: &str, _: &[&[u8]], _: &[String]) -> Result<usize> {
    Err(unsupported_type("gpg"))
}

/// Returns the keys in the trusted keyring of `remote`.
#[cfg(feature = "gpg")]
async fn gpg_list_keys(repo: &Repo, remote: &str) -> Result<Vec<ostrya::GpgKey>> {
    repo.gpg_list_keys(remote).await
}

/// Returns an error, because this build has no gpg engine.
#[cfg(not(feature = "gpg"))]
async fn gpg_list_keys(_: &Repo, _: &str) -> Result<Vec<GpgKeyStub>> {
    Err(unsupported_type("gpg"))
}

/// A stand-in for the GPG key record in a build without the gpg engine.
///
/// With it, the code of the listing compiles under each feature set.
#[cfg(not(feature = "gpg"))]
struct GpgKeyStub {
    fingerprint: String,
    created: Option<u64>,
    user_ids: Vec<String>,
}

/// Formats a timestamp as the `Date:` line of the commit report shows it.
///
/// The form is UTC, `YYYY-MM-DD HH:MM:SS +0000`. The stored field is
/// unsigned, and a pre-epoch instant is in its two's-complement form. As a
/// result, the field is read as a signed count of seconds, as in the `ostree`
/// command.
fn format_utc(timestamp: u64) -> String {
    let seconds = timestamp as i64;
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} +0000")
}

/// Returns the civil date `days` days after 1970-01-01.
///
/// This is the inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Reads one `--retain-branch-depth` value: a branch name, `=`, and a depth.
///
/// The value splits at its first `=`, so a branch name with a `=` cannot be
/// given. The `ostree` command does the same. The depth is a decimal integer
/// with an optional leading `-`.
///
/// # Divergence
///
/// `ostree` reads a leading run of digits and drops the rest of the string.
/// ostrya refuses a value that its reader does not accept. This is a recorded
/// divergence.
fn parse_retain_branch_depth(value: &str) -> std::result::Result<(String, i32), String> {
    let Some((branch, depth)) = value.split_once('=') else {
        return Err(format!("Invalid value {value}, must specify BRANCH=DEPTH"));
    };
    let body = depth.strip_prefix('-').unwrap_or(depth);
    let held = !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit());
    match held.then(|| depth.parse::<i32>().ok()).flatten() {
        Some(depth) => Ok((branch.to_owned(), depth)),
        None => Err(format!("Invalid depth {depth}")),
    }
}

/// Reads a value of `--only-branch` or a BRANCH of `--retain-branch-depth` as
/// the ref that the prune selects.
///
/// A value that is not the text of a ref, such as `main^` or an empty BRANCH,
/// gives the local ref of the text. The prune refuses such a value of
/// `--only-branch`, because the ref fails the ref-name rule. No ref of a
/// repository has that name, so such a BRANCH of `--retain-branch-depth`
/// selects nothing.
fn branch_ref(text: &str) -> Ref {
    text.parse().unwrap_or_else(|_| Ref::local(text))
}

/// The units for a byte count of 1000 or more in a prune totals line.
const SIZE_UNITS: [&str; 6] = ["kB", "MB", "GB", "TB", "PB", "EB"];

/// The character between a quantity and its unit in the totals line.
///
/// This is U+00A0 NO-BREAK SPACE.
const NO_BREAK_SPACE: char = '\u{a0}';

/// Formats a byte count as the totals line shows it.
///
/// - Less than 1000 bytes: the count, a space, and the word `byte` or
///   `bytes`.
/// - 1000 bytes or more: a decimal (SI) quantity with one fractional digit, a
///   no-break space, and the unit.
///
/// The byte count selects the unit, and the rounded value does not. As a
/// result, 999999 shows as `1000.0 kB`.
fn format_size(bytes: u64) -> String {
    if bytes < 1000 {
        let word = if bytes == 1 { "byte" } else { "bytes" };
        return format!("{bytes} {word}");
    }
    let count = bytes as f64;
    let mut value = count / 1000.0;
    let mut unit = SIZE_UNITS[0];
    for (index, name) in SIZE_UNITS.iter().enumerate() {
        let divisor = 1000f64.powi(index as i32 + 1);
        if count / divisor < 1.0 {
            break;
        }
        value = count / divisor;
        unit = name;
    }
    format!("{value:.1}{NO_BREAK_SPACE}{unit}")
}

/// Prunes the objects that no ref reaches, and prints the totals.
async fn prune(repo: Repo, args: PruneArgs) -> Result<()> {
    // The refusals that follow come in the order of the `ostree` command. The
    // order is the option pair, the `--static-deltas-only` requirement, the
    // date, each `--retain-branch-depth` value, `--delete-commit`, and then
    // each `--only-branch` value. This function resolves `--delete-commit` as
    // a revision. `Repo::prune` reads each `--only-branch` value as a ref
    // before it takes the lock. No refusal writes, so a refusal leaves the
    // repository as it was.
    if args.no_prune && args.delete_commit.is_some() {
        exit_error("Cannot specify both --delete-commit and --no-prune");
    }
    if args.static_deltas_only && args.delete_commit.is_none() {
        exit_error("--static-deltas-only requires --delete-commit");
    }
    let keep_younger_than = match args.keep_younger_than.as_deref() {
        Some(text) => match parse_timestamp(text) {
            Some(seconds) => Some(seconds),
            None => exit_error(&format!("Could not parse '{text}'")),
        },
        None => None,
    };
    let mut retain_branch_depth = Vec::new();
    for value in &args.retain_branch_depth {
        match parse_retain_branch_depth(value) {
            Ok(entry) => retain_branch_depth.push(entry),
            Err(message) => exit_error(&message),
        }
    }
    let delete_commit = match args.delete_commit.as_deref() {
        Some(rev) => Some(resolve(&repo, rev).await?),
        None => None,
    };
    let mut only_branch = Vec::with_capacity(args.only_branch.len());
    for value in &args.only_branch {
        only_branch.push(branch_ref(value));
    }
    let retain_branch_depth: Vec<_> = retain_branch_depth
        .into_iter()
        .map(|(branch, depth)| (branch_ref(&branch), depth))
        .collect();
    let mut opts = PruneOptions {
        refs_only: args.refs_only,
        depth: args.depth,
        no_prune: args.no_prune,
        delete_commit,
        keep_younger_than,
        only_branch,
        retain_branch_depth,
        commit_only: args.commit_only,
        static_deltas_only: args.static_deltas_only,
        ..PruneOptions::default()
    };
    // `[ex-ostrya] gc-weak-references` marks the refs that it selects weak.
    // Each run reads and checks the key, so a bad value refuses each prune
    // before it writes. `Repo::prune` takes a weak ref filter only with
    // `refs_only`, so the filter applies only when
    // `PruneOptions::roots_on_refs_alone` gives `true`. `refs_only` then
    // changes no root.
    if let Some(selector) = repo.config().gc_weak_references()?
        && opts.roots_on_refs_alone()
    {
        let own = repo.config().collection_id().map(str::to_owned);
        opts.refs_only = true;
        opts.weak_ref_filter = WeakRefFilter::new(move |r, _| !selector.matches(r, own.as_deref()));
    }
    // If the config of a repository sets `[core] locking` to false, the prune
    // takes no lock. The run then shares the repository with each other
    // writer. The `ostree` command writes nothing at this point, so this line
    // is a recorded divergence.
    //
    // The config reads of a prune come in this order:
    //
    // 1. `[ex-ostrya] gc-weak-references`, above, for the weak ref filter.
    // 2. `[core] locking`, here, for the warning line.
    // 3. `[core] locking` and `[core] lock-timeout-secs`, at the lock.
    // 4. `[core] tombstone-commits` and `[core] fsync`, in the run.
    //
    // The read is here, after the options are assembled.
    // `commit` reads the four `[core]` keys of its transaction at the top of
    // its function. If this read moves to the top of this function, a
    // `locking=bogus` refusal comes before the `--keep-younger-than`,
    // `--retain-branch-depth`, and `--delete-commit` refusals. That order
    // contradicts the conformance record: each config read of `prune` comes
    // after each option refusal. `Repo::prune` reads the same key again when
    // it takes the lock. This is a lookup in the config that the handle
    // already parsed, and it reads no file.
    if !repo.config().get::<repo::Locking>()? {
        eprintln!(
            "ostrya: [core] locking is false, so this prune holds no repository \
             lock. Another writer can change the repository while the prune runs."
        );
    }
    let stats = repo.prune(&opts).await.map_err(report_resolution_failure)?;
    for warning in &stats.warnings {
        eprintln!("warning: {warning}");
    }
    if args.commit_only {
        println!("Total (commit only) objects: {}", stats.total_objects);
    } else {
        println!("Total objects: {}", stats.total_objects);
    }
    if stats.pruned_objects == 0 {
        println!("No unreachable objects");
    } else if args.no_prune {
        println!(
            "Would delete: {} objects, freeing {}",
            stats.pruned_objects,
            format_size(stats.freed_bytes)
        );
    } else {
        println!(
            "Deleted {} objects, {} freed",
            stats.pruned_objects,
            format_size(stats.freed_bytes)
        );
    }
    Ok(())
}

/// The opening quote of a ref name or a collection id, U+2018.
///
/// The `ostree` command writes this quote.
const OPEN_QUOTE: char = '\u{2018}';
/// The closing quote of a ref name or a collection id, U+2019.
///
/// The `ostree` command writes this quote.
const CLOSE_QUOTE: char = '\u{2019}';
/// The word for a collection ref in a back-reference finding.
///
/// The `ostree` command writes this word. The dash is U+2013 EN DASH.
const COLLECTION_REF: &str = "Collection\u{2013}ref";

/// Checks the objects of the repository and reports the findings.
async fn fsck(repo: Repo, args: FsckArgs) -> Result<()> {
    use std::io::Write;
    let opts = FsckOptions {
        mark_partial: !args.no_mark_partial,
        mark_attachments: !args.no_mark_attachments,
        delete: args.delete,
        all: args.all,
        add_tombstones: args.add_tombstones,
        verify_bindings: args.verify_bindings,
        // The help text of the `ostree` command says that `--verify-back-refs`
        // implies `--verify-bindings`. `ostree` runs the two checks
        // separately, so only a command line with both runs both.
        verify_back_refs: args.verify_back_refs,
    };
    let report = match repo.fsck(&opts).await {
        Ok(report) => report,
        Err(e) => exit_error(&fsck_error_text(&e)),
    };

    if !args.quiet {
        println!("Validating refs...");
        if report.reached >= FsckPhase::ValidateCollectionRefs {
            println!("Validating refs in collections...");
        }
        if report.reached >= FsckPhase::EnumerateCommits {
            println!("Enumerating commits...");
        }
        if report.reached >= FsckPhase::VerifyObjects {
            println!(
                "Verifying content integrity of {} commit objects...",
                report.commits_checked
            );
        }
    }
    // The ref resolve, the listings, and the summary ignore a ref under
    // `refs/mirrors/` of the own collection id, so each such ref gets a line
    // that is no error.
    if let Some(own) = repo.config().collection_id() {
        for name in &report.own_mirror_refs {
            println!("Ref under the own collection id, not read: refs/mirrors/{own}/{name}");
        }
    }
    // The walk runs to its end, so each finding is written plain, and the run
    // ends with one `error: ` line of its own.
    for error in &report.errors {
        eprintln!("{}", fsck_finding_line(error));
    }
    for error in &report.attachment_errors {
        eprintln!("{error}");
    }
    for commit in &report.marked_partial {
        eprintln!("Marking commit as partial: {commit}");
    }
    // If the ref, collection, or enumerate phase ended the run, the run writes
    // that condition and nothing of the object walk.
    if let Some(failure) = &report.failure {
        std::io::stdout().flush().ok();
        fsck_report_failure(failure);
    }
    for commit in &report.tombstoned {
        println!("Adding tombstone for commit {commit}");
    }
    // `--add-tombstones` suppresses the standard-output count and keeps the
    // error line.
    if report.commits_partial > 0 && !args.add_tombstones {
        println!("{} partial commits not verified", report.commits_partial);
    }

    std::io::stdout().flush().ok();
    if !report.errors.is_empty() || !report.attachment_errors.is_empty() {
        eprintln!("error: Repository corruption encountered");
        exit_process(1);
    }
    if report.commits_partial_fsck > 0 {
        eprintln!(
            "error: {} partial commits from fsck-detected corruption",
            report.commits_partial_fsck
        );
        exit_process(1);
    }
    println!(
        "object fsck of {} commits completed successfully - no errors found.",
        report.commits_checked
    );
    std::io::stdout().flush().ok();
    Ok(())
}

/// Returns the text of one finding, in the words of the `ostree` command.
///
/// A content object is named by its checksum alone, and a metadata object by
/// its `<checksum>.<type>` form. Each finding names the commits that reach the
/// object.
fn fsck_finding_line(error: &FsckError) -> String {
    let object = error.object;
    let subject = if object.ty == ObjectType::File {
        format!("content object {}", object.checksum)
    } else {
        format!("{}.{}", object.checksum, object.ty.type_str())
    };
    let detail = match &error.kind {
        FsckErrorKind::Missing => {
            return format!(
                "Object missing in commits {}: {}.{}",
                fsck_commit_list(&error.in_commits),
                object.checksum,
                object.ty.type_str(),
            );
        }
        FsckErrorKind::ChecksumMismatch { actual } => format!(
            "Corrupted {} object; checksum expected='{}' actual='{actual}'",
            object.ty.type_str(),
            object.checksum,
        ),
        FsckErrorKind::Corrupt(detail) => detail.clone(),
    };
    if error.in_commits.is_empty() {
        return format!("fsck {subject}: {detail}");
    }
    format!(
        "In commits {}: fsck {subject}: {detail}",
        fsck_commit_list(&error.in_commits)
    )
}

/// Returns the commits that a finding names, separated by a comma and a space.
///
/// The library gives the commits sorted, and ostrya writes them in that order.
/// The `ostree` command writes them in the order of its hash container. This
/// is a recorded divergence.
fn fsck_commit_list(commits: &[Checksum]) -> String {
    commits
        .iter()
        .map(|c| c.to_hex())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the condition that ended the run, and exits 1.
fn fsck_report_failure(failure: &FsckFailure) -> ! {
    match failure {
        FsckFailure::RefTarget {
            ref_name,
            commit,
            removed,
        } => {
            if !removed {
                eprintln!("Object missing: {commit}.commit");
            }
            exit_error(&format!(
                "Loading commit for ref {ref_name}: No such metadata object {commit}.commit"
            ));
        }
        FsckFailure::MissingDirTree(checksum) => {
            exit_error(&format!("No such metadata object {checksum}.dirtree"))
        }
        FsckFailure::Binding(binding) => exit_error(&fsck_binding_text(binding)),
    }
}

/// Returns the text of one binding finding, in the words of the `ostree`
/// command.
///
/// The quotes are U+2018 and U+2019, and the dash in `Collection-ref` is
/// U+2013, as `ostree` writes them.
fn fsck_binding_text(error: &FsckBindingError) -> String {
    let commit = error.commit;
    match &error.kind {
        FsckBindingErrorKind::RefNotBound { ref_name, bindings } => {
            let listed = if bindings.is_empty() {
                "no refs".to_owned()
            } else {
                bindings
                    .iter()
                    .map(|name| format!("{OPEN_QUOTE}{name}{CLOSE_QUOTE}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let named = format!("{OPEN_QUOTE}{ref_name}{CLOSE_QUOTE}");
            format!(
                "Commit {commit}: Commit has no requested ref {named} in ref binding metadata ({listed})"
            )
        }
        FsckBindingErrorKind::CollectionMismatch { bound, found_under } => {
            let bound = format!("{OPEN_QUOTE}{bound}{CLOSE_QUOTE}");
            let under = format!("{OPEN_QUOTE}{found_under}{CLOSE_QUOTE}");
            format!(
                "Commit {commit}: Commit has collection ID {bound} in collection binding metadata, while the remote it came from has collection ID {under}"
            )
        }
        FsckBindingErrorKind::BackRefMissing { ref_name } => {
            let named = format!("{OPEN_QUOTE}{ref_name}{CLOSE_QUOTE}");
            format!("Ref {named} in bindings for commit {commit} does not exist")
        }
        FsckBindingErrorKind::BackRefMismatch { ref_name } => {
            let named = format!("{OPEN_QUOTE}{ref_name}{CLOSE_QUOTE}");
            format!("Ref {named} in bindings for commit {commit} does not resolve to that commit")
        }
        FsckBindingErrorKind::BackCollectionRefMissing {
            collection_id,
            ref_name,
        } => format!(
            "{COLLECTION_REF} ({collection_id}, {ref_name}) in bindings for commit {commit} does not exist"
        ),
        FsckBindingErrorKind::BackCollectionRefMismatch {
            collection_id,
            ref_name,
        } => format!(
            "{COLLECTION_REF} ({collection_id}, {ref_name}) in bindings for commit {commit} does not resolve to that commit"
        ),
    }
}

/// Returns the text of an error that ends the command.
///
/// If the condition is the same in both commands, the text uses the words of
/// the `ostree` command. A referenced object that the store cannot supply
/// gets the `No such metadata object` sentence of `ostree`.
fn fsck_error_text(error: &Error) -> String {
    match error {
        Error::ObjectNotFound { checksum, ty } => {
            format!("No such metadata object {checksum}.{}", ty.type_str())
        }
        other => other.to_string(),
    }
}

/// One `REV_OR_DIR` argument, read by the rule of [`diff_side_is_directory`].
enum DiffArgSide {
    /// A commit that the argument resolved to.
    Commit(Checksum),
    /// A directory on the file system.
    Directory(PathBuf),
}

impl DiffArgSide {
    /// Returns the library side that this argument names.
    fn as_side(&self) -> DiffSide<'_> {
        match self {
            DiffArgSide::Commit(checksum) => DiffSide::Commit(checksum),
            DiffArgSide::Directory(path) => DiffSide::Directory(path),
        }
    }

    /// Returns `true` if the argument names a directory.
    ///
    /// This decides how a path of this side prints.
    fn is_directory(&self) -> bool {
        matches!(self, DiffArgSide::Directory(_))
    }
}

/// Returns `true` if a `REV_OR_DIR` argument names a directory.
///
/// An argument that starts with `/` or with `./` names a directory. Each
/// other argument names a revision. The rule reads only the spelling, so an
/// existing directory given as a relative path without `./` is read as a
/// revision.
fn diff_side_is_directory(argument: &str) -> bool {
    argument.starts_with('/') || argument.starts_with("./")
}

/// Reads one `REV_OR_DIR` argument.
async fn diff_arg_side(repo: &Repo, argument: &str) -> Result<DiffArgSide> {
    if diff_side_is_directory(argument) {
        Ok(DiffArgSide::Directory(PathBuf::from(argument)))
    } else {
        Ok(DiffArgSide::Commit(resolve(repo, argument).await?))
    }
}

/// Returns the commit of one argument for `--stats`.
///
/// A side of the path block that names a commit gives that commit. Each other
/// argument resolves as a revision, whatever its spelling.
async fn diff_stats_commit(
    repo: &Repo,
    argument: &str,
    side: Option<&DiffArgSide>,
) -> Result<Checksum> {
    match side {
        Some(DiffArgSide::Commit(checksum)) => Ok(*checksum),
        _ => resolve(repo, argument).await,
    }
}

/// Returns the character that a change prints.
fn diff_prefix(change: DiffChange) -> char {
    match change {
        DiffChange::Added => 'A',
        DiffChange::Removed => 'D',
        DiffChange::Modified => 'M',
    }
}

/// Prints the differences between two revisions or directories.
///
/// With `--stats`, the command prints the object statistics of two commits. It
/// prints the path block before them, and only with `--fs-diff`.
async fn diff(repo: Repo, name: &str, args: DiffArgs, owner: Owner) -> Result<()> {
    let Some(first) = args.from.as_deref() else {
        exit_with_error(name, "REV must be specified");
    };
    // With one argument, the command resolves the argument to a commit C, and
    // the first side is C with `^` appended. As a result, the parent
    // condition has the resolution words that each subcommand with a revision
    // gives. The argument can be a revision chain, which takes no `^` after an
    // entry. An argument with the spelling of a directory keeps its text, and
    // the first side is that text with `^` appended.
    let (from_text, to_text) = match args.to.as_deref() {
        Some(second) => (first.to_owned(), second.to_owned()),
        None if diff_side_is_directory(first) => (format!("{first}^"), first.to_owned()),
        None => {
            let commit = resolve(&repo, first).await?.to_hex();
            (format!("{commit}^"), commit)
        }
    };

    // The block for each path is written in full before the stats pass runs.
    // A run with both writes the block and then the refusal of the stats
    // pass. The stats pass takes the commit of each side of the block.
    let mut sides = None;
    if args.fs_diff || !args.stats {
        let options = DiffOptions {
            skip_xattrs: args.no_xattrs,
            owner_uid: owner.uid,
            owner_gid: owner.gid,
        };
        let from = diff_arg_side(&repo, &from_text).await?;
        let to = diff_arg_side(&repo, &to_text).await?;
        for entry in repo.diff(from.as_side(), to.as_side(), &options).await? {
            let owning_side = match entry.change {
                DiffChange::Added => &to,
                DiffChange::Removed | DiffChange::Modified => &from,
            };
            let rendered = if owning_side.is_directory() {
                entry.path.strip_prefix('/').unwrap_or(&entry.path)
            } else {
                entry.path.as_str()
            };
            println!("{}    {rendered}", diff_prefix(entry.change));
        }
        sides = Some((from, to));
    }

    // `--stats` reads both arguments as revisions, whatever their spelling.
    if args.stats {
        let from_side = sides.as_ref().map(|(from, _)| from);
        let to_side = sides.as_ref().map(|(_, to)| to);
        let from = diff_stats_commit(&repo, &from_text, from_side).await?;
        let to = diff_stats_commit(&repo, &to_text, to_side).await?;
        let stats = repo.diff_stats(&from, &to).await?;
        println!("[A] Object Count: {}", stats.from_objects);
        println!("[B] Object Count: {}", stats.to_objects);
        println!("Common Object Count: {}", stats.common_objects);
        println!("Common Object Size: {}", format_size(stats.common_bytes));
    }
    Ok(())
}

/// Signs a commit, or verifies its signatures.
///
/// The `--sign-type` values are read first, then the COMMIT. Each key takes
/// the engine of the nearest `--sign-type` before it. A verify refuses
/// `--gpg-homedir`. A signing run refuses `--remote` and `--keys-dir`.
async fn sign(repo: Repo, name: &str, args: SignArgs) -> Result<()> {
    let engines = match args.key_types.engines(sign_type_from_name, args.verify) {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    let Some(commit_rev) = args.commit.as_deref() else {
        exit_with_error(name, "Need a COMMIT to sign or verify");
    };
    let commit = resolve(&repo, commit_rev).await?;
    if args.verify && args.gpg_homedir.is_some() {
        return Err(gpg_homedir_with_verify());
    }
    if args.verify && (!args.x509_chain.is_empty() || !args.x509_crl.is_empty()) {
        return Err(x509_without_signing());
    }
    let x509_verify =
        !args.x509_ca_file.is_empty() || !args.x509_identity.is_empty() || args.x509_eku.is_some();
    if !args.verify && x509_verify {
        return Err(x509_verify_without_verify());
    }
    if args.gpg_homedir.is_some() && !engines.names(SignType::Gpg) {
        return Err(Error::Signature(
            "--gpg-homedir applies only to the gpg engine".into(),
        ));
    }
    if args.verify {
        verify_signatures(&repo, &commit, &args, &engines).await
    } else if args.remote.is_some() {
        Err(remote_without_verify())
    } else if !args.keys_dir.is_empty() {
        Err(keys_dir_without_verify())
    } else {
        add_signatures(&repo, &commit, &args, &engines).await
    }
}

/// Returns the refusal of `--remote` in a run that does not verify.
fn remote_without_verify() -> Error {
    Error::Signature("--remote applies to --verify alone".into())
}

/// Returns the refusal of `--keys-dir` in a run that does not verify.
fn keys_dir_without_verify() -> Error {
    Error::Signature("--keys-dir applies to --verify alone".into())
}

/// Returns the refusal of `--gpg-homedir` in a run that verifies.
fn gpg_homedir_with_verify() -> Error {
    Error::Signature("--gpg-homedir applies to signing alone".into())
}

/// Updates, verifies, signs, or reads the summary of the repository.
///
/// Each mode reads the `--sign-type` values. A mode other than `--verify`
/// refuses a `--sign-type` with no key of its own, `--remote`, and
/// `--keys-dir`.
async fn summary(repo: Repo, args: SummaryArgs) -> Result<()> {
    let item = match &args.auth_group {
        Some(name) => Some(summary_auth_item(&repo, name, &args)?),
        None => None,
    };
    if args.verify {
        return summary_verify(&repo, &args).await;
    }
    if !args.x509_ca_file.is_empty() || !args.x509_identity.is_empty() || args.x509_eku.is_some() {
        return Err(x509_verify_without_verify());
    }
    if args.remote.is_some() {
        return Err(remote_without_verify());
    }
    if !args.keys_dir.is_empty() {
        return Err(keys_dir_without_verify());
    }

    if args.update {
        // An update does its work and returns. The `ostree` command writes no
        // report with it.
        return summary_update(&repo, &args).await;
    }

    let engines = match args.key_types.engines(sign_type_from_name, false) {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    // Without `-u`, nothing reads the write options. With a read option, they
    // have no effect. Alone, they cause the no-option refusal, before a
    // positional key is read.
    let reading =
        args.raw || args.view || args.list_metadata_keys || args.print_metadata_key.is_some();
    let writing =
        !args.sign.is_empty() || !args.gpg_sign.is_empty() || !args.add_metadata.is_empty();
    if !reading && writing {
        return Err(summary_nothing_to_do());
    }
    // A positional key or a `--keys-file` signs the current summary. This is
    // an ostrya extension. Signing comes before each read option. Each signer
    // is built before the first signature is written.
    if !args.key_id.is_empty() || !args.keys_file.is_empty() {
        let signing = args.signing();
        let mut x509 = X509Run::read(signing.x509_chain, signing.x509_crl)?;
        let signers = summary_extension_signers(&signing, &engines, &mut x509).await?;
        x509.finish()?;
        return repo.sign_summary_all(&signer_refs(&signers)).await;
    }
    if !args.x509_chain.is_empty() || !args.x509_crl.is_empty() {
        return Err(x509_without_signing());
    }
    if !reading {
        return Err(summary_nothing_to_do());
    }
    summary_read(&repo, &args, item.as_ref()).await
}

/// Verifies the signatures of the summary with one verifier for each engine
/// of the run, and prints the report of each engine.
///
/// The command refuses `--sign` and `--gpg-sign`, which sign a summary, and
/// `--gpg-homedir`. [`verify_engines`] skips a discovered engine that finds
/// no signature. If an engine that it reports has no valid signature, the
/// process exits 1.
async fn summary_verify(repo: &Repo, args: &SummaryArgs) -> Result<()> {
    if !args.x509_chain.is_empty() || !args.x509_crl.is_empty() {
        return Err(x509_without_signing());
    }
    if !args.sign.is_empty() || !args.gpg_sign.is_empty() {
        return Err(Error::Signature(
            "--verify takes no --sign or --gpg-sign key; give the trusted keys as KEY-ID \
             arguments or with --keys-file"
                .into(),
        ));
    }
    if args.gpg_homedir.is_some() {
        return Err(gpg_homedir_with_verify());
    }
    let engines = match args.key_types.engines(sign_type_from_name, true) {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    let keys = verify_keys(
        repo,
        &VerifySources {
            engines: &engines,
            key_id: &args.key_id,
            keys_file: &args.keys_file,
            keys_dir: &args.keys_dir,
            remote: args.remote.as_deref(),
            summary: true,
            gpg: true,
            x509_ca_file: &args.x509_ca_file,
            x509_identity: &args.x509_identity,
            x509_eku: args.x509_eku.as_deref(),
            check: X509Check::Existing,
        },
    )
    .await?;
    // The summary and its signatures are read one time. Each engine then
    // verifies the same bytes.
    let data = repo
        .read_summary()
        .await?
        .ok_or_else(|| Error::InvalidFormat("no summary to verify".into()))?;
    let dict = repo.read_summary_signature().await?;
    let context = crl_context(repo, &keys, dict.as_ref()).await?;
    report_engines(&verify_engines(&keys, &data, dict.as_ref(), &context)?);
    Ok(())
}

/// Returns the auth item of the client group `name` for `--auth-group`.
///
/// The checks of the options come first: the command refuses
/// `--auth-group` with `--verify`, with `-u`, with a signing key, and with no
/// read option. Then it reads the client groups, and refuses a group that
/// does not exist, a group with `summary=false`, and a group with more than
/// one auth item.
fn summary_auth_item(
    repo: &Repo,
    name: &str,
    args: &SummaryArgs,
) -> Result<ostrya::access::AuthItem> {
    let refuse = |why: &str| Err(Error::InvalidFormat(format!("--auth-group {why}")));
    let reading =
        args.raw || args.view || args.list_metadata_keys || args.print_metadata_key.is_some();
    let signing = !args.sign.is_empty()
        || !args.gpg_sign.is_empty()
        || !args.key_id.is_empty()
        || !args.keys_file.is_empty();
    if args.verify {
        return refuse("does not apply to --verify, which verifies `summary.sig`");
    }
    if args.update {
        return refuse("does not apply to -u, which writes the summary of each item");
    }
    if signing {
        return refuse("does not apply to a signing key");
    }
    if !reading {
        return refuse(
            "needs a read option: -v, --raw, --list-metadata-keys, or --print-metadata-key",
        );
    }
    let access = ostrya::access::ClientAccess::from_config(repo.config())?;
    let Some(group) = access.groups().iter().find(|group| group.name() == name) else {
        return refuse(&format!("names no client group '{name}'"));
    };
    if !group.summary() {
        return refuse(&format!(
            "names the client group '{name}', which has summary=false"
        ));
    }
    match group.auth() {
        [item] => Ok(item.clone()),
        items => {
            let items: Vec<String> = items.iter().map(ToString::to_string).collect();
            refuse(&format!(
                "names the client group '{name}', whose auth list holds more than one item: \
                 {}",
                items.join(";")
            ))
        }
    }
}

/// Returns the refusal for a `summary` command line that names nothing to do.
///
/// The `ostree` command uses different words for this refusal. This is a
/// recorded divergence.
fn summary_nothing_to_do() -> Error {
    Error::InvalidFormat(
        "nothing to do: pass --update, --verify, a reading option, or a signing key".into(),
    )
}

/// The signing options of a summary update: of `ostrya summary -u`, and of
/// `ostrya remote summary -u`, which has no KEY-ID.
struct SummarySigning<'a> {
    /// The `--gpg-sign` selectors.
    gpg_sign: &'a [String],
    /// The `--sign` keys.
    sign: &'a [String],
    /// The `--sign-type` values and the places of the keys among them.
    key_types: &'a KeyTypes,
    /// The `--keys-file` paths.
    keys_file: &'a [std::ffi::OsString],
    /// The positional KEY-IDs.
    key_id: &'a [String],
    /// The `--gpg-homedir` directory.
    gpg_homedir: Option<&'a Path>,
    /// The `--x509-chain` files.
    x509_chain: &'a [PathBuf],
    /// The `--x509-crl` files.
    x509_crl: &'a [PathBuf],
    /// `true` for `ostrya remote summary -u`, whose refusals name its own
    /// options.
    remote: bool,
}

impl SummaryArgs {
    /// Returns the signing options of the command line.
    fn signing(&self) -> SummarySigning<'_> {
        SummarySigning {
            gpg_sign: &self.gpg_sign,
            sign: &self.sign,
            key_types: &self.key_types,
            keys_file: &self.keys_file,
            key_id: &self.key_id,
            gpg_homedir: self.gpg_homedir.as_deref(),
            x509_chain: &self.x509_chain,
            x509_crl: &self.x509_crl,
            remote: false,
        }
    }
}

/// Regenerates the summary of each auth item and signs each one with each key
/// that the options name.
///
/// Each argument is checked before the regeneration, so a refusal leaves
/// each summary and its signature file as they were. The client groups are
/// checked after the arguments. The checks of the arguments run in the order
/// of the `ostree` command:
///
/// 1. each `-m` argument, in command-line order
/// 2. each `--gpg-sign` lookup
/// 3. each `--sign-type` value, and the key of each `--sign-type`
/// 4. each `--sign` key
/// 5. the positional and `--keys-file` keys
///
/// Each key takes the engine of the nearest `--sign-type` before it. Under
/// the gpg engine, a `--sign` key and a positional key are looked up as a
/// `--gpg-sign` selector is. The GPG signatures are written first, and the
/// `--sign` signatures after them, in one write of each signature file. Each
/// directory under `refs/mirrors/` whose name is not a collection id gets one
/// `warning:` line on standard error.
async fn summary_update(repo: &Repo, args: &SummaryArgs) -> Result<()> {
    let additional_metadata = match summary_added_metadata(&args.add_metadata) {
        Ok(entries) => entries,
        Err(message) => exit_error(&message),
    };
    let signers = summary_signers(&args.signing()).await?;

    let opts = SummaryOptions {
        last_modified: args.last_modified,
        metadata_commit_timestamp: args.metadata_commit_timestamp,
        additional_metadata,
        auth_items_only: args.client_groups,
        root_summary_only: false,
    };
    let report = repo
        .regenerate_summaries(&opts, &signer_refs(&signers))
        .await?;
    print_invalid_collection_dirs(&report.invalid_collection_dirs);
    Ok(())
}

/// Writes one `warning:` line to standard error for each directory under
/// `refs/mirrors/` whose name is not a collection id.
///
/// `names` holds the names of the directories. Each ASCII control character
/// of a name is written as its escape sequence.
fn print_invalid_collection_dirs(names: &[String]) {
    for name in names {
        let name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_control() {
                    c.escape_default().to_string()
                } else {
                    c.to_string()
                }
            })
            .collect();
        eprintln!(
            "warning: refs/mirrors/{name}: the directory name is not a collection id, and no \
             summary holds its refs"
        );
    }
}

/// Writes each summary again if `[core] auto-update-summary` is true.
///
/// A command calls this function after it changes a ref that a summary
/// lists. The key groups that `sign-summary` of `[ex-ostrya server]` names
/// sign the summaries. Each directory under `refs/mirrors/` whose name is not
/// a collection id gets one `warning:` line on standard error. The function
/// holds no state between calls and does not end the process.
async fn update_summary_if_configured(repo: &Repo) -> Result<()> {
    if let Some(report) = repo.regenerate_summaries_if_configured().await? {
        print_invalid_collection_dirs(&report.invalid_collection_dirs);
    }
    Ok(())
}

/// Returns `true` if a summary lists the ref `name`.
///
/// A summary lists each ref under `refs/heads/`, each alias, and each ref
/// under `refs/mirrors/`. It lists no remote ref.
fn summary_lists(name: &Ref) -> bool {
    !matches!(name, Ref::Remote { .. })
}

/// Returns the signers of a summary update, in the order of the signatures:
/// each `--gpg-sign` key, each `--sign` key, and then the positional and
/// `--keys-file` keys.
///
/// The steps 2 to 5 of the checks of [`summary_update`] run here, in that
/// order. Under the gpg engine, a `--sign` key and a positional key are looked
/// up as a `--gpg-sign` selector is.
async fn summary_signers(args: &SummarySigning<'_>) -> Result<Vec<Box<dyn Signer>>> {
    let homedir = args.gpg_homedir;
    let mut x509 = X509Run::read(args.x509_chain, args.x509_crl)?;
    let mut signers = match resolve_gpg_selectors(args.gpg_sign, homedir).await? {
        Ok(signers) => signers,
        Err(message) => exit_error(&message),
    };
    let engines = match args.key_types.engines(sign_type_from_name, false) {
        Ok(engines) => engines,
        Err(message) => exit_error(&message),
    };
    for (key, engine) in args.sign.iter().zip(engines.of("sign")) {
        if engine == SignType::Gpg {
            match resolve_gpg_selectors(std::slice::from_ref(key), homedir).await? {
                Ok(resolved) => signers.extend(resolved),
                Err(message) => exit_error(&message),
            }
        } else {
            match sign_api_signer(engine, key.as_bytes(), homedir, &mut x509) {
                Ok(signer) => signers.push(signer),
                Err(message) => exit_error(&message),
            }
        }
    }
    if !args.key_id.is_empty() || !args.keys_file.is_empty() {
        signers.extend(summary_extension_signers(args, &engines, &mut x509).await?);
    }
    x509.finish()?;
    Ok(signers)
}

/// Returns a borrow of each boxed signer, in order, for a batch signing call.
fn signer_refs(signers: &[Box<dyn Signer>]) -> Vec<&dyn Signer> {
    signers.iter().map(|signer| signer.as_ref()).collect()
}

/// The refusal of a read option if the repository has no `summary` file.
///
/// The `ostree` command gives `openat(summary): No such file or directory`, in
/// the form of its errno wrapper. Both commands exit 1 and write nothing to
/// standard output. This is a recorded divergence.
const SUMMARY_ABSENT: &str = "opening summary: No such file or directory";

/// Reports the local summary, or the summary of `item`.
///
/// The output is the raw variant, the report, the metadata keys, or one
/// metadata value. The precedence is that of the `ostree` command.
async fn summary_read(
    repo: &Repo,
    args: &SummaryArgs,
    item: Option<&ostrya::access::AuthItem>,
) -> Result<()> {
    let read = match item {
        Some(item) => repo.read_summary_of(item).await?,
        None => repo.read_summary().await?,
    };
    let Some(bytes) = read else {
        match item {
            Some(item) => exit_error(&format!(
                "the summary of the auth item {item} does not exist; run `ostrya summary -u`"
            )),
            None => exit_error(SUMMARY_ABSENT),
        }
    };
    print_summary_document(
        &bytes,
        args.raw,
        args.view,
        args.list_metadata_keys,
        args.print_metadata_key.as_deref(),
    )
}

/// Returns the signers of the positional keys and of each `--keys-file`, in
/// this order.
///
/// This is an ostrya extension. Each key takes its engine from `engines`. The
/// keys are read strictly, as `ostrya sign` reads them. A gpg selector is
/// looked up before the signer is returned. The gpg engine refuses
/// `--keys-file`, and a run that gives no key is refused.
async fn summary_extension_signers(
    args: &SummarySigning<'_>,
    engines: &KeyEngines,
    x509: &mut X509Run,
) -> Result<Vec<Box<dyn Signer>>> {
    let file_engines = engines.of("keys_file");
    if file_engines.contains(&SignType::Gpg) {
        let message = if args.remote {
            "gpg signing takes --gpg-sign and --sign KEY-ID arguments; --keys-file serves the \
             other engines"
        } else {
            "gpg signing takes KEY-ID arguments; --keys-file keyrings serve verify"
        };
        return Err(Error::Signature(message.into()));
    }
    let mut signers: Vec<Box<dyn Signer>> = Vec::with_capacity(args.key_id.len());
    for (key, engine) in args.key_id.iter().zip(engines.of("key_id")) {
        match engine {
            SignType::Ed25519 => signers.push(Box::new(Ed25519Signer::from_base64(key)?)),
            SignType::Spki => signers.push(spki_signer(key, x509)?),
            SignType::Gpg => {
                match resolve_gpg_selectors(std::slice::from_ref(key), args.gpg_homedir).await? {
                    Ok(resolved) => signers.extend(resolved),
                    Err(message) => exit_error(&message),
                }
            }
        }
    }
    for (path, engine) in args.keys_file.iter().zip(file_engines) {
        signers.extend(file_signers(Path::new(path), engine, x509)?);
    }
    if signers.is_empty() {
        return Err(Error::Signature(no_summary_key(args.remote).into()));
    }
    Ok(signers)
}

/// Returns the refusal of a summary signing run with no key.
///
/// `remote` is `true` for `ostrya remote summary -u`, whose refusal names its
/// own options.
fn no_summary_key(remote: bool) -> &'static str {
    if remote {
        "no signing key given; pass --sign or --keys-file"
    } else {
        "no signing key given; pass a key argument or --keys-file"
    }
}

/// Returns the spki signer of one base64 secret key, with the chains and the
/// CRLs of `x509` that it takes.
#[cfg(feature = "spki")]
fn spki_signer(key: &str, x509: &mut X509Run) -> Result<Box<dyn Signer>> {
    x509.attach(SpkiSigner::from_base64(key)?)
}

/// Returns an error, because this build has no spki engine.
#[cfg(not(feature = "spki"))]
fn spki_signer(_: &str, _: &mut X509Run) -> Result<Box<dyn Signer>> {
    Err(unsupported_type("spki"))
}

/// Returns one signer for each secret key of the key file at `path`, in the
/// order of the file, under `engine`.
///
/// An ed25519 file holds one base64 key on each line. An spki file holds PEM
/// `PRIVATE KEY` blocks. The caller refuses a gpg file before this call, and
/// a gpg file gives no signer. Each spki signer goes through
/// [`X509Run::attach`].
fn file_signers(path: &Path, engine: SignType, x509: &mut X509Run) -> Result<Vec<Box<dyn Signer>>> {
    match engine {
        SignType::Ed25519 => read_key_lines(path)?
            .iter()
            .map(|key| {
                Ed25519Signer::from_base64(key)
                    .map(|signer| Box::new(signer) as Box<dyn Signer>)
                    .map_err(Error::from)
            })
            .collect(),
        SignType::Spki => spki_file_signers(path, x509),
        SignType::Gpg => Ok(Vec::new()),
    }
}

/// Returns one spki signer for each `PRIVATE KEY` block of the key file at
/// `path`, in the order of the file.
#[cfg(feature = "spki")]
fn spki_file_signers(path: &Path, x509: &mut X509Run) -> Result<Vec<Box<dyn Signer>>> {
    spki_key_file_signers(path)?
        .into_iter()
        .map(|signer| x509.attach(signer))
        .collect()
}

/// Returns an error, because this build has no spki engine.
#[cfg(not(feature = "spki"))]
fn spki_file_signers(_: &Path, _: &mut X509Run) -> Result<Vec<Box<dyn Signer>>> {
    Err(unsupported_type("spki"))
}

/// The `--x509-chain` and `--x509-crl` files of a signing run.
///
/// [`read`](Self::read) reads each file before the first signer is built. Each
/// place that builds an spki signer of a secret key gives the signer to
/// [`attach`](Self::attach). The run calls [`finish`](Self::finish) after the
/// last signer is built and before the first signature, so a refusal writes
/// nothing. A key of another engine takes no chain and no CRL.
#[derive(Default)]
struct X509Run {
    /// Each `--x509-chain`: its path, its chain, and `true` once a signer of
    /// the key of its leaf took it.
    #[cfg(feature = "spki")]
    chains: Vec<(PathBuf, X509Chain, bool)>,
    /// The CRLs of each `--x509-crl`, in command-line order.
    #[cfg(feature = "spki")]
    crls: Vec<Vec<u8>>,
    /// `true` if the run has a `--x509-crl`.
    #[cfg(feature = "spki")]
    crl_given: bool,
    /// `true` once a signer of the spki engine took the chains and the CRLs.
    #[cfg(feature = "spki")]
    spki: bool,
}

impl X509Run {
    /// Reads each `--x509-chain` file in `chains` and each `--x509-crl` file
    /// in `crls`.
    ///
    /// A chain file is a regular file of at most 1 MiB, and `X509Chain::from_pem`
    /// reads it. A CRL file is a regular file of at most 1.5 MiB, and
    /// `x509_crls` reads it. Each message names the file as
    /// `--x509-chain PATH` or `--x509-crl PATH`.
    ///
    /// The run keeps the first of two equal chains and the first of two
    /// byte-equal CRLs. After each file, it refuses more than 16 chains or
    /// more than 16 CRLs, so the chains and the CRLs of all signers of the
    /// run fit in one dict.
    #[cfg(feature = "spki")]
    fn read(chains: &[PathBuf], crls: &[PathBuf]) -> Result<X509Run> {
        let mut run = X509Run::default();
        for path in chains {
            let subject = format!("--x509-chain {}", path.display());
            let bytes = read_x509_file(path, &subject, ostrya::sign::MAX_KEY_FILE)?;
            let chain = X509Chain::from_pem(&bytes, &subject)?;
            if run.chains.iter().any(|(_, held, _)| *held == chain) {
                continue;
            }
            run.chains.push((path.clone(), chain, false));
            if run.chains.len() > ostrya::sign::MAX_X509_CHAINS {
                return Err(Error::Signature(format!(
                    "{subject}: the run holds more than {} different chains",
                    ostrya::sign::MAX_X509_CHAINS
                )));
            }
        }
        for path in crls {
            let subject = format!("--x509-crl {}", path.display());
            let bytes = read_x509_file(path, &subject, ostrya::sign::MAX_X509_CRL_FILE)?;
            for crl in x509_crls(&bytes, &subject)? {
                if !run.crls.contains(&crl) {
                    run.crls.push(crl);
                }
            }
            if run.crls.len() > ostrya::sign::MAX_X509_CRLS {
                return Err(Error::Signature(format!(
                    "{subject}: the run holds more than {} different CRLs",
                    ostrya::sign::MAX_X509_CRLS
                )));
            }
        }
        run.crl_given = !crls.is_empty();
        Ok(run)
    }

    /// Refuses a `--x509-chain` or a `--x509-crl`, because this build has no
    /// spki engine.
    #[cfg(not(feature = "spki"))]
    fn read(chains: &[PathBuf], crls: &[PathBuf]) -> Result<X509Run> {
        if chains.is_empty() && crls.is_empty() {
            return Ok(X509Run::default());
        }
        Err(x509_unsupported())
    }

    /// Returns `signer` with each chain whose leaf key is its key, and with
    /// each CRL of the run.
    ///
    /// With no such chain and no CRL, the signer stays as it is.
    #[cfg(feature = "spki")]
    fn attach(&mut self, signer: SpkiSigner) -> Result<Box<dyn Signer>> {
        self.spki = true;
        let mut chains = Vec::new();
        for (_, chain, used) in &mut self.chains {
            if chain.is_key_of(&signer) {
                *used = true;
                chains.push(chain.clone());
            }
        }
        if chains.is_empty() && self.crls.is_empty() {
            return Ok(Box::new(signer));
        }
        Ok(Box::new(signer.with_x509(chains, self.crls.clone())?))
    }

    /// Refuses a chain that no spki signer of the run took, and a
    /// `--x509-crl` in a run with no spki signer.
    fn finish(&self) -> Result<()> {
        #[cfg(feature = "spki")]
        {
            if let Some((path, _, _)) = self.chains.iter().find(|(_, _, used)| !used) {
                return Err(Error::Signature(format!(
                    "--x509-chain {}: the key of the first certificate is not the key of an spki \
                     secret key of this run",
                    path.display()
                )));
            }
            if self.crl_given && !self.spki {
                return Err(Error::Signature(
                    "--x509-crl applies to a run with an spki secret key".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Reads the whole `--x509-chain` or `--x509-crl` file at `path`, up to
/// `ceiling` bytes, by the rules of `read_key_file` of the `ostrya` crate.
/// `subject` names the file in a message.
#[cfg(feature = "spki")]
fn read_x509_file(path: &Path, subject: &str, ceiling: u64) -> Result<Vec<u8>> {
    match ostrya::sign::read_key_file(path, subject, ceiling)? {
        Some(bytes) => Ok(bytes),
        None => Err(Error::Signature(format!("{subject} does not exist"))),
    }
}

/// Returns the refusal of `--x509-chain` and `--x509-crl` in a run that
/// signs nothing.
///
/// A build without the feature `spki` refuses the two options in each run
/// with the refusal of [`x509_unsupported`].
fn x509_without_signing() -> Error {
    if cfg!(feature = "spki") {
        Error::Signature("--x509-chain and --x509-crl apply to a signing run alone".into())
    } else {
        x509_unsupported()
    }
}

/// Returns the refusal of `--x509-chain` and `--x509-crl` in a build without
/// the feature `spki`.
fn x509_unsupported() -> Error {
    Error::Unsupported(
        "--x509-chain and --x509-crl require building ostrya-cli with the 'spki' feature".into(),
    )
}

/// Refuses the chains and the CRLs of `signers` if their append to the
/// detached-metadata dict `dict` fails, so a run with several keys writes
/// nothing.
///
/// The check appends the attachments of each signer, in order, to a dict of
/// the two keys `ostrya.x509.chains` and `ostrya.x509.crls` of `dict`, with
/// the rules of `append_x509`: the type of each key, and at most 16 chains and
/// 16 CRLs. With no attachment, the check does nothing.
fn check_x509_appends(dict: Option<Value>, signers: &[Box<dyn Signer>]) -> Result<()> {
    let keys = [ostrya::sign::X509_CHAINS_KEY, ostrya::sign::X509_CRLS_KEY];
    let mut probe = match dict {
        Some(Value::Array(entries)) => Value::Array(
            entries
                .into_iter()
                .filter(|entry| {
                    matches!(entry.as_tuple(), Some([key, _])
                        if key.as_str().is_some_and(|key| keys.contains(&key)))
                })
                .collect(),
        ),
        Some(other) => other,
        None => Value::Array(Vec::new()),
    };
    for attachments in signers
        .iter()
        .filter_map(|signer| signer.x509_attachments())
    {
        ostrya::sign::append_x509(&mut probe, attachments)?;
    }
    Ok(())
}

/// Returns `true` if a signer of `signers` carries X.509 chains or CRLs.
fn carries_x509(signers: &[Box<dyn Signer>]) -> bool {
    signers
        .iter()
        .any(|signer| signer.x509_attachments().is_some())
}

/// Signs the commit once for each key: each KEY-ID, then each key of each
/// `--keys-file`, in command-line order.
///
/// Each key takes its engine from `engines`. The command builds every signer
/// before the first signature, and looks up each gpg key in the GnuPG home
/// directory, so a refused key writes no signature. The gpg engine refuses
/// `--keys-file`.
async fn add_signatures(
    repo: &Repo,
    commit: &Checksum,
    args: &SignArgs,
    engines: &KeyEngines,
) -> Result<()> {
    let file_engines = engines.of("keys_file");
    if file_engines.contains(&SignType::Gpg) {
        return Err(Error::Signature(
            "gpg signing takes KEY-ID arguments; --keys-file keyrings serve verify".into(),
        ));
    }
    let homedir = args.gpg_homedir.as_deref();
    let mut x509 = X509Run::read(&args.x509_chain, &args.x509_crl)?;
    let mut signers: Vec<Box<dyn Signer>> = Vec::with_capacity(args.key_id.len());
    for (key, engine) in args.key_id.iter().zip(engines.of("key_id")) {
        signers.push(match engine {
            SignType::Ed25519 => Box::new(Ed25519Signer::from_base64(key)?),
            SignType::Spki => spki_signer(key, &mut x509)?,
            SignType::Gpg => {
                let key = std::slice::from_ref(key);
                signers.extend(
                    resolve_gpg_selectors(key, homedir)
                        .await?
                        .map_err(Error::Signature)?,
                );
                continue;
            }
        });
    }
    for (path, engine) in args.keys_file.iter().zip(file_engines) {
        signers.extend(file_signers(Path::new(path), engine, &mut x509)?);
    }
    if signers.is_empty() {
        return Err(Error::Signature(
            "no signing key given; pass a key argument or --keys-file".into(),
        ));
    }
    x509.finish()?;
    if carries_x509(&signers) {
        let stored = repo.read_commit_detached_metadata(commit).await?;
        check_x509_appends(stored, &signers)?;
    }
    for signer in &signers {
        repo.sign_commit(commit, signer.as_ref()).await?;
    }
    Ok(())
}

/// Returns one spki signer for each `PRIVATE KEY` block of the secret key
/// file at `path`, in the order of the file.
///
/// The file is read as [`read_signing_key_file`] reads it. `spki_secret_keys`
/// of the `ostrya` crate reads the blocks and states the rules of the file.
#[cfg(feature = "spki")]
fn spki_key_file_signers(path: &Path) -> Result<Vec<SpkiSigner>> {
    let bytes = read_signing_key_file(path)?;
    Ok(spki_secret_keys(bytes, &key_file_subject(path))?)
}

/// Verifies the commit with one verifier for each engine of the run, and
/// prints the report of each engine.
///
/// [`verify_engines`] skips a discovered engine that finds no signature. If
/// an engine that it reports has no valid signature, the process exits 1.
async fn verify_signatures(
    repo: &Repo,
    commit: &Checksum,
    args: &SignArgs,
    engines: &KeyEngines,
) -> Result<()> {
    let keys = verify_keys(
        repo,
        &VerifySources {
            engines,
            key_id: &args.key_id,
            keys_file: &args.keys_file,
            keys_dir: &args.keys_dir,
            remote: args.remote.as_deref(),
            summary: false,
            gpg: true,
            x509_ca_file: &args.x509_ca_file,
            x509_identity: &args.x509_identity,
            x509_eku: args.x509_eku.as_deref(),
            check: X509Check::Existing,
        },
    )
    .await?;
    // The commit and its detached metadata are read one time. Each engine
    // then verifies the same bytes.
    let data = repo.load_object_bytes(ObjectType::Commit, commit).await?;
    let dict = repo.read_commit_detached_metadata(commit).await?;
    let context = crl_context(repo, &keys, dict.as_ref()).await?;
    report_engines(&verify_engines(&keys, &data, dict.as_ref(), &context)?);
    Ok(())
}

/// Verifies `data` with the keys of each engine, and returns the outcome of
/// each engine in the order of `keys`.
///
/// Each verifier gets the blobs under its metadata key in the signature dict
/// `dict`, as [`ostrya::sign::verify_all`] gives them, and the context dicts
/// `context`. If `dict` is `None`, each verifier gets no blob. The verifiers
/// run in the calling task. The result does not hold the engines that
/// [`skip_unsigned_engines`] skips.
fn verify_engines(
    keys: &[(SignType, VerifyKeys)],
    data: &[u8],
    dict: Option<&Value>,
    context: &[Value],
) -> Result<Vec<(SignType, VerifyOutcome)>> {
    let context: Vec<&Value> = context.iter().collect();
    let mut outcomes = keys
        .iter()
        .map(|(engine, keys)| {
            let outcome =
                ostrya::sign::verify_all(&[keys.verifier.as_ref()], data, dict, &context)?;
            Ok((*engine, keys, outcome))
        })
        .collect::<Result<Vec<_>>>()?;
    skip_unsigned_engines(&mut outcomes);
    Ok(outcomes
        .into_iter()
        .map(|(engine, _, outcome)| (engine, outcome))
        .collect())
}

/// Removes each discovered engine that has no signature from `outcomes`, if
/// at least one engine has a signature.
///
/// A discovered engine is an engine of a verify with no key on the command
/// line, no `--sign-type`, and no `--remote`. Each other engine stays, so it
/// must pass. If no engine has a signature, each engine stays, and the run
/// fails.
fn skip_unsigned_engines(outcomes: &mut Vec<(SignType, &VerifyKeys, VerifyOutcome)>) {
    if outcomes
        .iter()
        .any(|(_, _, outcome)| !outcome.signatures.is_empty())
    {
        outcomes.retain(|(_, keys, outcome)| !keys.discovered || !outcome.signatures.is_empty());
    }
}

/// Verifies the signatures of the static delta `sb` with the keys of each
/// engine and the context dicts `context`, and returns the outcome of each
/// engine in the order of `keys`.
///
/// The result does not hold the engines that [`skip_unsigned_engines`]
/// skips.
fn delta_outcomes<'k>(
    sb: &DeltaSuperblock,
    keys: &'k [(SignType, VerifyKeys)],
    context: &[Value],
) -> Result<Vec<(SignType, &'k VerifyKeys, VerifyOutcome)>> {
    let context: Vec<&Value> = context.iter().collect();
    let mut outcomes = keys
        .iter()
        .map(|(engine, keys)| {
            let outcome = sb.verify(&[keys.verifier.as_ref()], &context)?;
            Ok((*engine, keys, outcome))
        })
        .collect::<Result<Vec<_>>>()?;
    skip_unsigned_engines(&mut outcomes);
    Ok(outcomes)
}

/// Returns the CRLs of the X.509 CRL cache of `repo` for a verify of the
/// signature dict `dict` with `keys` as context dicts, if `keys` has the spki
/// engine. The read opens only the issuer directories of the candidate CRL
/// signers of the verifiers. Otherwise, or in a build without the spki
/// engine, the call reads nothing and gives no dict.
async fn crl_context(
    repo: &Repo,
    keys: &[(SignType, VerifyKeys)],
    dict: Option<&Value>,
) -> Result<Vec<Value>> {
    #[cfg(feature = "spki")]
    if keys.iter().any(|(engine, _)| *engine == SignType::Spki) {
        let verifiers: Vec<&dyn Verifier> = keys
            .iter()
            .map(|(_, keys)| keys.verifier.as_ref())
            .collect();
        return repo.x509_crl_context(&verifiers, dict).await;
    }
    #[cfg(not(feature = "spki"))]
    let _ = (repo, keys, dict);
    Ok(Vec::new())
}

/// Writes the CRLs `crls` to the X.509 CRL cache of `repo`, as
/// `Repo::cache_x509_crls` does. A build without the spki engine gets no CRL
/// and writes nothing.
async fn cache_crls(repo: &Repo, crls: &[ostrya::sign::X509KeptCrl]) -> Result<()> {
    #[cfg(feature = "spki")]
    repo.cache_x509_crls(crls).await?;
    #[cfg(not(feature = "spki"))]
    let _ = (repo, crls);
    Ok(())
}

/// Returns the signature blobs stored under `key` in the detached metadata.
///
/// The blobs come in stored order, as [`ostrya::sign::signatures_for`] reads
/// them.
#[cfg(feature = "gpg")]
async fn stored_signatures(repo: &Repo, commit: &Checksum, key: &str) -> Result<Vec<Vec<u8>>> {
    Ok(match repo.read_commit_detached_metadata(commit).await? {
        Some(dict) => ostrya::sign::signatures_for(&dict, key)?,
        None => Vec::new(),
    })
}

/// Returns an ed25519 or spki verifier for the trusted and revoked public
/// keys. An spki verifier also takes the X.509 trust `x509` with the check
/// `check`.
fn build_sign_api_verifier(
    engine: SignType,
    trusted: &[Vec<u8>],
    revoked: &[Vec<u8>],
    x509: &VerifyX509,
    check: X509Check,
) -> Result<Arc<dyn Verifier>> {
    #[cfg(not(feature = "spki"))]
    let _ = (x509, check);
    match engine {
        SignType::Ed25519 => Ok(Arc::new(Ed25519Verifier::new(trusted, revoked)?)),
        #[cfg(feature = "spki")]
        SignType::Spki => {
            let verifier = SpkiVerifier::new(trusted, revoked)?;
            Ok(Arc::new(match &x509.trust {
                Some(trust) => verifier.with_x509(trust.clone(), check),
                None => verifier,
            }))
        }
        #[cfg(not(feature = "spki"))]
        SignType::Spki => Err(unsupported_type("spki")),
        SignType::Gpg => Err(Error::Signature("gpg is not a sign-api engine".into())),
    }
}

/// Returns the non-blank lines of a key file, trimmed.
///
/// The file is read as [`read_signing_key_file`] reads it.
fn read_key_lines(path: &Path) -> Result<Vec<String>> {
    let content = String::from_utf8(read_signing_key_file(path)?).map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ))
    })?;
    Ok(content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Reads the whole key file at `path` for a signing run or a delete.
///
/// The read takes a regular file alone, of at most `MAX_KEY_FILE` bytes. It
/// does not wait on a fifo. A missing file gives the I/O error of a missing
/// file.
///
/// # Errors
///
/// - [`Error::Io`] if no file is at `path`.
/// - [`Error::Signature`] if the file cannot be opened or read, is not a
///   regular file, or is over the ceiling. The message names the file as
///   [`key_file_subject`] does.
fn read_signing_key_file(path: &Path) -> Result<Vec<u8>> {
    let subject = key_file_subject(path);
    match ostrya::sign::read_key_file(path, &subject, ostrya::sign::MAX_KEY_FILE)? {
        Some(bytes) => Ok(bytes),
        // ENOENT, so the message is the message of a failed open.
        None => Err(Error::Io(std::io::Error::from_raw_os_error(2))),
    }
}

/// Returns the name of the key file at `path` in a message.
fn key_file_subject(path: &Path) -> String {
    format!("the key file '{}'", path.display())
}

/// Returns the short name of an engine.
///
/// The `trusted.<name>` and `revoked.<name>` key-store files use this name.
fn sign_type_name(engine: SignType) -> &'static str {
    match engine {
        SignType::Ed25519 => "ed25519",
        SignType::Spki => "spki",
        SignType::Gpg => "gpg",
    }
}

/// Returns the detached-metadata dict key that holds the signatures of an
/// engine.
fn sign_metadata_key(engine: SignType) -> &'static str {
    match engine {
        SignType::Ed25519 => "ostree.sign.ed25519",
        SignType::Spki => "ostree.sign.spki",
        SignType::Gpg => "ostree.gpgsigs",
    }
}

/// Returns the error for a sign type whose engine this binary does not have.
#[cfg_attr(all(feature = "spki", feature = "gpg"), allow(dead_code))]
fn unsupported_type(name: &str) -> Error {
    Error::Unsupported(format!(
        "sign-type '{name}' requires building ostrya-cli with the '{name}' feature"
    ))
}

/// Prints one line for each examined signature, and a final verdict.
///
/// A line gives the fingerprint of the key under the gpg engine alone.
fn report_verify(outcome: &VerifyOutcome, engine: SignType) {
    if outcome.signatures.is_empty() {
        println!("no signatures found");
        return;
    }
    for (i, sig) in outcome.signatures.iter().enumerate() {
        let status = if sig.valid {
            "good"
        } else if sig.key_missing {
            "no public key"
        } else {
            "BAD"
        };
        let mut line = format!("signature {}: {status}", i + 1);
        if let Some(fpr) = sig.fingerprint.as_ref().filter(|_| engine == SignType::Gpg) {
            line.push_str(&format!(" key {fpr}"));
        }
        match (&sig.user_name, &sig.user_email) {
            (Some(name), Some(email)) => line.push_str(&format!(" ({name} <{email}>)")),
            (Some(name), None) => line.push_str(&format!(" ({name})")),
            (None, Some(email)) => line.push_str(&format!(" (<{email}>)")),
            (None, None) => {}
        }
        println!("{line}");
        if let Some(detail) = sig.detail.as_ref().filter(|_| !sig.valid) {
            println!("  {detail}");
        }
        for warning in &sig.warnings {
            eprintln!("warning: {warning}");
        }
    }
    for warning in &outcome.warnings {
        eprintln!("warning: {warning}");
    }
    println!(
        "{}",
        if outcome.valid {
            "verification OK"
        } else {
            "verification FAILED"
        }
    );
}

/// Prints the report of each engine of a verify run, in order, and exits 1 if
/// an engine has no valid signature.
///
/// The outcomes are the outcomes that [`verify_engines`] returns, with no
/// skipped engine. With more than one outcome, a line with the engine name
/// and a colon comes before the report of each engine.
fn report_engines(outcomes: &[(SignType, VerifyOutcome)]) {
    let named = outcomes.len() > 1;
    for (engine, outcome) in outcomes {
        if named {
            println!("{}:", sign_type_name(*engine));
        }
        report_verify(outcome, *engine);
    }
    if outcomes.iter().any(|(_, outcome)| !outcome.valid) {
        exit_process(1);
    }
}

/// Resolves a revision to a commit checksum.
///
/// A revision is a checksum or a refspec, each with an optional trailing `^`
/// for each generation of ancestry. The two resolution failures are reported
/// in the words of the `ostree` command. `resolve_rev` with
/// `allow_noent = false` returns `Some` or an error, and never `None`.
async fn resolve(repo: &Repo, rev: &str) -> Result<Checksum> {
    match repo.resolve_rev(rev, false).await {
        Ok(checksum) => {
            Ok(checksum.expect("resolve_rev with allow_noent=false returns Some or errors"))
        }
        Err(err) => Err(report_resolution_failure(err)),
    }
}

/// Resolves a revision that can be absent.
///
/// `None` states that nothing of that name is in the repository. A resolution
/// failure gets the same words that [`resolve`] gives it.
async fn resolve_optional(repo: &Repo, rev: &str) -> Result<Option<Checksum>> {
    match repo.resolve_rev(rev, true).await {
        Ok(found) => Ok(found),
        Err(err) => Err(report_resolution_failure(err)),
    }
}

/// Reports a resolution failure in the words of the `ostree` command.
///
/// This applies to two failures: a missing refspec and a commit with no
/// parent. As a result, one condition has one message wherever a revision is
/// resolved. Each other error goes back to the caller.
fn report_resolution_failure(err: Error) -> Error {
    match err {
        Error::RefNotFound(refspec) => exit_error(&format!("Refspec '{refspec}' not found")),
        Error::NoParentCommit(commit) => {
            exit_error(&format!("Commit {} has no parent", commit.to_hex()))
        }
        other => other,
    }
}

/// The metadata key that `--bootable` fills with the name of the kernel
/// directory.
const LINUX_KEY: &str = "ostree.linux";
/// The metadata key that `--bootable` sets to true.
const BOOTABLE_KEY: &str = "ostree.bootable";
/// The directory that two of the `--bootable` refusals name.
const MODULES_DIR: &str = "/usr/lib/modules";

/// Returns the kernel version that `--bootable` stores in `ostree.linux`.
///
/// The version comes from the tree that the transaction staged. The refusals
/// use the words of the `ostree` command:
///
/// - the first component of the path that the tree does not hold
/// - a component that is not a directory
/// - the two counts that are not one: no kernel, and more than one kernel
///
/// The `Not a directory` message of `ostree` names no path, so this function
/// drops the path of that refusal.
async fn kernel_version(
    txn: &Transaction,
    root: &RepoTree,
) -> Result<std::result::Result<String, String>> {
    let found = txn.kernel_version(root).await?;
    Ok(found.map_err(|refusal| match refusal {
        BootableRefusal::MissingComponent { path } => {
            format!("No such file or directory: {path}")
        }
        BootableRefusal::NotADirectory { .. } => "Not a directory".to_owned(),
        BootableRefusal::NoKernel => format!("No kernel found in {MODULES_DIR}"),
        BootableRefusal::MultipleKernels => format!("Multiple kernels found in {MODULES_DIR}"),
    }))
}

/// Inserts entries at the head of an `a{sv}` metadata dict.
///
/// This is the slot of the keys that a tree walk derives.
fn prepend_metadata_entries(metadata: &mut Value, entries: Vec<Value>) -> Result<()> {
    let Value::Array(existing) = metadata else {
        return Err(Error::InvalidFormat(
            "commit metadata must be an a{sv} dict".into(),
        ));
    };
    existing.splice(0..0, entries);
    Ok(())
}

/// Removes each entry of an `a{sv}` metadata dict that holds one of `keys`.
///
/// A derived key does this to a value that the command line gave for the same
/// name.
fn drop_metadata_keys(metadata: &mut Value, keys: &[&str]) -> Result<()> {
    let Value::Array(existing) = metadata else {
        return Err(Error::InvalidFormat(
            "commit metadata must be an a{sv} dict".into(),
        ));
    };
    existing.retain(|entry| match entry {
        Value::Tuple(fields) => match fields.first() {
            Some(Value::Str(key)) => !keys.contains(&key.as_str()),
            _ => true,
        },
        _ => true,
    });
    Ok(())
}

/// Stores one entry in an `a{sv}` metadata dict under `key`.
///
/// If the dict already holds an entry with that name, the new value goes in
/// the slot of the first such entry. Each later entry with that name is
/// removed. If the dict does not hold the name, the entry is appended.
fn set_metadata_entry(metadata: &mut Value, key: &str, entry: Value) -> Result<()> {
    let Value::Array(existing) = metadata else {
        return Err(Error::InvalidFormat(
            "commit metadata must be an a{sv} dict".into(),
        ));
    };
    let holds_key = |value: &Value| match value {
        Value::Tuple(fields) => matches!(fields.first(), Some(Value::Str(name)) if name == key),
        _ => false,
    };
    let mut slot = None;
    let mut kept = 0;
    existing.retain(|value| {
        if holds_key(value) {
            if slot.is_none() {
                slot = Some(kept);
            }
            return false;
        }
        kept += 1;
        true
    });
    match slot {
        Some(at) => existing.insert(at, entry),
        None => existing.push(entry),
    }
    Ok(())
}

/// Returns a string-valued metadata entry.
///
/// `--add-metadata-string` and `--add-detached-metadata-string` write this
/// form.
fn string_entry(key: &str, value: &str) -> Value {
    Value::Tuple(vec![
        Value::Str(key.to_owned()),
        Value::variant(Type::Str, Value::Str(value.to_owned())),
    ])
}

/// Splits each `KEY=VALUE` metadata argument at its first `=`.
///
/// A value can hold more `=` characters. An empty key passes here and is
/// refused where the dict is assembled. A missing `=` is refused at once, in
/// the words of the `ostree` command.
fn metadata_pairs(arguments: &[String]) -> std::result::Result<Vec<(&str, &str)>, String> {
    arguments
        .iter()
        .map(|argument| metadata_pair(argument))
        .collect()
}

/// Splits one `KEY=VALUE` metadata argument at its first `=`.
///
/// A missing `=` is refused in the words of the `ostree` command.
fn metadata_pair(argument: &str) -> std::result::Result<(&str, &str), String> {
    argument
        .split_once('=')
        .ok_or_else(|| format!("Missing '=' in KEY=VALUE metadata '{argument}'"))
}

/// Splits each `--related` or `--replace-related` argument at its last `=`
/// into a name and a checksum.
///
/// The checksum is 64 lowercase hexadecimal characters. An empty name and a
/// name that occurs two times pass here.
fn related_pairs(arguments: &[String]) -> std::result::Result<Vec<(String, Checksum)>, String> {
    arguments
        .iter()
        .map(|argument| {
            let (name, hex) = argument
                .rsplit_once('=')
                .ok_or_else(|| format!("Missing '=' in NAME=CHECKSUM argument '{argument}'"))?;
            let checksum = Checksum::from_hex_lower(hex).map_err(|_| {
                format!(
                    "Checksum '{hex}' in '{argument}' is not 64 lowercase hexadecimal characters"
                )
            })?;
            Ok((name.to_owned(), checksum))
        })
        .collect()
}

/// Returns the options of the command line that generate an attachment, each
/// with the name of its attachment.
fn generated_attachments(args: &CommitArgs) -> Vec<(&'static str, &'static str)> {
    let mut generated = Vec::new();
    if args.generate_composefs {
        generated.push(("--generate-composefs", COMPOSEFS_RELATION));
    }
    #[cfg(feature = "oci")]
    if args.oci_config.is_some() {
        generated.push(("--oci-config", OCI_CONFIG_RELATION));
    }
    generated
}

/// Reads the file of `--oci-config`, and checks that its text is a valid OCI
/// image configuration.
///
/// The read stops one byte after the size limit, and the parser then refuses
/// the size.
#[cfg(feature = "oci")]
fn read_oci_config_file(path: &Path) -> std::result::Result<Vec<u8>, String> {
    let refused = |reason: String| format!("--oci-config {}: {reason}", path.display());
    let file = std::fs::File::open(path).map_err(|err| refused(io_reason(&err)))?;
    let mut text = Vec::new();
    let mut bounded = std::io::Read::take(file, MAX_OCI_CONFIG_SIZE as u64 + 1);
    std::io::Read::read_to_end(&mut bounded, &mut text).map_err(|err| refused(io_reason(&err)))?;
    OciConfig::parse(&text).map_err(|err| refused(err.to_string()))?;
    Ok(text)
}

/// Returns the message that refuses the attachment names of `--related`,
/// `--replace-related`, and `--drop-related`, or `None`.
///
/// Each name occurs one time in the three options. The command writes each
/// attachment of `generated`, the list of [`generated_attachments`], so no
/// option can give one of these names.
fn attachment_edit_refusal(
    added: &[(String, Checksum)],
    replaced: &[(String, Checksum)],
    dropped: &[String],
    generated: &[(&str, &str)],
) -> Option<String> {
    let named = added
        .iter()
        .map(|(name, _)| ("--related", name))
        .chain(replaced.iter().map(|(name, _)| ("--replace-related", name)))
        .chain(dropped.iter().map(|name| ("--drop-related", name)));
    let mut seen = HashSet::new();
    for (option, name) in named {
        if let Some((writer, name)) = generated.iter().find(|(_, own)| own == name) {
            return Some(format!(
                "{writer} writes the attachment {name}; {option} cannot name it"
            ));
        }
        if !seen.insert(name) {
            return Some(format!(
                "the attachment '{name}' is given more than once in --related, \
                 --replace-related, and --drop-related"
            ));
        }
    }
    None
}

/// Applies `--drop-related`, `--replace-related`, and `--related` to the
/// attachments `inherited` of the commit `source`.
///
/// [`attachment_edit_refusal`] passed the names of the three options, so each
/// name has one edit, and the order of the edits has no effect. The result
/// holds no attachment of `generated`, the list of [`generated_attachments`].
/// The inherited attachment `composefs` is the image of the tree of `source`.
/// If `generated` does not have it, `dropped` or `replaced` must name it.
fn edited_attachments(
    source: &Checksum,
    inherited: Vec<(String, Checksum)>,
    added: Vec<(String, Checksum)>,
    replaced: Vec<(String, Checksum)>,
    dropped: &[String],
    generated: &[(&str, &str)],
) -> std::result::Result<Vec<(String, Checksum)>, String> {
    let mut edited = BTreeMap::new();
    for (name, checksum) in inherited {
        if edited.contains_key(&name) {
            return Err(format!(
                "--inherit-relateds: commit {source} has more than one attachment '{name}'"
            ));
        }
        edited.insert(name, checksum);
    }
    let named = dropped
        .iter()
        .map(|name| ("--drop-related", name))
        .chain(replaced.iter().map(|(name, _)| ("--replace-related", name)));
    for (option, name) in named {
        if edited.remove(name).is_none() {
            return Err(format!(
                "{option}: commit {source} has no attachment '{name}'"
            ));
        }
    }
    for (_, name) in generated {
        edited.remove(*name);
    }
    if edited.contains_key(COMPOSEFS_RELATION) {
        return Err(format!(
            "--inherit-relateds: commit {source} has the attachment '{COMPOSEFS_RELATION}', \
             the image of its tree; give --generate-composefs, --replace-related, or \
             --drop-related"
        ));
    }
    if let Some((name, _)) = added.iter().find(|(name, _)| edited.contains_key(name)) {
        return Err(format!(
            "--related: commit {source} has the attachment '{name}'; --replace-related \
             changes it"
        ));
    }
    edited.extend(added);
    edited.extend(replaced);
    Ok(edited.into_iter().collect())
}

/// Returns true if field 2 `stored` of a commit holds the entries
/// `attachments` and no other entry. The order has no effect.
///
/// `attachments` has no name two times. So a stored field with a name two
/// times, or with a checksum that is not 32 bytes, is never equal.
fn same_attachments(stored: &[(String, Vec<u8>)], attachments: &[(String, Checksum)]) -> bool {
    let mut stored: Vec<(&str, &[u8])> = stored
        .iter()
        .map(|(name, checksum)| (name.as_str(), checksum.as_slice()))
        .collect();
    let mut attachments: Vec<(&str, &[u8])> = attachments
        .iter()
        .map(|(name, checksum)| (name.as_str(), &checksum.as_bytes()[..]))
        .collect();
    stored.sort_unstable();
    attachments.sort_unstable();
    stored == attachments
}

/// Reads each `--add-metadata` argument into its key and the variant of its
/// value.
///
/// The value goes through the GVariant text form. A refusal names the full
/// argument and the offsets of the reader. Each argument is split and parsed
/// before the next one is read, so the refusal names the first bad argument
/// in command-line order.
fn parse_added_metadata(arguments: &[String]) -> std::result::Result<Vec<(&str, Value)>, String> {
    let mut entries = Vec::with_capacity(arguments.len());
    for argument in arguments {
        let (key, text) = metadata_pair(argument)?;
        let (ty, value) =
            ostrya::from_text(text).map_err(|error| format!("Parsing {argument}: {error}"))?;
        entries.push((key, Value::variant(ty, value)));
    }
    Ok(entries)
}

/// Reads each `summary -m` argument into its key and the variant of its
/// value.
///
/// The arguments are read one at a time, in command-line order. The empty key
/// is accepted. The refusals use the words of the `ostree` command for this
/// command. They name only the value, and `commit` names the full argument.
fn summary_added_metadata(
    arguments: &[String],
) -> std::result::Result<Vec<(String, Value)>, String> {
    let mut entries = Vec::with_capacity(arguments.len());
    for argument in arguments {
        let (key, text) = metadata_pair(argument)?;
        let (ty, value) = ostrya::from_text(text)
            .map_err(|error| format!("Error parsing variant \u{2018}{text}\u{2019}: : {error}"))?;
        entries.push((key.to_owned(), Value::variant(ty, value)));
    }
    Ok(entries)
}

/// Reads each `--keep-metadata` key from the resolved parent commit.
///
/// The bytes of each value stay as they are. If the parent does not hold a
/// key, the refusal names the commit.
async fn kept_metadata(
    repo: &Repo,
    parent: &Checksum,
    keys: &[String],
) -> Result<std::result::Result<Vec<(String, Value)>, String>> {
    if keys.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    let commit = repo.load_variant(ObjectType::Commit, parent).await?;
    let metadata = commit
        .as_tuple()
        .and_then(|members| members.first())
        .cloned()
        .ok_or_else(|| Error::InvalidFormat("commit object is not a tuple".into()))?;
    let mut entries = Vec::with_capacity(keys.len());
    for key in keys {
        let Some(value) = metadata.dict_get(key) else {
            return Ok(Err(format!(
                "Missing metadata key '{key}' from commit '{}'",
                parent.to_hex()
            )));
        };
        entries.push((key.clone(), value.clone()));
    }
    Ok(Ok(entries))
}

/// Assembles the commit metadata dict.
///
/// The entry order is part of the commit checksum:
///
/// 1. each `--add-metadata-string`, in command-line order
/// 2. each `--add-metadata`
/// 3. each `--keep-metadata`
/// 4. the binding keys
///
/// Duplicate keys stay as duplicates. An empty key is refused here, after the
/// tree and the timestamp.
///
/// The order and the binding keys come from `ostrya::commit::commit_metadata`,
/// which `ostrya-core` defines. The binding keys name the branch of `-b`, each
/// `--tag` value, and each `--bind-ref` value. A commit that names none of
/// them has the empty `as` array. The `ostree` command writes this value under
/// `--orphan` alone.
///
/// `ostree.ref-binding` holds the name part NAME of an `@ID:NAME` value of
/// `-b` and `--tag`, each other value of `-b` and `--tag` as given, and each
/// `--bind-ref` value as given. `ostree.collection-binding` holds the
/// collection of the namespace of the commit ([`commit_namespace`]), or the
/// `[core] collection-id` of the repository for the local namespace.
fn commit_metadata_dict(
    repo: &Repo,
    args: &CommitArgs,
    added_strings: &[(&str, &str)],
    added_variants: &[(&str, Value)],
    kept: &[(String, Value)],
) -> std::result::Result<Value, String> {
    let mut entries = user_metadata_entries(added_strings, added_variants)?;
    entries.extend(kept.iter().cloned());
    let own = repo.config().collection_id();
    fn name_part(text: &str) -> &str {
        ostrya::split_collection(text).map_or(text, |(_, name)| name)
    }
    let refs: Vec<&str> = args
        .branch
        .as_deref()
        .into_iter()
        .chain(args.tags.iter().map(String::as_str))
        .map(name_part)
        .chain(args.bind_ref.iter().map(String::as_str))
        .collect();
    let namespace = commit_namespace(args.branch.as_deref(), &args.tags, own);
    // `--no-bindings` writes neither binding key, so the dict of a commit that
    // adds no entries of its own is empty.
    Ok(ostrya::commit::commit_metadata(
        entries,
        (!args.no_bindings).then_some(refs.as_slice()),
        namespace.as_deref().or(own),
    ))
}

/// Returns the metadata entries of `--add-metadata-string` and
/// `--add-metadata`.
///
/// The entries form two groups for each command-line order: each string
/// entry in command-line order, then each variant entry. Each value is a
/// variant, and duplicate keys stay as duplicates. An empty key is refused.
fn user_metadata_entries(
    strings: &[(&str, &str)],
    variants: &[(&str, Value)],
) -> std::result::Result<Vec<(String, Value)>, String> {
    let mut entries = Vec::with_capacity(strings.len() + variants.len());
    let strings = strings.iter().map(|(key, value)| {
        (
            *key,
            Value::variant(Type::Str, Value::Str((*value).to_owned())),
        )
    });
    let variants = variants.iter().map(|(key, value)| (*key, value.clone()));
    for (key, value) in strings.chain(variants) {
        if key.is_empty() {
            return Err("Empty metadata key".to_owned());
        }
        entries.push((key.to_owned(), value));
    }
    Ok(entries)
}

/// Returns the detached metadata dict that `--add-detached-metadata-string`
/// writes.
///
/// If the option is not given, the result is `None`. The entries keep
/// command-line order, an empty key is accepted here, and duplicates stay as
/// duplicates.
fn detached_metadata_dict(pairs: &[(&str, &str)]) -> Option<Value> {
    if pairs.is_empty() {
        return None;
    }
    Some(Value::Array(
        pairs
            .iter()
            .map(|(key, value)| string_entry(key, value))
            .collect(),
    ))
}

/// The maximum size in bytes of a `-F/--body-file` file or an `-e/--editor`
/// file.
///
/// The body is a field of the commit object, and ostrya loads no metadata
/// object larger than this size. A larger body names a commit that ostrya can
/// never read back. The limit also bars an unbounded read of the file.
const MAX_BODY_BYTES: u64 = 128 * 1024 * 1024;

/// Reads `-F/--body-file`: the full file becomes the body, byte for byte.
fn read_body_file(path: &Path) -> std::result::Result<String, String> {
    read_message_file(path, "Commit body")
}

/// Reads a file that holds commit message text.
///
/// The file must be valid UTF-8, hold no NUL, and be no larger than
/// [`MAX_BODY_BYTES`]. `kind` names the file in the over-limit line. The
/// refusals use the words of the `ostree` command:
///
/// - `openat(<path>): <reason>` for a path that does not open
/// - the reason alone for a read that fails
/// - `Invalid UTF-8` for content that neither command can hold
fn read_message_file(path: &Path, kind: &str) -> std::result::Result<String, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("openat({}): {}", path.display(), io_reason(&err)))?;
    let mut bytes = Vec::new();
    let mut bounded = std::io::Read::take(file, MAX_BODY_BYTES + 1);
    std::io::Read::read_to_end(&mut bounded, &mut bytes).map_err(|err| io_reason(&err))?;
    if bytes.len() as u64 > MAX_BODY_BYTES {
        return Err(format!("{kind} larger than {MAX_BODY_BYTES} bytes"));
    }
    if bytes.contains(&0) {
        return Err("Invalid UTF-8".to_owned());
    }
    String::from_utf8(bytes).map_err(|_| "Invalid UTF-8".to_owned())
}

/// The environment variables that name the editor, in lookup order.
///
/// The first one that is set wins, also with an empty value. If none is set,
/// [`DEFAULT_EDITOR`] applies. `GIT_EDITOR` is not one of them.
const EDITOR_VARIABLES: [&str; 3] = ["OSTREE_EDITOR", "VISUAL", "EDITOR"];
/// The editor if no environment variable names one.
const DEFAULT_EDITOR: &str = "vi";

/// The commit-message template that goes into the temporary file of the
/// editor.
///
/// For a commit that names a branch, the branch block is appended.
const MESSAGE_TEMPLATE: &str = "\n\
     # Please enter the commit message for your changes. The first line will\n\
     # become the subject, and the remainder the body. Lines starting\n\
     # with '#' will be ignored, and an empty message aborts the commit.\n";

/// Runs the editor on the message template and returns the subject and body.
///
/// The template holds the branch block if `branch` names one. `subject` comes
/// after the block as a prefill. The editor value is a shell command line, and
/// the path of the temporary file is appended to it, shell-quoted. A non-zero
/// exit discards the full edit.
///
/// The executor stays free while the editor runs. See [`wait_for_editor`].
async fn run_commit_editor(
    branch: Option<&str>,
    subject: Option<&str>,
) -> std::result::Result<(String, String), String> {
    let mut template = MESSAGE_TEMPLATE.to_owned();
    if let Some(branch) = branch {
        template.push_str("#\n# Branch: ");
        template.push_str(branch);
        template.push('\n');
    }
    if let Some(subject) = subject {
        template.push_str(subject);
        template.push('\n');
    }

    let path = write_editor_file(template.as_bytes())?;
    let editor = editor_command();
    // The command line holds the editor value and the path as bytes. As a
    // result, an editor variable that is not UTF-8 still names the editor to
    // run. A `TMPDIR` that is not UTF-8 still names the file that ostrya wrote.
    let mut command = editor.as_bytes().to_vec();
    command.push(b' ');
    command.extend_from_slice(&shell_quote(&path));
    let status = wait_for_editor(command).await;
    // The editor writes the file, so the read has the same limit as `-F` and
    // refuses the same content. An editor can leave any bytes in the file, and
    // the limit bars an unbounded read.
    let edited = read_message_file(&path, "Commit message");
    let _ = std::fs::remove_file(&path);

    let status = status.map_err(|err| {
        format!(
            "There was a problem with the editor '{}'{}",
            Path::new(&editor).display(),
            io_reason(&err)
        )
    })?;
    if !status.success() {
        let reason = match status.code() {
            Some(code) => format!("Child process exited with code {code}"),
            None => format!(
                "Child process killed by signal {}",
                std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(0)
            ),
        };
        return Err(format!(
            "There was a problem with the editor '{}'{reason}",
            Path::new(&editor).display()
        ));
    }
    let edited = edited?;
    let (subject, body) = parse_commit_message(&edited);
    if subject.is_empty() {
        return Err("Aborting commit due to empty commit subject.".to_owned());
    }
    Ok((subject, body))
}

/// Runs `command` under `/bin/sh -c` and waits for it to exit.
///
/// The editor takes control of the terminal, so it inherits the three
/// standard streams of this process. [`std::process::Command`] gives it these
/// streams, and [`ostrya_rt::Command`] pipes them. The wait runs on the
/// blocking pool through [`ostrya_rt::unblock`], so the executor thread stays
/// free for the full editing session.
async fn wait_for_editor(command: Vec<u8>) -> std::io::Result<std::process::ExitStatus> {
    ostrya_rt::unblock(move || {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(std::ffi::OsString::from_vec(command))
            .status()
    })
    .await
}

/// Returns the editor command line.
///
/// This is the first of [`EDITOR_VARIABLES`] that is set, or else
/// [`DEFAULT_EDITOR`]. The value is read as bytes, so a variable with a value
/// that is not UTF-8 counts as set and names the editor to run.
fn editor_command() -> std::ffi::OsString {
    EDITOR_VARIABLES
        .iter()
        .find_map(std::env::var_os)
        .unwrap_or_else(|| std::ffi::OsString::from(DEFAULT_EDITOR))
}

/// Quotes a path so that a shell reads it as one word.
///
/// The path goes in single quotes. Each single quote in the path is closed,
/// escaped, and opened again. The bytes pass through unchanged, so a path
/// that is not UTF-8 stays intact.
fn shell_quote(path: &Path) -> Vec<u8> {
    let mut out = vec![b'\''];
    for &byte in path.as_os_str().as_bytes() {
        if byte == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(byte);
        }
    }
    out.push(b'\'');
    out
}

/// Writes the template to a new file in `TMPDIR` and returns its path.
///
/// If `TMPDIR` is not set, the directory is `/tmp`. The name is `.` and six
/// characters.
///
/// Only the owner can read and write the file, which is the mode of the
/// `ostree` command. As a result, no other user can read the message during the
/// edit. The file is removed after the editor runs.
fn write_editor_file(contents: &[u8]) -> std::result::Result<PathBuf, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = std::env::var_os("TMPDIR").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    let mut seed = std::process::id() as u64;
    for _ in 0..64 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(nanos());
        let name: String = (0..6)
            .map(|i| {
                let digit = (seed >> (i * 6)) % 36;
                char::from_digit(digit as u32, 36)
                    .expect("a base-36 digit")
                    .to_ascii_uppercase()
            })
            .collect();
        let path = dir.join(format!(".{name}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(contents).map_err(|err| io_reason(&err))?;
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!("openat({}): {}", path.display(), io_reason(&err)));
            }
        }
    }
    Err(format!(
        "openat({}): could not name an unused temporary file",
        dir.display()
    ))
}

/// Returns the nanoseconds of the current time, which seed the temporary name.
fn nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| u64::from(since.subsec_nanos()))
}

/// Reads the subject and the body from an edited commit message.
///
/// Each line loses its trailing whitespace. A line whose first character is
/// `#` is dropped, and the leading blank lines go. The first remaining line is
/// the subject. The lines after it, without their leading and trailing blank
/// lines, are the body, joined by newlines.
fn parse_commit_message(text: &str) -> (String, String) {
    let lines: Vec<&str> = text
        .split('\n')
        .map(str::trim_end)
        .filter(|line| !line.starts_with('#'))
        .collect();
    let mut head = &lines[..];
    while head.first().is_some_and(|line| line.is_empty()) {
        head = &head[1..];
    }
    let Some(subject) = head.first().map(|line| (*line).to_owned()) else {
        return (String::new(), String::new());
    };
    let mut body = &head[1..];
    while body.first().is_some_and(|line| line.is_empty()) {
        body = &body[1..];
    }
    while body.last().is_some_and(|line| line.is_empty()) {
        body = &body[..body.len() - 1];
    }
    (subject, body.join("\n"))
}

/// Returns the refusal for a branch name that the revision syntax shadows.
///
/// For each other name, the result is `None`. Resolution reads a name of 64
/// lowercase hex characters as a checksum, so no revision can reach a ref
/// with such a name. The message uses the words of the guard of the `ostree`
/// command. This function does not cover a name with `^`, because the
/// ref-name rule refuses it.
fn shadowed_branch_name(branch: &str) -> Option<String> {
    if ostrya::is_checksum_shaped(branch) {
        return Some(format!("Rev name '{branch}' looks like a checksum"));
    }
    None
}

/// Returns an async streaming reader over stdin, on a duplicated descriptor.
///
/// When the reader drops, the real stdin stays open. A tar stream on standard
/// input flows through this reader, so no unbounded stream is held in memory.
fn stdin_file() -> Result<ostrya_rt::FileReader> {
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Io)?;
    Ok(ostrya_rt::FileReader::from(fd))
}

/// Returns an async streaming writer over stdout, on a duplicated descriptor.
///
/// A stream to standard output flows through this writer, so no unbounded
/// stream is held in memory.
fn stdout_file() -> Result<ostrya_rt::File> {
    let fd = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Io)?;
    Ok(ostrya_rt::File::from(fd))
}

/// Standard output of a report.
///
/// After a write fails with `BrokenPipe`, each later write is dropped and
/// gives `Ok`. The report then runs to its end, and the command exits 0 with
/// nothing on standard error, as the `ostree` command does. Each other error,
/// for example `ENOSPC` or `EIO`, goes to the caller.
struct ReportOut {
    out: std::io::StdoutLock<'static>,
    closed: bool,
}

impl ReportOut {
    /// Locks standard output for one report.
    fn lock() -> ReportOut {
        ReportOut {
            out: std::io::stdout().lock(),
            closed: false,
        }
    }
}

impl std::io::Write for ReportOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.closed {
            return Ok(buf.len());
        }
        match self.out.write(buf) {
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                self.closed = true;
                Ok(buf.len())
            }
            other => other,
        }
    }

    /// Writes `buf` with one call to the lock, so a line that fits the buffer
    /// of standard output reaches the reader in one write.
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if self.closed {
            return Ok(());
        }
        match self.out.write_all(buf) {
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                self.closed = true;
                Ok(())
            }
            other => other,
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.closed {
            return Ok(());
        }
        match self.out.flush() {
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                self.closed = true;
                Ok(())
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In a run that signs nothing, `--x509-chain` and `--x509-crl` get the
    /// refusal of a signing run alone. A build without the feature `spki`
    /// refuses them first as unsupported.
    #[test]
    fn x509_options_in_a_run_that_signs_nothing_follow_the_build() {
        let err = x509_without_signing();
        if cfg!(feature = "spki") {
            assert!(matches!(err, Error::Signature(_)), "{err}");
        } else {
            assert!(matches!(err, Error::Unsupported(_)), "{err}");
            assert_eq!(err.to_string(), x509_unsupported().to_string());
        }
    }

    /// The option `--oci-config` of `commit`, and each text of its help that
    /// names the option or its attachment, exist only in a build with the
    /// feature `oci`.
    #[test]
    fn the_oci_config_option_follows_the_feature() {
        let mut cli = Cli::command();
        let commit = cli.find_subcommand_mut("commit").unwrap();
        let option = commit
            .get_arguments()
            .any(|arg| arg.get_id() == "oci_config");
        assert_eq!(option, cfg!(feature = "oci"));
        let help = commit.render_long_help().to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        // One sentence in the help of five options, and the option itself.
        let named = help.matches("With --oci-config, ").count();
        assert_eq!(named, if cfg!(feature = "oci") { 5 } else { 0 });
        for text in ["oci-config", "oci/config"] {
            assert_eq!(help.contains(text), cfg!(feature = "oci"), "{text}");
        }
    }

    /// A command line with two `--oci-config` is refused.
    #[cfg(feature = "oci")]
    #[test]
    fn the_oci_config_option_occurs_one_time() {
        let parse = |files: &[&str]| {
            let options = files.iter().flat_map(|file| ["--oci-config", *file]);
            Cli::try_parse_from(["ostrya", "commit", "--orphan"].into_iter().chain(options))
        };
        assert!(parse(&["a"]).is_ok());
        let kind = parse(&["a", "a"]).err().unwrap().kind();
        assert_eq!(kind, clap::error::ErrorKind::ArgumentConflict);
    }

    /// With --collection, a local ref takes the collection, a ref of the
    /// collection and a remote ref stay, and a ref of another collection is
    /// refused. Without it, each ref stays.
    #[test]
    fn a_media_collection_applies_to_each_plain_ref() {
        let texts = |refs: &[&str]| refs.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>();
        let x = Some("org.example.X");
        assert_eq!(
            media_refs(&texts(&["a", "@org.example.X:b", "r:c"]), x).unwrap(),
            [
                Ref::collection("org.example.X", "a"),
                Ref::collection("org.example.X", "b"),
                Ref::remote("r", "c"),
            ]
        );
        assert_eq!(
            media_refs(&texts(&["a", "@org.example.Y:b"]), None).unwrap(),
            [Ref::local("a"), Ref::collection("org.example.Y", "b")]
        );
        let err = media_refs(&texts(&["a", "@org.example.Y:b"]), x).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidInput(text)
                if text == "the ref @org.example.Y:b names a collection other than org.example.X"),
            "{err:?}"
        );
        assert!(matches!(
            media_refs(&texts(&["a b"]), None),
            Err(Error::InvalidRefspec(_))
        ));
    }

    /// A media import operand `@ID:` names the collection ID, and -c ID with
    /// no operand names ID. -c ID refuses `@C:` and `@C:NAME` with C other
    /// than ID. Each other operand is a revision chain whose base is the
    /// ref before the first `#`, also for a hex-shaped name. The command
    /// parses with no REF.
    #[test]
    fn a_media_import_prefix_selects_a_collection() {
        let texts = |refs: &[&str]| refs.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>();
        let (x, y) = ("org.example.X", "org.example.Y");
        let chain = |r: Ref, entries: &[&str]| {
            let mut chain = ostrya::RevChain::from_ref(r).unwrap();
            for entry in entries {
                chain = chain.with_entry(*entry).unwrap();
            }
            chain
        };
        assert_eq!(
            media_import_operands(&texts(&["@org.example.X:", "a", "@org.example.Y:b"]), None)
                .unwrap(),
            (
                vec![
                    chain(Ref::local("a"), &[]),
                    chain(Ref::collection(y, "b"), &[])
                ],
                vec![x.to_owned()]
            )
        );
        assert_eq!(
            media_import_operands(&texts(&["a", "@org.example.X:"]), Some(x)).unwrap(),
            (
                vec![chain(Ref::collection(x, "a"), &[])],
                vec![x.to_owned()]
            )
        );
        assert_eq!(
            media_import_operands(&[], Some(x)).unwrap(),
            (vec![], vec![x.to_owned()])
        );
        assert_eq!(
            media_import_operands(
                &texts(&["a#x#y", "@org.example.Y:b#x", "0123abc#x", "origin:a#x"]),
                None
            )
            .unwrap(),
            (
                vec![
                    chain(Ref::local("a"), &["x", "y"]),
                    chain(Ref::collection(y, "b"), &["x"]),
                    chain(Ref::local("0123abc"), &["x"]),
                    // The library refuses the remote ref.
                    chain(Ref::remote("origin", "a"), &["x"]),
                ],
                vec![]
            )
        );
        assert_eq!(
            media_import_operands(&texts(&["a#x"]), Some(x)).unwrap(),
            (vec![chain(Ref::collection(x, "a"), &["x"])], vec![])
        );
        for refused in ["main^#x", "@org.example.X:#x", "a b#x"] {
            let err = media_import_operands(&texts(&[refused]), None).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidRefspec(text) if text == refused),
                "{refused}: {err:?}"
            );
        }
        for refused in ["a#", "a##x", "a#x^", "@org.example.X:a#x#"] {
            let err = media_import_operands(&texts(&[refused]), Some(x)).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidRevChain { chain, .. } if chain == refused),
                "{refused}: {err:?}"
            );
        }
        let err = media_import_operands(&texts(&["@org.example.Y:b#x"]), Some(x)).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidInput(text)
                if *text == format!("the ref @{y}:b names a collection other than {x}")),
            "{err:?}"
        );
        for refused in ["@org.example.Y:", "@org.example.Y:b"] {
            let err = media_import_operands(&texts(&[refused]), Some(x)).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidInput(text)
                    if *text == format!("the ref {refused} names a collection other than {x}")),
                "{err:?}"
            );
        }
        let cli = parse_cli(["ostrya", "media", "import"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Media(MediaArgs {
                command: MediaCommand::Import(MediaImportArgs { ref refs, .. }),
            })) if refs.is_empty()
        ));
    }

    /// --commit takes a full lowercase checksum alone.
    #[test]
    fn a_media_export_commit_is_a_full_lowercase_checksum() {
        let hex = "ab".repeat(32);
        let parse = |value: &str| {
            parse_cli(["ostrya", "media", "export", "--commit", value, "mnt", "a"]).map(|cli| {
                let Some(Command::Media(MediaArgs {
                    command: MediaCommand::Export(args),
                })) = cli.command
                else {
                    panic!("no media export");
                };
                args.commit
            })
        };
        assert_eq!(parse(&hex).unwrap(), Some(hex.parse().unwrap()));
        for refused in [&hex[..12], &hex.to_uppercase(), "main"] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }

    /// The `apply-offline` PATH is reduced lexically, as the `ostree` command
    /// reduces it. `.`, empty components, and a trailing `/` go. Each `..`
    /// removes the component before it. A leading `..` stays, and `..` at the
    /// root stays at the root.
    #[test]
    fn an_apply_offline_path_folds_lexically() {
        for (given, folded) in [
            (".", "."),
            ("./", "."),
            ("..", ".."),
            ("a/..", "."),
            ("a/b/../..", "."),
            ("lnk/../x", "x"),
            ("lnk/../x/superblock", "x/superblock"),
            ("d/superblock/..", "d"),
            ("d/superblock/", "d/superblock"),
            ("d/superblock/.", "d/superblock"),
            ("./d/./superblock", "d/superblock"),
            ("d//superblock", "d/superblock"),
            ("../x", "../x"),
            ("../../x/..", "../.."),
            ("a/../../x", "../x"),
            ("/", "/"),
            ("//", "/"),
            ("/..", "/"),
            ("/../../a/lnk/../x", "/a/x"),
        ] {
            assert_eq!(lexical_path(Path::new(given)), Path::new(folded), "{given}");
        }
    }

    /// The size words for less than 1000 bytes, and the U+00A0 before a unit.
    /// The raw count selects the unit, and the rounding is ties to even on the
    /// exact double.
    #[test]
    fn a_delta_size_is_worded_as_the_tool_words_it() {
        for (n, text) in [
            (0, "0 bytes"),
            (1, "1 byte"),
            (2, "2 bytes"),
            (999, "999 bytes"),
            (1_000, "1.0\u{a0}kB"),
            (1_250, "1.2\u{a0}kB"),
            (1_750, "1.8\u{a0}kB"),
            (999_950, "1000.0\u{a0}kB"),
            (999_999, "1000.0\u{a0}kB"),
            (1_000_000, "1.0\u{a0}MB"),
            (u64::MAX, "18.4\u{a0}EB"),
        ] {
            assert_eq!(format_delta_size(n), text, "{n}");
        }
    }

    /// Each half of a delta name is 64 lowercase hex characters. The two
    /// refusals name what the `ostree` command names.
    #[test]
    fn a_delta_name_is_read_as_the_tool_reads_it() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_delta_name(&hex).unwrap().1.to_hex(), hex);
        let pair = parse_delta_name(&format!("{hex}-{hex}")).unwrap();
        assert_eq!(pair.0.unwrap().to_hex(), hex);
        assert_eq!(parse_delta_name("ABC").unwrap_err(), "Invalid rev ABC");
        assert_eq!(
            parse_delta_name(&format!("{hex}-")).unwrap_err(),
            "Invalid rev "
        );
        assert_eq!(
            parse_delta_name(&format!("{hex}-{hex}-{hex}")).unwrap_err(),
            format!("Invalid rev {hex}")
        );
        let upper = hex.to_uppercase();
        assert_eq!(
            parse_delta_name(&upper).unwrap_err(),
            format!("Invalid character '65' in rev '{upper}'")
        );
    }

    /// The error paths render the usage text of a subcommand by name. If
    /// `clap` does not know a name, the process aborts and does not print
    /// the usage text.
    /// This test compares [`Command::NAMES`] and the set of `clap` in both
    /// directions, so a renamed or an added subcommand fails here.
    #[test]
    fn every_subcommand_name_renders_its_usage_text() {
        let mut top = <Cli as CommandFactory>::command();
        let registered: Vec<String> = top
            .get_subcommands()
            .map(|sub| sub.get_name().to_owned())
            .filter(|name| name != "help")
            .collect();
        for name in Command::NAMES {
            assert!(
                top.find_subcommand_mut(name).is_some(),
                "`{name}` names no defined subcommand"
            );
        }
        for name in &registered {
            assert!(
                Command::NAMES.contains(&name.as_str()),
                "subcommand `{name}` is missing from Command::NAMES"
            );
        }
        assert_eq!(registered.len(), Command::NAMES.len());
    }

    /// An `--owner-uid`/`--owner-gid` value reads as a C `int`, with the base
    /// from the text. `0x` is hexadecimal, a leading `0` is octal, and each
    /// other value is decimal.
    ///
    /// Leading whitespace and a sign are accepted, and a trailing byte is not.
    /// The range is the range of a C `int`. Each value here was compared with
    /// `ostree commit`.
    #[test]
    fn an_owner_id_reads_as_a_c_int() {
        for (text, value) in [
            ("0", 0),
            ("42", 42),
            ("+5", 5),
            ("-0", 0),
            (" 5", 5),
            ("\t7", 7),
            ("0x10", 16),
            ("0X10", 16),
            ("010", 8),
            ("07", 7),
            ("2147483647", 2147483647),
            ("-1", -1),
            ("-2147483648", -2147483648),
        ] {
            assert_eq!(parse_c_int(text), Ok(value), "`{text}`");
        }
        for text in ["abc", "", "5x", "5 ", "0x", "-", "--5", "5-", "0b1", "x5"] {
            assert_eq!(parse_c_int(text), Err(IntError::Syntax), "`{text}`");
        }
        for text in [
            "2147483648",
            "4294967295",
            "99999999999999999999",
            "-2147483649",
        ] {
            assert_eq!(parse_c_int(text), Err(IntError::Range), "`{text}`");
        }

        // A negative id declares nothing, so the ownership of the source stays.
        let declared = |text: &str| owner_id(Some(text), "--owner-uid");
        assert_eq!(declared("0"), Some(0));
        assert_eq!(declared("42"), Some(42));
        assert_eq!(declared("-1"), None);
        assert_eq!(declared("-2"), None);
        assert_eq!(owner_id(None, "--owner-uid"), None);
    }

    /// A `--timestamp` value reads as `@SECONDS` or as a date and time with a
    /// UTC offset. The `ostree` command also accepts the wall-clock forms with
    /// no offset and the relative forms. ostrya refuses them. This is a
    /// recorded divergence.
    #[test]
    fn a_timestamp_reads_the_epoch_and_offset_forms() {
        for (text, seconds) in [
            ("@0", 0),
            ("@1234567890", 1234567890),
            ("@+5", 5),
            ("@ 7", 7),
            ("@0.5", 0),
            ("@1234567890.999", 1234567890),
            ("2009-02-13T23:31:30Z", 1234567890),
            ("2009-02-13t23:31:30z", 1234567890),
            ("2009-02-13 23:31:30+00", 1234567890),
            ("2009-02-13 23:31:30+00:00", 1234567890),
            ("2009-02-14 00:31:30+01:00", 1234567890),
            ("2009-02-13 22:31:30-0100", 1234567890),
            ("  2009-02-13T23:31:30Z  ", 1234567890),
            ("2009-02-13T23:31:30.250Z", 1234567890),
            ("2009-02-13T23:31Z", 1234567890 - 30),
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T00:00:00Z", 951782400),
            ("2038-01-19T03:14:08Z", 2147483648),
        ] {
            assert_eq!(parse_timestamp(text), Some(seconds), "`{text}`");
        }
        // A pre-epoch instant records the two's-complement form of the
        // unsigned field. The `ostree` command records the same for this value.
        assert_eq!(parse_timestamp("@-1"), Some(u64::MAX));
        assert_eq!(
            parse_timestamp("1969-12-31T23:59:59Z"),
            Some(u64::MAX),
            "the same instant in the absolute form"
        );

        for text in [
            "",
            "@",
            "@1e3",
            "@abc",
            "1234567890",
            "now",
            "yesterday",
            "2009-02-13",
            // No offset: the value names a wall clock in a zone that this
            // reader does not resolve.
            "2009-02-13T23:31:30",
            "2009-02-13 23:31:30",
            // Out of range for the field that it names.
            "2009-13-01T00:00:00Z",
            "2009-02-30T00:00:00Z",
            "2009-02-13T24:00:00Z",
            "2009-02-13T23:60:00Z",
            "2009-02-13T23:31:30+24:00",
            "2009-02-13T23:31:30.Z",
            "2009-02-13T23:31:30ZZ",
        ] {
            assert_eq!(parse_timestamp(text), None, "`{text}`");
        }
    }

    /// The two prefix filters differ only on the exact match. A listing keeps
    /// the ref that a prefix names, and the `-A` filter leaves it to the
    /// resolution step. As a result, the filter drops an alias whose name a
    /// prefix gives exactly.
    #[test]
    fn the_alias_filter_excludes_the_exact_match() {
        for prefix in [None, Some("grp"), Some("grp/deep")] {
            assert!(matches_prefix("grp/deep/z", prefix));
            assert!(nested_under_prefix("grp/deep/z", prefix));
        }
        assert!(matches_prefix("grp/deep/z", Some("grp/deep/z")));
        assert!(!nested_under_prefix("grp/deep/z", Some("grp/deep/z")));
        for prefix in [Some("grp/dee"), Some("other"), Some("grp/deep/z/x")] {
            assert!(!matches_prefix("grp/deep/z", prefix));
            assert!(!nested_under_prefix("grp/deep/z", prefix));
        }
    }

    /// A whole-remote prefix is a `<remote>:` prefix with an empty ref half or
    /// the ref half `.`. It selects each ref of that remote and no other ref,
    /// in a listing and in the `-A` filter. The row keeps the full refspec,
    /// because there is no ref name to strip.
    #[test]
    fn a_whole_remote_prefix_selects_that_remote() {
        assert_eq!(whole_remote("origin:"), Some("origin"));
        assert_eq!(whole_remote("origin:."), Some("origin"));
        for prefix in ["origin:rr", "origin", "origin::", "origin:./x"] {
            assert_eq!(
                whole_remote(prefix),
                None,
                "`{prefix}` read as whole-remote"
            );
        }
        for prefix in [Some("origin:"), Some("origin:.")] {
            for refspec in ["origin:x", "origin:rr/x", "origin:rr/deep/y"] {
                assert!(matches_prefix(refspec, prefix));
                assert!(nested_under_prefix(refspec, prefix));
                assert_eq!(strip_prefix_from(refspec, prefix), refspec);
            }
            for refspec in ["test/main", "origin", "originx:rr/x", "other:rr/x"] {
                assert!(!matches_prefix(refspec, prefix));
                assert!(!nested_under_prefix(refspec, prefix));
            }
        }
    }

    /// The refspec rule refuses a PREFIX, and the report gives the prefix as
    /// written. The two whole-remote forms pass, because a `<remote>:` prefix
    /// with an empty ref half or the ref half `.` names each ref of that
    /// remote.
    #[test]
    fn a_prefix_no_ref_name_can_hold_is_refused() {
        for prefix in [
            "test/",
            "/test",
            "a//b",
            ".",
            "..",
            "test/main/",
            "test/../main",
            "test/./main",
            "",
            ":",
            ":rr",
            "origin:rr/",
            "origin:..",
            "or/igin:rr",
            "or/igin:",
            ".:",
            "origin::rr",
            "tes~t",
            "te st",
            ".test",
        ] {
            match check_prefix_name(prefix) {
                Err(Error::InvalidRefspec(name)) if name == prefix => {}
                other => panic!("`{prefix}` was not refused as given: {other:?}"),
            }
        }
        for prefix in ["test", "test/main", "origin:rr", "origin:", "origin:."] {
            check_prefix_name(prefix).expect("the prefix was refused");
        }
        let longest = format!("a.{}", "b".repeat(253));
        check_prefix_name(&format!("@{longest}:")).expect("the prefix was refused");
        let too_long = format!("@{longest}b:");
        assert!(matches!(
            check_prefix_name(&too_long),
            Err(Error::InvalidRefspec(name)) if name == too_long
        ));
    }

    /// The path under `refs/` that a PREFIX names. It is the ref name under
    /// `heads`, the ref name under `remotes/<remote>`, or the directory of the
    /// remote for a whole-remote prefix.
    #[test]
    fn a_prefix_names_its_path_under_refs() {
        for (prefix, path) in [
            ("plain", "heads/plain"),
            ("test/main", "heads/test/main"),
            ("deep/nest/ing", "heads/deep/nest/ing"),
            ("origin:rr", "remotes/origin/rr"),
            ("origin:rr/deep/y", "remotes/origin/rr/deep/y"),
            ("origin:", "remotes/origin"),
            ("origin:.", "remotes/origin"),
        ] {
            assert_eq!(prefix_path(prefix), path, "`{prefix}`");
        }
    }

    /// The `-A` target column. While the link stays in the ref root of the
    /// alias, the column shows the link body with its leading `../` components
    /// removed. When the link leaves that root, the column shows the refspec of
    /// the target ref, which is the form that the resolver of ostrya reads.
    #[test]
    fn a_cross_root_alias_target_prints_the_refspec() {
        for (refspec, body, printed) in [
            // In one root, both commands print the stripped body.
            ("al", "test/main", "test/main"),
            ("nested/q", "../plain", "plain"),
            ("origin:rr/remal", "x", "x"),
            ("origin:rr/deep/remal", "../x", "x"),
            // Across roots, the stripped path under `refs/` names no ref.
            ("xal", "../remotes/origin/rr/x", "origin:rr/x"),
            ("origin:rr/toheads", "../../../heads/plain", "plain"),
            ("origin:rr/oal", "../../other/z/y", "other:z/y"),
            // A body that names no ref file keeps the stripped form: one that
            // reaches out of `refs/`, and one that ends on a root itself.
            ("al", "../../objects/ab/cd", "objects/ab/cd"),
            ("al", "../remotes", "remotes"),
        ] {
            assert_eq!(
                alias_target(refspec, body),
                printed,
                "`{refspec} -> {body}` printed the wrong target",
            );
        }
    }

    /// The editing session runs off the executor. The first poll of
    /// [`wait_for_editor`] on a command that still runs gives
    /// [`Poll::Pending`] at once. As a result, the thread that drives the
    /// commit future is free while the editor holds the terminal. A wait on
    /// the executor thread returns [`Poll::Ready`] only after the command
    /// exits.
    #[test]
    fn the_editor_wait_leaves_the_executor() {
        use std::future::Future as _;
        use std::task::Poll;
        use std::time::{Duration, Instant};

        // The command runs longer than the poll, and the blocking pool reaps
        // it. A wait on this thread cannot return in the asserted window,
        // because the command runs for two seconds.
        let (pending, held) = ostrya_rt::block_on(async {
            let mut editor = std::pin::pin!(wait_for_editor(b"sleep 2".to_vec()));
            let started = Instant::now();
            let first = std::future::poll_fn(|cx| Poll::Ready(editor.as_mut().poll(cx))).await;
            (first.is_pending(), started.elapsed())
        });
        assert!(pending, "the first poll of the editor wait was ready");
        assert!(
            held < Duration::from_secs(1),
            "the poll held the thread for {held:?}"
        );
    }

    /// A `--skip-list` path and a `--statoverride` path are matched against
    /// the bytes of the walk path. A control file holds only UTF-8
    /// ([`read_control_file`]). An entry that spells `U+FFFD` names that
    /// character, and it reaches no entry whose name holds a byte that is not
    /// UTF-8.
    ///
    /// Both ingest sources refuse such a name before the callbacks. The file
    /// system walk refuses it while it reads the directory, and the tar reader
    /// while it reads the header. For this reason, the test calls the two
    /// callbacks directly.
    #[test]
    fn a_control_file_path_matches_the_walk_path_by_bytes() {
        use ostrya::FileMeta;
        use std::ffi::OsStr;

        let cli = Cli::parse_from(["ostrya", "commit", "-b", "x", "/src"]);
        let Some(Command::Commit(args)) = cli.command else {
            panic!("`commit` parsed as another subcommand");
        };
        // One skip-list path and one statoverride path of each form. All four
        // spell the replacement character.
        let spelled = "/bad\u{fffd}.txt";
        let options = || WalkOptions {
            statoverride_or: vec![(spelled.to_owned(), 0o4000)],
            statoverride_assign: vec![(spelled.to_owned(), 0o707)],
            skip_list: vec![spelled.to_owned()],
            root_pruned: false,
            statoverride_matched: Arc::new(Mutex::new(vec![false])),
            skip_list_matched: Arc::new(Mutex::new(vec![false])),
            statoverride_spent: Arc::new(Mutex::new(vec![false])),
            source_is_tar: Arc::new(AtomicBool::new(false)),
        };
        let meta = FileMeta::regular(0, 0, 0o644);

        // A walk path that holds the raw byte `0xFF` is a different path.
        let walk = options();
        let mut modifier = commit_modifier(&args, Owner::default(), &walk, None)
            .expect("the walk options ask for a modifier");
        let raw = Path::new(OsStr::from_bytes(b"/bad\xff.txt"));
        let filter = modifier.filter.as_mut().expect("the skip list sets one");
        assert_eq!(filter(raw, &meta), FilterResult::Allow);
        let mode = modifier
            .mode_callback
            .as_mut()
            .expect("statoverride sets one");
        assert_eq!(mode(raw, &meta), meta.mode);
        assert_eq!(walk.unmatched_skip_list(), vec![spelled.to_owned()]);
        assert_eq!(walk.unmatched_statoverride(), vec![spelled.to_owned()]);

        // The path that the entries spell is matched, so the comparison is
        // exact and does not only refuse.
        let walk = options();
        let mut modifier = commit_modifier(&args, Owner::default(), &walk, None)
            .expect("the walk options ask for a modifier");
        let named = Path::new(spelled);
        let filter = modifier.filter.as_mut().expect("the skip list sets one");
        assert_eq!(filter(named, &meta), FilterResult::Skip);
        let mode = modifier
            .mode_callback
            .as_mut()
            .expect("statoverride sets one");
        assert_eq!(mode(named, &meta), meta.mode | 0o4000);
        assert!(walk.unmatched_skip_list().is_empty());
        assert!(walk.unmatched_statoverride().is_empty());
    }

    /// For 1000 bytes or more, the totals line shows a byte count as a decimal
    /// (SI) quantity, with a no-break space before the unit. The byte count
    /// selects the unit, and the rounded value does not. Each pair here was
    /// compared with `ostree prune` under `LC_ALL=C.UTF-8`.
    #[test]
    fn a_freed_byte_count_renders_the_way_the_totals_line_does() {
        for (bytes, rendered) in [
            (0u64, "0 bytes"),
            (1, "1 byte"),
            (2, "2 bytes"),
            (673, "673 bytes"),
            (999, "999 bytes"),
            (1000, "1.0\u{a0}kB"),
            (1073, "1.1\u{a0}kB"),
            (1172, "1.2\u{a0}kB"),
            (10172, "10.2\u{a0}kB"),
            (100172, "100.2\u{a0}kB"),
            (999999, "1000.0\u{a0}kB"),
            (1000000, "1.0\u{a0}MB"),
            (1048749, "1.0\u{a0}MB"),
            (1500173, "1.5\u{a0}MB"),
            (1000000173, "1.0\u{a0}GB"),
            (1100000172, "1.1\u{a0}GB"),
        ] {
            assert_eq!(format_size(bytes), rendered, "{bytes} rendered wrongly");
        }
        assert!(format_size(u64::MAX).ends_with("\u{a0}EB"));
    }

    /// A `--retain-branch-depth` value splits at its first `=`, and its depth
    /// is a decimal integer with an optional leading `-`. The `ostree` command
    /// reads a leading run of digits and drops the rest of the string. ostrya
    /// refuses a value that its reader does not accept. This is a recorded
    /// divergence.
    #[test]
    fn a_retain_branch_depth_value_reads_strictly() {
        assert_eq!(
            parse_retain_branch_depth("main=1"),
            Ok(("main".to_owned(), 1))
        );
        assert_eq!(
            parse_retain_branch_depth("main=-1"),
            Ok(("main".to_owned(), -1))
        );
        assert_eq!(
            parse_retain_branch_depth("main=0"),
            Ok(("main".to_owned(), 0))
        );
        assert_eq!(parse_retain_branch_depth("=0"), Ok((String::new(), 0)));
        assert_eq!(
            parse_retain_branch_depth("a/b/c=2"),
            Ok(("a/b/c".to_owned(), 2))
        );
        for value in ["main", ""] {
            assert_eq!(
                parse_retain_branch_depth(value),
                Err(format!("Invalid value {value}, must specify BRANCH=DEPTH"))
            );
        }
        for (value, depth) in [
            ("main=", ""),
            ("main=abc", "abc"),
            ("main==0", "=0"),
            ("main=0=1", "0=1"),
            ("main=0x1", "0x1"),
            ("main=+1", "+1"),
            ("main= 1", " 1"),
            ("main=1 ", "1 "),
            ("main=99999999999999999999", "99999999999999999999"),
        ] {
            assert_eq!(
                parse_retain_branch_depth(value),
                Err(format!("Invalid depth {depth}"))
            );
        }
    }

    /// The transferred figure is `N B` for less than 1024 bytes, and the full
    /// KiB, rounded down, from 1024 bytes. The `ostree` command prints 3842
    /// bytes as `3 KiB`.
    #[test]
    fn the_transferred_figure_rounds_down_to_whole_kib() {
        for (bytes, text) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1 KiB"),
            (1535, "1 KiB"),
            (3842, "3 KiB"),
            (3_409_920, "3330 KiB"),
        ] {
            assert_eq!(format_transferred(bytes), text, "{bytes}");
        }
    }

    /// The three statistics lines: a local pull, an HTTP pull with no delta
    /// part, and an HTTP pull with a delta part. Its loose count adds the
    /// metadata and the content fetched. The written figure uses the size
    /// words of the `ostree` command.
    #[test]
    fn the_statistics_line_takes_the_tool_forms() {
        let stats = PullStats {
            metadata_imported: 4,
            content_imported: 4,
            content_bytes_written: 999,
            content_bytes_unpacked: 3_400_000,
            metadata_fetched: 6,
            content_fetched: 4,
            delta_parts: 0,
            bytes_transferred: 1500,
            elapsed: std::time::Duration::from_millis(10_900),
        };
        assert_eq!(
            statistics_line(&stats, PullSource::Local),
            "4 metadata, 4 content objects imported; 3.4\u{a0}MB content written"
        );
        assert_eq!(
            statistics_line(&stats, PullSource::Http),
            "6 metadata, 4 content objects fetched; 1 KiB transferred in 10 seconds; \
             3.4\u{a0}MB content written"
        );
        let delta = PullStats {
            delta_parts: 1,
            metadata_fetched: 2,
            content_fetched: 0,
            content_bytes_unpacked: 0,
            bytes_transferred: 3_409_920,
            ..stats
        };
        assert_eq!(
            statistics_line(&delta, PullSource::Http),
            "1 delta parts, 2 loose fetched; 3330 KiB transferred in 10 seconds; \
             0 bytes content written"
        );
        let one = PullStats {
            content_bytes_unpacked: 1,
            ..PullStats::default()
        };
        assert_eq!(
            statistics_line(&one, PullSource::Local),
            "0 metadata, 0 content objects imported; 1 byte content written"
        );
        // If no byte is transferred, the transfer clause goes.
        assert_eq!(
            statistics_line(&PullStats::default(), PullSource::Http),
            "0 metadata, 0 content objects fetched; 0 bytes content written"
        );
    }

    /// A pull of collection refs that fetched nothing and imported objects
    /// prints the line of a local pull. A fetch plus an import of the local
    /// pulls with no fetch of their own prints the line of a pull from a
    /// remote and then the line of the local pulls, with the content written
    /// split between the two. Each other pull prints the line of a pull from
    /// a remote with the totals.
    #[test]
    fn a_collection_pull_prints_the_lines_of_its_sources() {
        let none = PullStats::default();
        let imported = PullStats {
            metadata_imported: 3,
            ..none
        };
        assert_eq!(
            collection_lines(&imported, &imported),
            [(imported, PullSource::Local)]
        );
        let content = PullStats {
            content_imported: 1,
            ..none
        };
        assert_eq!(
            collection_lines(&content, &none),
            [(content, PullSource::Local)]
        );
        assert_eq!(collection_lines(&none, &none), [(none, PullSource::Http)]);
        let fetches = [
            PullStats {
                metadata_fetched: 1,
                ..imported
            },
            PullStats {
                content_fetched: 1,
                ..imported
            },
            PullStats {
                delta_parts: 1,
                ..imported
            },
            PullStats {
                bytes_transferred: 1,
                ..imported
            },
        ];
        for fetched in fetches {
            assert_eq!(
                collection_lines(&fetched, &none),
                [(fetched, PullSource::Http)],
                "{fetched:?}"
            );
        }

        // An HTTP fetch and an import of a local pull give two lines.
        let total = PullStats {
            metadata_imported: 10,
            content_imported: 6,
            content_bytes_written: 9000,
            content_bytes_unpacked: 5000,
            metadata_fetched: 7,
            content_fetched: 4,
            delta_parts: 0,
            bytes_transferred: 4096,
            elapsed: std::time::Duration::from_secs(3),
        };
        let local = PullStats {
            metadata_imported: 3,
            content_imported: 2,
            content_bytes_written: 2000,
            content_bytes_unpacked: 1200,
            elapsed: std::time::Duration::from_secs(1),
            ..none
        };
        let remote = PullStats {
            content_bytes_unpacked: 3800,
            ..total
        };
        assert_eq!(
            collection_lines(&total, &local),
            [(remote, PullSource::Http), (local, PullSource::Local)]
        );

        // A local pull that imported content and no metadata also gives two
        // lines.
        let content_only = PullStats {
            metadata_imported: 0,
            ..local
        };
        assert_eq!(
            collection_lines(&total, &content_only),
            [
                (remote, PullSource::Http),
                (content_only, PullSource::Local)
            ]
        );

        // A local pull with a fetch of its own, as a pull that read static
        // deltas, gives one line with the totals.
        for local in [
            PullStats {
                delta_parts: 1,
                ..local
            },
            PullStats {
                metadata_fetched: 1,
                ..local
            },
            PullStats {
                content_fetched: 1,
                ..local
            },
            PullStats {
                bytes_transferred: 1,
                ..local
            },
        ] {
            assert_eq!(
                collection_lines(&total, &local),
                [(total, PullSource::Http)],
                "{local:?}"
            );
        }

        // A local pull that imported nothing adds no line.
        let empty = PullStats {
            elapsed: std::time::Duration::from_secs(1),
            ..none
        };
        assert_eq!(
            collection_lines(&total, &empty),
            [(total, PullSource::Http)]
        );
    }

    /// The progress text appended to an empty line.
    fn progress(s: &PullProgressSnapshot, elapsed: std::time::Duration) -> String {
        let mut line = String::new();
        progress_text(&mut line, s, elapsed);
        line
    }

    /// The three progress forms, selected by the delta parts that are still to
    /// arrive, then by the scan, then by the objects. The rate shows `-` until
    /// one full second passes. The `ostree` command writes the same before its
    /// first sample.
    #[test]
    fn the_progress_text_takes_three_forms() {
        let second = std::time::Duration::from_secs(1);
        let delta = PullProgressSnapshot {
            delta_parts_total: 1,
            delta_bytes_total: 3_400_000,
            bytes_transferred: 356_200,
            ..PullProgressSnapshot::default()
        };
        assert_eq!(
            progress(&delta, second),
            "Receiving delta parts: 0/1 0 bytes/3.4\u{a0}MB 356.2\u{a0}kB/s 9 seconds remaining"
        );
        assert_eq!(
            progress(&delta, std::time::Duration::from_millis(900)),
            "Receiving delta parts: 0/1 0 bytes/3.4\u{a0}MB -/s"
        );
        let idle = PullProgressSnapshot {
            delta_parts_total: 1,
            ..PullProgressSnapshot::default()
        };
        assert_eq!(
            progress(&idle, second),
            "Receiving delta parts: 0/1 0 bytes/0 bytes 0 bytes/s"
        );
        let scan = PullProgressSnapshot {
            metadata_fetched: 5,
            bytes_transferred: 948,
            scanning: true,
            ..PullProgressSnapshot::default()
        };
        assert_eq!(
            progress(&scan, std::time::Duration::from_secs(4)),
            "Receiving metadata objects: 5/(estimating) 237 bytes/s 948 bytes"
        );
        assert_eq!(
            progress(&scan, std::time::Duration::ZERO),
            "Receiving metadata objects: 5/(estimating) -/s 948 bytes"
        );
        let objects = PullProgressSnapshot {
            objects_done: 59,
            objects_total: 155,
            bytes_transferred: 1_400_000,
            ..PullProgressSnapshot::default()
        };
        assert_eq!(
            progress(&objects, std::time::Duration::from_secs(2)),
            "Receiving objects: 38% (59/155) 700.0\u{a0}kB/s 1.4\u{a0}MB"
        );
    }

    /// A line on a terminal is padded to 80 bytes. The `ostree` command pads
    /// it to the terminal width counted in bytes, so U+00A0 counts as two. The
    /// padding starts at the given byte, and a longer text is written in full.
    #[test]
    fn a_terminal_line_is_padded_to_80_bytes() {
        let mut line = String::from("\x1b8Receiving objects: 1.4\u{a0}MB");
        pad_line(&mut line, 2);
        assert_eq!(line.len(), 2 + PROGRESS_COLUMNS);
        assert_eq!(line.chars().count(), 2 + PROGRESS_COLUMNS - 1);
        assert!(line.starts_with("\x1b8Receiving objects: 1.4\u{a0}MB "));
        let long = "x".repeat(100);
        let mut padded = long.clone();
        pad_line(&mut padded, 0);
        assert_eq!(padded, long);
    }

    /// An `--update-frequency` of 0, a negative value, and no value each keep
    /// the 1000 ms default.
    #[test]
    fn the_update_frequency_defaults_to_a_second() {
        let second = std::time::Duration::from_millis(1000);
        assert_eq!(update_interval(None), second);
        assert_eq!(update_interval(Some(0)), second);
        assert_eq!(
            update_interval(Some(250)),
            std::time::Duration::from_millis(250)
        );
    }

    /// Each ref line of `push`. The lines are a new ref, a moved ref, a ref
    /// already at the commit, a deleted ref, and a delete of an absent ref.
    #[cfg(feature = "push")]
    #[test]
    fn a_push_ref_line_names_the_old_and_the_new_state() {
        let c1 = Checksum::from_bytes([0x11; 32]);
        let c2 = Checksum::from_bytes([0x22; 32]);
        let line = |old, new| {
            ref_line(&ostrya::remote::RefOutcome {
                name: "main".into(),
                old,
                new,
            })
        };
        assert_eq!(line(None, Some(c1)), format!("main (new) {c1}"));
        assert_eq!(line(Some(c1), Some(c2)), format!("main {c1} {c2}"));
        assert_eq!(line(Some(c2), Some(c2)), format!("main {c2} (unchanged)"));
        assert_eq!(line(Some(c2), None), format!("main {c2} (deleted)"));
        assert_eq!(line(None, None), "main (absent) (unchanged)");
        // A literal line, so that an abbreviated checksum fails the test.
        assert_eq!(
            line(Some(c1), Some(c2)),
            "main 1111111111111111111111111111111111111111111111111111111111111111 \
             2222222222222222222222222222222222222222222222222222222222222222"
        );
    }

    /// The statistics line of `push --verbose` gives each counter and the
    /// elapsed time in seconds.
    #[cfg(feature = "push")]
    #[test]
    fn the_push_statistics_line_gives_each_counter() {
        let stats = ostrya::remote::PushStats {
            objects_total: 12,
            objects_needed: 5,
            objects_sent: 4,
            bytes_sent: 2048,
            payload_bytes: 1900,
            elapsed: std::time::Duration::from_millis(1250),
        };
        assert_eq!(
            push_statistics_line(&stats),
            "12 objects offered, 5 needed, 4 sent; 2048 bytes sent in 1.250 seconds"
        );
    }

    /// The metadata entries of `push-tree` keep the two groups of `commit`:
    /// each `--add-metadata-string` before each `--add-metadata`, for each
    /// command-line order. An empty key is refused in each group.
    #[cfg(feature = "push")]
    #[test]
    fn the_tree_push_metadata_puts_the_strings_before_the_variants() {
        let cli = parse_cli([
            "ostrya",
            "push-tree",
            "--add-metadata=n=uint32 1",
            "--add-metadata-string=a=x",
            "--add-metadata=m='y'",
            "--add-metadata-string=b=z",
            "host:repo",
            "dir",
            "--onto",
            "main",
        ])
        .unwrap();
        let Some(Command::PushTree(args)) = cli.command else {
            panic!("not push-tree")
        };
        let strings = metadata_pairs(&args.add_metadata_string).unwrap();
        let variants = parse_added_metadata(&args.add_metadata).unwrap();
        let entries = user_metadata_entries(&strings, &variants).unwrap();
        let keys: Vec<&str> = entries.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, ["a", "b", "n", "m"]);
        assert_eq!(
            entries[0].1,
            Value::variant(Type::Str, Value::Str("x".into()))
        );
        assert_eq!(entries[2].1, Value::variant(Type::U32, Value::U32(1)));

        let variant = Value::variant(Type::Str, Value::Str("v".into()));
        for (strings, variants) in [
            (vec![("", "v")], vec![]),
            (vec![("k", "v")], vec![("", variant.clone())]),
        ] {
            assert_eq!(
                user_metadata_entries(&strings, &variants).unwrap_err(),
                "Empty metadata key"
            );
        }
        assert!(user_metadata_entries(&[], &[]).unwrap().is_empty());
    }

    /// `--tag` of `commit` conflicts with `--no-bindings` and with
    /// `--skip-if-unchanged`.
    #[test]
    fn the_tag_of_commit_conflicts_with_no_bindings_and_skip_if_unchanged() {
        let parse = |extra: &[&str]| {
            let mut all = vec!["ostrya", "commit", "-b", "main", "--tag=t"];
            all.extend_from_slice(extra);
            parse_cli(all).map(|_| ())
        };
        use clap::error::ErrorKind;
        for extra in ["--no-bindings", "--skip-if-unchanged"] {
            assert_eq!(
                parse(&[extra]).unwrap_err().kind(),
                ErrorKind::ArgumentConflict,
                "{extra}"
            );
        }
        parse(&["--tag=u", "--bind-ref=t", "--orphan"]).unwrap();
    }

    /// The attachment options of `commit` can occur together and with
    /// `--skip-if-unchanged`. `--replace-related` and `--drop-related` need
    /// `--inherit-relateds`, which occurs one time.
    #[test]
    fn the_related_options_of_commit_parse_together() {
        use clap::error::ErrorKind;
        let parse = |extra: &[&str]| {
            let mut all = vec!["ostrya", "commit", "-b", "main"];
            all.extend_from_slice(extra);
            parse_cli(all).map(|_| ())
        };
        let related = format!("--related=a/x={}", "ab".repeat(32));
        let replace = format!("--replace-related=a/x={}", "ab".repeat(32));
        let inherit = "--inherit-relateds=main";
        let drop = "--drop-related=a/x";
        let kind = |extra: &[&str]| parse(extra).unwrap_err().kind();
        for options in [
            &[related.as_str()][..],
            &[inherit],
            &[&related, inherit, &replace, drop],
        ] {
            parse(options).unwrap();
            parse(&[options, &["--skip-if-unchanged"]].concat()).unwrap();
        }
        for option in [&replace, drop] {
            assert_eq!(
                kind(&[option]),
                ErrorKind::MissingRequiredArgument,
                "{option}"
            );
            parse(&[inherit, option, option]).unwrap();
        }
        assert_eq!(kind(&[inherit, inherit]), ErrorKind::ArgumentConflict);
        parse(&[&related, &related]).unwrap();
    }

    /// `same_attachments` compares the full set of names and checksums. The
    /// order has no effect. A stored name that occurs two times and a stored
    /// checksum that is not 32 bytes are never equal.
    #[test]
    fn same_attachments_compares_the_full_set() {
        let one = Checksum::from_bytes([1; 32]);
        let two = Checksum::from_bytes([2; 32]);
        let stored = |entries: &[(&str, &[u8])]| -> Vec<(String, Vec<u8>)> {
            entries
                .iter()
                .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
                .collect()
        };
        let given = [("b".to_owned(), two), ("a".to_owned(), one)];
        let (one, two): (&[u8], &[u8]) = (&[1; 32], &[2; 32]);
        for equal in [[("a", one), ("b", two)], [("b", two), ("a", one)]] {
            assert!(same_attachments(&stored(&equal), &given), "{equal:?}");
        }
        assert!(same_attachments(&[], &[]));
        let different: [&[(&str, &[u8])]; 8] = [
            &[],
            &[("a", one)],
            &[("a", one), ("b", one)],
            &[("a", one), ("c", two)],
            &[("a", one), ("b", two), ("c", one)],
            &[("a", one), ("a", one), ("b", two)],
            &[("a", one), ("b", &two[..31])],
            &[("a", one), ("b", &[])],
        ];
        for different in different {
            assert!(
                !same_attachments(&stored(different), &given),
                "{different:?}"
            );
        }
        assert!(!same_attachments(&stored(&[("a", one)]), &[]));
    }

    /// `tag_name_refusal` refuses a remote ref, a name that the ref-name
    /// rule refuses, a checksum-shaped name, the branch name, a repeated
    /// name, refs of two namespaces, and a name that is a path below another
    /// name.
    #[test]
    fn tag_names_follow_the_ref_rules() {
        let tags = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let hex = "0123456789abcdef".repeat(4);
        let own = Some("org.example.Own");
        for (branch, names, message) in [
            (
                Some("main"),
                tags(&["a:b"]),
                "--tag a:b names a remote ref, and a tag is a local ref or a collection ref"
                    .to_owned(),
            ),
            (
                Some("main"),
                tags(&["a:b:c"]),
                "Invalid refspec a:b:c".to_owned(),
            ),
            (
                Some("main"),
                tags(&[&format!("@org.example.Own:{hex}")]),
                format!("Rev name '{hex}' looks like a checksum"),
            ),
            (
                Some("main"),
                tags(&["@org.example.Own:main"]),
                "--tag @org.example.Own:main is also the --branch name".to_owned(),
            ),
            (
                Some("@org.example.X:main"),
                tags(&["@org.example.X:main"]),
                "--tag @org.example.X:main is also the --branch name".to_owned(),
            ),
            (
                None,
                tags(&["t", "@org.example.Own:t"]),
                "--tag @org.example.Own:t is given more than once".to_owned(),
            ),
            (
                Some("@org.example.X:a"),
                tags(&["@org.example.Y:b"]),
                "--tag @org.example.Y:b and --branch @org.example.X:a name refs of two \
                 namespaces, and the refs of a commit are in one namespace"
                    .to_owned(),
            ),
            (
                Some("a"),
                tags(&["@org.example.X:b"]),
                "--tag @org.example.X:b and --branch a name refs of two namespaces, and \
                 the refs of a commit are in one namespace"
                    .to_owned(),
            ),
            (
                Some("origin:a"),
                tags(&["@org.example.X:b"]),
                "--tag @org.example.X:b and --branch origin:a name refs of two \
                 namespaces, and the refs of a commit are in one namespace"
                    .to_owned(),
            ),
            (
                None,
                tags(&["@org.example.X:a", "b"]),
                "--tag b and --tag @org.example.X:a name refs of two namespaces, and the \
                 refs of a commit are in one namespace"
                    .to_owned(),
            ),
            (
                Some("@org.example.X:a"),
                tags(&["@org.example.X:a/b"]),
                "--tag @org.example.X:a/b names a path below --branch @org.example.X:a".to_owned(),
            ),
            (
                Some("@org.example.Own:a"),
                tags(&["a/b"]),
                "--tag a/b names a path below --branch @org.example.Own:a".to_owned(),
            ),
            (
                Some("main"),
                tags(&["bad name"]),
                "Invalid refspec bad name".to_owned(),
            ),
            (
                Some("main"),
                tags(&[&hex]),
                format!("Rev name '{hex}' looks like a checksum"),
            ),
            (
                Some("main"),
                tags(&["main"]),
                "--tag main is also the --branch name".to_owned(),
            ),
            (
                None,
                tags(&["x", "y", "x"]),
                "--tag x is given more than once".to_owned(),
            ),
            (
                Some("a"),
                tags(&["a/b"]),
                "--tag a/b names a path below --branch a".to_owned(),
            ),
            (
                None,
                tags(&["x", "x/y"]),
                "--tag x/y names a path below --tag x".to_owned(),
            ),
            (
                None,
                tags(&["x/y/z", "x"]),
                "--tag x/y/z names a path below --tag x".to_owned(),
            ),
            (
                Some("p/q"),
                tags(&["p"]),
                "--branch p/q names a path below --tag p".to_owned(),
            ),
            // The checks of each name come before the check of the paths.
            (
                Some("a"),
                tags(&["a/b", "a/b"]),
                "--tag a/b is given more than once".to_owned(),
            ),
        ] {
            assert_eq!(tag_name_refusal(branch, &names, own), Some(message));
        }
        let none = |branch, names: &[&str]| tag_name_refusal(branch, &tags(names), own);
        assert_eq!(none(Some("main"), &["a", "b/c"]), None);
        // A name that only starts with the other name is not below it.
        assert_eq!(none(Some("ab"), &["a", "a-b/c"]), None);
        // A remote branch is a ref under `refs/remotes`, and the ref write
        // refuses a bad branch with its own message.
        assert_eq!(none(Some("origin:a"), &["a/b"]), None);
        assert_eq!(none(Some(&hex), &[&format!("{hex}/x")]), None);
        assert_eq!(none(None, &[]), None);
        // A collection ref of the own id is a local ref, and two collection
        // refs of one id are in one namespace. The same name in two
        // directories names no path below another.
        assert_eq!(none(Some("@org.example.Own:a"), &["b"]), None);
        assert_eq!(none(Some("origin:a"), &["@org.example.Own:b"]), None);
        assert_eq!(none(Some("@org.example.X:a"), &["@org.example.X:b"]), None);
        assert_eq!(none(None, &["@org.example.X:a"]), None);
        assert_eq!(none(Some("origin:a"), &["a"]), None);
        // An unparsed branch takes no part in the namespace check.
        assert_eq!(none(Some("bad name"), &["@org.example.X:a"]), None);
    }

    /// `--onto` conflicts with `--depth` and `--force`, and `--bind-ref`,
    /// `--orphan`, and `--timestamp` of `push` need `--onto`. `push-tree`
    /// takes none of the options of a commit that the client builds.
    #[cfg(feature = "push")]
    #[test]
    fn the_server_commit_options_of_push_need_onto() {
        let parse = |args: &[&str]| {
            let mut all = vec!["ostrya", "push"];
            all.extend_from_slice(args);
            parse_cli(all).map(|_| ())
        };
        let kind = |args: &[&str]| parse(args).unwrap_err().kind();
        use clap::error::ErrorKind;
        for extra in [&["--depth=1"][..], &["--force"]] {
            let mut args = vec!["--onto=main", "origin", "main"];
            args.extend_from_slice(extra);
            assert_eq!(kind(&args), ErrorKind::ArgumentConflict, "{extra:?}");
        }
        for extra in ["--bind-ref=x", "--orphan", "--timestamp=@1"] {
            assert_eq!(
                kind(&[extra, "origin", "main"]),
                ErrorKind::MissingRequiredArgument,
                "{extra}"
            );
        }
        parse(&[
            "--onto=main",
            "--tag=t",
            "--bind-ref=x",
            "--bind-ref=y",
            "--orphan",
            "--timestamp=@1",
            "--collection=org.example.C",
            "origin",
            "main",
        ])
        .unwrap();

        for removed in [
            "-b",
            "--branch=main",
            "--parent=none",
            "--sign=k",
            "--sign-from-file=f",
            "--sign-type=ed25519",
            "--gpg-sign=k",
            "--gpg-homedir=d",
            "--add-detached-metadata-string=k=v",
            "--force",
            "--no-bindings",
        ] {
            let args = [
                "ostrya",
                "push-tree",
                "--onto=main",
                removed,
                "host:repo",
                "dir",
            ];
            assert!(parse_cli(args).is_err(), "{removed}");
        }
    }

    /// `-c` and `--client-groups` of `summary` need `-u`.
    #[test]
    fn the_client_groups_of_summary_need_update() {
        use clap::error::ErrorKind;
        for args in [
            &["ostrya", "summary", "-c"][..],
            &["ostrya", "summary", "--client-groups", "-v"],
        ] {
            let err = parse_cli(args).map(|_| ()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument, "{args:?}");
        }
        for args in [
            &["ostrya", "summary", "-u", "-c"][..],
            &["ostrya", "summary", "--update", "--client-groups"],
        ] {
            parse_cli(args).map(|_| ()).unwrap();
        }
    }

    /// Returns the key types of the command line `args`, which names one of
    /// the commands that take `--sign-type`.
    fn key_types_of(args: &[&str]) -> KeyTypes {
        match parse_cli(args).unwrap().command.unwrap() {
            Command::Commit(args) => args.key_types,
            Command::Sign(args) => args.key_types,
            Command::Summary(args) => args.key_types,
            Command::StaticDelta(args) => match args.command.unwrap() {
                StaticDeltaCommand::Generate(args) => args.key_types,
                StaticDeltaCommand::Verify(args) => args.key_types,
                StaticDeltaCommand::ApplyOffline(args) => args.key_types,
                _ => panic!("no key types"),
            },
            #[cfg(feature = "s3")]
            Command::Remote(args) => match args.command.unwrap() {
                RemoteCommand::Summary(args) => args.key_types,
                _ => panic!("no key types"),
            },
            _ => panic!("no key types"),
        }
    }

    /// Reads a `--sign-type` name for the tests: `ed25519`, `spki`, and `gpg`
    /// name engines in every build.
    fn any_engine(name: &str) -> std::result::Result<SignType, String> {
        match name {
            "ed25519" => Ok(SignType::Ed25519),
            "spki" => Ok(SignType::Spki),
            "gpg" => Ok(SignType::Gpg),
            _ => Err(format!("unknown {name}")),
        }
    }

    /// Each key takes the engine of the nearest `--sign-type` before it, and
    /// a key before the first `--sign-type` takes ed25519. `--gpg-sign` is
    /// not a key of a `--sign-type`. The order of the engines is the order of
    /// the first key of each engine.
    #[test]
    fn each_key_takes_the_sign_type_before_it() {
        let types = key_types_of(&[
            "ostrya",
            "commit",
            "--sign=A",
            "--sign-type=spki",
            "--sign=B",
            "--sign-from-file=F",
            "--sign-type=gpg",
            "--gpg-sign=G",
            "--sign=C",
        ]);
        let engines = types.engines(any_engine, false).unwrap();
        assert_eq!(
            engines.of("sign"),
            [SignType::Ed25519, SignType::Spki, SignType::Gpg]
        );
        assert_eq!(engines.of("sign_from_file"), [SignType::Spki]);
        assert_eq!(
            engines.order(),
            [SignType::Ed25519, SignType::Spki, SignType::Gpg]
        );

        let types = key_types_of(&[
            "ostrya",
            "sign",
            "C",
            "K1",
            "-sgpg",
            "--keys-file=R",
            "-s",
            "spki",
            "K2",
        ]);
        let engines = types.engines(any_engine, true).unwrap();
        assert_eq!(engines.of("key_id"), [SignType::Ed25519, SignType::Spki]);
        assert_eq!(engines.of("keys_file"), [SignType::Gpg]);
        assert_eq!(
            engines.order(),
            [SignType::Ed25519, SignType::Gpg, SignType::Spki]
        );
    }

    /// A `--sign-type` with no key of its own is refused: one with no key at
    /// all, one after the last key, and one before another `--sign-type`. The
    /// refusal of a name comes first.
    #[test]
    fn a_sign_type_needs_a_key_of_its_own() {
        for args in [
            &["ostrya", "commit", "--sign-type=spki"][..],
            &["ostrya", "commit", "--sign=K", "--sign-type=spki"],
            &[
                "ostrya",
                "commit",
                "--sign-type=spki",
                "--sign-type=ed25519",
                "--sign=A",
            ],
            &["ostrya", "commit", "--sign-type=gpg", "--gpg-sign=K"],
            &[
                "ostrya",
                "static-delta",
                "apply-offline",
                "--sign-type=spki",
                "P",
            ],
            &["ostrya", "sign", "--verify", "C", "K", "--sign-type=spki"],
        ] {
            let filter = args.contains(&"--verify");
            let err = key_types_of(args).engines(any_engine, filter).unwrap_err();
            assert!(err.contains("has no key of its own"), "{args:?}: {err}");
        }
        let err = key_types_of(&["ostrya", "commit", "--sign=K", "--sign-type=nosuch"])
            .engines(any_engine, false)
            .unwrap_err();
        assert_eq!(err, "unknown nosuch");
    }

    /// A verify with no key on the command line takes the `--sign-type`
    /// values as a selection of engines, each engine once.
    #[test]
    fn a_keyless_verify_selects_the_engines() {
        let types = key_types_of(&[
            "ostrya",
            "static-delta",
            "verify",
            "--sign-type=spki",
            "--sign-type=ed25519",
            "--sign-type=spki",
            "D",
        ]);
        let engines = types.engines(any_engine, true).unwrap();
        assert!(!engines.has_key());
        assert_eq!(engines.filter, [SignType::Spki, SignType::Ed25519]);
        let engines = key_types_of(&["ostrya", "summary", "--verify"])
            .engines(any_engine, true)
            .unwrap();
        assert!(engines.filter.is_empty());
    }

    /// `remote summary` captures the keys of `--sign` and `--keys-file`.
    #[cfg(feature = "s3")]
    #[test]
    fn the_remote_summary_keys_take_their_engines() {
        let types = key_types_of(&[
            "ostrya",
            "remote",
            "summary",
            "-u",
            "--sign=A",
            "-s",
            "spki",
            "--keys-file=F",
            "origin",
        ]);
        let engines = types.engines(any_engine, false).unwrap();
        assert_eq!(engines.of("sign"), [SignType::Ed25519]);
        assert_eq!(engines.of("keys_file"), [SignType::Spki]);
    }

    /// Each template of the push progress bar parses. The bar shows no stage
    /// before `Negotiating`, then the stage of each phase, and clears at
    /// `Committing`. A snapshot of an earlier phase after that changes
    /// nothing. A hidden bar gives no progress handle.
    #[cfg(feature = "push")]
    #[test]
    fn the_push_bar_templates_parse_and_the_bar_clears_at_committing() {
        use ostrya::remote::PushPhase;
        for template in [NEGOTIATING_TEMPLATE, BAR_TEMPLATE, BYTES_TEMPLATE] {
            assert!(
                indicatif::ProgressStyle::with_template(template).is_ok(),
                "{template}"
            );
        }
        let (progress, started) = PushBar::start();
        assert_eq!(progress.is_none(), started.bar.is_hidden());

        let hidden = || PushBar {
            bar: indicatif::ProgressBar::hidden(),
            stage: std::sync::atomic::AtomicU8::new(STAGE_HIDDEN),
            objects: Arc::default(),
        };
        let bar = hidden();
        let mut snapshot = ostrya::remote::PushProgressSnapshot::default();
        snapshot.bytes_total = 10;
        snapshot.objects_needed = 2;
        snapshot.objects_sent = 1;
        for (phase, stage) in [
            (PushPhase::Connecting, STAGE_HIDDEN),
            (PushPhase::Negotiating, STAGE_NEGOTIATING),
            (PushPhase::Uploading, STAGE_UPLOADING),
            (PushPhase::Committing, STAGE_DONE),
            (PushPhase::Uploading, STAGE_DONE),
            (PushPhase::Negotiating, STAGE_DONE),
        ] {
            snapshot.phase = phase;
            bar.update(&snapshot);
            assert_eq!(bar.stage.load(Ordering::Relaxed), stage, "{phase:?}");
        }
        assert_eq!(bar.objects.sent.load(Ordering::Relaxed), 1);
        assert_eq!(bar.objects.needed.load(Ordering::Relaxed), 2);
        assert!(bar.bar.is_finished());
        bar.finish();
        assert_eq!(bar.stage.load(Ordering::Relaxed), STAGE_DONE);

        // A push that fails in the upload clears the bar at its end.
        let bar = hidden();
        snapshot.phase = PushPhase::Uploading;
        bar.update(&snapshot);
        assert!(!bar.bar.is_finished());
        bar.finish();
        assert!(bar.bar.is_finished());
        assert_eq!(bar.stage.load(Ordering::Relaxed), STAGE_DONE);
    }

    /// Under `--canonical-permissions`, the filter of `push-tree` reduces the
    /// mode of a file and of a directory to `perm & 0755`. It keeps the mode
    /// of a symlink, sets the owner to 0:0, and then applies each declared id.
    /// The filter also applies to the root. With no option set, there is no
    /// filter.
    #[cfg(feature = "push")]
    #[test]
    fn the_tree_push_filter_applies_the_canonical_rule_then_the_owner() {
        use ostrya::remote::tree::{EntryAction, EntryFilter, EntryMeta, ScanOptions, TreeModel};

        assert!(tree_push_filter(Owner::default(), false).is_none());
        let root = std::env::temp_dir().join(format!(
            "ostrya-cli-tree-push-filter-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("file"), b"file").unwrap();
        std::os::unix::fs::symlink("file", root.join("link")).unwrap();
        let mode = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        mode(&root.join("file"), 0o664);
        mode(&root.join("dir"), 0o2775);
        mode(&root, 0o775);

        let scan = |owner: Owner, canonical: bool| -> Vec<(String, EntryMeta)> {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let record = seen.clone();
            let mut inner = tree_push_filter(owner, canonical).unwrap();
            let filter: EntryFilter = Box::new(move |path, meta| {
                let action = inner(path, meta);
                assert_eq!(action, EntryAction::Keep);
                record
                    .lock()
                    .unwrap()
                    .push((path.to_string(), meta.clone()));
                action
            });
            let options = ScanOptions {
                entry_filter: Some(filter),
                hash_jobs: None,
            };
            ostrya_rt::block_on(TreeModel::scan(&root, options)).unwrap();
            let mut seen = seen.lock().unwrap().clone();
            seen.sort_by(|a, b| a.0.cmp(&b.0));
            seen
        };

        let seen = scan(Owner::default(), true);
        let modes: Vec<(&str, u32)> = seen.iter().map(|(p, m)| (p.as_str(), m.mode)).collect();
        assert_eq!(
            modes,
            [
                ("", 0o40755),
                ("dir", 0o40755),
                ("file", 0o100644),
                ("link", 0o120777)
            ]
        );
        assert!(seen.iter().all(|(_, m)| m.uid == 0 && m.gid == 0));
        assert!(seen.iter().all(|(_, m)| m.xattrs.is_empty()));

        let seen = scan(
            Owner {
                uid: Some(7),
                gid: Some(9),
            },
            true,
        );
        assert!(
            seen.iter().all(|(_, m)| m.uid == 7 && m.gid == 9),
            "{seen:?}"
        );
        assert_eq!(seen[2].1.mode, 0o100644);

        // The owner options alone leave the mode and an undeclared id as the
        // walk read them.
        let gid = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&root).unwrap());
        let seen = scan(
            Owner {
                uid: Some(0),
                gid: None,
            },
            false,
        );
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(seen[2].1.mode, 0o100664);
        assert_eq!(seen[1].1.mode, 0o42775);
        assert!(seen.iter().all(|(_, m)| m.uid == 0), "{seen:?}");
        assert_eq!(seen[0].1.gid, gid);
    }

    /// A directory is the system repository when it is the directory of the
    /// system path, by device and inode. A symlink to it and a path with `.`
    /// match. Another directory and an absent system path do not match.
    #[test]
    fn the_system_repository_is_the_directory_of_its_path() {
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-system-repo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (system, other) = (root.join("system"), root.join("other"));
        for path in [&system, &other] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::os::unix::fs::symlink("system", root.join("link")).unwrap();

        let matched = [
            is_system_repo(&system, &system),
            is_system_repo(&root.join("link"), &system),
            is_system_repo(&system.join("."), &system),
            is_system_repo(&system, &root.join("link")),
        ];
        let unmatched = [
            is_system_repo(&other, &system),
            is_system_repo(&system, &root.join("absent")),
            is_system_repo(&root.join("absent"), &root.join("absent")),
        ];
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(matched, [true; 4]);
        assert_eq!(unmatched, [false; 3]);
    }

    /// `--remotes-config-dir` gives the remotes directory of the open, also
    /// for the system repository. Without the option, a repository that is
    /// not the system repository opens with no remotes directory.
    #[test]
    fn the_remotes_config_dir_option_selects_the_remotes_directory() {
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-open-options-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("repo");
        ostrya_rt::block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).unwrap();
        let dir = root.join("remotes.d");

        let absent = root.join("absent");

        let with = ostrya_rt::block_on(open_options(&path, Some(&dir), &path).open(&path)).unwrap();
        let without = ostrya_rt::block_on(open_options(&path, None, &absent).open(&path)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(with.remotes_dir(), Some(RemotesDir::Path(p)) if *p == dir));
        assert!(without.remotes_dir().is_none());
    }

    /// A relative `--remotes-config-dir` reaches the open as an absolute path,
    /// relative to the current directory.
    #[test]
    fn a_relative_remotes_config_dir_reaches_the_open_as_an_absolute_path() {
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-relative-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("repo");
        ostrya_rt::block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).unwrap();
        let cli = parse_cli(["ostrya", "--remotes-config-dir=rel.d", "remote", "list"]).unwrap();

        let dir = absolute_remotes_dir(cli.remotes_config_dir.as_deref()).unwrap();
        let opened = ostrya_rt::block_on(open_options(&path, Some(&dir), &path).open(&path));
        let _ = std::fs::remove_dir_all(&root);
        let expected = std::env::current_dir().unwrap().join("rel.d");
        assert_eq!(dir, expected);
        assert!(matches!(
            opened.unwrap().remotes_dir(),
            Some(RemotesDir::Path(p)) if *p == expected
        ));
    }

    /// The four file options of a push reach the library as absolute paths,
    /// relative to the current directory. A `..` component stays in the
    /// path.
    #[cfg(feature = "push")]
    #[test]
    fn the_file_options_of_a_push_reach_the_library_as_absolute_paths() {
        let args = PushConnectArgs {
            push_token_file: Some("../token".into()),
            tls_ca_path: Some("ca.pem".into()),
            tls_client_cert_path: Some("/abs/cert.pem".into()),
            tls_client_key_path: Some("keys/key.pem".into()),
            ..PushConnectArgs::default()
        };
        let o = connect_overrides(args);
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(o.push_token_file, Some(cwd.join("../token")));
        assert_eq!(o.tls_ca_path, Some(cwd.join("ca.pem")));
        assert_eq!(o.tls_client_cert_path, Some(PathBuf::from("/abs/cert.pem")));
        assert_eq!(o.tls_client_key_path, Some(cwd.join("keys/key.pem")));
    }

    /// Without `--remotes-config-dir`, the system repository takes the key
    /// `[ex-ostrya] remotes-config-dir` of its `config`. With no key, it takes
    /// [`SYSTEM_REMOTES_DIR`].
    #[test]
    fn the_system_repository_takes_the_key_before_the_default_directory() {
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-system-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (keyed, plain, key) = (root.join("keyed"), root.join("plain"), root.join("key.d"));
        let opts = CreateOptions::new(RepoMode::Archive);
        ostrya_rt::block_on(Repo::create(
            &keyed,
            opts.clone().remotes_dir(RemotesDir::path(&key)),
        ))
        .unwrap();
        ostrya_rt::block_on(Repo::create(&plain, opts)).unwrap();
        let open =
            |path: &Path| ostrya_rt::block_on(open_options(path, None, path).open(path)).unwrap();

        let (keyed, plain) = (open(&keyed), open(&plain));
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(keyed.remotes_dir(), Some(RemotesDir::Path(p)) if *p == key));
        assert!(matches!(
            plain.remotes_dir(),
            Some(RemotesDir::Path(p)) if p == Path::new(SYSTEM_REMOTES_DIR)
        ));
    }

    /// The system repository takes the fallback value
    /// `add-remotes-config-dir=true`, so an add writes into the remotes
    /// directory. Each other repository takes the default `false`, so an add
    /// writes into `config`. The repositories name their remotes directory
    /// by the key, so the test does not touch [`SYSTEM_REMOTES_DIR`].
    #[test]
    fn the_system_repository_adds_into_the_remotes_directory() {
        use ostrya::config::{Lookup, RemotesConfigPath, ex_ostrya};
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-system-add-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (system, other, dir) = (root.join("system"), root.join("other"), root.join("dir.d"));
        for path in [&system, &other] {
            let key = RemotesConfigPath::try_from(dir.to_str().unwrap()).unwrap();
            let opts =
                CreateOptions::new(RepoMode::Archive).set::<ex_ostrya::RemotesConfigDir>(key);
            ostrya_rt::block_on(Repo::create(path, opts)).unwrap();
        }
        let add = |repo: &Repo, name: &str| {
            ostrya_rt::block_on(async {
                let guard = repo.begin_update().await.unwrap();
                guard
                    .add_remote(name, &[("url", "https://example.invalid/r")])
                    .await
                    .unwrap();
                guard.finish().await.unwrap();
            })
        };

        let repo = ostrya_rt::block_on(open_options(&system, None, &system).open(&system)).unwrap();
        let system_key = repo.config().lookup::<repo::AddRemotesConfigDir>().unwrap();
        add(&repo, "x");
        let repo = ostrya_rt::block_on(open_options(&other, None, &system).open(&other)).unwrap();
        let other_key = repo.config().lookup::<repo::AddRemotesConfigDir>().unwrap();
        add(&repo, "y");
        let x_conf = dir.join("x.conf").exists();
        let y_conf = dir.join("y.conf").exists();
        let other_config = std::fs::read_to_string(other.join("config")).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(system_key, Some(Lookup::Fallback(true)));
        assert_eq!(other_key, Some(Lookup::Default(false)));
        assert!(x_conf);
        assert!(!y_conf);
        assert!(other_config.contains("[remote \"y\"]"), "{other_config}");
    }

    /// `config get --effective core.add-remotes-config-dir` gives `true` for
    /// the system repository, from its fallback value, and `false` for each
    /// other repository. The repositories name their remotes directory by the
    /// key, so the test does not touch [`SYSTEM_REMOTES_DIR`].
    #[test]
    fn config_get_effective_applies_the_fallback_of_the_system_repository() {
        use ostrya::config::{RemotesConfigPath, ex_ostrya};
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-effective-add-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (system, other, dir) = (root.join("system"), root.join("other"), root.join("dir.d"));
        for path in [&system, &other] {
            let key = RemotesConfigPath::try_from(dir.to_str().unwrap()).unwrap();
            let opts =
                CreateOptions::new(RepoMode::Archive).set::<ex_ostrya::RemotesConfigDir>(key);
            ostrya_rt::block_on(Repo::create(path, opts)).unwrap();
        }
        let value = |path: &Path| {
            let repo = ostrya_rt::block_on(open_options(path, None, &system).open(path)).unwrap();
            config_value_in_effect(&repo, "core", "add-remotes-config-dir").unwrap()
        };
        let (system_value, other_value) = (value(&system), value(&other));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(system_value, Shown::Text("true".to_owned()));
        assert_eq!(other_value, Shown::Text("false".to_owned()));
    }

    /// `config get --effective ex-ostrya.remotes-config-dir` gives
    /// [`SYSTEM_REMOTES_DIR`] for the system repository with no key, also
    /// when the directory does not exist, and the value of the key as
    /// written for the system repository with a relative key. The open of
    /// the system repository reads the `.conf` files of
    /// [`SYSTEM_REMOTES_DIR`], so the test skips with a note when that
    /// directory exists.
    #[test]
    fn config_get_effective_prints_the_remotes_directory_of_the_system_repository() {
        use ostrya::config::{RemotesConfigPath, ex_ostrya};
        if Path::new(SYSTEM_REMOTES_DIR).exists() {
            eprintln!("skipped: {SYSTEM_REMOTES_DIR} exists, and the open would read its files");
            return;
        }
        let root =
            std::env::temp_dir().join(format!("ostrya-cli-effective-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (plain, keyed) = (root.join("plain"), root.join("keyed"));
        let opts = CreateOptions::new(RepoMode::Archive);
        ostrya_rt::block_on(Repo::create(&plain, opts.clone())).unwrap();
        let key = RemotesConfigPath::try_from("remotes.d").unwrap();
        ostrya_rt::block_on(Repo::create(
            &keyed,
            opts.set::<ex_ostrya::RemotesConfigDir>(key),
        ))
        .unwrap();
        let value = |path: &Path| {
            let repo = ostrya_rt::block_on(open_options(path, None, path).open(path)).unwrap();
            config_value_in_effect(&repo, "ex-ostrya", "remotes-config-dir").unwrap()
        };
        let (plain_value, keyed_value) = (value(&plain), value(&keyed));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(plain_value, Shown::Path(PathBuf::from(SYSTEM_REMOTES_DIR)));
        assert_eq!(keyed_value, Shown::Path(PathBuf::from("remotes.d")));
    }

    /// Creates a scratch root for the tests of [`find_repo`]. The root holds
    /// the empty directory `empty` and an archive repository for each name in
    /// `repos`.
    fn chain_root(name: &str, repos: &[&str]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ostrya-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("empty")).unwrap();
        for repo in repos {
            let opts = CreateOptions::new(RepoMode::Archive);
            ostrya_rt::block_on(Repo::create(&root.join(repo), opts)).unwrap();
        }
        root
    }

    /// Returns the path that [`find_repo`] selects.
    fn chain_path(cwd: &Path, env: Option<PathBuf>, system: &Path) -> Option<PathBuf> {
        ostrya_rt::block_on(find_repo(cwd, env, None, system)).map(|(_, path)| path)
    }

    /// With no repository in the current directory and no `OSTREE_REPO`, the
    /// chain gives the system repository. It opens with
    /// [`SYSTEM_REMOTES_DIR`].
    #[test]
    fn the_system_repository_is_the_fallback() {
        let root = chain_root("chain-fallback", &["system"]);
        let system = root.join("system");
        let found = ostrya_rt::block_on(find_repo(&root.join("empty"), None, None, &system));
        let _ = std::fs::remove_dir_all(&root);
        let (repo, path) = found.unwrap();
        assert_eq!(path, system);
        assert!(matches!(
            repo.remotes_dir(),
            Some(RemotesDir::Path(p)) if p == Path::new(SYSTEM_REMOTES_DIR)
        ));
    }

    /// A repository in the current directory comes before the system
    /// repository.
    #[test]
    fn a_current_directory_repository_comes_before_the_system_repository() {
        let root = chain_root("chain-cwd", &["cwd", "system"]);
        let found = chain_path(&root.join("cwd"), None, &root.join("system"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, Some(root.join("cwd")));
    }

    /// A repository in the current directory comes before an `OSTREE_REPO`
    /// that opens.
    #[test]
    fn a_current_directory_repository_comes_before_an_ostree_repo() {
        let root = chain_root("chain-cwd-env", &["cwd", "env"]);
        let found = chain_path(
            &root.join("cwd"),
            Some(root.join("env")),
            &root.join("absent"),
        );
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, Some(root.join("cwd")));
    }

    /// An `OSTREE_REPO` that opens comes before the system repository.
    #[test]
    fn an_ostree_repo_that_opens_comes_before_the_system_repository() {
        let root = chain_root("chain-env", &["env", "system"]);
        let env = root.join("env");
        let found = chain_path(&root.join("empty"), Some(env.clone()), &root.join("system"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, Some(env));
    }

    /// A current directory with a `config` that does not open goes on to an
    /// `OSTREE_REPO` that opens.
    #[test]
    fn a_current_directory_config_that_does_not_open_goes_on_to_ostree_repo() {
        let root = chain_root("chain-cwd-config-env", &["env"]);
        let empty = root.join("empty");
        std::fs::write(empty.join("config"), "[x]\n").unwrap();
        let env = root.join("env");
        let found = chain_path(&empty, Some(env.clone()), &root.join("absent"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, Some(env));
    }

    /// An `OSTREE_REPO` that does not open ends the chain, also when the
    /// system repository opens.
    #[test]
    fn an_ostree_repo_that_does_not_open_ends_the_chain() {
        let root = chain_root("chain-env-bad", &["system"]);
        let (empty, system) = (root.join("empty"), root.join("system"));
        let found =
            [root.join("absent"), empty.clone()].map(|env| chain_path(&empty, Some(env), &system));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, [None, None]);
    }

    /// An empty `OSTREE_REPO` counts as unset, so the chain reaches the system
    /// repository.
    #[test]
    fn an_empty_ostree_repo_reaches_the_system_repository() {
        let root = chain_root("chain-env-empty", &["system"]);
        let system = root.join("system");
        let found = chain_path(&root.join("empty"), Some(PathBuf::new()), &system);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, Some(system));
    }

    /// A system repository that is absent or does not open ends the chain.
    #[test]
    fn a_system_repository_that_does_not_open_ends_the_chain() {
        let root = chain_root("chain-system-bad", &[]);
        let empty = root.join("empty");
        let found =
            [root.join("absent"), empty.clone()].map(|system| chain_path(&empty, None, &system));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, [None, None]);
    }

    /// A current directory with a `config` that does not open ends the chain,
    /// also when the system repository opens.
    #[test]
    fn a_current_directory_config_that_does_not_open_ends_the_chain() {
        let root = chain_root("chain-cwd-config", &["system"]);
        let empty = root.join("empty");
        std::fs::write(empty.join("config"), "[x]\n").unwrap();
        let found = chain_path(&empty, None, &root.join("system"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, None);
    }

    /// A dangling symlink named `config` in the current directory ends the
    /// chain, also when the system repository opens.
    #[test]
    fn a_dangling_config_symlink_in_the_current_directory_ends_the_chain() {
        let root = chain_root("chain-cwd-dangling", &["system"]);
        let empty = root.join("empty");
        std::os::unix::fs::symlink(root.join("absent"), empty.join("config")).unwrap();
        let found = chain_path(&empty, None, &root.join("system"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, None);
    }
}
