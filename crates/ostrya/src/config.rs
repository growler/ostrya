//! The typed view of the repository `config` file.
//!
//! - [`RepoConfig`] reads the keys of the repository groups.
//!   [`get`](RepoConfig::get), [`file_value`](RepoConfig::file_value), and
//!   [`lookup`](RepoConfig::lookup) read one key through its key type.
//!   [`section`](RepoConfig::section), [`sections`](RepoConfig::sections),
//!   and [`resolve`](RepoConfig::resolve) give the sections of a named group.
//! - The modules [`repo`], [`archive`], [`ex_integrity`], and [`ex_ostrya`]
//!   hold one key type for each key that the port reads in `[core]`,
//!   `[archive]`, `[ex-integrity]`, and `[ex-ostrya]`.
//! - [`Key`], [`Group`], [`SingleKey`], [`Overridable`], and [`Settable`]
//!   are the traits of the keys and the groups. [`UserGroup`] is the trait of
//!   a group of a library user.
//! - [`config_group!`](crate::config_group) defines a group and its keys.
//! - [`Value`] is the text form of a value, and [`ValueError`] is its parse
//!   error. The value types [`LockTimeout`], [`FreeSpacePercent`],
//!   [`CollectionIdValue`], and [`RemotesConfigPath`] hold a checked value.
//! - [`decode_string`], [`encode_string`], [`decode_bool`], [`encode_bool`],
//!   [`decode_integer`], [`encode_integer`], [`decode_string_list`], and
//!   [`encode_string_list`] read and write the text of the key file.
//! - [`Section`] reads one section of a named group, and [`GroupRef`] names
//!   a section. [`Lookup`] gives a value and its source.
//! - [`ConfigEdit`] and [`SectionMut`] edit the document of `config` through
//!   the key types.
//! - [`Remote`] reads the keys of one `[remote "<name>"]` section, of
//!   `config` or of a `.conf` file of the remotes directory.
//! - [`RemoteSource`] names the file that holds a remote.
//! - [`Repo::write_config`] writes an edited config back to the repository.
//! - [`valid_remote_name`] checks a remote name.
//!
//! # Typed keys
//!
//! Each key is a zero-sized type that implements [`Key`]. The type states
//! the group, the key name, the value type, and the built-in default. A read
//! parses the value of the file each time that it is called.
//!
//! ```
//! use ostrya::config::{Lookup, RepoConfig, repo};
//!
//! let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\nfsync=false\n")?;
//!
//! // The value in effect, the value of the file, and the value with its
//! // source.
//! assert!(!cfg.get::<repo::Fsync>()?);
//! assert_eq!(cfg.file_value::<repo::Fsync>()?, Some(false));
//! assert_eq!(cfg.lookup::<repo::Fsync>()?, Some(Lookup::File(false)));
//!
//! // An absent key gives its default.
//! assert!(cfg.get::<repo::Locking>()?);
//! assert_eq!(cfg.file_value::<repo::Locking>()?, None);
//! assert_eq!(cfg.lookup::<repo::Locking>()?, Some(Lookup::Default(true)));
//! # Ok::<(), ostrya::Error>(())
//! ```
//!
//! # Groups of a library user
//!
//! A library user defines its own groups with
//! [`config_group!`](crate::config_group). The name of such a group starts
//! with `ex-`, and it is not `ex-integrity`, `ex-ostrya`, or a name that
//! starts with `ex-ostrya` and a space. [`UserGroup`] states each rule. A
//! name that breaks a rule fails the build.
//!
//! ```
//! use ostrya::config::RepoConfig;
//!
//! ostrya::config_group! {
//!     /// The keys of the `debles` tool.
//!     pub group debles = "ex-debles" {
//!         /// The number of parallel jobs.
//!         Parallel: u32 = "parallel", default 4, overridable;
//!     }
//! }
//!
//! let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n[ex-debles]\nparallel=8\n")?;
//! assert_eq!(cfg.get::<debles::Parallel>()?, 8);
//! # Ok::<(), ostrya::Error>(())
//! ```

use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};

use ostrya_core::{KeyFile, RepoMode};
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::pattern::ReceiveSelector;
use crate::remotes_dir;
use crate::repo::{Repo, check_config_size};
use crate::repo_fs::{FsError, Publish, Reason, RootFile};

mod edit;
mod group_macro;
mod section;
mod typed;
mod value;

#[doc(no_inline)]
pub use crate::config_group;
pub use edit::{ConfigEdit, SectionMut};
pub use section::{GroupRef, Lookup, Section};
pub(crate) use typed::sealed;
pub use typed::{Group, Key, Overridable, Settable, SingleKey, UserGroup};
pub use value::{
    CollectionIdValue, FreeSpacePercent, LockTimeout, RemotesConfigPath, Value, ValueError,
    decode_bool, decode_integer, decode_string, decode_string_list, encode_bool, encode_integer,
    encode_string, encode_string_list,
};

const CORE: &str = "core";
const ARCHIVE: &str = "archive";
const EX_INTEGRITY: &str = "ex-integrity";
pub(crate) const EX_OSTRYA: &str = "ex-ostrya";
/// The key of the `[ex-ostrya]` group that names the remotes directory of the
/// repository.
pub(crate) const REMOTES_CONFIG_DIR: &str = "remotes-config-dir";
/// The name of the `config` file at the repository root.
const CONFIG_FILE: &str = "config";

crate::__config_group! {
    @builtin
    /// The keys of the `[core]` group.
    ///
    /// The module has the name `repo` and not `core`: after a glob import of
    /// `ostrya::config`, a module `core` hides the `core` crate in the scope
    /// of the caller.
    pub group repo = "core" {
        /// The version of the repository format.
        ///
        /// The value is an integer. [`RepoConfig::from_keyfile`] refuses each
        /// value other than `1`, and the `ostree` command also refuses to open
        /// such a repository. The create writes the key, so the key does not
        /// implement [`Settable`].
        ///
        /// A read gives [`Error::Core`] if the value is not an integer, and
        /// [`Error::InvalidFormat`] if the key is absent.
        RepoVersion: i64 = "repo_version", required, fixed;
        /// The storage mode of the repository.
        ///
        /// The value is a mode name of [`RepoMode::from_mode_str`]. The create
        /// writes the key, so the key does not implement [`Settable`].
        ///
        /// A read gives [`Error::InvalidFormat`] if the value names no
        /// repository mode or if the key is absent, and [`Error::Core`] if
        /// the value holds a malformed escape sequence.
        Mode: RepoMode = "mode", required, fixed;
        /// The collection id of the repository.
        ///
        /// The key has no default. A read gives [`Error::InvalidFormat`] if
        /// the value fails the collection-id rule, and [`Error::Core`] if the
        /// value holds a malformed escape sequence.
        CollectionId: Option<CollectionIdValue> = "collection-id";
        /// `true` if a write syncs the files that it writes.
        ///
        /// The default is `true`. A read gives [`Error::Core`] if the value is
        /// not a boolean.
        Fsync: bool = "fsync", default true, overridable;
        /// `true` if each content object file is synced when it is staged.
        ///
        /// The default is `false`. A metadata object is not synced alone. A
        /// read gives [`Error::Core`] if the value is not a boolean.
        PerObjectFsync: bool = "per-object-fsync", default false, overridable;
        /// `true` if the repository lock is on.
        ///
        /// The default is `true`. [`LockKind`](crate::LockKind) describes the
        /// repository lock. A read gives [`Error::Core`] if the value is not a
        /// boolean.
        Locking: bool = "locking", default true;
        /// The limit of a lock wait, in seconds.
        ///
        /// The default is `300`. The value `-1` means no limit. A read gives
        /// [`Error::InvalidFormat`] if the value is less than `-1`, and
        /// [`Error::Core`] if the value is not an integer.
        LockTimeoutSecs: LockTimeout = "lock-timeout-secs",
            default LockTimeout::new_const(300), overridable;
        /// The expiry of a stale entry in `tmp/`, in seconds.
        ///
        /// The default is `86400`. A read gives [`Error::Core`] if the value
        /// is not an integer.
        TmpExpirySecs: i64 = "tmp-expiry-secs", default 86400, overridable;
        /// `true` if the summary announces tombstone commits.
        ///
        /// The default is `false`. The summary writes this value as
        /// `ostree.summary.tombstone-commits`. A read gives [`Error::Core`] if
        /// the value is not a boolean.
        TombstoneCommits: bool = "tombstone-commits", default false, overridable;
        /// `true` if the repository indexes its static deltas.
        ///
        /// The default is `true`. A summary that names deltas writes this
        /// value as `ostree.summary.indexed-deltas`: the root summary, and in
        /// an `archive` repository the summary of each auth item
        /// ([`Repo::regenerate_summaries`], "Static deltas"). A read gives
        /// [`Error::Core`] if the value is not a boolean.
        IndexedDeltas: bool = "indexed-deltas", default true, overridable;
        /// `true` if the repository stores no xattrs.
        ///
        /// The default is `false`. No operation of the port reads the key. A
        /// read gives [`Error::Core`] if the value is not a boolean.
        DisableXattrs: bool = "disable-xattrs", default false;
        /// The finders of a collection pull.
        ///
        /// The default is `["config", "mount"]`. For the `ostree` command,
        /// the key sets the default finders of `ostree find-remotes`, and
        /// `--finders` wins over it. The port does not carry
        /// `find-remotes`, and no operation of the port reads the key. A
        /// read gives [`Error::Core`] if the value holds a malformed escape
        /// sequence.
        DefaultRepoFinders: Vec<String> = "default-repo-finders",
            default vec!["config".to_owned(), "mount".to_owned()], overridable;
        /// The minimum free space that a write must leave, as a size.
        ///
        /// The value matches `^([0-9]+)(G|M|T)B$`, and the read takes the text
        /// as written, with no decode of escape sequences. The key has no
        /// default. If the key is set, it applies, and
        /// [`MinFreeSpacePercent`] does not apply. A read gives
        /// [`Error::InvalidFormat`] if the value does not match, or if its
        /// magnitude does not fit in a `u64`.
        MinFreeSpaceSize: Option<SizeSpec> = "min-free-space-size", overridable;
        /// The minimum free space that a write must leave, as a percentage
        /// of the file system.
        ///
        /// The default is `3`. The key applies if [`MinFreeSpaceSize`] is not
        /// set. A read gives [`Error::InvalidFormat`] if the value is outside
        /// the range `0` to `100`, and [`Error::Core`] if the value is not an
        /// integer.
        MinFreeSpacePercent: FreeSpacePercent = "min-free-space-percent",
            default FreeSpacePercent::new_const(3), overridable;
        /// `true` if a ref change regenerates the summary.
        ///
        /// The default is `false`. A read gives [`Error::Core`] if the value
        /// is not a boolean.
        AutoUpdateSummary: bool = "auto-update-summary", default false, overridable;
        /// `true` if an add of a remote writes the new remote into the remotes
        /// directory.
        ///
        /// The default is `true`. The key has an effect only for a handle with
        /// a remotes directory. A read gives [`Error::Core`] if the value is
        /// not a boolean.
        AddRemotesConfigDir: bool = "add-remotes-config-dir", default true, overridable;
    }
}

crate::__config_group! {
    @builtin
    /// The keys of the `[archive]` group.
    pub group archive = "archive" {
        /// The zlib compression level of an `archive` repository.
        ///
        /// The default is `6`. The read takes each integer. The write path
        /// takes the level into the range that zlib accepts. A read gives
        /// [`Error::Core`] if the value is not an integer.
        ZlibLevel: i64 = "zlib-level", default 6, overridable;
    }
}

crate::__config_group! {
    @builtin
    /// The keys of the `[ex-integrity]` group.
    pub group ex_integrity = "ex-integrity" {
        /// The composefs setting.
        ///
        /// The default is [`Tristate::No`]. The setting sets the default of
        /// [`RepoConfig::fsverity`]. The write path does not use the composefs
        /// deployment behavior that the key also controls. A read gives
        /// [`Error::InvalidFormat`] if the value is not `no`, `maybe`, or
        /// `yes`, and [`Error::Core`] if the value holds a malformed escape
        /// sequence.
        Composefs: Tristate = "composefs", default Tristate::No, overridable;
        /// The fs-verity seal of the loose objects.
        ///
        /// - `maybe` or `yes`: each loose object that the object store holds
        ///   as a regular file gets a seal at staging, in every repository
        ///   mode.
        /// - `yes`: if a seal fails, the write fails with
        ///   [`Error::Unsupported`].
        /// - `maybe`: the write ignores a seal that fails.
        ///
        /// With `yes`, the image lookup of
        /// [`Repo::open_composefs_image`] also requires a sealed `/root.cfs`
        /// in the image commit.
        ///
        /// The key has no default. [`RepoConfig::fsverity`] gives the default
        /// of an absent key from [`Composefs`]. A read gives
        /// [`Error::InvalidFormat`] if the value is not `no`, `maybe`, or
        /// `yes`, and [`Error::Core`] if the value holds a malformed escape
        /// sequence.
        Fsverity: Option<Tristate> = "fsverity", overridable;
    }
}

crate::__config_group! {
    @builtin
    /// The keys of the `[ex-ostrya]` group. Each key of the group is an
    /// ostrya extension.
    pub group ex_ostrya = "ex-ostrya" {
        /// `true` if a transfer into this repository stores
        /// `ostrya.related`.
        ///
        /// The default is `true`. If the value is `false`, each transfer that
        /// writes into this repository drops `ostrya.related` from each
        /// detached metadata dict that it stores.
        /// [`RepoConfig::keep_detached_related`] states the transfers and the
        /// rules. A read gives [`Error::Core`] if the value is not a boolean.
        KeepDetachedRelated: bool = "keep-detached-related", default true, overridable;
        /// The selector of the refs that a prune marks weak.
        ///
        /// The value is a `;` list of ref patterns, the entries of a
        /// [`ReceiveSelector`]. [`RepoConfig::gc_weak_references`] states the
        /// forms of an entry, and it also refuses a list with no positive
        /// entry. The key has no default. A read gives
        /// [`Error::InvalidFormat`] if an entry is not a valid ref pattern,
        /// and [`Error::Core`] if the value holds a malformed escape sequence.
        GcWeakReferences: Option<ReceiveSelector> = "gc-weak-references", overridable;
        /// The remotes directory of the repository.
        ///
        /// An absolute value names a directory, and a relative value names a
        /// directory relative to the repository. The key has no default. A
        /// read gives [`Error::InvalidFormat`] if the value is empty, holds a
        /// NUL byte, or is a relative path with a `..` component, and
        /// [`Error::Core`] if the value holds a malformed escape sequence.
        RemotesConfigDir: Option<RemotesConfigPath> = "remotes-config-dir";
    }
}

/// A parsed repository configuration.
///
/// The type holds the [`KeyFile`] parsed from `<repo>/config`. It reads the
/// values with the conventions of the `ostree` command.
///
/// The type also holds the `[remote "<name>"]` groups of the `.conf` files of
/// the remotes directory of the handle, [`Repo::remotes_dir`]. The open reads
/// these files with `config`. [`remotes`](RepoConfig::remotes) and
/// [`remote`](RepoConfig::remote) give the remotes of both sources.
/// [`keyfile`](RepoConfig::keyfile) gives `config` alone.
///
/// # Groups
///
/// - `[core]`: `repo_version`, `mode`, and the other tunables, each with its
///   default.
/// - `[archive]`: [`zlib_level`](RepoConfig::zlib_level).
/// - `[ex-integrity]`: [`composefs`](RepoConfig::composefs) and
///   [`fsverity`](RepoConfig::fsverity).
/// - `[remote "<name>"]`: one section for each remote, read through
///   [`Remote`].
/// - `[ex-ostrya]`: the keys that are ostrya extensions,
///   [`keep_detached_related`](RepoConfig::keep_detached_related) and
///   [`gc_weak_references`](RepoConfig::gc_weak_references).
/// - The groups whose names start with `ex-ostrya` and a space, for example
///   `[ex-ostrya client "NAME"]`: the access of the clients of a server, and
///   the keys that verify and sign the commits that it receives.
///   [`ClientAccess::from_config`](crate::access::ClientAccess::from_config)
///   reads `[ex-ostrya server]` and the `[ex-ostrya client "NAME"]` groups.
///   Under the `receive` feature, `ReceivePolicies::from_config` also reads
///   the `[ex-ostrya trust "NAME"]` and `[ex-ostrya key "NAME"]` groups.
///
/// # Checks
///
/// [`from_keyfile`](RepoConfig::from_keyfile) checks `repo_version` and `mode`
/// when it loads the config. The `ostree` command also refuses to open a
/// repository whose version is not `1`.
///
/// Each other accessor reads its key when it is called. If the key is absent,
/// the accessor returns the default. If the value is malformed, the accessor
/// returns an error, as the `ostree` command reports a value that it cannot
/// read.
#[derive(Debug, Clone)]
pub struct RepoConfig {
    keyfile: KeyFile,
    mode: RepoMode,
    repo_version: i64,
    collection_id: Option<String>,
    remotes: Vec<String>,
    remote_files: Vec<RemoteFile>,
}

/// A `.conf` file of the remotes directory: its name in the directory and its
/// parsed text.
#[derive(Debug, Clone)]
pub(crate) struct RemoteFile {
    pub(crate) name: String,
    pub(crate) keyfile: KeyFile,
}

/// The file that holds a remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteSource<'a> {
    /// The `config` file of the repository.
    Config,
    /// A `.conf` file of the remotes directory, by its name in that
    /// directory, for example `origin.conf`.
    File(&'a str),
}

/// The source of a path that a key or a caller names. The source sets the
/// base of a relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOrigin {
    /// A path of a caller. A relative path resolves against the working
    /// directory.
    Caller,
    /// A value of `<repo>/config`. A relative path resolves against the
    /// repository root.
    Config,
    /// A value of a `.conf` file of the remotes directory. A relative path
    /// resolves against that directory.
    RemotesFile,
}

/// A path that a key or a caller names, with its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyPath {
    /// The path as the key or the caller gives it.
    pub(crate) value: PathBuf,
    /// The source of the path.
    pub(crate) origin: KeyOrigin,
}

impl KeyPath {
    /// Returns the path `value` of a caller.
    pub(crate) fn caller(value: impl Into<PathBuf>) -> KeyPath {
        KeyPath {
            value: value.into(),
            origin: KeyOrigin::Caller,
        }
    }

    /// Returns the descriptor that the path resolves against, the path to
    /// open from that descriptor, and the path that names the file in a
    /// message.
    ///
    /// A path of a caller resolves against the working directory. A value of
    /// `config` resolves against the root of `repo`, and the message shows
    /// the value. A value of a `.conf` file resolves against the remotes
    /// directory of `repo`, and the message shows the path of that directory
    /// joined with the value, as [`remotes_dir::entry`] gives it. An empty
    /// value of a `.conf` file names no file, as an empty value of `config`
    /// does. An absolute path ignores the descriptor.
    ///
    /// A value of a key comes from the config of `repo`, so it always has a
    /// repository handle. A value with no handle resolves against the
    /// working directory.
    pub(crate) fn locate<'a>(
        &'a self,
        repo: Option<&'a Repo>,
    ) -> (BorrowedFd<'a>, PathBuf, PathBuf) {
        match (self.origin, repo) {
            (KeyOrigin::Config, Some(repo)) => (
                repo.root_dir().as_fd(),
                self.value.clone(),
                self.value.clone(),
            ),
            (KeyOrigin::RemotesFile, Some(repo)) => match repo.remotes_dir() {
                Some(dir) => remotes_dir::entry(repo.root_dir().as_fd(), dir, &self.value),
                None => (rustix::fs::CWD, self.value.clone(), self.value.clone()),
            },
            _ => (rustix::fs::CWD, self.value.clone(), self.value.clone()),
        }
    }
}

/// Returns the I/O error of `err`, an error of the open of a [`KeyPath`]
/// file, with the text of its errno.
///
/// [`FsError::Absent`] gives `ENOENT`, and [`Reason::NotDirectory`] gives
/// `ENOTDIR`. Each other [`FsError::Invalid`] gives an error with its text.
pub(crate) fn io_of(err: FsError) -> std::io::Error {
    match err {
        FsError::Io(e) => e,
        FsError::Absent { .. } => Errno::NOENT.into(),
        FsError::Invalid {
            reason: Reason::NotDirectory,
            ..
        } => Errno::NOTDIR.into(),
        other => std::io::Error::other(Error::from(other).to_string()),
    }
}

/// Returns `true` if `path` is relative and has a `..` component. A path of
/// a key or of a caller cannot have such a component.
pub(crate) fn relative_with_parent(path: &Path) -> bool {
    path.is_relative() && path.components().any(|c| c == Component::ParentDir)
}

/// The minimum free space that a write must leave.
///
/// If the config sets a size, the size applies and the percentage does not.
/// The write path applies the byte value of a [`Size`](MinFreeSpace::Size).
/// This type holds the parsed magnitude and unit as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinFreeSpace {
    /// `min-free-space-percent`, from `0` to `100`.
    ///
    /// The default is `3`.
    Percent(u32),
    /// `min-free-space-size`, a magnitude with a binary unit suffix.
    Size(SizeSpec),
}

/// A `min-free-space-size` value: a magnitude and a unit suffix.
///
/// The `ostree` command accepts the suffixes `MB`, `GB`, and `TB`, with the
/// regex `^([0-9]+)(G|M|T)B$`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeSpec {
    /// The numeric magnitude.
    pub value: u64,
    /// The unit suffix.
    pub unit: SizeUnit,
}

/// The unit suffix of a `min-free-space-size` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeUnit {
    /// `MB`.
    Mega,
    /// `GB`.
    Giga,
    /// `TB`.
    Tera,
}

impl SizeUnit {
    /// Returns the byte multiplier of this unit.
    ///
    /// The suffixes `MB`, `GB`, and `TB` are binary multiples: 2^20, 2^30, and
    /// 2^40.
    pub fn multiplier(self) -> u64 {
        match self {
            SizeUnit::Mega => 1 << 20,
            SizeUnit::Giga => 1 << 30,
            SizeUnit::Tera => 1 << 40,
        }
    }
}

impl SizeSpec {
    /// Returns the value in bytes, or `u64::MAX` if the product overflows.
    pub fn bytes(self) -> u64 {
        self.value.saturating_mul(self.unit.multiplier())
    }
}

/// The value of a `sign-verify` key: the engines that verify signatures.
///
/// The value is a boolean in the key-file spelling (`true`, `false`, `1`,
/// `0`), or a list of engine names. A `,` or a `;` separates the names.
///
/// Each name is used as written. In `ed25519, ed25519`, the second name starts
/// with a space, so no engine has that name. The `ostree` command also refuses
/// this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignVerify {
    /// No sign-api verification: the key is absent, `false`, or names no
    /// engine.
    Off,
    /// Every engine of this build, selected by `true`.
    All,
    /// The engines that the value names, in the order of the value.
    Engines(Vec<String>),
}

/// A tri-state repository setting: `no`, `maybe`, or `yes`.
///
/// The `[ex-integrity]` keys use this form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tristate {
    /// The feature is off.
    No,
    /// Best effort: on where the file system supports the feature.
    ///
    /// Where the file system cannot provide the feature, the operation ignores
    /// it.
    Maybe,
    /// Required: the operation fails where the file system cannot provide it.
    Yes,
}

impl Tristate {
    /// Parses the `no`, `maybe`, or `yes` spelling that the `ostree` command
    /// writes.
    fn parse(raw: &str) -> Option<Tristate> {
        match raw {
            "no" => Some(Tristate::No),
            "maybe" => Some(Tristate::Maybe),
            "yes" => Some(Tristate::Yes),
            _ => None,
        }
    }
}

impl RepoConfig {
    /// Creates a typed view of a parsed [`KeyFile`].
    ///
    /// The call checks the `[core]` keys `repo_version` and `mode`. It also
    /// reads `[core] collection-id` and the names of the remote sections.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the config has no `[core]` group, no
    ///   `repo_version` key, or no `mode` key.
    /// - [`Error::InvalidFormat`] if `repo_version` is not `1`, or if `mode`
    ///   names no repository mode.
    /// - [`Error::Core`] if `repo_version` is not an integer, or if `mode` or
    ///   `collection-id` holds a malformed escape sequence.
    pub fn from_keyfile(keyfile: KeyFile) -> Result<RepoConfig> {
        if !keyfile.has_group(CORE) {
            return Err(Error::InvalidFormat("config has no [core] group".into()));
        }

        let repo_version = keyfile
            .get_integer(CORE, "repo_version")?
            .ok_or_else(|| Error::InvalidFormat("config [core] has no repo_version".into()))?;
        if repo_version != 1 {
            return Err(Error::InvalidFormat(format!(
                "unsupported repository version {repo_version}"
            )));
        }

        let mode_str = keyfile
            .get_string(CORE, "mode")?
            .ok_or_else(|| Error::InvalidFormat("config [core] has no mode".into()))?;
        let mode = RepoMode::from_mode_str(&mode_str)
            .ok_or_else(|| Error::InvalidFormat(format!("unknown repository mode '{mode_str}'")))?;

        let collection_id = keyfile.get_string(CORE, "collection-id")?;

        // A repeated group header merges into one group during parsing, so
        // each remote name appears once already.
        let remotes: Vec<String> = keyfile
            .groups()
            .filter_map(remote_group_name)
            .map(str::to_owned)
            .collect();

        Ok(RepoConfig {
            keyfile,
            mode,
            repo_version,
            collection_id,
            remotes,
            remote_files: Vec::new(),
        })
    }

    /// Adds the remotes of the `.conf` files of the remotes directory, in the
    /// order of `files`. The read gives the files in the byte order of their
    /// names. The call takes the `[remote "<name>"]` groups of each file and
    /// ignores each other group.
    ///
    /// `base` is the path that names the directory in an error message. A
    /// file is `base` joined with its name.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] if two sources define one remote name.
    pub(crate) fn with_remote_files(
        mut self,
        base: &Path,
        files: Vec<RemoteFile>,
    ) -> Result<RepoConfig> {
        let mut seen: HashMap<String, Option<usize>> = self
            .remotes
            .iter()
            .map(|name| (name.clone(), None))
            .collect();
        for (index, file) in files.iter().enumerate() {
            // A repeated group header merges into one group during parsing,
            // so one file gives each name once.
            for name in file.keyfile.groups().filter_map(remote_group_name) {
                if let Some(other) = seen.insert(name.to_owned(), Some(index)) {
                    let other = match other {
                        None => CONFIG_FILE.to_owned(),
                        Some(other) => base.join(&files[other].name).display().to_string(),
                    };
                    return Err(Error::InvalidFormat(format!(
                        "remote \"{name}\" is defined in {other} and in {}",
                        base.join(&file.name).display()
                    )));
                }
                self.remotes.push(name.to_owned());
            }
        }
        self.remote_files = files;
        Ok(self)
    }

    /// Parses a config from its text.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if the text is not a valid key file.
    /// - The errors of [`from_keyfile`](RepoConfig::from_keyfile).
    pub fn parse(text: &str) -> Result<RepoConfig> {
        RepoConfig::from_keyfile(KeyFile::parse(text)?)
    }

    /// Returns the storage mode of the repository.
    pub fn mode(&self) -> RepoMode {
        self.mode
    }

    /// Returns the `[core] repo_version` value.
    ///
    /// The value is always `1` for a config that this type accepts.
    pub fn repo_version(&self) -> i64 {
        self.repo_version
    }

    /// Returns the `[core] collection-id` of the repository, if it is set.
    pub fn collection_id(&self) -> Option<&str> {
        self.collection_id.as_deref()
    }

    /// Returns the names of the remotes.
    ///
    /// The names of `config` come first, in the order of their sections.
    /// Then come the names of each `.conf` file of the remotes directory, in
    /// the byte order of the file names, and in the order of the sections of
    /// each file.
    pub fn remotes(&self) -> impl Iterator<Item = &str> {
        self.remotes.iter().map(String::as_str)
    }

    /// Returns the accessor of one remote, or `None` if no source has its
    /// section.
    ///
    /// [`Remote::source`] gives the file that holds the section.
    pub fn remote(&self, name: &str) -> Option<Remote<'_>> {
        let group = remote_group(name);
        let (keyfile, source) = if self.keyfile.has_group(&group) {
            (&self.keyfile, RemoteSource::Config)
        } else {
            let file = self
                .remote_files
                .iter()
                .find(|file| file.keyfile.has_group(&group))?;
            (&file.keyfile, RemoteSource::File(&file.name))
        };
        Some(Remote {
            keyfile,
            group,
            source,
        })
    }

    /// Returns the parsed text of the `.conf` file `file` of the remotes
    /// directory by value, or `None` if the config holds no file of that
    /// name.
    pub(crate) fn into_remote_file(self, file: &str) -> Option<KeyFile> {
        self.remote_files
            .into_iter()
            .find(|held| held.name == file)
            .map(|held| held.keyfile)
    }

    /// Returns `true` if `[core] add-remotes-config-dir` lets an add write a
    /// new remote into the remotes directory.
    ///
    /// The default is `true`. The key has an effect only for a handle with a
    /// remotes directory.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub(crate) fn add_remotes_config_dir(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(CORE, "add-remotes-config-dir")?
            .unwrap_or(true))
    }

    /// Returns `true` if `[core] fsync` is on.
    ///
    /// The default is `true`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn fsync(&self) -> Result<bool> {
        Ok(self.keyfile.get_bool(CORE, "fsync")?.unwrap_or(true))
    }

    /// Returns `true` if each content object file is synced when it is staged.
    ///
    /// The key is `[core] per-object-fsync`, and the default is `false`. A
    /// metadata object is not synced alone.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn per_object_fsync(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(CORE, "per-object-fsync")?
            .unwrap_or(false))
    }

    /// Returns `true` if `[core] locking` turns on the repository lock.
    ///
    /// The default is `true`. [`LockKind`](crate::LockKind) describes the
    /// repository lock.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn locking(&self) -> Result<bool> {
        Ok(self.keyfile.get_bool(CORE, "locking")?.unwrap_or(true))
    }

    /// Returns the `[core] lock-timeout-secs` limit of a lock wait, in seconds.
    ///
    /// The default is `300`. The value `-1` means no limit.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is less than `-1`.
    /// - [`Error::Core`] if the value is not an integer.
    pub fn lock_timeout_secs(&self) -> Result<i64> {
        let secs = self
            .keyfile
            .get_integer(CORE, "lock-timeout-secs")?
            .unwrap_or(300);
        if secs < -1 {
            return Err(Error::InvalidFormat(format!(
                "lock-timeout-secs {secs} is below -1"
            )));
        }
        Ok(secs)
    }

    /// Returns the `[core] tmp-expiry-secs` expiry of a stale entry in `tmp/`,
    /// in seconds.
    ///
    /// The default is `86400`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not an integer.
    pub fn tmp_expiry_secs(&self) -> Result<i64> {
        Ok(self
            .keyfile
            .get_integer(CORE, "tmp-expiry-secs")?
            .unwrap_or(86400))
    }

    /// Returns `true` if the summary announces tombstone commits.
    ///
    /// The key is `[core] tombstone-commits`, and the default is `false`. The
    /// summary writes this value as `ostree.summary.tombstone-commits`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn tombstone_commits(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(CORE, "tombstone-commits")?
            .unwrap_or(false))
    }

    /// Returns `true` if the repository indexes its static deltas.
    ///
    /// The key is `[core] indexed-deltas`, and the default is `true`. A
    /// summary that names deltas writes this value as
    /// `ostree.summary.indexed-deltas`: the root summary, and in an `archive`
    /// repository the summary of each auth item
    /// ([`Repo::regenerate_summaries`](crate::Repo::regenerate_summaries),
    /// "Static deltas").
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn indexed_deltas(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(CORE, "indexed-deltas")?
            .unwrap_or(true))
    }

    /// Returns `true` if `[core] disable-xattrs` turns off xattr storage.
    ///
    /// The default is `false`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn disable_xattrs(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(CORE, "disable-xattrs")?
            .unwrap_or(false))
    }

    /// Returns the `[core] parent` repository path, if it is set.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn parent(&self) -> Result<Option<String>> {
        self.keyfile.get_string(CORE, "parent").map_err(Error::from)
    }

    /// Returns the `[core] default-repo-finders` list.
    ///
    /// The default is `["config", "mount"]`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn default_repo_finders(&self) -> Result<Vec<String>> {
        Ok(self
            .keyfile
            .get_string_list(CORE, "default-repo-finders")?
            .unwrap_or_else(|| vec!["config".to_owned(), "mount".to_owned()]))
    }

    /// Returns the minimum free space that a write must leave.
    ///
    /// If `[core] min-free-space-size` is set, it applies. If it is not set,
    /// `[core] min-free-space-percent` applies, with the default `3`.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if `min-free-space-size` does not match
    ///   `^([0-9]+)(G|M|T)B$`, or if its magnitude does not fit in a `u64`.
    /// - [`Error::InvalidFormat`] if `min-free-space-percent` is outside the
    ///   range `0` to `100`.
    /// - [`Error::Core`] if `min-free-space-percent` is not an integer.
    pub fn min_free_space(&self) -> Result<MinFreeSpace> {
        if let Some(raw) = self.keyfile.get_value(CORE, "min-free-space-size") {
            let spec = parse_size(raw).ok_or_else(|| {
                Error::InvalidFormat(format!("malformed min-free-space-size '{raw}'"))
            })?;
            return Ok(MinFreeSpace::Size(spec));
        }
        let percent = self
            .keyfile
            .get_integer(CORE, "min-free-space-percent")?
            .unwrap_or(3);
        if !(0..=100).contains(&percent) {
            return Err(Error::InvalidFormat(format!(
                "min-free-space-percent {percent} is out of the range 0-100"
            )));
        }
        Ok(MinFreeSpace::Percent(percent as u32))
    }

    /// Returns the `[archive] zlib-level` compression level.
    ///
    /// The default is `6`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not an integer.
    pub fn zlib_level(&self) -> Result<i64> {
        Ok(self
            .keyfile
            .get_integer(ARCHIVE, "zlib-level")?
            .unwrap_or(6))
    }

    /// Returns `true` if a transfer into this repository stores
    /// `ostrya.related`.
    ///
    /// The key is `[ex-ostrya] keep-detached-related`, and the default is
    /// `true`. The key is an ostrya extension. If it is `false`, each transfer
    /// that writes into this repository drops `ostrya.related` from each
    /// detached metadata dict that it stores: [`Repo::pull`], also through a
    /// static delta, [`Repo::pull_with_session`], [`Repo::pull_collection`],
    /// and [`Repo::pull_local`]. Under the `receive` feature, the receive
    /// path also applies it: the push session and the one-way stream. A push
    /// to a bucket repository reads the key from the `config` of the bucket.
    ///
    /// A local write does not read the key: a commit write,
    /// [`Repo::write_commit_detached_metadata`], and
    /// [`Repo::add_supplement`] store `ostrya.related`. The key controls
    /// what a transfer stores. A pull, also a local pull and a pull through a
    /// static delta, and a push to a bucket replace the whole stored
    /// `.commitmeta` with the dict that the key leaves. So a stored
    /// `ostrya.related` stays only if that dict is empty: the transfer then
    /// writes nothing, and the destination keeps the copy that it holds. A
    /// receive merges the incoming dict into the stored dict, so a stored
    /// value stays.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn keep_detached_related(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(EX_OSTRYA, "keep-detached-related")?
            .unwrap_or(true))
    }

    /// Returns the selector of the refs that a prune marks weak, or `None` if
    /// the key is absent.
    ///
    /// The key is `[ex-ostrya] gc-weak-references`, and it is an ostrya
    /// extension. The value is a `;` list of ref patterns, the entries of a
    /// [`ReceiveSelector`]. An entry has one of these forms, with `*` and `**`
    /// in the name part:
    ///
    /// - `NAME` -- the local refs that `NAME` matches.
    /// - `REMOTE:NAME` -- the refs of the remote `REMOTE` that `NAME`
    ///   matches.
    /// - `*:NAME` -- the remote refs of each remote that `NAME` matches.
    /// - `@ID:NAME` -- the refs of the collection `ID` that `NAME` matches.
    ///
    /// An entry that starts with `!` is an exclusion. The selector selects a
    /// ref when a positive entry matches it, and no exclusion matches it. The
    /// list must hold at least one positive entry. An empty value and a list
    /// of exclusions alone are not valid. The order of the entries has no
    /// effect. Pass the `[core] collection-id` of the repository as `own` to
    /// [`ReceiveSelector::matches`]: `@OWN:NAME` then matches the local ref
    /// `NAME`.
    ///
    /// [`Repo::prune`] reads no config key for its ref classifier. The
    /// `ostrya prune` command reads this key and marks each selected ref weak
    /// through [`PruneOptions::weak_ref_filter`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if an entry is not a valid ref pattern. The
    ///   text names the key and the entry.
    /// - [`Error::InvalidFormat`] if the list holds no positive entry, for
    ///   example an empty value or a list of exclusions alone. The text names
    ///   the key.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    ///
    /// [`PruneOptions::weak_ref_filter`]: crate::PruneOptions::weak_ref_filter
    pub fn gc_weak_references(&self) -> Result<Option<ReceiveSelector>> {
        let selector = read_selector(&self.keyfile, EX_OSTRYA, "gc-weak-references")?;
        if selector.as_ref().is_some_and(|s| !s.has_positive()) {
            return Err(Error::InvalidFormat(format!(
                "[{EX_OSTRYA}] gc-weak-references: the list holds no pattern without '!'"
            )));
        }
        Ok(selector)
    }

    /// Returns `true` if a ref change regenerates the summary.
    ///
    /// The keys are `[core] auto-update-summary` and its deprecated alias
    /// `commit-update-summary`. The default is `false`.
    ///
    /// The call reads the two keys together. If either key is true, the
    /// regeneration is on. An observation of the `ostree` command shows the
    /// same rule: with one key true and the other false, in either order,
    /// `ostree commit` writes a summary.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if either key is not a boolean, also when the other key
    /// is true. The `ostree` command also refuses this value.
    pub fn auto_update_summary(&self) -> Result<bool> {
        let canonical = self.keyfile.get_bool(CORE, "auto-update-summary")?;
        let alias = self.keyfile.get_bool(CORE, "commit-update-summary")?;
        Ok(canonical.unwrap_or(false) || alias.unwrap_or(false))
    }

    /// Returns the `[ex-integrity] composefs` setting.
    ///
    /// The default is [`Tristate::No`]. The setting sets the default of
    /// [`fsverity`](RepoConfig::fsverity). The write path does not use the
    /// composefs deployment behavior that the key also controls.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is not `no`, `maybe`, or `yes`.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn composefs(&self) -> Result<Tristate> {
        Ok(self
            .tristate(EX_INTEGRITY, "composefs")?
            .unwrap_or(Tristate::No))
    }

    /// Returns the `[ex-integrity] fsverity` setting.
    ///
    /// The setting controls the fs-verity seal of the loose objects:
    ///
    /// - `maybe` or `yes`: each loose object that the object store holds as a
    ///   regular file gets a seal at staging, in every repository mode.
    /// - `yes`: if a seal fails, the write fails with [`Error::Unsupported`].
    /// - `maybe`: the write ignores a seal that fails.
    ///
    /// With `yes`, the image lookup of
    /// [`Repo::open_composefs_image`](crate::Repo::open_composefs_image)
    /// also requires a sealed `/root.cfs` in the image commit.
    ///
    /// An explicit value applies as written. If the key is absent, the default
    /// is `No`. If the key is absent and [`composefs`](RepoConfig::composefs)
    /// is `Yes` or `Maybe`, the default is `Maybe`. The call reads `composefs`
    /// only when the key is absent.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is not `no`, `maybe`, or `yes`.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    /// - If the key is absent, the errors of
    ///   [`composefs`](RepoConfig::composefs).
    pub fn fsverity(&self) -> Result<Tristate> {
        if let Some(explicit) = self.tristate(EX_INTEGRITY, "fsverity")? {
            return Ok(explicit);
        }
        Ok(match self.composefs()? {
            Tristate::No => Tristate::No,
            Tristate::Maybe | Tristate::Yes => Tristate::Maybe,
        })
    }

    /// Reads a tri-state key. Returns `None` if the key is absent. A value
    /// other than `no`, `maybe`, or `yes` is a malformed config error.
    fn tristate(&self, group: &str, key: &str) -> Result<Option<Tristate>> {
        match self.keyfile.get_string(group, key)? {
            None => Ok(None),
            Some(raw) => Tristate::parse(&raw).map(Some).ok_or_else(|| {
                Error::InvalidFormat(format!("malformed [{group}] {key} value '{raw}'"))
            }),
        }
    }

    /// Returns the parsed key file of `config`.
    ///
    /// A caller can read the keys that this type does not model. The key file
    /// keeps the order of the source text when it writes the config again.
    /// The key file holds no group of the `.conf` files of the remotes
    /// directory.
    pub fn keyfile(&self) -> &KeyFile {
        &self.keyfile
    }

    /// Returns the parsed key file of `config` by value.
    pub(crate) fn into_keyfile(self) -> KeyFile {
        self.keyfile
    }
}

/// Methods that write the config and the keyring of a remote.
impl Repo {
    /// Replaces the repository `config` with the document in `keyfile`.
    ///
    /// The call writes the file as the write path writes each file at the
    /// repository root:
    ///
    /// 1. It writes a new named temp file `tmp/.ostrya-tmp-<pid>-XXXXXX` at
    ///    mode `0644`. It makes `tmp/` if it does not exist.
    /// 2. If `[core] fsync` is on, it syncs the file with `fsync`.
    /// 3. It renames the file over `config`.
    /// 4. If `[core] fsync` is on, it syncs the repository directory.
    ///
    /// A reader sees the old document or the new one.
    ///
    /// # Edits
    ///
    /// The call writes the document as given and does not check its
    /// `[core]` keys. The `ostree` command also writes the document of
    /// `config unset core.mode` with no check. If a caller removes `[core]
    /// mode` or `[core] repo_version`, [`Repo::open`] refuses the written
    /// file. To change a key, a caller reads the current document through
    /// [`RepoConfig::keyfile`], changes it with the setters and removers of
    /// [`KeyFile`], and writes it back.
    ///
    /// The call refuses a document with a `[remote "NAME"]` group when a
    /// `.conf` file of the remotes directory of the handle defines `NAME`,
    /// because each later open refuses a remote name in two sources. Under
    /// the locks, the call reads the files of the directory again for this
    /// check.
    ///
    /// This handle keeps the configuration that it was opened with. To read
    /// the new values, open the repository again. This also applies to
    /// `[core] collection-id`, as
    /// [`UpdateGuard::set_ref`](crate::UpdateGuard::set_ref) states.
    ///
    /// # Locks
    ///
    /// The call takes the repository lock shared, as
    /// [`LockKind`](crate::LockKind) describes. Then it takes the update lock
    /// for its write step, as [`Repo::begin_update`] does. It writes under both
    /// locks.
    ///
    /// The locks cover the write alone. A document that a caller read from
    /// this handle before the call can miss the write of another writer. A
    /// read-modify-write that must see the current file reads and writes it
    /// through an [`UpdateGuard`](crate::UpdateGuard).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the document is larger than 1 MiB, the
    ///   size that an open accepts. The call then writes nothing.
    /// - [`Error::RemoteExists`] if the document has a group of a remote of
    ///   the remotes directory. The call then writes nothing.
    /// - The errors of [`OpenOptions::open`](crate::OpenOptions::open) for the
    ///   remotes directory and its `.conf` files.
    /// - [`Error::LockTimeout`] if the wait for a lock passes `[core]
    ///   lock-timeout-secs`. Each of the two waits gets the full timeout.
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` of this handle
    ///   is less than `-1`.
    /// - [`Error::Core`] if `[core] fsync` or `[core] locking` of this handle
    ///   is not a boolean, or if `[core] lock-timeout-secs` is not an integer.
    /// - [`Error::InvalidFormat`] if a symlink or an entry that is not a
    ///   regular file is at `.lock` or at `.update.lock`. The lock open
    ///   follows no symlink. If the process cannot open a FIFO, a socket, or
    ///   a device there for write, the error is [`Error::Io`].
    /// - [`Error::InvalidFormat`] if `tmp` or `tmp/cache` is a symlink or is
    ///   not a directory.
    /// - [`Error::Io`] if a lock file, the write, the rename, or a sync fails
    ///   on the file system.
    pub async fn write_config(&self, keyfile: &KeyFile) -> Result<()> {
        let fsync = self.config().fsync()?;
        let bytes = keyfile.to_string().into_bytes();
        check_config_size(&bytes)?;
        let names = remotes_dir::config_remote_names(keyfile);
        self.write_locked(move |repo| {
            remotes_dir::check_config_remotes(repo.repo_fd(), repo.remotes_dir(), &names)?;
            repo.root_dir()
                .write_root_file(RootFile::Config, &bytes, Publish::Replace, fsync)?;
            Ok(())
        })
        .await
    }

    /// Removes the trusted GPG keyring of a remote at the repository root.
    ///
    /// The file is `<remote>.trustedkeys.gpg`. If the keyring is absent, the
    /// call succeeds. For a symlink, the call removes the link, and the
    /// target stays. The keyring belongs to the config section of the remote,
    /// so a deletion of the section also deletes this file. With `[core]
    /// fsync` on, the call syncs the repository directory with `fsync` after
    /// the removal.
    ///
    /// The call takes the same locks as [`write_config`](Repo::write_config)
    /// and waits for them in the same way.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `remote`.
    ///   The call refuses the name before it takes a lock, and removes no
    ///   file.
    /// - [`Error::Core`] if `[core] fsync` of this handle is not a boolean.
    /// - [`Error::LockTimeout`] if the wait for a lock passes `[core]
    ///   lock-timeout-secs`.
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` of this handle
    ///   is less than `-1`.
    /// - [`Error::Core`] if `[core] locking` of this handle is not a boolean,
    ///   or if `[core] lock-timeout-secs` is not an integer.
    /// - [`Error::InvalidFormat`] if a symlink or an entry that is not a
    ///   regular file is at `.lock` or at `.update.lock`. The lock open
    ///   follows no symlink. If the process cannot open a FIFO, a socket, or
    ///   a device there for write, the error is [`Error::Io`].
    /// - [`Error::Io`] if a lock file or the removal fails on the file system.
    pub async fn remove_remote_keyring(&self, remote: &str) -> Result<()> {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        let name = remote_keyring_name(remote);
        let fsync = self.config().fsync()?;
        self.write_locked(move |repo| {
            repo.root_dir().remove_file(&name, fsync)?;
            Ok(())
        })
        .await
    }
}

/// Returns the name of the trusted keyring of a remote at the repository root.
pub(crate) fn remote_keyring_name(remote: &str) -> String {
    format!("{remote}.trustedkeys.gpg")
}

/// A typed accessor for one `[remote "<name>"]` section.
///
/// A trust group, `[ex-ostrya trust "NAME"]`, takes the key names of a remote
/// section. A pull from a remote with the key [`trust`](Remote::trust), a pull
/// with [`PullOptions::trust_group`](crate::PullOptions::trust_group), and the
/// receive side read a trust group through this type.
///
/// # Paths
///
/// The keys `gpgkeypath`, `verification-ENGINE-file`, `tls-ca-path`,
/// `tls-client-cert-path`, `tls-client-key-path`, and `push-token-file` name
/// files. A path is absolute, or relative to a base:
///
/// - A relative path in `config` is relative to the repository root. This
///   applies to a remote and to a trust group.
/// - A relative path in a `.conf` file of the remotes directory is relative
///   to that directory.
///
/// The accessor of each of these keys refuses a relative path with a `..`
/// component. An absolute path with a `..` component is not refused. The
/// readers do not expand `~`. A read follows a symlink at each component of
/// the path, also to a path outside the repository. It opens the file with
/// `O_NONBLOCK`, and then refuses each file that is not a regular file, so
/// a FIFO, a device, or a socket at the path fails the read. A directory
/// entry of `gpgkeypath` is the exception, as
/// [`gpgkeypath`](Remote::gpgkeypath) states.
#[derive(Debug, Clone)]
pub struct Remote<'a> {
    keyfile: &'a KeyFile,
    group: String,
    source: RemoteSource<'a>,
}

impl<'a> Remote<'a> {
    /// Returns the accessors of a remote section over another group of
    /// `keyfile`. The group takes the key names and the value forms of a
    /// remote section.
    pub(crate) fn view(keyfile: &'a KeyFile, group: String) -> Remote<'a> {
        Remote {
            keyfile,
            group,
            source: RemoteSource::Config,
        }
    }

    /// Returns the file that holds the section: `config`, or a `.conf` file
    /// of the remotes directory.
    pub fn source(&self) -> RemoteSource<'a> {
        self.source
    }
}

impl Remote<'_> {
    /// Returns the `url` key: the base URL of the objects and the refs.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn url(&self) -> Result<Option<String>> {
        self.string("url")
    }

    /// Returns the `contenturl` key: the URL of the content objects.
    ///
    /// A remote sets this key if the URL differs from `url`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn contenturl(&self) -> Result<Option<String>> {
        self.string("contenturl")
    }

    /// Returns the `metalink` key: the URL of a metalink for this remote.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn metalink(&self) -> Result<Option<String>> {
        self.string("metalink")
    }

    /// Returns `true` if a pull verifies the GPG signatures of commits.
    ///
    /// The key is `gpg-verify`, and the default is `true`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn gpg_verify(&self) -> Result<bool> {
        Ok(self.gpg_verify_key()?.unwrap_or(true))
    }

    /// Returns the value of the `gpg-verify` key, or `None` if the key is
    /// absent.
    pub(crate) fn gpg_verify_key(&self) -> Result<Option<bool>> {
        Ok(self.keyfile.get_bool(&self.group, "gpg-verify")?)
    }

    /// Returns `true` if a pull verifies the GPG signature of the summary.
    ///
    /// The key is `gpg-verify-summary`, and the default is `false`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn gpg_verify_summary(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(&self.group, "gpg-verify-summary")?
            .unwrap_or(false))
    }

    /// Returns the `gpgkeypath` entries: more trusted GPG keyrings.
    ///
    /// The remote also trusts the keyring `<remote>.trustedkeys.gpg` of the
    /// repository, or of the remotes directory when the repository holds no
    /// such file, and the system trusted set. The call reads the raw value of
    /// the key and does not decode the escape sequences of the key file, so
    /// `\s` is two characters of a path. A `;` separates the entries. The call
    /// removes one empty entry at the end of the list and keeps each other
    /// empty entry, so an empty value gives one empty entry. If the key is
    /// absent, the list is empty.
    ///
    /// Each entry is a keyring file or a directory of keyring files, by the
    /// rules of [`Remote#paths`]. The GPG verifier refuses an empty entry,
    /// because it cannot read it. It opens an entry as a file first, and lists
    /// the entry if it is a directory. In a directory, it reads each member
    /// that the listing gives as a regular file. It skips a symlink, a
    /// subdirectory, a FIFO, a socket, and a device, and opens no such
    /// member. It also skips a member that is absent or is not a regular file
    /// at its open. It skips a file that does not hold the bytes
    /// `-----BEGIN PGP` and that is a GnuPG keybox or is not a whole OpenPGP
    /// packet stream. It refuses each other file that it cannot read whole as
    /// a keyring.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] if an entry is a relative path with a `..`
    /// component.
    pub fn gpgkeypath(&self) -> Result<Vec<String>> {
        let Some(raw) = self.get("gpgkeypath") else {
            return Ok(Vec::new());
        };
        let mut entries: Vec<String> = raw.split(';').map(str::to_owned).collect();
        if entries.len() > 1 && entries.last().is_some_and(String::is_empty) {
            entries.pop();
        }
        for entry in &entries {
            self.check_path("gpgkeypath", entry)?;
        }
        Ok(entries)
    }

    /// Returns the `gpgkeypath` entries of [`gpgkeypath`](Remote::gpgkeypath)
    /// as paths with the source of the section.
    #[cfg(feature = "verify-gpg")]
    pub(crate) fn gpgkeypath_paths(&self) -> Result<Vec<KeyPath>> {
        Ok(self
            .gpgkeypath()?
            .into_iter()
            .map(|entry| self.key_path_of(entry))
            .collect())
    }

    /// Returns the path that the key `key` names, with the source of the
    /// section, or `None` if the key is absent. The call refuses a value as
    /// [`path_string`](Remote::path_string) does.
    pub(crate) fn key_path(&self, key: &str) -> Result<Option<KeyPath>> {
        Ok(self.path_string(key)?.map(|value| self.key_path_of(value)))
    }

    /// Returns `value`, a path of a key of this section, with the source of
    /// the section.
    fn key_path_of(&self, value: String) -> KeyPath {
        KeyPath {
            value: PathBuf::from(value),
            origin: match self.source {
                RemoteSource::Config => KeyOrigin::Config,
                RemoteSource::File(_) => KeyOrigin::RemotesFile,
            },
        }
    }

    /// Returns the sign-api engines that verify the commits of this remote.
    ///
    /// The key is `sign-verify`, and the default is [`SignVerify::Off`].
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn sign_verify(&self) -> Result<SignVerify> {
        Ok(parse_sign_verify(self.string("sign-verify")?.as_deref()))
    }

    /// Returns the sign-api engines that verify the summary of this remote.
    ///
    /// The key is `sign-verify-summary`, and the default is
    /// [`SignVerify::Off`]. The call reads this key alone. `sign-verify=false`
    /// does not turn off a summary verification that this key asks for.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn sign_verify_summary(&self) -> Result<SignVerify> {
        Ok(parse_sign_verify(
            self.string("sign-verify-summary")?.as_deref(),
        ))
    }

    /// Returns the inline trusted key of one sign-api engine.
    ///
    /// The key is `verification-<engine>-key`. It holds exactly one key.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn verification_key(&self, engine: &str) -> Result<Option<String>> {
        self.string(&format!("verification-{engine}-key"))
    }

    /// Returns the path of a file of trusted keys for one sign-api engine.
    ///
    /// The key is `verification-<engine>-file`. The form of the file depends
    /// on the engine:
    ///
    /// - `ed25519`: the file holds one base64 key on each line.
    /// - `spki`: the file holds PEM `PUBLIC KEY` blocks.
    ///
    /// A pull and the receive side read the path by the rules of
    /// [`Remote#paths`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is a relative path with a `..`
    ///   component.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn verification_file(&self, engine: &str) -> Result<Option<String>> {
        self.path_string(&format!("verification-{engine}-file"))
    }

    /// Returns the `trust` key: the name of the trust group
    /// `[ex-ostrya trust "NAME"]` whose keys check the commits of each pull
    /// from this remote.
    ///
    /// With the key, the group sets the commit checks of the pull, and the
    /// summary keys of this section set the summary check.
    /// [`PullTrust::from_remote`](crate::verify::PullTrust::from_remote)
    /// states the rules and the refusals.
    /// [`PullOptions::trust_group`](crate::PullOptions::trust_group) wins over
    /// the key, and a pull with that field does not read the key. The key is
    /// an ostrya extension. The `ostree` command keeps it and ignores it.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn trust(&self) -> Result<Option<String>> {
        self.string("trust")
    }

    /// Returns the `collection-id` of this remote, if it is set.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn collection_id(&self) -> Result<Option<String>> {
        self.string("collection-id")
    }

    /// Returns the `mirrored-collection-ids` key: the collections that the
    /// remote serves from `refs/mirrors/<id>/`, in the order of the key.
    ///
    /// The summary of such a remote lists the refs of each of these
    /// collections in `ostree.summary.collection-map`. The key does not need
    /// `collection-id`. An absent key gives an empty list. An id that occurs
    /// again counts one time. The key is an ostrya extension.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if the value of the key or of `collection-id` holds
    ///   a malformed escape sequence.
    /// - The errors of [`check_mirrored_collection_ids`], with the
    ///   `collection-id` of this remote.
    pub fn mirrored_collection_ids(&self) -> Result<Vec<String>> {
        let Some(ids) = self
            .keyfile
            .get_string_list(&self.group, MIRRORED_COLLECTION_IDS)?
        else {
            return Ok(Vec::new());
        };
        check_mirrored_collection_ids(self.collection_id()?.as_deref(), ids)
    }

    /// Returns the `branches` key: the refs of a pull that names no ref.
    ///
    /// A pull with no ref also takes the refs of the summary that the key
    /// `pull-branches` selects. [`pull_branches`](Remote::pull_branches)
    /// states the rules of the two keys together.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn branches(&self) -> Result<Option<Vec<String>>> {
        self.keyfile
            .get_string_list(&self.group, "branches")
            .map_err(Error::from)
    }

    /// Returns the selector of the summary refs that a pull with no ref
    /// takes, or `None` if the key is absent.
    ///
    /// The key is `pull-branches`, and it is an ostrya extension. The value is
    /// a `;` list of ref patterns, the entries of a [`ReceiveSelector`]. An
    /// entry has one of these forms, with `*` and `**` in the name part:
    ///
    /// - `NAME` -- the local refs that `NAME` matches.
    /// - `REMOTE:NAME` -- the refs of the remote `REMOTE` that `NAME`
    ///   matches.
    /// - `@ID:NAME` -- the refs of the collection `ID` that `NAME` matches.
    ///
    /// An entry that starts with `!` is an exclusion. The selector selects a
    /// ref when a positive entry matches it, and no exclusion matches it. If
    /// the list has no positive entry, each ref that no exclusion matches is
    /// selected. Thus an empty value selects each ref. The order of the
    /// entries has no effect.
    ///
    /// The selector matches the refs of the summary of the remote. A ref of
    /// the ref list of the summary is the ref `NAME`, and a ref of the entry
    /// of `ID` in `ostree.summary.collection-map` is the ref `@ID:NAME`. The
    /// own id of the match is the `ostree.summary.collection-id` of the
    /// summary, so `@ID:NAME` of that id matches the ref `NAME` of the ref
    /// list. A pattern `REMOTE:NAME` matches no ref of the summary.
    ///
    /// [`Repo::pull`](crate::Repo::pull) reads this key when
    /// [`refs`](crate::PullOptions::refs) is empty and
    /// [`MIRROR`](crate::PullFlags::MIRROR) is not set. The pull takes each
    /// ref of [`branches`](Remote::branches) and each ref of the summary that
    /// this key selects. The refs of `branches` come first, in the order of
    /// the key, and then the selected refs, in the order of the summary. A
    /// name `NAME` of `branches` and a selected ref `NAME` of the ref list of
    /// the summary are one target, and the pull takes it one time.
    ///
    /// If the remote has no summary, the pull fails, also when `branches`
    /// holds refs. If no ref of the summary matches, the pull takes the refs
    /// of `branches`, and it fails if `branches` holds no ref.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if an entry is not a valid ref pattern. The
    ///   text names the section, the key, and the entry.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn pull_branches(&self) -> Result<Option<ReceiveSelector>> {
        read_selector(self.keyfile, &self.group, "pull-branches")
    }

    /// Returns the `tls-ca-path` key: a PEM file of trust anchors for TLS.
    ///
    /// The anchors replace the trust store of the host. A pull and a push read
    /// the path by the rules of [`Remote#paths`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is a relative path with a `..`
    ///   component.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn tls_ca_path(&self) -> Result<Option<String>> {
        self.path_string("tls-ca-path")
    }

    /// Returns the `tls-client-cert-path` key: the PEM client certificate
    /// chain.
    ///
    /// The client presents this chain to the remote. A pull and a push read
    /// the path by the rules of [`Remote#paths`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is a relative path with a `..`
    ///   component.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn tls_client_cert_path(&self) -> Result<Option<String>> {
        self.path_string("tls-client-cert-path")
    }

    /// Returns the `tls-client-key-path` key: the PEM private key of the
    /// client.
    ///
    /// The key belongs to the chain of
    /// [`tls_client_cert_path`](Remote::tls_client_cert_path). A pull and a
    /// push read the path by the rules of [`Remote#paths`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is a relative path with a `..`
    ///   component.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn tls_client_key_path(&self) -> Result<Option<String>> {
        self.path_string("tls-client-key-path")
    }

    /// Returns `true` if `tls-permissive` turns off the TLS chain verification.
    ///
    /// The default is `false`. A pull from a remote that sets the key accepts
    /// the certificate chain as presented and keeps the host name check.
    ///
    /// `ostrya::endpoint::resolve_push` refuses an `https://`
    /// address of a remote that sets the key. A push to an `http://` address
    /// uses no TLS and ignores the key. The transport of a push accepts each
    /// trust setting that its caller gives, so this refusal is the policy of
    /// the remote key alone.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value is not a boolean.
    pub fn tls_permissive(&self) -> Result<bool> {
        Ok(self
            .keyfile
            .get_bool(&self.group, "tls-permissive")?
            .unwrap_or(false))
    }

    /// Returns the `push-url` key: the push address of this remote.
    ///
    /// If the key is absent and `url` is an `http://` or an `https://` URL, a
    /// push uses `url`.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn push_url(&self) -> Result<Option<String>> {
        self.string("push-url")
    }

    /// Returns the selector of the refs that a push with no refspec sends, or
    /// `None` if the key is absent.
    ///
    /// The key is `push-branches`, and it is an ostrya extension. The value is
    /// a `;` list of ref patterns, the entries of a [`ReceiveSelector`]. An
    /// entry has one of these forms, with `*` and `**` in the name part:
    ///
    /// - `NAME` -- the local refs that `NAME` matches.
    /// - `REMOTE:NAME` -- the refs of the remote `REMOTE` that `NAME`
    ///   matches.
    /// - `@ID:NAME` -- the refs of the collection `ID` that `NAME` matches.
    ///
    /// An entry that starts with `!` is an exclusion. The selector selects a
    /// ref when a positive entry matches it, and no exclusion matches it. If
    /// the list has no positive entry, each ref that no exclusion matches is
    /// selected. Thus an empty value selects each ref. The order of the
    /// entries has no effect. Pass the `[core] collection-id` of the
    /// repository as `own` to [`ReceiveSelector::matches`]: `@OWN:NAME` then
    /// matches the local ref `NAME`.
    ///
    /// `Repo::push` reads no config key for its refs.
    /// The `ostrya push` command reads this key when it gets no refspec.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if an entry is not a valid ref pattern. The
    ///   text names the section, the key, and the entry.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn push_branches(&self) -> Result<Option<ReceiveSelector>> {
        read_selector(self.keyfile, &self.group, "push-branches")
    }

    /// Returns the `ssh-command` key: the ssh command line of this remote.
    ///
    /// A push to this remote and a pull over ssh from it run this command. The
    /// ssh transport splits it at ASCII white space, with no quoting rule.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn ssh_command(&self) -> Result<Option<String>> {
        self.string("ssh-command")
    }

    /// Returns the `receive-command` key: the remote command of a push.
    ///
    /// The remote side of a push to this remote runs this command. The remote
    /// shell parses it.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn receive_command(&self) -> Result<Option<String>> {
        self.string("receive-command")
    }

    /// Returns the `push-token-file` key: the token file of an HTTP push.
    ///
    /// The first line of the file is the token of an HTTP push to this remote.
    /// The push reads the path by the rules of [`Remote#paths`].
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the value is a relative path with a `..`
    ///   component.
    /// - [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn push_token_file(&self) -> Result<Option<String>> {
        self.path_string("push-token-file")
    }

    /// Returns the `push-user` key: the Basic credential name of an HTTP push.
    ///
    /// The token of [`push_token_file`](Remote::push_token_file) is the
    /// password. If the key is absent, the push sends the token as a bearer
    /// token.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn push_user(&self) -> Result<Option<String>> {
        self.string("push-user")
    }

    /// Returns the `pull-url` key: the pull address of this remote.
    ///
    /// The value is an ssh address, an `http://` or `https://` URL, or the
    /// `s3://BUCKET[/PREFIX]` address of a bucket repository. If the key is
    /// set, a pull from this remote uses it and ignores `url`. The key is an
    /// ostrya extension, and the `ostree` command does not read it.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn pull_url(&self) -> Result<Option<String>> {
        self.string("pull-url")
    }

    /// Returns the `s3-region` key: the region of the signature of each
    /// request to the `s3://` address of this remote.
    ///
    /// The key is an ostrya extension. [`resolve_pull`](crate::endpoint::resolve_pull)
    /// states the order of the sources of the region.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn s3_region(&self) -> Result<Option<String>> {
        self.string("s3-region")
    }

    /// Returns the `s3-endpoint` key: the `http://` or `https://` URL of the
    /// S3 server of the `s3://` address of this remote.
    ///
    /// The key is an ostrya extension.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn s3_endpoint(&self) -> Result<Option<String>> {
        self.string("s3-endpoint")
    }

    /// Returns the `s3-addressing` key: the addressing style of the bucket of
    /// the `s3://` address of this remote, `path` or `virtual`.
    ///
    /// The key is an ostrya extension. The call returns the value as written.
    /// A pull refuses each other value.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn s3_addressing(&self) -> Result<Option<String>> {
        self.string("s3-addressing")
    }

    /// Returns the `s3-profile` key: the profile of the shared AWS files for
    /// the `s3://` address of this remote.
    ///
    /// The key is an ostrya extension. A profile that this key names turns
    /// off the key pair, the region, and the endpoint of the environment.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn s3_profile(&self) -> Result<Option<String>> {
        self.string("s3-profile")
    }

    /// Returns the `send-command` key: the remote command of a pull over ssh.
    ///
    /// The remote side of a pull over ssh from this remote runs this command.
    /// The remote shell parses it.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn send_command(&self) -> Result<Option<String>> {
        self.string("send-command")
    }

    /// Returns the `proxy` key: the `http://`, `socks5://`, or `socks5h://`
    /// proxy URL of an HTTP pull and of an HTTP push.
    ///
    /// An HTTP pull from this remote and an HTTP push to it connect through
    /// this proxy. If the value is empty, the key counts as absent, and the
    /// pull or the push reads the proxy environment variables. A pull or a
    /// push that uses the key connects through the proxy for every origin and
    /// ignores `no_proxy`.
    ///
    /// The call keeps white space at the end of the value. An HTTP pull and an
    /// HTTP push refuse a non-empty value with white space at its start or
    /// end. A push and a pull over ssh do not read the key.
    ///
    /// # Errors
    ///
    /// [`Error::Core`] if the value holds a malformed escape sequence.
    pub fn proxy(&self) -> Result<Option<String>> {
        self.string("proxy")
    }

    /// Returns the raw value of any key in this remote section.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.keyfile.get_value(&self.group, key)
    }

    /// Returns the names of the keys of this section, in file order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.keyfile.keys(&self.group)
    }

    fn string(&self, key: &str) -> Result<Option<String>> {
        self.keyfile
            .get_string(&self.group, key)
            .map_err(Error::from)
    }

    /// Returns the value of the key `key`, which names a path. The call
    /// refuses a relative path with a `..` component with
    /// [`Error::InvalidFormat`].
    fn path_string(&self, key: &str) -> Result<Option<String>> {
        let value = self.string(key)?;
        if let Some(value) = &value {
            self.check_path(key, value)?;
        }
        Ok(value)
    }

    /// Refuses `value`, a path of the key `key`, if it is a relative path with
    /// a `..` component.
    fn check_path(&self, key: &str, value: &str) -> Result<()> {
        if relative_with_parent(Path::new(value)) {
            return Err(Error::InvalidFormat(format!(
                "[{}] {key} {value} has a `..` component, which a relative path in a config \
                 cannot have",
                self.group
            )));
        }
        Ok(())
    }
}

/// Reads a `sign-verify` or `sign-verify-summary` value. The value is a
/// boolean in the key-file spelling, or a list of engine names that `,` or `;`
/// separates.
fn parse_sign_verify(raw: Option<&str>) -> SignVerify {
    let Some(raw) = raw else {
        return SignVerify::Off;
    };
    match raw {
        "true" | "1" => return SignVerify::All,
        "false" | "0" => return SignVerify::Off,
        _ => {}
    }
    let engines: Vec<String> = raw
        .split([',', ';'])
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    if engines.is_empty() {
        return SignVerify::Off;
    }
    SignVerify::Engines(engines)
}

/// The key of a remote that lists the collections that it mirrors.
const MIRRORED_COLLECTION_IDS: &str = "mirrored-collection-ids";

/// Checks the ids `ids` of a `mirrored-collection-ids` value of a remote
/// whose `collection-id` is `own`, and returns them in order, with each id
/// that occurs again removed.
///
/// # Errors
///
/// [`Error::InvalidFormat`] if `ids` is empty, if an id fails the
/// collection-id rule ([`is_collection_id`](crate::is_collection_id)) or is
/// longer than 255 bytes, or if an id is `own`.
pub fn check_mirrored_collection_ids(own: Option<&str>, ids: Vec<String>) -> Result<Vec<String>> {
    if ids.is_empty() {
        return Err(Error::InvalidFormat(format!(
            "{MIRRORED_COLLECTION_IDS} holds no collection id"
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(ids.len());
    for id in ids {
        if !ostrya_core::is_valid_collection_id(&id) {
            return Err(Error::InvalidFormat(format!(
                "{MIRRORED_COLLECTION_IDS}: invalid collection id: '{id}'"
            )));
        }
        if Some(id.as_str()) == own {
            return Err(Error::InvalidFormat(format!(
                "{MIRRORED_COLLECTION_IDS}: {id} is the collection-id of the remote"
            )));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Reads the `;` list of ref patterns of `[group] key`, or `None` if the key
/// is absent. The error text of a bad entry names the group and the key.
fn read_selector(keyfile: &KeyFile, group: &str, key: &str) -> Result<Option<ReceiveSelector>> {
    let Some(entries) = keyfile.get_string_list(group, key)? else {
        return Ok(None);
    };
    ReceiveSelector::parse(entries.iter().map(String::as_str))
        .map(Some)
        .map_err(|err| match err {
            Error::InvalidFormat(m) => Error::InvalidFormat(format!("[{group}] {key}: {m}")),
            other => other,
        })
}

/// Returns the key-file group name of a remote: `remote "<name>"`.
///
/// The function is not a stable API.
#[doc(hidden)]
pub fn remote_group(name: &str) -> String {
    format!("remote \"{name}\"")
}

/// Returns `true` if the `ostree` command accepts `name` as a remote name.
///
/// A valid name obeys these rules:
///
/// - It has at least one character.
/// - Each character is alphanumeric, `-`, `_`, or `.`.
/// - The first character is alphanumeric or `_`.
///
/// For example, `_` is a valid name, and `-`, `.`, and `..` are not.
/// "Alphanumeric" is [`char::is_alphanumeric`], so a non-ASCII letter counts.
pub fn valid_remote_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphanumeric() || first == '_') {
        return false;
    }
    name.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Returns the remote name in a `remote "<name>"` group header, or `None` for
/// another group.
///
/// The function is not a stable API.
#[doc(hidden)]
pub fn remote_group_name(group: &str) -> Option<&str> {
    group
        .strip_prefix("remote \"")
        .and_then(|rest| rest.strip_suffix('"'))
}

/// Parses a `min-free-space-size` value with the pattern `^([0-9]+)(G|M|T)B$`.
fn parse_size(raw: &str) -> Option<SizeSpec> {
    let digits = raw
        .strip_suffix("MB")
        .map(|d| (d, SizeUnit::Mega))
        .or_else(|| {
            raw.strip_suffix("GB")
                .map(|d| (d, SizeUnit::Giga))
                .or_else(|| raw.strip_suffix("TB").map(|d| (d, SizeUnit::Tera)))
        });
    let (digits, unit) = digits?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value = digits.parse::<u64>().ok()?;
    Some(SizeSpec { value, unit })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ostrya_core::Ref;

    const ARCHIVE_CONFIG: &str = "[core]\nrepo_version=1\nmode=archive-z2\n";

    #[test]
    fn valid_remote_name_takes_the_names_the_tool_takes() {
        for name in ["_", "1o", "a..b", "\u{e9}", "origin"] {
            assert!(valid_remote_name(name), "{name:?}");
        }
        for name in ["", "-", ".", "..", "a b", "a/b", "a+b"] {
            assert!(!valid_remote_name(name), "{name:?}");
        }
    }

    #[test]
    fn parses_core_mode_and_version() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG).unwrap();
        assert_eq!(cfg.mode(), RepoMode::Archive);
        assert_eq!(cfg.repo_version(), 1);
        assert_eq!(cfg.collection_id(), None);
        assert_eq!(cfg.remotes().count(), 0);
    }

    #[test]
    fn rejects_unsupported_repo_version() {
        let err = RepoConfig::parse("[core]\nrepo_version=2\nmode=bare\n").unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)));
        assert!(err.to_string().contains("version 2"));
    }

    #[test]
    fn rejects_missing_core_group_and_keys() {
        assert!(RepoConfig::parse("[other]\nx=1\n").is_err());
        assert!(RepoConfig::parse("[core]\nmode=bare\n").is_err());
        assert!(RepoConfig::parse("[core]\nrepo_version=1\n").is_err());
    }

    #[test]
    fn rejects_unknown_mode() {
        let err = RepoConfig::parse("[core]\nrepo_version=1\nmode=bogus\n").unwrap_err();
        assert!(err.to_string().contains("unknown repository mode 'bogus'"));
    }

    #[test]
    fn reads_collection_id() {
        let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\ncollection-id=org.ex.C\n")
            .unwrap();
        assert_eq!(cfg.collection_id(), Some("org.ex.C"));
    }

    #[test]
    fn tunables_default_when_absent() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG).unwrap();
        assert!(cfg.fsync().unwrap());
        assert!(!cfg.per_object_fsync().unwrap());
        assert!(cfg.locking().unwrap());
        assert_eq!(cfg.lock_timeout_secs().unwrap(), 300);
        assert_eq!(cfg.tmp_expiry_secs().unwrap(), 86400);
        assert!(!cfg.disable_xattrs().unwrap());
        assert_eq!(cfg.parent().unwrap(), None);
        assert_eq!(
            cfg.default_repo_finders().unwrap(),
            vec!["config".to_owned(), "mount".to_owned()]
        );
        assert_eq!(cfg.zlib_level().unwrap(), 6);
        assert_eq!(cfg.min_free_space().unwrap(), MinFreeSpace::Percent(3));
    }

    #[test]
    fn tunables_read_configured_values() {
        let text = "[core]\nrepo_version=1\nmode=bare\nfsync=false\n\
                    per-object-fsync=1\nlock-timeout-secs=30\nmin-free-space-percent=5\n\
                    [archive]\nzlib-level=9\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert!(!cfg.fsync().unwrap());
        assert!(cfg.per_object_fsync().unwrap());
        assert_eq!(cfg.lock_timeout_secs().unwrap(), 30);
        assert_eq!(cfg.min_free_space().unwrap(), MinFreeSpace::Percent(5));
        assert_eq!(cfg.zlib_level().unwrap(), 9);
    }

    #[test]
    fn lock_timeout_secs_takes_minus_one_and_refuses_below() {
        let with = |v: &str| {
            RepoConfig::parse(&format!(
                "[core]\nrepo_version=1\nmode=bare\nlock-timeout-secs={v}\n"
            ))
            .unwrap()
        };
        assert_eq!(with("-1").lock_timeout_secs().unwrap(), -1);
        assert_eq!(with("0").lock_timeout_secs().unwrap(), 0);
        let err = with("-2").lock_timeout_secs().unwrap_err();
        assert!(err.to_string().contains("lock-timeout-secs -2 is below -1"));
    }

    #[test]
    fn bad_boolean_value_is_an_error() {
        let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\nfsync=yes\n").unwrap();
        assert!(cfg.fsync().is_err());
    }

    #[test]
    fn min_free_space_size_wins_over_percent() {
        let text = "[core]\nrepo_version=1\nmode=bare\n\
                    min-free-space-percent=5\nmin-free-space-size=2GB\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(
            cfg.min_free_space().unwrap(),
            MinFreeSpace::Size(SizeSpec {
                value: 2,
                unit: SizeUnit::Giga
            })
        );
    }

    #[test]
    fn rejects_out_of_range_min_free_space_percent() {
        for bad in ["-1", "101"] {
            let text = format!("[core]\nrepo_version=1\nmode=bare\nmin-free-space-percent={bad}\n");
            let cfg = RepoConfig::parse(&text).unwrap();
            assert!(cfg.min_free_space().is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn min_free_space_size_units_and_rejection() {
        for (raw, unit) in [
            ("500MB", SizeUnit::Mega),
            ("1GB", SizeUnit::Giga),
            ("3TB", SizeUnit::Tera),
        ] {
            assert_eq!(parse_size(raw).unwrap().unit, unit);
        }
        for bad in ["1G", "GB", "1KB", "1gb", "1GB ", "", "1.5GB"] {
            assert!(parse_size(bad).is_none(), "should reject {bad:?}");
        }
    }

    #[test]
    fn ex_integrity_defaults_off() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG).unwrap();
        assert_eq!(cfg.composefs().unwrap(), Tristate::No);
        assert_eq!(cfg.fsverity().unwrap(), Tristate::No);
    }

    #[test]
    fn composefs_raises_fsverity_default_to_maybe() {
        for composefs in ["yes", "maybe"] {
            let text = format!(
                "[core]\nrepo_version=1\nmode=bare\n[ex-integrity]\ncomposefs={composefs}\n"
            );
            let cfg = RepoConfig::parse(&text).unwrap();
            assert_eq!(
                cfg.fsverity().unwrap(),
                Tristate::Maybe,
                "composefs={composefs}"
            );
        }
        // composefs=no leaves fsverity off.
        let text = "[core]\nrepo_version=1\nmode=bare\n[ex-integrity]\ncomposefs=no\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(cfg.fsverity().unwrap(), Tristate::No);
    }

    #[test]
    fn explicit_fsverity_overrides_the_composefs_default() {
        // An explicit fsverity value wins over the composefs-derived default.
        let text = "[core]\nrepo_version=1\nmode=bare\n\
                    [ex-integrity]\ncomposefs=yes\nfsverity=no\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(cfg.fsverity().unwrap(), Tristate::No);

        let text = "[core]\nrepo_version=1\nmode=bare\n[ex-integrity]\nfsverity=yes\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(cfg.fsverity().unwrap(), Tristate::Yes);
    }

    #[test]
    fn malformed_tristate_is_an_error() {
        let text = "[core]\nrepo_version=1\nmode=bare\n[ex-integrity]\nfsverity=true\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert!(cfg.fsverity().is_err());
    }

    #[test]
    fn explicit_fsverity_ignores_a_malformed_composefs() {
        // The call does not read composefs when fsverity has an explicit
        // value, so a malformed composefs does not fail the fsverity read.
        let text = "[core]\nrepo_version=1\nmode=bare\n\
                    [ex-integrity]\ncomposefs=perhaps\nfsverity=no\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(cfg.fsverity().unwrap(), Tristate::No);
    }

    #[test]
    fn keep_detached_related_is_true_when_absent() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG).unwrap();
        assert!(cfg.keep_detached_related().unwrap());
    }

    #[test]
    fn keep_detached_related_reads_a_boolean() {
        let read = |value: &str| {
            RepoConfig::parse(&format!(
                "[core]\nrepo_version=1\nmode=bare\n[ex-ostrya]\n\
                 keep-detached-related={value}\n"
            ))
            .unwrap()
            .keep_detached_related()
        };
        assert!(!read("false").unwrap());
        assert!(!read("0").unwrap());
        assert!(read("true").unwrap());
        assert!(read("1").unwrap());
        assert!(read("maybe").is_err());
        assert!(read("yes").is_err());
    }

    #[test]
    fn gc_weak_references_is_none_when_absent() {
        let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n").unwrap();
        assert!(cfg.gc_weak_references().unwrap().is_none());
    }

    #[test]
    fn gc_weak_references_reads_a_pattern_list() {
        let read = |value: &str| {
            RepoConfig::parse(&format!(
                "[core]\nrepo_version=1\nmode=bare\n[ex-ostrya]\n\
                 gc-weak-references={value}\n"
            ))
            .unwrap()
            .gc_weak_references()
        };
        let sel = read("tmp/**;!tmp/keep;*:**;@org.example.X:**")
            .unwrap()
            .unwrap();
        let own = Some("org.example.Own");
        assert!(sel.matches(&Ref::local("tmp/a"), own));
        assert!(sel.matches(&Ref::local("tmp/a/b"), own));
        assert!(!sel.matches(&Ref::local("tmp/keep"), own));
        assert!(!sel.matches(&Ref::local("main"), own));
        assert!(sel.matches(&Ref::remote("origin", "main"), own));
        assert!(sel.matches(&Ref::collection("org.example.X", "main"), own));
        assert!(!sel.matches(&Ref::collection("org.example.Y", "main"), own));

        for value in ["", " ", ";", "!tmp/**", "!tmp/a;!tmp/b"] {
            let err = read(value).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m)
                    if m.contains("[ex-ostrya] gc-weak-references")),
                "{value:?}: {err}"
            );
        }

        let err = read("tmp/**;r*:x").unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m.contains("[ex-ostrya] gc-weak-references")
                    && m.contains("malformed receive pattern")),
            "{err}"
        );
    }

    #[test]
    fn push_branches_is_none_when_absent() {
        let cfg = RepoConfig::parse(
            "[core]\nrepo_version=1\nmode=bare\n[remote \"origin\"]\nurl=http://a/\n",
        )
        .unwrap();
        let origin = cfg.remote("origin").unwrap();
        assert!(origin.push_branches().unwrap().is_none());
    }

    #[test]
    fn push_branches_reads_a_pattern_list() {
        let read = |value: &str| {
            RepoConfig::parse(&format!(
                "[core]\nrepo_version=1\nmode=bare\n[remote \"origin\"]\n\
                 url=http://a/\npush-branches={value}\n"
            ))
            .unwrap()
            .remote("origin")
            .unwrap()
            .push_branches()
        };
        let sel = read("apps/**;!apps/b;@org.example.X:**;@org.example.Own:**")
            .unwrap()
            .unwrap();
        let own = Some("org.example.Own");
        assert!(sel.matches(&Ref::local("apps/a"), own));
        assert!(!sel.matches(&Ref::local("apps/b"), own));
        assert!(sel.matches(&Ref::local("main"), own));
        assert!(sel.matches(&Ref::collection("org.example.X", "main"), own));
        assert!(!sel.matches(&Ref::collection("org.example.Y", "main"), own));

        let empty = read("").unwrap().unwrap();
        assert!(empty.matches(&Ref::local("main"), None));

        let err = read("apps/**;r*:x").unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m.contains("[remote \"origin\"] push-branches")
                    && m.contains("malformed receive pattern")),
            "{err}"
        );
    }

    #[test]
    fn pull_branches_is_none_when_absent() {
        let cfg = RepoConfig::parse(
            "[core]\nrepo_version=1\nmode=bare\n[remote \"origin\"]\nurl=http://a/\n\
             branches=main;\n",
        )
        .unwrap();
        let origin = cfg.remote("origin").unwrap();
        assert!(origin.pull_branches().unwrap().is_none());
    }

    #[test]
    fn pull_branches_reads_a_pattern_list() {
        let read = |value: &str| {
            RepoConfig::parse(&format!(
                "[core]\nrepo_version=1\nmode=bare\n[remote \"origin\"]\n\
                 url=http://a/\npull-branches={value}\n"
            ))
            .unwrap()
            .remote("origin")
            .unwrap()
            .pull_branches()
        };
        let sel = read("apps/**;!apps/b;@org.example.X:**").unwrap().unwrap();
        let own = Some("org.example.Own");
        assert!(sel.matches(&Ref::local("apps/a"), own));
        assert!(!sel.matches(&Ref::local("apps/b"), own));
        assert!(sel.matches(&Ref::collection("org.example.X", "main"), own));
        assert!(!sel.matches(&Ref::collection("org.example.Y", "main"), own));

        let err = read("apps/**;r*:x").unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m.contains("[remote \"origin\"] pull-branches")
                    && m.contains("malformed receive pattern")),
            "{err}"
        );
    }

    /// Summary regeneration is off by default, each key alone turns it on, and
    /// either key true wins over the other key false.
    #[test]
    fn auto_update_summary_reads_both_keys() {
        let read = |extra: &str| {
            RepoConfig::parse(&format!("[core]\nrepo_version=1\nmode=archive\n{extra}"))
                .unwrap()
                .auto_update_summary()
        };
        assert!(!read("").unwrap());
        assert!(read("auto-update-summary=true\n").unwrap());
        assert!(read("commit-update-summary=1\n").unwrap());
        assert!(!read("auto-update-summary=false\ncommit-update-summary=0\n").unwrap());
        assert!(read("auto-update-summary=true\ncommit-update-summary=false\n").unwrap());
        assert!(read("auto-update-summary=false\ncommit-update-summary=true\n").unwrap());
    }

    /// A malformed value in either key is an error, also when the other key is
    /// true.
    #[test]
    fn a_malformed_auto_update_summary_is_an_error() {
        for extra in [
            "auto-update-summary=yes\n",
            "commit-update-summary=yes\n",
            "auto-update-summary=true\ncommit-update-summary=yes\n",
            "auto-update-summary=yes\ncommit-update-summary=true\n",
        ] {
            let cfg = RepoConfig::parse(&format!("[core]\nrepo_version=1\nmode=archive\n{extra}"))
                .unwrap();
            assert!(
                matches!(
                    cfg.auto_update_summary(),
                    Err(Error::Core(ostrya_core::Error::KeyFile(_)))
                ),
                "{extra:?}"
            );
        }
    }

    #[test]
    fn parses_remote_sections() {
        let text = "[core]\nrepo_version=1\nmode=archive-z2\n\n\
                    [remote \"origin\"]\nurl=https://example.com/repo\nbranches=main;\n\
                    gpg-verify=false\n\n\
                    [remote \"withkey\"]\nurl=https://ex2.com/r\ncollection-id=org.ex.C\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(cfg.remotes().collect::<Vec<_>>(), ["origin", "withkey"]);

        let origin = cfg.remote("origin").unwrap();
        assert_eq!(
            origin.url().unwrap().as_deref(),
            Some("https://example.com/repo")
        );
        assert!(!origin.gpg_verify().unwrap());
        assert!(!origin.gpg_verify_summary().unwrap());
        assert_eq!(origin.get("branches"), Some("main;"));
        assert_eq!(origin.branches().unwrap(), Some(vec!["main".to_owned()]));
        assert!(!origin.tls_permissive().unwrap());
        assert_eq!(origin.tls_ca_path().unwrap(), None);

        let withkey = cfg.remote("withkey").unwrap();
        assert!(withkey.gpg_verify().unwrap()); // default true
        assert_eq!(
            withkey.collection_id().unwrap().as_deref(),
            Some("org.ex.C")
        );

        assert!(cfg.remote("absent").is_none());
    }

    /// Returns a remote file `name` with the text `text`.
    fn remote_file(name: &str, text: &str) -> RemoteFile {
        RemoteFile {
            name: name.to_owned(),
            keyfile: KeyFile::parse(text).unwrap(),
        }
    }

    /// The config with the remote `origin` and the remote files `a.conf` and
    /// `b.conf` under the directory `/etc/r.d`.
    fn config_with_files() -> RepoConfig {
        let text = format!("{ARCHIVE_CONFIG}\n[remote \"origin\"]\nurl=https://o\n");
        RepoConfig::parse(&text)
            .unwrap()
            .with_remote_files(
                Path::new("/etc/r.d"),
                vec![
                    remote_file(
                        "a.conf",
                        "[remote \"z\"]\nurl=https://z\n\n[remote \"y\"]\nurl=https://y\n",
                    ),
                    remote_file("b.conf", "[remote \"x\"]\nurl=https://x\n"),
                ],
            )
            .unwrap()
    }

    #[test]
    fn remotes_list_config_first_then_each_file_in_group_order() {
        let cfg = config_with_files();
        assert_eq!(cfg.remotes().collect::<Vec<_>>(), ["origin", "z", "y", "x"]);
        assert_eq!(
            cfg.remote("y").unwrap().url().unwrap().as_deref(),
            Some("https://y")
        );
    }

    #[test]
    fn remote_source_is_config_or_the_file_name() {
        let cfg = config_with_files();
        assert_eq!(cfg.remote("origin").unwrap().source(), RemoteSource::Config);
        assert_eq!(
            cfg.remote("z").unwrap().source(),
            RemoteSource::File("a.conf")
        );
        assert_eq!(
            cfg.remote("x").unwrap().source(),
            RemoteSource::File("b.conf")
        );
        assert!(cfg.remote("absent").is_none());
    }

    #[test]
    fn a_name_in_two_sources_is_refused() {
        let text = format!("{ARCHIVE_CONFIG}\n[remote \"origin\"]\nurl=https://o\n");
        let base = Path::new("/etc/r.d");
        let err = RepoConfig::parse(&text)
            .unwrap()
            .with_remote_files(
                base,
                vec![remote_file(
                    "o.conf",
                    "[remote \"origin\"]\nurl=https://f\n",
                )],
            )
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m == "remote \"origin\" is defined in config and in /etc/r.d/o.conf"),
            "{err}"
        );
        let err = RepoConfig::parse(ARCHIVE_CONFIG)
            .unwrap()
            .with_remote_files(
                base,
                vec![
                    remote_file("a.conf", "[remote \"x\"]\nurl=https://a\n"),
                    remote_file("b.conf", "[remote \"x\"]\nurl=https://b\n"),
                ],
            )
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m == "remote \"x\" is defined in /etc/r.d/a.conf and in /etc/r.d/b.conf"),
            "{err}"
        );
    }

    #[test]
    fn two_groups_of_one_name_in_one_file_give_one_remote() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG)
            .unwrap()
            .with_remote_files(
                Path::new("r.d"),
                vec![remote_file(
                    "a.conf",
                    "[remote \"x\"]\nurl=https://1\nbranches=main;\n\n\
                     [remote \"x\"]\nurl=https://2\n",
                )],
            )
            .unwrap();
        assert_eq!(cfg.remotes().collect::<Vec<_>>(), ["x"]);
        let remote = cfg.remote("x").unwrap();
        assert_eq!(remote.url().unwrap().as_deref(), Some("https://2"));
        assert_eq!(remote.keys().collect::<Vec<_>>(), ["url", "branches"]);
    }

    #[test]
    fn a_file_skips_groups_that_are_not_remotes() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG)
            .unwrap()
            .with_remote_files(
                Path::new("r.d"),
                vec![remote_file(
                    "a.conf",
                    "[core]\nfsync=false\n\n[ex-ostrya]\nremotes-config-dir=x\n\n\
                     [remote \"x\"]\nurl=https://x\n",
                )],
            )
            .unwrap();
        assert_eq!(cfg.remotes().collect::<Vec<_>>(), ["x"]);
        assert!(cfg.fsync().unwrap());
        assert!(!cfg.keyfile().has_group("ex-ostrya"));
    }

    #[test]
    fn from_keyfile_and_parse_have_no_remote_files() {
        let cfg = RepoConfig::parse(ARCHIVE_CONFIG).unwrap();
        assert!(cfg.remote_files.is_empty());
        let cfg = RepoConfig::from_keyfile(KeyFile::parse(ARCHIVE_CONFIG).unwrap()).unwrap();
        assert!(cfg.remote_files.is_empty());
    }

    /// The verification keys a pull reads its policy from: the two sign-api
    /// switches, the per-engine key sources, and the GPG keyring list.
    #[test]
    fn reads_remote_verification_keys() {
        let text = "[core]\nrepo_version=1\nmode=archive-z2\n\n\
                    [remote \"signed\"]\nurl=https://ex.com/r\nsign-verify=ed25519\n\
                    sign-verify-summary=true\nverification-ed25519-key=AAAA\n\
                    verification-ed25519-file=/etc/keys.ed25519\n\
                    gpgkeypath=/etc/one.gpg;/etc/keys.d\n";
        let cfg = RepoConfig::parse(text).unwrap();
        let remote = cfg.remote("signed").unwrap();
        assert_eq!(
            remote.sign_verify().unwrap(),
            SignVerify::Engines(vec!["ed25519".to_owned()])
        );
        assert_eq!(remote.sign_verify_summary().unwrap(), SignVerify::All);
        assert_eq!(
            remote.verification_key("ed25519").unwrap().as_deref(),
            Some("AAAA")
        );
        assert_eq!(
            remote.verification_file("ed25519").unwrap().as_deref(),
            Some("/etc/keys.ed25519")
        );
        assert_eq!(remote.verification_key("spki").unwrap(), None);
        assert_eq!(
            remote.gpgkeypath().unwrap(),
            vec!["/etc/one.gpg".to_owned(), "/etc/keys.d".to_owned()]
        );

        // The defaults: no sign-api verification and no extra keyring.
        let plain = cfg.remote("signed").unwrap();
        assert!(plain.gpg_verify().unwrap());
        let bare = RepoConfig::parse(
            "[core]\nrepo_version=1\nmode=bare\n\n[remote \"plain\"]\nurl=http://ex/r\n",
        )
        .unwrap();
        let bare = bare.remote("plain").unwrap();
        assert_eq!(bare.sign_verify().unwrap(), SignVerify::Off);
        assert_eq!(bare.sign_verify_summary().unwrap(), SignVerify::Off);
        assert!(bare.gpgkeypath().unwrap().is_empty());
    }

    /// `gpgkeypath` is the raw value split on `;`: no escape is decoded, one
    /// empty entry at the end is removed, and each other empty entry stays.
    #[test]
    fn gpgkeypath_splits_the_raw_value() {
        let cases: &[(&str, &[&str])] = &[
            (r"k\sspace.gpg", &[r"k\sspace.gpg"]),
            (r"\q", &[r"\q"]),
            ("", &[""]),
            (";", &[""]),
            (";a", &["", "a"]),
            ("a;;b", &["a", "", "b"]),
            ("a;", &["a"]),
            ("a;;", &["a", ""]),
            ("a;b", &["a", "b"]),
        ];
        for (value, want) in cases {
            let text = format!(
                "[core]\nrepo_version=1\nmode=bare\n\n\
                 [remote \"r\"]\nurl=http://ex/r\ngpgkeypath={value}\n"
            );
            let cfg = RepoConfig::parse(&text).unwrap();
            assert_eq!(
                cfg.remote("r").unwrap().gpgkeypath().unwrap(),
                *want,
                "gpgkeypath={value}"
            );
        }
    }

    /// `sign-verify` is a boolean or a list of engine names, split on `,` and
    /// `;`, each name taken as written.
    #[test]
    fn parses_the_sign_verify_spellings() {
        assert_eq!(parse_sign_verify(None), SignVerify::Off);
        assert_eq!(parse_sign_verify(Some("true")), SignVerify::All);
        assert_eq!(parse_sign_verify(Some("1")), SignVerify::All);
        assert_eq!(parse_sign_verify(Some("false")), SignVerify::Off);
        assert_eq!(parse_sign_verify(Some("0")), SignVerify::Off);
        assert_eq!(parse_sign_verify(Some("")), SignVerify::Off);
        assert_eq!(
            parse_sign_verify(Some("ed25519")),
            SignVerify::Engines(vec!["ed25519".to_owned()])
        );
        // Both separators, and an empty element dropped.
        assert_eq!(
            parse_sign_verify(Some("ed25519;spki,")),
            SignVerify::Engines(vec!["ed25519".to_owned(), "spki".to_owned()])
        );
        // A name is not trimmed. The `ostree` command also refuses this value.
        assert_eq!(
            parse_sign_verify(Some("ed25519, ed25519")),
            SignVerify::Engines(vec!["ed25519".to_owned(), " ed25519".to_owned()])
        );
    }

    /// The TLS keys from which a pull fills the options of its fetcher.
    #[test]
    fn reads_remote_tls_keys() {
        let text = "[core]\nrepo_version=1\nmode=archive-z2\n\n\
                    [remote \"secure\"]\nurl=https://ex.com/r\ntls-ca-path=/etc/ca.pem\n\
                    tls-client-cert-path=/etc/client.pem\ntls-client-key-path=/etc/client.key\n\
                    tls-permissive=true\n";
        let cfg = RepoConfig::parse(text).unwrap();
        let remote = cfg.remote("secure").unwrap();
        assert_eq!(
            remote.tls_ca_path().unwrap().as_deref(),
            Some("/etc/ca.pem")
        );
        assert_eq!(
            remote.tls_client_cert_path().unwrap().as_deref(),
            Some("/etc/client.pem")
        );
        assert_eq!(
            remote.tls_client_key_path().unwrap().as_deref(),
            Some("/etc/client.key")
        );
        assert!(remote.tls_permissive().unwrap());
    }

    /// The `proxy` key of a remote section, read as written.
    ///
    /// The value keeps its trailing spaces, and the read decodes its escapes.
    /// It is empty when the value is empty or spaces, and absent when the
    /// section does not set it.
    #[test]
    fn reads_remote_proxy_key() {
        let text = "[core]\nrepo_version=1\nmode=archive-z2\n\n\
                    [remote \"set\"]\nurl=http://ex.com/r\n\
                    proxy=http://user:pw@proxy.ex.com:3128\n\n\
                    [remote \"empty\"]\nurl=http://ex.com/r\nproxy=\n\n\
                    [remote \"blank\"]\nurl=http://ex.com/r\nproxy=  \n\n\
                    [remote \"trail\"]\nurl=http://ex.com/r\nproxy=http://p:1  \n\n\
                    [remote \"escape\"]\nurl=http://ex.com/r\nproxy=\\s\n\n\
                    [remote \"plain\"]\nurl=http://ex.com/r\n";
        let cfg = RepoConfig::parse(text).unwrap();
        assert_eq!(
            cfg.remote("set").unwrap().proxy().unwrap().as_deref(),
            Some("http://user:pw@proxy.ex.com:3128")
        );
        assert_eq!(
            cfg.remote("empty").unwrap().proxy().unwrap().as_deref(),
            Some("")
        );
        assert_eq!(
            cfg.remote("blank").unwrap().proxy().unwrap().as_deref(),
            Some("")
        );
        assert_eq!(
            cfg.remote("trail").unwrap().proxy().unwrap().as_deref(),
            Some("http://p:1  ")
        );
        assert_eq!(
            cfg.remote("escape").unwrap().proxy().unwrap().as_deref(),
            Some(" ")
        );
        assert_eq!(cfg.remote("plain").unwrap().proxy().unwrap(), None);
    }

    /// The push keys and the pull keys of ostrya in a remote section. Each key
    /// is read as written, and is absent when the section does not set it.
    #[test]
    fn reads_remote_push_keys() {
        let text = "[core]\nrepo_version=1\nmode=archive-z2\n\n\
                    [remote \"central\"]\nurl=https://ex.com/r\n\
                    push-url=ssh://pusher@ex.com/srv/repo\n\
                    ssh-command=ssh -o BatchMode=yes\n\
                    receive-command=/opt/bin/ostrya receive\n\
                    push-token-file=/etc/push token\n\
                    push-user=alice\n\
                    pull-url=puller@ex.com:srv/repo\n\
                    send-command=/opt/bin/ostrya send -v\n\n\
                    [remote \"plain\"]\nurl=https://ex.com/r\n";
        let cfg = RepoConfig::parse(text).unwrap();
        let remote = cfg.remote("central").unwrap();
        assert_eq!(
            remote.push_url().unwrap().as_deref(),
            Some("ssh://pusher@ex.com/srv/repo")
        );
        assert_eq!(
            remote.ssh_command().unwrap().as_deref(),
            Some("ssh -o BatchMode=yes")
        );
        assert_eq!(
            remote.receive_command().unwrap().as_deref(),
            Some("/opt/bin/ostrya receive")
        );
        assert_eq!(
            remote.push_token_file().unwrap().as_deref(),
            Some("/etc/push token")
        );
        assert_eq!(remote.push_user().unwrap().as_deref(), Some("alice"));
        assert_eq!(
            remote.pull_url().unwrap().as_deref(),
            Some("puller@ex.com:srv/repo")
        );
        assert_eq!(
            remote.send_command().unwrap().as_deref(),
            Some("/opt/bin/ostrya send -v")
        );

        let plain = cfg.remote("plain").unwrap();
        assert_eq!(plain.push_url().unwrap(), None);
        assert_eq!(plain.ssh_command().unwrap(), None);
        assert_eq!(plain.receive_command().unwrap(), None);
        assert_eq!(plain.push_token_file().unwrap(), None);
        assert_eq!(plain.push_user().unwrap(), None);
        assert_eq!(plain.pull_url().unwrap(), None);
        assert_eq!(plain.send_command().unwrap(), None);
    }

    /// The key keeps the order of its ids and drops a repeated id. It needs
    /// no `collection-id`, and refuses an empty list, an empty id, an id that
    /// fails the rule, and the `collection-id` of the remote.
    #[test]
    fn mirrored_collection_ids_reads_the_checked_ids() {
        let ids = |keys: &str| {
            let text = format!("[core]\nrepo_version=1\nmode=archive-z2\n\n[remote \"r\"]\n{keys}");
            RepoConfig::parse(&text)
                .unwrap()
                .remote("r")
                .unwrap()
                .mirrored_collection_ids()
        };
        assert_eq!(ids("url=https://ex.com/r\n").unwrap(), Vec::<String>::new());
        assert_eq!(
            ids("mirrored-collection-ids=org.ex.B;org.ex.A;org.ex.B;\n").unwrap(),
            ["org.ex.B", "org.ex.A"]
        );
        assert_eq!(
            ids("collection-id=org.ex.C\nmirrored-collection-ids=org.ex.A\n").unwrap(),
            ["org.ex.A"]
        );
        for keys in [
            "mirrored-collection-ids=\n",
            "mirrored-collection-ids=;\n",
            "mirrored-collection-ids=org.ex.A;;org.ex.B\n",
            "mirrored-collection-ids=org/ex\n",
            "mirrored-collection-ids=1org.ex\n",
            "collection-id=org.ex.C\nmirrored-collection-ids=org.ex.A;org.ex.C\n",
        ] {
            assert!(
                matches!(ids(keys), Err(Error::InvalidFormat(_))),
                "{keys:?}"
            );
        }
    }

    /// Reads the file that `path` names from the base of
    /// [`KeyPath::locate`] with `repo`, and gives its text and the path of a
    /// message.
    fn read_located(path: &KeyPath, repo: Option<&Repo>) -> (String, PathBuf) {
        use std::io::Read as _;

        let (base, at, shown) = path.locate(repo);
        let fd = crate::repo_fs::open_named(base, &at, crate::repo_fs::Named::File).unwrap();
        let mut text = String::new();
        std::fs::File::from(fd).read_to_string(&mut text).unwrap();
        (text, shown)
    }

    /// A relative path of a key in `config` resolves against the repository
    /// root, and a relative path of a key in a `.conf` file against the
    /// remotes directory, for each form of the directory. No relative path
    /// resolves against the working directory. An absolute path with a `..`
    /// component opens, and a relative path with a `..` component is
    /// refused at the read of the key.
    #[test]
    fn a_relative_key_path_resolves_against_the_base_of_its_source() {
        use std::sync::Arc;

        use crate::repo::RemotesDir;
        use crate::repo_fs::TestDir;
        use crate::{CreateOptions, OpenOptions};

        let dir = TestDir::new("key-path");
        let root = dir.path().join("repo");
        let remotes = dir.path().join("remotes.d");
        let conf = "[remote \"o\"]\nurl=http://h/\ntls-ca-path=k.pem\n";
        let repo = ostrya_rt::block_on(async {
            Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap()
        });
        drop(repo);
        let mut text = std::fs::read_to_string(root.join("config")).unwrap();
        text.push_str(&format!(
            "[remote \"c\"]\nurl=http://h/\ntls-ca-path=k.pem\n\
             [remote \"a\"]\nurl=http://h/\ntls-ca-path={}\n\
             [remote \"p\"]\nurl=http://h/\ntls-ca-path=../k.pem\n",
            root.join("in.d/../k.pem").display()
        ));
        std::fs::write(root.join("config"), text).unwrap();
        std::fs::create_dir(root.join("in.d")).unwrap();
        std::fs::create_dir(&remotes).unwrap();
        std::fs::write(root.join("k.pem"), "root").unwrap();
        std::fs::write(root.join("in.d/k.pem"), "in-repo").unwrap();
        std::fs::write(root.join("in.d/o.conf"), conf).unwrap();
        std::fs::write(remotes.join("k.pem"), "path").unwrap();
        std::fs::write(remotes.join("o.conf"), conf).unwrap();
        let open = |dir: RemotesDir| {
            ostrya_rt::block_on(OpenOptions::new().remotes_dir(dir).open(&root)).unwrap()
        };
        let fd = rustix::fs::open(
            &remotes,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let cases = [
            (RemotesDir::path(&remotes), "path", remotes.join("k.pem")),
            (
                RemotesDir::InRepo("in.d".into()),
                "in-repo",
                PathBuf::from("in.d/k.pem"),
            ),
            (RemotesDir::Fd(Arc::new(fd)), "path", PathBuf::from("k.pem")),
        ];
        for (remotes_dir, text, shown) in cases {
            let repo = open(remotes_dir);
            let path = repo
                .config()
                .remote("o")
                .unwrap()
                .key_path("tls-ca-path")
                .unwrap()
                .unwrap();
            assert_eq!(path.origin, KeyOrigin::RemotesFile);
            assert_eq!(read_located(&path, Some(&repo)), (text.to_owned(), shown));
            let path = repo
                .config()
                .remote("c")
                .unwrap()
                .key_path("tls-ca-path")
                .unwrap()
                .unwrap();
            assert_eq!(path.origin, KeyOrigin::Config);
            assert_eq!(
                read_located(&path, Some(&repo)),
                ("root".to_owned(), PathBuf::from("k.pem"))
            );
        }
        let repo = open(RemotesDir::path(&remotes));
        let absolute = repo.config().remote("a").unwrap();
        let path = absolute.key_path("tls-ca-path").unwrap().unwrap();
        assert_eq!(read_located(&path, Some(&repo)).0, "root");
        let caller = KeyPath::caller(root.join("in.d/k.pem"));
        assert_eq!(read_located(&caller, Some(&repo)).0, "in-repo");
        let parent = repo.config().remote("p").unwrap();
        for result in [
            parent.tls_ca_path(),
            parent.key_path("tls-ca-path").map(|_| None),
        ] {
            assert!(
                matches!(&result, Err(Error::InvalidFormat(m)) if m == "[remote \"p\"] tls-ca-path \
                    ../k.pem has a `..` component, which a relative path in a config cannot have"),
                "{result:?}"
            );
        }
    }

    /// Creates a repository at `root`. Its `config` ends with `sections`, and
    /// its remotes directory `remotes.d` holds the file `o.conf` with the
    /// text `conf`. Returns a handle of the repository for each form of the
    /// remotes directory: a path, a path relative to the repository, and a
    /// descriptor.
    pub(crate) fn repos_with_remotes_file(root: &Path, sections: &str, conf: &str) -> Vec<Repo> {
        use crate::repo::RemotesDir;
        use crate::{CreateOptions, OpenOptions};

        ostrya_rt::block_on(async {
            Repo::create(root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
        });
        let mut text = std::fs::read_to_string(root.join("config")).unwrap();
        text.push_str(sections);
        std::fs::write(root.join("config"), text).unwrap();
        let remotes = root.join("remotes.d");
        std::fs::create_dir(&remotes).unwrap();
        std::fs::write(remotes.join("o.conf"), conf).unwrap();
        let fd = std::os::fd::OwnedFd::from(std::fs::File::open(&remotes).unwrap());
        [
            RemotesDir::path(&remotes),
            RemotesDir::InRepo(PathBuf::from("remotes.d")),
            RemotesDir::from(fd),
        ]
        .into_iter()
        .map(|dir| ostrya_rt::block_on(OpenOptions::new().remotes_dir(dir).open(root)).unwrap())
        .collect()
    }
}

#[cfg(test)]
mod typed_key_tests {
    use std::fmt::Debug;

    use super::*;
    use crate::config::typed::{OutputOf, ValueOf};

    const BASE: &str = "[core]\nrepo_version=1\nmode=bare\n";

    /// Returns the config of `BASE` with the line `line` in the group
    /// `group`. A second `[core]` header merges into the first.
    fn config_with(group: &str, line: &str) -> RepoConfig {
        let text = if line.is_empty() {
            BASE.to_owned()
        } else {
            format!("{BASE}[{group}]\n{line}\n")
        };
        RepoConfig::parse(&text).unwrap()
    }

    /// Checks the reads of the key `K` with the raw value `raw`, which parses
    /// to `want`, and with the key absent, which gives `default`.
    fn check_key<K>(raw: &str, want: ValueOf<K>, default: Option<ValueOf<K>>)
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
        ValueOf<K>: Value + PartialEq + Debug + Clone,
        OutputOf<K>: PartialEq + Debug,
    {
        let group = <<K as SingleKey>::Group as Group>::NAME;
        let name = <K as Key<<K as SingleKey>::Group>>::NAME;
        let set = config_with(group, &format!("{name}={raw}"));
        assert_eq!(set.file_value::<K>().unwrap(), Some(want.clone()), "{name}");
        assert_eq!(
            set.lookup::<K>().unwrap(),
            Some(Lookup::File(want.clone())),
            "{name}"
        );
        assert_eq!(
            set.get::<K>().unwrap(),
            K::output(Some(want.clone())).unwrap(),
            "{name}"
        );
        assert_eq!(ValueOf::<K>::parse(&want.format()), Ok(want), "{name}");

        let absent = config_with(group, "");
        assert_eq!(absent.file_value::<K>().unwrap(), None, "{name}");
        assert_eq!(K::default_value(), default, "{name}");
        assert_eq!(
            absent.lookup::<K>().unwrap(),
            default.clone().map(Lookup::Default),
            "{name}"
        );
        if let Some(default) = default {
            assert_eq!(
                absent.get::<K>().unwrap(),
                K::output(Some(default.clone())).unwrap(),
                "{name}"
            );
            assert_eq!(
                ValueOf::<K>::parse(&default.format()),
                Ok(default),
                "{name}"
            );
        }
    }

    #[test]
    fn the_groups_list_their_keys_in_order() {
        assert_eq!(<repo::Group as Group>::NAME, "core");
        assert_eq!(
            <repo::Group as Group>::KEYS,
            [
                "repo_version",
                "mode",
                "collection-id",
                "fsync",
                "per-object-fsync",
                "locking",
                "lock-timeout-secs",
                "tmp-expiry-secs",
                "tombstone-commits",
                "indexed-deltas",
                "disable-xattrs",
                "default-repo-finders",
                "min-free-space-size",
                "min-free-space-percent",
                "auto-update-summary",
                "add-remotes-config-dir",
            ]
        );
        assert_eq!(<archive::Group as Group>::NAME, "archive");
        assert_eq!(<archive::Group as Group>::KEYS, ["zlib-level"]);
        assert_eq!(<ex_integrity::Group as Group>::NAME, "ex-integrity");
        assert_eq!(
            <ex_integrity::Group as Group>::KEYS,
            ["composefs", "fsverity"]
        );
        assert_eq!(<ex_ostrya::Group as Group>::NAME, "ex-ostrya");
        assert_eq!(
            <ex_ostrya::Group as Group>::KEYS,
            [
                "keep-detached-related",
                "gc-weak-references",
                "remotes-config-dir"
            ]
        );
        for (named, closed) in [
            (
                <repo::Group as Group>::NAMED,
                <repo::Group as Group>::CLOSED,
            ),
            (
                <archive::Group as Group>::NAMED,
                <archive::Group as Group>::CLOSED,
            ),
            (
                <ex_integrity::Group as Group>::NAMED,
                <ex_integrity::Group as Group>::CLOSED,
            ),
            (
                <ex_ostrya::Group as Group>::NAMED,
                <ex_ostrya::Group as Group>::CLOSED,
            ),
        ] {
            assert!(!named);
            assert!(!closed);
        }
    }

    #[test]
    fn each_key_parses_defaults_and_formats() {
        let text = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        check_key::<repo::CollectionId>(
            "org.ex.C",
            CollectionIdValue::try_from("org.ex.C").unwrap(),
            None,
        );
        check_key::<repo::Fsync>("false", false, Some(true));
        check_key::<repo::PerObjectFsync>("1", true, Some(false));
        check_key::<repo::Locking>("0", false, Some(true));
        check_key::<repo::LockTimeoutSecs>(
            "-1",
            LockTimeout::try_from(-1).unwrap(),
            Some(LockTimeout::try_from(300).unwrap()),
        );
        check_key::<repo::TmpExpirySecs>("60", 60, Some(86400));
        check_key::<repo::TombstoneCommits>("true", true, Some(false));
        check_key::<repo::IndexedDeltas>("false", false, Some(true));
        check_key::<repo::DisableXattrs>("true", true, Some(false));
        check_key::<repo::DefaultRepoFinders>(
            "lan;config;",
            text(&["lan", "config"]),
            Some(text(&["config", "mount"])),
        );
        check_key::<repo::MinFreeSpaceSize>(
            "2GB",
            SizeSpec {
                value: 2,
                unit: SizeUnit::Giga,
            },
            None,
        );
        check_key::<repo::MinFreeSpacePercent>(
            "100",
            FreeSpacePercent::try_from(100).unwrap(),
            Some(FreeSpacePercent::try_from(3).unwrap()),
        );
        check_key::<repo::AutoUpdateSummary>("true", true, Some(false));
        check_key::<repo::AddRemotesConfigDir>("false", false, Some(true));
        check_key::<archive::ZlibLevel>("9", 9, Some(6));
        check_key::<ex_integrity::Composefs>("maybe", Tristate::Maybe, Some(Tristate::No));
        check_key::<ex_integrity::Fsverity>("yes", Tristate::Yes, None);
        check_key::<ex_ostrya::KeepDetachedRelated>("false", false, Some(true));
        check_key::<ex_ostrya::GcWeakReferences>(
            "tmp/**;!tmp/keep",
            ReceiveSelector::parse(["tmp/**", "!tmp/keep"]).unwrap(),
            None,
        );
        check_key::<ex_ostrya::RemotesConfigDir>(
            "/etc/r.d",
            RemotesConfigPath::try_from("/etc/r.d").unwrap(),
            None,
        );

        // The required keys of `[core]` are in each config.
        let cfg = RepoConfig::parse(BASE).unwrap();
        assert_eq!(cfg.get::<repo::RepoVersion>().unwrap(), 1);
        assert_eq!(cfg.get::<repo::Mode>().unwrap(), RepoMode::Bare);
        assert_eq!(
            cfg.lookup::<repo::Mode>().unwrap(),
            Some(Lookup::File(RepoMode::Bare))
        );
        assert_eq!(
            <repo::RepoVersion as Key<repo::Group>>::default_value(),
            None
        );
        assert_eq!(<repo::Mode as Key<repo::Group>>::default_value(), None);
    }

    #[test]
    fn the_marker_traits_follow_the_key_table() {
        fn ov<K: Overridable>() {}
        fn st<K: Settable>() {}
        ov::<repo::Fsync>();
        ov::<repo::PerObjectFsync>();
        ov::<repo::LockTimeoutSecs>();
        ov::<repo::TmpExpirySecs>();
        ov::<repo::TombstoneCommits>();
        ov::<repo::IndexedDeltas>();
        ov::<repo::DefaultRepoFinders>();
        ov::<repo::MinFreeSpaceSize>();
        ov::<repo::MinFreeSpacePercent>();
        ov::<repo::AutoUpdateSummary>();
        ov::<repo::AddRemotesConfigDir>();
        ov::<archive::ZlibLevel>();
        ov::<ex_integrity::Composefs>();
        ov::<ex_integrity::Fsverity>();
        ov::<ex_ostrya::KeepDetachedRelated>();
        ov::<ex_ostrya::GcWeakReferences>();
        st::<repo::CollectionId>();
        st::<repo::Fsync>();
        st::<repo::PerObjectFsync>();
        st::<repo::Locking>();
        st::<repo::LockTimeoutSecs>();
        st::<repo::TmpExpirySecs>();
        st::<repo::TombstoneCommits>();
        st::<repo::IndexedDeltas>();
        st::<repo::DisableXattrs>();
        st::<repo::DefaultRepoFinders>();
        st::<repo::MinFreeSpaceSize>();
        st::<repo::MinFreeSpacePercent>();
        st::<repo::AutoUpdateSummary>();
        st::<repo::AddRemotesConfigDir>();
        st::<archive::ZlibLevel>();
        st::<ex_integrity::Composefs>();
        st::<ex_integrity::Fsverity>();
        st::<ex_ostrya::KeepDetachedRelated>();
        st::<ex_ostrya::GcWeakReferences>();
        st::<ex_ostrya::RemotesConfigDir>();
    }

    #[test]
    fn the_marker_lists_follow_the_marker_traits() {
        fn ov<K: Overridable + Key<<K as SingleKey>::Group>>() -> &'static str {
            <K as Key<<K as SingleKey>::Group>>::NAME
        }
        fn st<K: Settable + Key<<K as SingleKey>::Group>>() -> &'static str {
            <K as Key<<K as SingleKey>::Group>>::NAME
        }
        assert_eq!(
            <repo::Group as Group>::OVERRIDABLE,
            [
                ov::<repo::Fsync>(),
                ov::<repo::PerObjectFsync>(),
                ov::<repo::LockTimeoutSecs>(),
                ov::<repo::TmpExpirySecs>(),
                ov::<repo::TombstoneCommits>(),
                ov::<repo::IndexedDeltas>(),
                ov::<repo::DefaultRepoFinders>(),
                ov::<repo::MinFreeSpaceSize>(),
                ov::<repo::MinFreeSpacePercent>(),
                ov::<repo::AutoUpdateSummary>(),
                ov::<repo::AddRemotesConfigDir>(),
            ]
        );
        assert_eq!(
            <repo::Group as Group>::OVERRIDABLE,
            [
                "fsync",
                "per-object-fsync",
                "lock-timeout-secs",
                "tmp-expiry-secs",
                "tombstone-commits",
                "indexed-deltas",
                "default-repo-finders",
                "min-free-space-size",
                "min-free-space-percent",
                "auto-update-summary",
                "add-remotes-config-dir",
            ]
        );
        assert_eq!(
            <archive::Group as Group>::OVERRIDABLE,
            [ov::<archive::ZlibLevel>()]
        );
        assert_eq!(<archive::Group as Group>::OVERRIDABLE, ["zlib-level"]);
        assert_eq!(
            <ex_integrity::Group as Group>::OVERRIDABLE,
            [
                ov::<ex_integrity::Composefs>(),
                ov::<ex_integrity::Fsverity>()
            ]
        );
        assert_eq!(
            <ex_integrity::Group as Group>::OVERRIDABLE,
            ["composefs", "fsverity"]
        );
        assert_eq!(
            <ex_ostrya::Group as Group>::OVERRIDABLE,
            [
                ov::<ex_ostrya::KeepDetachedRelated>(),
                ov::<ex_ostrya::GcWeakReferences>()
            ]
        );
        assert_eq!(
            <ex_ostrya::Group as Group>::OVERRIDABLE,
            ["keep-detached-related", "gc-weak-references"]
        );

        assert_eq!(
            <repo::Group as Group>::SETTABLE,
            [
                st::<repo::CollectionId>(),
                st::<repo::Fsync>(),
                st::<repo::PerObjectFsync>(),
                st::<repo::Locking>(),
                st::<repo::LockTimeoutSecs>(),
                st::<repo::TmpExpirySecs>(),
                st::<repo::TombstoneCommits>(),
                st::<repo::IndexedDeltas>(),
                st::<repo::DisableXattrs>(),
                st::<repo::DefaultRepoFinders>(),
                st::<repo::MinFreeSpaceSize>(),
                st::<repo::MinFreeSpacePercent>(),
                st::<repo::AutoUpdateSummary>(),
                st::<repo::AddRemotesConfigDir>(),
            ]
        );
        // Each key of `[core]` except `repo_version` and `mode`.
        assert_eq!(
            <repo::Group as Group>::SETTABLE,
            &<repo::Group as Group>::KEYS[2..]
        );
        assert_eq!(
            <archive::Group as Group>::SETTABLE,
            [st::<archive::ZlibLevel>()]
        );
        assert_eq!(
            <archive::Group as Group>::SETTABLE,
            <archive::Group as Group>::KEYS
        );
        assert_eq!(
            <ex_integrity::Group as Group>::SETTABLE,
            [
                st::<ex_integrity::Composefs>(),
                st::<ex_integrity::Fsverity>()
            ]
        );
        assert_eq!(
            <ex_integrity::Group as Group>::SETTABLE,
            <ex_integrity::Group as Group>::KEYS
        );
        assert_eq!(
            <ex_ostrya::Group as Group>::SETTABLE,
            [
                st::<ex_ostrya::KeepDetachedRelated>(),
                st::<ex_ostrya::GcWeakReferences>(),
                st::<ex_ostrya::RemotesConfigDir>()
            ]
        );
        assert_eq!(
            <ex_ostrya::Group as Group>::SETTABLE,
            <ex_ostrya::Group as Group>::KEYS
        );

        assert_eq!(<test_single::Group as Group>::OVERRIDABLE, ["jobs"]);
        assert_eq!(<test_single::Group as Group>::SETTABLE, ["name", "jobs"]);
        assert!(<test_named::Group as Group>::OVERRIDABLE.is_empty());
        assert!(<test_named::Group as Group>::SETTABLE.is_empty());
    }

    /// Checks that `typed` and `named` give the same value, or errors of one
    /// variant. An error of [`Error::Core`] has the same text in both. Each
    /// other error of `typed` holds the text of `named`, or equals `text`
    /// when it is given.
    fn same<T: PartialEq + Debug>(
        typed: Result<T>,
        named: Result<T>,
        text: Option<&str>,
        case: &str,
    ) {
        match (typed, named) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{case}"),
            (Err(a), Err(b)) => {
                assert_eq!(
                    std::mem::discriminant(&a),
                    std::mem::discriminant(&b),
                    "{case}: {a} / {b}"
                );
                match (&a, text) {
                    (Error::Core(_), _) => assert_eq!(a.to_string(), b.to_string(), "{case}"),
                    (_, Some(text)) => assert_eq!(a.to_string(), text, "{case}"),
                    (_, None) => assert!(
                        a.to_string()
                            .contains(&b.to_string()["invalid format: ".len()..]),
                        "{case}: {a} / {b}"
                    ),
                }
            }
            (a, b) => panic!("{case}: {a:?} / {b:?}"),
        }
    }

    #[test]
    fn typed_reads_agree_with_the_named_getters() {
        type Bool = fn(&RepoConfig) -> Result<bool>;
        let bools: [(&str, &str, Bool, Bool); 9] = [
            (
                "core",
                "fsync",
                |c| c.get::<repo::Fsync>(),
                RepoConfig::fsync,
            ),
            (
                "core",
                "per-object-fsync",
                |c| c.get::<repo::PerObjectFsync>(),
                RepoConfig::per_object_fsync,
            ),
            (
                "core",
                "locking",
                |c| c.get::<repo::Locking>(),
                RepoConfig::locking,
            ),
            (
                "core",
                "tombstone-commits",
                |c| c.get::<repo::TombstoneCommits>(),
                RepoConfig::tombstone_commits,
            ),
            (
                "core",
                "indexed-deltas",
                |c| c.get::<repo::IndexedDeltas>(),
                RepoConfig::indexed_deltas,
            ),
            (
                "core",
                "disable-xattrs",
                |c| c.get::<repo::DisableXattrs>(),
                RepoConfig::disable_xattrs,
            ),
            (
                "core",
                "auto-update-summary",
                |c| c.get::<repo::AutoUpdateSummary>(),
                RepoConfig::auto_update_summary,
            ),
            (
                "core",
                "add-remotes-config-dir",
                |c| c.get::<repo::AddRemotesConfigDir>(),
                RepoConfig::add_remotes_config_dir,
            ),
            (
                "ex-ostrya",
                "keep-detached-related",
                |c| c.get::<ex_ostrya::KeepDetachedRelated>(),
                RepoConfig::keep_detached_related,
            ),
        ];
        for (group, key, typed, named) in bools {
            for raw in [None, Some("true"), Some("0"), Some("yes"), Some("")] {
                let line = raw.map(|r| format!("{key}={r}")).unwrap_or_default();
                let cfg = config_with(group, &line);
                same(typed(&cfg), named(&cfg), None, &format!("{key}={raw:?}"));
            }
        }

        type Int = fn(&RepoConfig) -> Result<i64>;
        let ints: [(&str, &str, Int, Int); 3] = [
            (
                "core",
                "lock-timeout-secs",
                |c| c.get::<repo::LockTimeoutSecs>().map(LockTimeout::get),
                RepoConfig::lock_timeout_secs,
            ),
            (
                "core",
                "tmp-expiry-secs",
                |c| c.get::<repo::TmpExpirySecs>(),
                RepoConfig::tmp_expiry_secs,
            ),
            (
                "archive",
                "zlib-level",
                |c| c.get::<archive::ZlibLevel>(),
                RepoConfig::zlib_level,
            ),
        ];
        for (group, key, typed, named) in ints {
            for raw in [
                None,
                Some("-1"),
                Some("30"),
                Some("-2"),
                Some("+3"),
                Some("x"),
            ] {
                let line = raw.map(|r| format!("{key}={r}")).unwrap_or_default();
                let cfg = config_with(group, &line);
                same(typed(&cfg), named(&cfg), None, &format!("{key}={raw:?}"));
            }
        }

        for raw in [None, Some("a;b;"), Some(r"a\sb"), Some(r"a\q")] {
            let line = raw
                .map(|r| format!("default-repo-finders={r}"))
                .unwrap_or_default();
            let cfg = config_with("core", &line);
            same(
                cfg.get::<repo::DefaultRepoFinders>(),
                cfg.default_repo_finders(),
                None,
                &format!("default-repo-finders={raw:?}"),
            );
        }

        for (raw, text) in [
            (None, None),
            (Some("0"), None),
            (Some("100"), None),
            (
                Some("101"),
                Some("invalid format: [core] min-free-space-percent 101 is out of the range 0-100"),
            ),
            (
                Some("-1"),
                Some("invalid format: [core] min-free-space-percent -1 is out of the range 0-100"),
            ),
            (Some("x"), None),
        ] {
            let line = raw
                .map(|r| format!("min-free-space-percent={r}"))
                .unwrap_or_default();
            let cfg = config_with("core", &line);
            same(
                cfg.get::<repo::MinFreeSpacePercent>()
                    .map(|p| MinFreeSpace::Percent(p.get())),
                cfg.min_free_space(),
                text,
                &format!("min-free-space-percent={raw:?}"),
            );
        }
        for (raw, text) in [
            ("2GB", None),
            ("1TB", None),
            (
                "5XB",
                Some(
                    "invalid format: [core] min-free-space-size value '5XB' is not of the form \
                     123MB, 123GB, or 123TB",
                ),
            ),
        ] {
            let cfg = config_with("core", &format!("min-free-space-size={raw}"));
            same(
                cfg.get::<repo::MinFreeSpaceSize>()
                    .map(|s| MinFreeSpace::Size(s.unwrap())),
                cfg.min_free_space(),
                text,
                raw,
            );
        }

        for (raw, text) in [
            (None, None),
            (Some("maybe"), None),
            (
                Some("x"),
                Some("invalid format: [ex-integrity] composefs value 'x' is not no, maybe, or yes"),
            ),
            (Some(r"\q"), None),
        ] {
            let line = raw.map(|r| format!("composefs={r}")).unwrap_or_default();
            let cfg = config_with("ex-integrity", &line);
            same(
                cfg.get::<ex_integrity::Composefs>(),
                cfg.composefs(),
                text,
                &format!("composefs={raw:?}"),
            );
        }
        for (raw, text) in [
            ("yes", None),
            (
                "true",
                Some(
                    "invalid format: [ex-integrity] fsverity value 'true' is not no, maybe, or yes",
                ),
            ),
            (r"\q", None),
        ] {
            let cfg = config_with("ex-integrity", &format!("fsverity={raw}"));
            same(
                cfg.get::<ex_integrity::Fsverity>()
                    .map(|v| v.expect("the key is set")),
                cfg.fsverity(),
                text,
                raw,
            );
        }
        assert_eq!(
            config_with("ex-integrity", "")
                .get::<ex_integrity::Fsverity>()
                .unwrap(),
            None
        );

        for (raw, text) in [
            (None, None),
            (Some("tmp/**;!tmp/keep;"), None),
            (
                Some("tmp/**;r*:x"),
                Some(
                    "invalid format: [ex-ostrya] gc-weak-references holds a malformed entry: \
                     malformed receive pattern 'r*:x': a remote part is one remote or '*'",
                ),
            ),
            (Some(r"a\q"), None),
        ] {
            let line = raw
                .map(|r| format!("gc-weak-references={r}"))
                .unwrap_or_default();
            let cfg = config_with("ex-ostrya", &line);
            same(
                cfg.get::<ex_ostrya::GcWeakReferences>(),
                cfg.gc_weak_references(),
                text,
                &format!("gc-weak-references={raw:?}"),
            );
        }

        for raw in [None, Some("org.ex.C"), Some(r"org\q")] {
            let line = raw
                .map(|r| format!("collection-id={r}"))
                .unwrap_or_default();
            let text = format!("{BASE}{line}\n");
            match RepoConfig::parse(&text) {
                Ok(cfg) => assert_eq!(
                    cfg.get::<repo::CollectionId>()
                        .unwrap()
                        .as_ref()
                        .map(CollectionIdValue::as_str),
                    cfg.collection_id(),
                    "{raw:?}"
                ),
                Err(err) => {
                    let mut kf = KeyFile::parse(BASE).unwrap();
                    kf.set_value(CORE, "collection-id", raw.unwrap()).unwrap();
                    let cfg_err = typed_read_of(kf);
                    assert_eq!(cfg_err, err.to_string(), "{raw:?}");
                }
            }
        }

        let cfg = RepoConfig::parse(BASE).unwrap();
        assert_eq!(cfg.get::<repo::Mode>().unwrap(), cfg.mode());
        assert_eq!(cfg.get::<repo::RepoVersion>().unwrap(), cfg.repo_version());

        for raw in [
            "/etc/r.d",
            "r.d",
            "",
            "a\0b",
            "../r.d",
            "/etc/../r.d",
            r"\q",
        ] {
            let cfg = config_with("ex-ostrya", &format!("remotes-config-dir={raw}"));
            same(
                cfg.get::<ex_ostrya::RemotesConfigDir>()
                    .map(|p| p.map(|p| p.as_path().to_path_buf())),
                crate::remotes_dir::from_key(&cfg).map(|dir| {
                    dir.map(|dir| match dir {
                        crate::repo::RemotesDir::Path(p) | crate::repo::RemotesDir::InRepo(p) => p,
                        crate::repo::RemotesDir::Fd(_) => unreachable!(),
                    })
                }),
                None,
                raw,
            );
        }
    }

    /// Returns the text of the error of a typed read of `collection-id` in
    /// the document `kf`, which [`RepoConfig::from_keyfile`] refuses.
    fn typed_read_of(kf: KeyFile) -> String {
        let raw = kf.get_value(CORE, "collection-id").unwrap();
        let err = <CollectionIdValue as Value>::parse(raw).unwrap_err();
        value::value_error(CORE, "collection-id", raw, err).to_string()
    }

    #[test]
    fn collection_id_refuses_an_id_that_fails_the_rule() {
        let cfg = config_with("core", "collection-id=a b");
        assert_eq!(cfg.collection_id(), Some("a b"));
        assert_eq!(
            cfg.get::<repo::CollectionId>().unwrap_err().to_string(),
            "invalid format: [core] collection-id value 'a b' is not a valid collection id"
        );
    }

    crate::config_group! {
        /// A single group of a test.
        pub group test_single = "ex-test" {
            Name: Option<String> = "name";
            Jobs: u32 = "jobs", default 4, overridable;
            Strict: bool = "strict", default false, fixed;
        }
    }

    crate::config_group! {
        /// A named group of a test.
        pub group test_named = named "ex-test n", closed {
            Arch: String = "arch", required;
            Tags: Vec<String> = "tags", default Vec::new();
            Next: Option<GroupRef<test_named::Group>> = "next";
        }
    }

    #[test]
    fn a_user_group_reads_its_sections() {
        let text = format!(
            "{BASE}[ex-test]\njobs=8\n\
             [ex-test n \"b\"]\narch=arm64\nnext=a\n\
             [remote \"o\"]\nurl=http://o/\n\
             [ex-test n \"a\"]\narch=amd64\ntags=x;y;\n\
             [ex-test n \"c\"]\ntags=z\n\
             [ex-test nx \"d\"]\narch=amd64\n"
        );
        let cfg = RepoConfig::parse(&text).unwrap();
        assert_eq!(cfg.get::<test_single::Jobs>().unwrap(), 8);
        assert_eq!(cfg.get::<test_single::Name>().unwrap(), None);
        assert!(!cfg.get::<test_single::Strict>().unwrap());

        let names: Vec<_> = cfg
            .sections::<test_named::Group>()
            .map(|s| s.name().to_owned())
            .collect();
        assert_eq!(names, ["b", "a", "c"]);
        assert!(cfg.section::<test_named::Group>("absent").is_none());
        let b = cfg.section::<test_named::Group>("b").unwrap();
        assert_eq!(b.name(), "b");
        assert_eq!(b.get::<test_named::Arch>().unwrap(), "arm64");
        assert_eq!(b.get::<test_named::Tags>().unwrap(), Vec::<String>::new());
        assert_eq!(
            b.lookup::<test_named::Tags>().unwrap(),
            Some(Lookup::Default(Vec::new()))
        );
        assert_eq!(b.file_value::<test_named::Tags>().unwrap(), None);
        let next = b.get::<test_named::Next>().unwrap().unwrap();
        assert_eq!(next, GroupRef::new("a").unwrap());
        let a = cfg.resolve(&next).unwrap();
        assert_eq!(a.get::<test_named::Tags>().unwrap(), ["x", "y"]);
        assert_eq!(a.get::<test_named::Next>().unwrap(), None);

        let err = cfg
            .resolve(&GroupRef::<test_named::Group>::new("z").unwrap())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid format: the config has no [ex-test n \"z\"] group"
        );
        let c = cfg.section::<test_named::Group>("c").unwrap();
        assert_eq!(
            c.get::<test_named::Arch>().unwrap_err().to_string(),
            "invalid format: [ex-test n \"c\"] has no arch"
        );
        assert_eq!(c.lookup::<test_named::Arch>().unwrap(), None);
        const { assert!(<test_named::Group as Group>::CLOSED) };
        const { assert!(<test_named::Group as Group>::NAMED) };
        assert_eq!(<test_named::Group as Group>::KEYS, ["arch", "tags", "next"]);
    }

    #[test]
    fn a_typed_read_names_the_group_header_in_an_error() {
        let text = format!(
            "{BASE}[ex-test]\njobs=-1\n[ex-test n \"a\"]\narch=amd64\nnext=\n\
             [ex-test n \"b\"]\narch=\\q\n"
        );
        let cfg = RepoConfig::parse(&text).unwrap();
        assert_eq!(
            cfg.get::<test_single::Jobs>().unwrap_err().to_string(),
            "invalid format: [ex-test] jobs -1 is out of the range 0-4294967295"
        );
        let a = cfg.section::<test_named::Group>("a").unwrap();
        assert_eq!(
            a.get::<test_named::Next>().unwrap_err().to_string(),
            "invalid format: [ex-test n \"a\"] next is empty"
        );
        let b = cfg.section::<test_named::Group>("b").unwrap();
        assert_eq!(
            b.get::<test_named::Arch>().unwrap_err().to_string(),
            r"keyfile: invalid escape '\q'"
        );
        // A typed read of a boolean names the group header.
        crate::config_group! {
            pub group flags = named "ex-flags" {
                On: Option<bool> = "on";
            }
        }
        let cfg = RepoConfig::parse(&format!("{BASE}[ex-flags \"s\"]\non=x\n")).unwrap();
        assert_eq!(
            cfg.section::<flags::Group>("s")
                .unwrap()
                .get::<flags::On>()
                .unwrap_err()
                .to_string(),
            "keyfile: value 'x' for ex-flags \"s\".on is not a boolean"
        );
    }

    #[test]
    fn config_edit_sets_and_removes_keys() {
        let mut kf = KeyFile::parse(&format!("{BASE}fsync=true\n")).unwrap();
        let mut edit = ConfigEdit::new(&mut kf);
        edit.set::<repo::Fsync>(false).unwrap();
        edit.set::<repo::Locking>(false).unwrap();
        edit.set::<archive::ZlibLevel>(9).unwrap();
        edit.set::<ex_ostrya::RemotesConfigDir>(RemotesConfigPath::try_from(" r.d").unwrap())
            .unwrap();
        assert!(edit.remove::<repo::Locking>());
        assert!(!edit.remove::<repo::Locking>());
        edit.set::<test_single::Name>("  x".to_owned()).unwrap();
        assert_eq!(
            kf.to_string(),
            "[core]\nrepo_version=1\nmode=bare\nfsync=false\n\n\
             [archive]\nzlib-level=9\n\n\
             [ex-ostrya]\nremotes-config-dir=\\sr.d\n\n\
             [ex-test]\nname=\\s\\sx\n"
        );
        let cfg = RepoConfig::from_keyfile(kf.clone()).unwrap();
        assert!(!cfg.get::<repo::Fsync>().unwrap());
        assert_eq!(cfg.get::<archive::ZlibLevel>().unwrap(), 9);
        assert_eq!(
            cfg.get::<test_single::Name>().unwrap().as_deref(),
            Some("  x")
        );
        assert_eq!(
            cfg.get::<ex_ostrya::RemotesConfigDir>()
                .unwrap()
                .unwrap()
                .as_str(),
            " r.d"
        );

        let mut edit = ConfigEdit::new(&mut kf);
        edit.keyfile_mut().set_value("core", "other", "1").unwrap();
        assert_eq!(kf.get_value("core", "other"), Some("1"));
    }

    #[test]
    fn config_edit_writes_sections() {
        let mut kf = KeyFile::parse(BASE).unwrap();
        let mut edit = ConfigEdit::new(&mut kf);
        let mut section = edit.section_mut::<test_named::Group>("n").unwrap();
        assert_eq!(section.name(), "n");
        section.set::<test_named::Arch>("amd64".to_owned()).unwrap();
        section
            .set::<test_named::Next>(GroupRef::new("m").unwrap())
            .unwrap();
        assert!(section.remove::<test_named::Next>());
        assert!(!section.remove::<test_named::Next>());
        assert!(edit.section_mut::<test_named::Group>("unused").is_ok());
        for bad in ["", "a]b", "a[b", "a\"b", "a\nb"] {
            assert!(
                matches!(
                    edit.section_mut::<test_named::Group>(bad),
                    Err(Error::InvalidInput(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            kf.to_string(),
            "[core]\nrepo_version=1\nmode=bare\n\n[ex-test n \"n\"]\narch=amd64\n"
        );
        let mut edit = ConfigEdit::new(&mut kf);
        assert!(edit.remove_section::<test_named::Group>("n"));
        assert!(!edit.remove_section::<test_named::Group>("n"));
        assert_eq!(kf.to_string(), BASE);
    }

    #[test]
    fn config_edit_escapes_a_value_and_refuses_a_quote_in_a_section_name() {
        let mut kf = KeyFile::parse(BASE).unwrap();
        let before = kf.clone();
        let mut edit = ConfigEdit::new(&mut kf);
        let mut section = edit.section_mut::<test_named::Group>("n").unwrap();
        // `format` of a `String` escapes a line break, so a value with one
        // is written.
        section.set::<test_named::Arch>("a\nb".to_owned()).unwrap();
        assert_eq!(kf.get_value("ex-test n \"n\"", "arch"), Some("a\\nb"));
        let mut kf = before.clone();
        let mut edit = ConfigEdit::new(&mut kf);
        let err = edit.section_mut::<test_named::Group>("x\"y").err().unwrap();
        assert_eq!(
            err.to_string(),
            "invalid input: the section name \"x\\\"y\" of a [ex-test n \"NAME\"] group holds \
             '[', ']', '\"', or a line break"
        );
        assert_eq!(kf.to_string(), before.to_string());
    }

    #[test]
    fn a_section_name_is_not_empty_and_holds_no_quote() {
        crate::config_group! {
            pub group h = named "ex-h" {
                X: Option<String> = "x";
            }
        }
        let cfg = RepoConfig::parse(&format!(
            "{BASE}[ex-h \"\"]\nx=1\n[ex-h \"a\" \"b\"]\nx=2\n[ex-h \"c\"]\nx=3\n"
        ))
        .unwrap();
        assert!(cfg.keyfile().has_group("ex-h \"\""));
        assert!(cfg.keyfile().has_group("ex-h \"a\" \"b\""));
        let names: Vec<_> = cfg
            .sections::<h::Group>()
            .map(|s| s.name().to_owned())
            .collect();
        assert_eq!(names, ["c"]);
        assert!(cfg.section::<h::Group>("").is_none());
        assert!(cfg.section::<h::Group>("a\" \"b").is_none());
        assert_eq!(
            cfg.section::<h::Group>("c")
                .unwrap()
                .get::<h::X>()
                .unwrap()
                .as_deref(),
            Some("3")
        );
        assert!(GroupRef::<h::Group>::new("").is_err());
        let err = cfg
            .resolve(&GroupRef::<h::Group>::new("a\" \"b").unwrap())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "invalid format: the config has no [ex-h \"a\" \"b\"] group"
        );
    }

    #[test]
    fn group_ref_new_refuses_an_empty_name() {
        assert_eq!(
            GroupRef::<test_named::Group>::new("").unwrap_err(),
            <GroupRef<test_named::Group> as Value>::parse("").unwrap_err()
        );
        assert_eq!(
            GroupRef::<test_named::Group>::new("")
                .unwrap_err()
                .to_string(),
            "is empty"
        );
        assert_eq!(GroupRef::<test_named::Group>::new("a").unwrap().name(), "a");
    }
}
