//! The value types of the keys of the port and the reference to a section
//! of a named group.

use std::collections::HashSet;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::path::{Component, Path};

use super::{
    Group, Value, ValueError, decode_integer, decode_string, decode_string_list, encode_bool,
    encode_integer, encode_string, encode_string_list,
};

/// A reference to one section of the named group `G`, by the name of the
/// section.
///
/// The value of a key that names another group has this type.
/// `RepoConfig::resolve` gives the section. The text form is the name of
/// the section, which is not empty.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::GroupRef;
///
/// ostrya_core::config_group! {
///     pub group image = named "ex-image" {
///         Arch: Option<String> = "arch";
///     }
/// }
///
/// let base = GroupRef::<image::Group>::new("base").unwrap();
/// assert_eq!(base.name(), "base");
/// assert!(GroupRef::<image::Group>::new("").is_err());
/// ```
pub struct GroupRef<G: Group> {
    name: String,
    group: PhantomData<fn() -> G>,
}

impl<G: Group> GroupRef<G> {
    /// Returns a reference to the section `name`.
    ///
    /// # Errors
    ///
    /// A [`ValueError`] with the text `is empty` if `name` is empty.
    /// [`Value::parse`] gives the same error for an empty name.
    pub fn new(name: impl Into<String>) -> std::result::Result<GroupRef<G>, ValueError> {
        let name = name.into();
        if name.is_empty() {
            return Err(ValueError::new("is empty"));
        }
        Ok(GroupRef {
            name,
            group: PhantomData,
        })
    }

    /// Returns the name of the section.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl<G: Group> Clone for GroupRef<G> {
    fn clone(&self) -> GroupRef<G> {
        GroupRef {
            name: self.name.clone(),
            group: PhantomData,
        }
    }
}

impl<G: Group> std::fmt::Debug for GroupRef<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupRef")
            .field("group", &G::NAME)
            .field("name", &self.name)
            .finish()
    }
}

impl<G: Group> PartialEq for GroupRef<G> {
    fn eq(&self, other: &GroupRef<G>) -> bool {
        self.name == other.name
    }
}

impl<G: Group> Eq for GroupRef<G> {}

impl<G: Group> std::hash::Hash for GroupRef<G> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

/// The text is decoded, and is the name of a section. An empty name is
/// refused.
impl<G: Group> Value for GroupRef<G> {
    fn parse(raw: &str) -> std::result::Result<GroupRef<G>, ValueError> {
        GroupRef::new(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.name)
    }
}

/// Returns `true` if `path` is relative and has a `..` component. A path of
/// a key or of a caller cannot have such a component.
///
/// The function reads `path` with the path rules of the target platform.
#[doc(hidden)]
pub fn relative_with_parent(path: &Path) -> bool {
    path.is_relative() && path.components().any(|c| c == Component::ParentDir)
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
/// `0`), or a key-file list of engine names. A `;` alone separates the
/// names, and `\;` is a `;` in a name. A `;` after the last name adds no
/// name.
///
/// Each name is used as written. A `,` and a space stay in a name, and an
/// empty name before the last `;` stays in the list. No engine has the name
/// `ed25519,spki`, the name ` ed25519` of `ed25519; ed25519`, or the empty
/// first name of `;ed25519`. A pull refuses a name that no engine has. The
/// `ostree` command also refuses these values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignVerify {
    /// No sign-api verification: the key is absent, empty, `false`, or `0`.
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

/// Parses a `min-free-space-size` value with the pattern `^([0-9]+)(G|M|T)B$`.
pub(crate) fn parse_size(raw: &str) -> Option<SizeSpec> {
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

/// The text is `no`, `maybe`, or `yes`, after the decode of the escape
/// sequences.
impl Value for Tristate {
    fn parse(raw: &str) -> Result<Tristate, ValueError> {
        let value = decode_string(raw)?;
        match value.as_str() {
            "no" => Ok(Tristate::No),
            "maybe" => Ok(Tristate::Maybe),
            "yes" => Ok(Tristate::Yes),
            _ => Err(ValueError::new(format!(
                "value '{value}' is not no, maybe, or yes"
            ))),
        }
    }

    fn format(&self) -> String {
        match self {
            Tristate::No => "no",
            Tristate::Maybe => "maybe",
            Tristate::Yes => "yes",
        }
        .to_owned()
    }
}

/// The text is read as the `sign-verify` key of a remote reads it. The text
/// `true` or `1` gives [`SignVerify::All`], and `false`, `0`, or the empty
/// text gives [`SignVerify::Off`]. Each other text is read as
/// [`decode_string_list`] reads it, and gives [`SignVerify::Engines`]. Each
/// text is a value, so `parse` refuses only a malformed escape sequence.
///
/// [`SignVerify::Off`] gives `false`, [`SignVerify::All`] gives `true`, and
/// [`SignVerify::Engines`] gives the names as [`encode_string_list`] writes
/// them, with a `;` after each name. Thus `parse` of the text of `format`
/// gives the same value again, also for a list of one name such as `true` or
/// `0`, a name with a `;`, and an empty name. The one exception is an empty
/// list of engines: it gives the empty text, which parses as
/// [`SignVerify::Off`].
impl Value for SignVerify {
    fn parse(raw: &str) -> Result<SignVerify, ValueError> {
        // No escape sequence decodes to a letter or a digit, so the decoded
        // text is a boolean only when the raw text is.
        match raw {
            "true" | "1" => return Ok(SignVerify::All),
            "false" | "0" => return Ok(SignVerify::Off),
            _ => {}
        }
        let names = decode_string_list(raw)?;
        if names.is_empty() {
            return Ok(SignVerify::Off);
        }
        Ok(SignVerify::Engines(names))
    }

    fn format(&self) -> String {
        match self {
            SignVerify::Off => encode_bool(false),
            SignVerify::All => encode_bool(true),
            SignVerify::Engines(names) => encode_string_list(names),
        }
    }
}

/// The text is read as written, with no decode, and matches
/// `^([0-9]+)(G|M|T)B$`. The `ostree` command reads the value in the same
/// way.
impl Value for SizeSpec {
    fn parse(raw: &str) -> Result<SizeSpec, ValueError> {
        parse_size(raw).ok_or_else(|| {
            ValueError::new(format!(
                "value '{raw}' is not of the form 123MB, 123GB, or 123TB"
            ))
        })
    }

    fn format(&self) -> String {
        let unit = match self.unit {
            SizeUnit::Mega => "MB",
            SizeUnit::Giga => "GB",
            SizeUnit::Tera => "TB",
        };
        format!("{}{unit}", self.value)
    }
}

/// The value of `[core] lock-timeout-secs`: a number of seconds, `-1` or
/// more.
///
/// The value `-1` means no limit. A value less than `-1` cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::LockTimeout;
///
/// assert_eq!(LockTimeout::try_from(-1).unwrap().get(), -1);
/// assert!(LockTimeout::try_from(-2).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockTimeout {
    secs: i64,
}

impl LockTimeout {
    /// Returns the value for a built-in default. The value must be `-1` or
    /// more.
    pub(crate) const fn new_const(secs: i64) -> LockTimeout {
        assert!(secs >= -1);
        LockTimeout { secs }
    }

    /// Returns the number of seconds, or `-1` for no limit.
    pub fn get(self) -> i64 {
        self.secs
    }
}

impl TryFrom<i64> for LockTimeout {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `secs` is less than `-1`.
    fn try_from(secs: i64) -> Result<LockTimeout, ValueError> {
        if secs < -1 {
            return Err(ValueError::new(format!("{secs} is below -1")));
        }
        Ok(LockTimeout { secs })
    }
}

impl Value for LockTimeout {
    fn parse(raw: &str) -> Result<LockTimeout, ValueError> {
        LockTimeout::try_from(decode_integer(raw)?)
    }

    fn format(&self) -> String {
        encode_integer(self.secs)
    }
}

/// The value of `[core] min-free-space-percent`: a percentage from `0` to
/// `100`.
///
/// A value outside the range cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::FreeSpacePercent;
///
/// assert_eq!(FreeSpacePercent::try_from(100).unwrap().get(), 100);
/// assert!(FreeSpacePercent::try_from(101).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FreeSpacePercent {
    percent: u32,
}

impl FreeSpacePercent {
    /// Returns the value for a built-in default. The value must be in the
    /// range `0` to `100`.
    pub(crate) const fn new_const(percent: u32) -> FreeSpacePercent {
        assert!(percent <= 100);
        FreeSpacePercent { percent }
    }

    /// Returns the percentage.
    pub fn get(self) -> u32 {
        self.percent
    }
}

impl TryFrom<i64> for FreeSpacePercent {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `percent` is outside the range `0` to `100`.
    fn try_from(percent: i64) -> Result<FreeSpacePercent, ValueError> {
        match u32::try_from(percent) {
            Ok(percent) if percent <= 100 => Ok(FreeSpacePercent { percent }),
            _ => Err(ValueError::new(format!(
                "{percent} is out of the range 0-100"
            ))),
        }
    }
}

impl Value for FreeSpacePercent {
    fn parse(raw: &str) -> Result<FreeSpacePercent, ValueError> {
        FreeSpacePercent::try_from(decode_integer(raw)?)
    }

    fn format(&self) -> String {
        encode_integer(i64::from(self.percent))
    }
}

/// The value of `[core] collection-id`: a collection id that passes
/// [`is_valid_collection_id`](crate::is_valid_collection_id).
///
/// An id that fails the rule cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::CollectionIdValue;
///
/// let id = CollectionIdValue::try_from("org.example.Os").unwrap();
/// assert_eq!(id.as_str(), "org.example.Os");
/// assert!(CollectionIdValue::try_from("a b").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CollectionIdValue {
    id: String,
}

impl CollectionIdValue {
    /// Returns the id.
    pub fn as_str(&self) -> &str {
        &self.id
    }

    /// Returns the id by value.
    pub fn into_string(self) -> String {
        self.id
    }
}

impl TryFrom<String> for CollectionIdValue {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `id` fails the collection-id rule.
    fn try_from(id: String) -> Result<CollectionIdValue, ValueError> {
        if !crate::is_valid_collection_id(&id) {
            return Err(ValueError::new(format!(
                "value '{id}' is not a valid collection id"
            )));
        }
        Ok(CollectionIdValue { id })
    }
}

impl TryFrom<&str> for CollectionIdValue {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `id` fails the collection-id rule.
    fn try_from(id: &str) -> Result<CollectionIdValue, ValueError> {
        CollectionIdValue::try_from(id.to_owned())
    }
}

impl Value for CollectionIdValue {
    fn parse(raw: &str) -> Result<CollectionIdValue, ValueError> {
        CollectionIdValue::try_from(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.id)
    }
}

/// The value of `[ex-ostrya] remotes-config-dir`: the path of the remotes
/// directory, as the key holds it.
///
/// The path is not empty and holds no NUL byte. A relative path has no `..`
/// component, and it names a directory relative to the repository. A path
/// that breaks a rule cannot be built. The check of a relative path and of a
/// `..` component follows the path rules of the target platform.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::RemotesConfigPath;
///
/// assert!(RemotesConfigPath::try_from("/etc/ostree/remotes.d").is_ok());
/// # #[cfg(unix)]
/// assert!(RemotesConfigPath::try_from("/etc/../remotes.d").is_ok());
/// assert!(RemotesConfigPath::try_from("../remotes.d").is_err());
/// assert!(RemotesConfigPath::try_from("").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemotesConfigPath {
    path: String,
}

impl RemotesConfigPath {
    /// Returns the path as text.
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Returns the path.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.path)
    }
}

impl TryFrom<String> for RemotesConfigPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is empty, holds a NUL byte, or is a
    /// relative path with a `..` component.
    fn try_from(path: String) -> Result<RemotesConfigPath, ValueError> {
        if path.is_empty() {
            return Err(ValueError::new("is empty"));
        }
        if path.contains('\0') {
            return Err(ValueError::new("holds a NUL byte"));
        }
        let value = Path::new(&path);
        if value.is_relative() && value.components().any(|c| c == Component::ParentDir) {
            return Err(ValueError::new(format!(
                "{path} has a `..` component, which a relative path in a config cannot have"
            )));
        }
        Ok(RemotesConfigPath { path })
    }
}

impl TryFrom<&str> for RemotesConfigPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is empty, holds a NUL byte, or is a
    /// relative path with a `..` component.
    fn try_from(path: &str) -> Result<RemotesConfigPath, ValueError> {
        RemotesConfigPath::try_from(path.to_owned())
    }
}

impl Value for RemotesConfigPath {
    fn parse(raw: &str) -> Result<RemotesConfigPath, ValueError> {
        RemotesConfigPath::try_from(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.path)
    }
}

/// Refuses `path`, a path of a config, if it is a relative path with a `..`
/// component.
pub(crate) fn check_config_path(path: &str) -> Result<(), ValueError> {
    if relative_with_parent(Path::new(path)) {
        return Err(ValueError::new(format!(
            "{path} has a `..` component, which a relative path in a config cannot have"
        )));
    }
    Ok(())
}

/// The value of a key that names a file, as the key holds it.
///
/// The path can be empty. A relative path has no `..` component. A path
/// that breaks the rule cannot be built. The code that reads the file
/// resolves a relative path, by the rules of `config::remote`, "Paths".
/// The check of a relative path and of a `..` component follows
/// the path rules of the target platform.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::ConfigPath;
///
/// assert!(ConfigPath::try_from("/etc/ca.pem").is_ok());
/// # #[cfg(unix)]
/// assert!(ConfigPath::try_from("/etc/../ca.pem").is_ok());
/// assert!(ConfigPath::try_from("").is_ok());
/// assert!(ConfigPath::try_from("../ca.pem").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfigPath {
    path: String,
}

impl ConfigPath {
    /// Returns the path as text.
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Returns the path.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.path)
    }

    /// Returns the path as text by value.
    pub fn into_string(self) -> String {
        self.path
    }
}

impl TryFrom<String> for ConfigPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is a relative path with a `..` component.
    fn try_from(path: String) -> Result<ConfigPath, ValueError> {
        check_config_path(&path)?;
        Ok(ConfigPath { path })
    }
}

impl TryFrom<&str> for ConfigPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is a relative path with a `..` component.
    fn try_from(path: &str) -> Result<ConfigPath, ValueError> {
        ConfigPath::try_from(path.to_owned())
    }
}

/// The text is decoded, and then checked as [`ConfigPath::try_from`] checks
/// it.
impl Value for ConfigPath {
    fn parse(raw: &str) -> Result<ConfigPath, ValueError> {
        ConfigPath::try_from(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.path)
    }
}

/// The value of the key `gpgkeypath`: the list of the GPG keyrings that a
/// remote or a trust group trusts.
///
/// `remote::GpgKeyPath` states the rules of the list. A list is the result of
/// [`Value::parse`] or the empty list of [`Default`].
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{KeyringPaths, Value};
///
/// let paths = KeyringPaths::parse(r"/etc/one.gpg;k\s.gpg;").unwrap();
/// assert_eq!(paths.entries(), ["/etc/one.gpg", r"k\s.gpg"]);
/// assert!(KeyringPaths::parse("../k.gpg").is_err());
/// assert!(KeyringPaths::default().entries().is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct KeyringPaths {
    entries: Vec<String>,
}

impl KeyringPaths {
    /// Returns the entries, in the order of the value.
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// Returns the entries by value.
    pub fn into_entries(self) -> Vec<String> {
        self.entries
    }
}

/// The text is read as written, with no decode. A `;` separates the
/// entries. The parse removes one empty entry at the end of the list and
/// keeps each other empty entry, so an empty text gives one empty entry.
/// The parse refuses an entry that is a relative path with a `..`
/// component. The check of a relative path and of a `..` component follows
/// the path rules of the target platform.
///
/// `format` joins the entries with `;`, and adds a `;` if the list has more
/// than one entry and its last entry is empty. The empty list gives the
/// empty text, which parses as one empty entry.
impl Value for KeyringPaths {
    fn parse(raw: &str) -> Result<KeyringPaths, ValueError> {
        let mut entries: Vec<String> = raw.split(';').map(str::to_owned).collect();
        if entries.len() > 1 && entries.last().is_some_and(String::is_empty) {
            entries.pop();
        }
        for entry in &entries {
            check_config_path(entry)?;
        }
        Ok(KeyringPaths { entries })
    }

    fn format(&self) -> String {
        let mut text = self.entries.join(";");
        if self.entries.len() > 1 && self.entries.last().is_some_and(String::is_empty) {
            text.push(';');
        }
        text
    }
}

/// The value of the key `mirrored-collection-ids`: a list of collection
/// ids that is not empty.
///
/// Each id passes [`is_valid_collection_id`](crate::is_valid_collection_id),
/// and each id occurs one time. A list that breaks a rule cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{CollectionIdList, Value};
///
/// let ids = CollectionIdList::parse("org.ex.B;org.ex.A;org.ex.B;").unwrap();
/// assert_eq!(ids.ids(), ["org.ex.B", "org.ex.A"]);
/// assert!(CollectionIdList::parse("").is_err());
/// assert!(CollectionIdList::parse("org/ex").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CollectionIdList {
    ids: Vec<String>,
}

impl CollectionIdList {
    /// Returns the ids, in the order of the value.
    pub fn ids(&self) -> &[String] {
        &self.ids
    }

    /// Returns the ids by value.
    pub fn into_ids(self) -> Vec<String> {
        self.ids
    }
}

impl TryFrom<Vec<String>> for CollectionIdList {
    type Error = ValueError;

    /// Keeps the first copy of an id that occurs again.
    ///
    /// # Errors
    ///
    /// A [`ValueError`] if `ids` is empty, or if an id fails the
    /// collection-id rule.
    fn try_from(ids: Vec<String>) -> Result<CollectionIdList, ValueError> {
        if ids.is_empty() {
            return Err(ValueError::new("holds no collection id"));
        }
        let mut seen = HashSet::with_capacity(ids.len());
        let mut out: Vec<String> = Vec::with_capacity(ids.len());
        for id in ids {
            if !crate::is_valid_collection_id(&id) {
                return Err(ValueError::new(format!(
                    "holds the invalid collection id '{id}'"
                )));
            }
            if seen.insert(id.clone()) {
                out.push(id);
            }
        }
        Ok(CollectionIdList { ids: out })
    }
}

/// The text is a `;` list with the escape sequences of a key file. The
/// list is decoded, and then checked as [`CollectionIdList::try_from`]
/// checks it.
impl Value for CollectionIdList {
    fn parse(raw: &str) -> Result<CollectionIdList, ValueError> {
        CollectionIdList::try_from(decode_string_list(raw)?)
    }

    fn format(&self) -> String {
        encode_string_list(&self.ids)
    }
}

/// The value of `[ex-ostrya server] listen`: a list of socket addresses
/// that is not empty.
///
/// Each item is `ADDR:PORT`, an IP address and a port. An IPv6 address is
/// written in brackets, for example `[::1]:8080`. A host name is not an
/// item. An empty list cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{ListenAddrs, Value};
///
/// let addrs = ListenAddrs::parse("127.0.0.1:8080;[::1]:8080")?;
/// assert_eq!(addrs.addrs().len(), 2);
/// assert_eq!(addrs.format(), "127.0.0.1:8080;[::1]:8080;");
/// assert!(ListenAddrs::parse("").is_err());
/// assert!(ListenAddrs::parse("localhost:8080").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListenAddrs {
    addrs: Vec<SocketAddr>,
}

impl ListenAddrs {
    /// Returns the addresses, in the order of the value.
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Returns the addresses by value.
    pub fn into_addrs(self) -> Vec<SocketAddr> {
        self.addrs
    }
}

impl TryFrom<Vec<SocketAddr>> for ListenAddrs {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `addrs` is empty, and a [`ValueError`] of
    /// [`ValueError::malformed_item`] if an IPv6 address has a flow label,
    /// a `flowinfo` that is not zero. The text of a value cannot hold a
    /// flow label.
    fn try_from(addrs: Vec<SocketAddr>) -> Result<ListenAddrs, ValueError> {
        if addrs.is_empty() {
            return Err(ValueError::new(
                "is empty; remove the key for the default address",
            ));
        }
        if let Some(addr) = addrs
            .iter()
            .find(|addr| matches!(addr, SocketAddr::V6(v6) if v6.flowinfo() != 0))
        {
            return Err(ValueError::malformed_item(
                addr.to_string(),
                "the address has a flow label, which a config cannot hold",
            ));
        }
        Ok(ListenAddrs { addrs })
    }
}

/// The text is a `;` list with the escape sequences of a key file. Each
/// item is read as a [`SocketAddr`]. The parse refuses an item that is not
/// `ADDR:PORT` with [`ValueError::malformed_item`], and an empty list.
impl Value for ListenAddrs {
    fn parse(raw: &str) -> Result<ListenAddrs, ValueError> {
        let addrs = decode_string_list(raw)?
            .iter()
            .map(|text| {
                text.parse::<SocketAddr>().map_err(|_| {
                    ValueError::malformed_item(
                        text.as_str(),
                        "the item is ADDR:PORT, an IP address and a port",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        ListenAddrs::try_from(addrs)
    }

    fn format(&self) -> String {
        let items: Vec<String> = self.addrs.iter().map(SocketAddr::to_string).collect();
        encode_string_list(&items)
    }
}

/// The value of a key of `[ex-ostrya server]` that names a PEM file:
/// `tls-cert`, `tls-key`, or `tls-client-ca`.
///
/// The path is not empty. A relative path has no `..` component, and it is
/// relative to the repository root. A path that breaks a rule cannot be
/// built. The check of a relative path and of a `..` component follows
/// the path rules of the target platform.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::PemPath;
///
/// assert!(PemPath::try_from("certs/server.pem").is_ok());
/// # #[cfg(unix)]
/// assert!(PemPath::try_from("/etc/../server.pem").is_ok());
/// assert!(PemPath::try_from("../server.pem").is_err());
/// assert!(PemPath::try_from("").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PemPath {
    path: String,
}

impl PemPath {
    /// Returns the path as text.
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Returns the path.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.path)
    }

    /// Returns the path as text by value.
    pub fn into_string(self) -> String {
        self.path
    }
}

impl TryFrom<String> for PemPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is empty, or is a relative path with a `..`
    /// component.
    fn try_from(path: String) -> Result<PemPath, ValueError> {
        if path.is_empty() {
            return Err(ValueError::new("is empty; remove the key or name a file"));
        }
        check_config_path(&path)?;
        Ok(PemPath { path })
    }
}

impl TryFrom<&str> for PemPath {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `path` is empty, or is a relative path with a `..`
    /// component.
    fn try_from(path: &str) -> Result<PemPath, ValueError> {
        PemPath::try_from(path.to_owned())
    }
}

/// The text is decoded, and then checked as [`PemPath::try_from`] checks it.
impl Value for PemPath {
    fn parse(raw: &str) -> Result<PemPath, ValueError> {
        PemPath::try_from(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.path)
    }
}

/// A positive integer: `1` to `i64::MAX`.
///
/// The value of `[ex-ostrya server]` `session-timeout`, `max-sessions`, and
/// `body-timeout`. A value outside the range cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::PositiveInt;
///
/// assert_eq!(PositiveInt::try_from(1).unwrap().get(), 1);
/// assert!(PositiveInt::try_from(0).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PositiveInt {
    value: u64,
}

impl PositiveInt {
    /// Returns the value.
    pub fn get(self) -> u64 {
        self.value
    }
}

impl TryFrom<i64> for PositiveInt {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `value` is less than `1`.
    fn try_from(value: i64) -> Result<PositiveInt, ValueError> {
        match u64::try_from(value) {
            Ok(n) if n >= 1 => Ok(PositiveInt { value: n }),
            _ => Err(ValueError::new(format!(
                "is {value}; the value is a positive integer"
            ))),
        }
    }
}

/// The text is read with [`decode_integer`], and then checked as
/// [`PositiveInt::try_from`] checks it. A value above `i64::MAX` is not an
/// integer.
impl Value for PositiveInt {
    fn parse(raw: &str) -> Result<PositiveInt, ValueError> {
        PositiveInt::try_from(decode_integer(raw)?)
    }

    fn format(&self) -> String {
        self.value.to_string()
    }
}

/// The value of `[ex-ostrya server] parallel-uploads`: the number of object
/// streams of a push session, `1` to `31`.
///
/// A value outside the range cannot be built.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::UploadStreams;
///
/// assert_eq!(UploadStreams::try_from(31).unwrap().get(), 31);
/// assert!(UploadStreams::try_from(32).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UploadStreams {
    streams: u32,
}

impl UploadStreams {
    /// Returns the number of streams.
    pub fn get(self) -> u32 {
        self.streams
    }
}

impl TryFrom<i64> for UploadStreams {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `streams` is outside the range `1` to `31`.
    fn try_from(streams: i64) -> Result<UploadStreams, ValueError> {
        match u32::try_from(streams) {
            Ok(n) if (1..=31).contains(&n) => Ok(UploadStreams { streams: n }),
            _ => Err(ValueError::new(format!(
                "is {streams}; the value is 1 to 31"
            ))),
        }
    }
}

/// The text is read with [`decode_integer`], and then checked as
/// [`UploadStreams::try_from`] checks it.
impl Value for UploadStreams {
    fn parse(raw: &str) -> Result<UploadStreams, ValueError> {
        UploadStreams::try_from(decode_integer(raw)?)
    }

    fn format(&self) -> String {
        self.streams.to_string()
    }
}

/// The value of `[ex-ostrya server] sign-summary` and of
/// `[ex-ostrya client "NAME"] sign`: a list of key group names that is not
/// empty.
///
/// A name is the quoted part of the header of a group
/// `[ex-ostrya key "NAME"]`, a section of `key::Group`.
/// The names are text, and
/// [`GroupRef::new`] makes a reference of a name.
/// Each name occurs one time. An item can be
/// empty. The value type does not check that a group of the name exists.
/// `ClientAccess::from_config` checks it.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{KeyGroupNames, Value};
///
/// let names = KeyGroupNames::parse("b;a;b")?;
/// assert_eq!(names.names(), ["b", "a"]);
/// assert!(KeyGroupNames::parse("").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyGroupNames {
    names: Vec<String>,
}

impl KeyGroupNames {
    /// Returns the names, in the order of the value.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Returns the names by value.
    pub fn into_names(self) -> Vec<String> {
        self.names
    }
}

impl TryFrom<Vec<String>> for KeyGroupNames {
    type Error = ValueError;

    /// Keeps the first copy of a name that occurs again.
    ///
    /// # Errors
    ///
    /// A [`ValueError`] if `names` is empty.
    fn try_from(names: Vec<String>) -> Result<KeyGroupNames, ValueError> {
        if names.is_empty() {
            return Err(ValueError::new(
                "is empty; remove the key or name a key group",
            ));
        }
        let mut seen = HashSet::with_capacity(names.len());
        let kept: Vec<String> = names
            .into_iter()
            .filter(|name| seen.insert(name.clone()))
            .collect();
        Ok(KeyGroupNames { names: kept })
    }
}

/// The text is a `;` list with the escape sequences of a key file. The list
/// is decoded, and then checked as [`KeyGroupNames::try_from`] checks it.
impl Value for KeyGroupNames {
    fn parse(raw: &str) -> Result<KeyGroupNames, ValueError> {
        KeyGroupNames::try_from(decode_string_list(raw)?)
    }

    fn format(&self) -> String {
        encode_string_list(&self.names)
    }
}

/// The value of the key `verification-spki-eku`: an OID in dotted form.
///
/// The OID follows these rules:
///
/// - It has 3 or more arcs, with a `.` between two arcs.
/// - Each arc is 1 or more ASCII digits. An arc other than `0` does not
///   start with `0`.
/// - The first arc is 0, 1, or 2. The second arc is 39 or less.
/// - Each arc after the second is less than 268435456 (2^28). It is not 128,
///   not in the range 16384 to 16511, and not in the range 2097152 to
///   2113535.
/// - The DER content of the OID is 3 to 38 bytes. The first two arcs take 1
///   byte. Each other arc takes 1 byte below 128, 2 bytes below 16384, 3
///   bytes below 2097152, and 4 bytes from 2097152.
///
/// The path check of the spki engine accepts the same OIDs.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{DottedOid, Value};
///
/// let oid = DottedOid::parse("1.3.6.1.5.5.7.3.3")?;
/// assert_eq!(oid.as_str(), "1.3.6.1.5.5.7.3.3");
/// assert!(DottedOid::parse("codeSigning").is_err());
/// assert!(DottedOid::parse("1.2.3").is_err());
/// assert!(DottedOid::parse("1.03.6.1").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DottedOid {
    oid: String,
}

impl DottedOid {
    /// Returns the OID in dotted form.
    pub fn as_str(&self) -> &str {
        &self.oid
    }
}

impl TryFrom<String> for DottedOid {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] of [`ValueError::malformed_value`] if `oid` breaks a
    /// rule of the type.
    fn try_from(oid: String) -> Result<DottedOid, ValueError> {
        let arcs: Option<Vec<u32>> = oid
            .split('.')
            .map(|arc| {
                let canonical = !arc.is_empty()
                    && arc.bytes().all(|b| b.is_ascii_digit())
                    && (arc == "0" || !arc.starts_with('0'));
                canonical.then(|| arc.parse::<u32>().ok()).flatten()
            })
            .collect();
        let valid = match arcs.as_deref() {
            Some([first, second, rest @ ..]) if *first <= 2 && *second <= 39 => {
                let encodable =
                    |arc: u32| arc < 1 << 28 && [0, 7, 14].iter().all(|shift| arc >> shift != 128);
                let length = 1 + rest
                    .iter()
                    .map(|&arc| match arc {
                        0..0x80 => 1,
                        0x80..0x4000 => 2,
                        0x4000..0x20_0000 => 3,
                        _ => 4,
                    })
                    .sum::<usize>();
                rest.iter().all(|&arc| encodable(arc)) && (3..=38).contains(&length)
            }
            _ => false,
        };
        if !valid {
            return Err(ValueError::malformed_value(
                oid,
                "the value is an OID in dotted form, for example 1.3.6.1.5.5.7.3.3",
            ));
        }
        Ok(DottedOid { oid })
    }
}

/// The text is decoded, and then checked as [`DottedOid::try_from`] checks
/// it.
impl Value for DottedOid {
    fn parse(raw: &str) -> Result<DottedOid, ValueError> {
        DottedOid::try_from(decode_string(raw)?)
    }

    fn format(&self) -> String {
        encode_string(&self.oid)
    }
}

/// The value of the key `verification-spki-identity`: the identities that a
/// leaf certificate of an X.509 chain matches.
///
/// The value is a `;` list. Each item is one of these forms:
///
/// - `uri:VALUE`, a `uniformResourceIdentifier` of the leaf certificate;
/// - `email:VALUE`, an `rfc822Name`;
/// - `dns:VALUE`, a `dNSName`;
/// - `*`, which turns the identity check off. It is valid as the only item.
///
/// `VALUE` is not empty. A match compares the bytes of `VALUE` and of the
/// name, with no case rule and no normalization.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{Value, X509Identities};
///
/// let ids = X509Identities::parse("dns:build.example.org;email:ci@example.org")?;
/// assert_eq!(ids.items(), ["dns:build.example.org", "email:ci@example.org"]);
/// assert!(X509Identities::parse("*")?.items() == ["*"]);
/// assert!(X509Identities::parse("*;dns:a").is_err());
/// assert!(X509Identities::parse("host.example.org").is_err());
/// assert!(X509Identities::parse("").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct X509Identities {
    items: Vec<String>,
}

impl X509Identities {
    /// Returns the items, in the order of the value.
    pub fn items(&self) -> &[String] {
        &self.items
    }

    /// Returns the items by value.
    pub fn into_items(self) -> Vec<String> {
        self.items
    }
}

impl TryFrom<Vec<String>> for X509Identities {
    type Error = ValueError;

    /// # Errors
    ///
    /// A [`ValueError`] if `items` is empty, if an item is not in a form of
    /// the type, or if `*` is with another item.
    fn try_from(items: Vec<String>) -> Result<X509Identities, ValueError> {
        if items.is_empty() {
            return Err(ValueError::new("holds no identity"));
        }
        for item in &items {
            if item == "*" {
                if items.len() > 1 {
                    return Err(ValueError::malformed_item(
                        item.clone(),
                        "* is valid as the only identity",
                    ));
                }
                continue;
            }
            let valid = matches!(
                item.split_once(':'),
                Some(("uri" | "email" | "dns", value)) if !value.is_empty()
            );
            if !valid {
                return Err(ValueError::malformed_item(
                    item.clone(),
                    "an identity is uri:VALUE, email:VALUE, dns:VALUE, or *",
                ));
            }
        }
        Ok(X509Identities { items })
    }
}

/// The text is a `;` list with the escape sequences of a key file. The list
/// is decoded, and then checked as [`X509Identities::try_from`] checks it.
impl Value for X509Identities {
    fn parse(raw: &str) -> Result<X509Identities, ValueError> {
        X509Identities::try_from(decode_string_list(raw)?)
    }

    fn format(&self) -> String {
        encode_string_list(&self.items)
    }
}

/// The value of `[ex-ostrya key "NAME"] type`: the type of a signing key.
///
/// Each variant is in each build. A build with no engine for a type refuses
/// a key group of that type when it builds the signing keys.
///
/// # Examples
///
/// ```
/// use ostrya_core::config::{SigningKeyType, Value};
///
/// assert_eq!(SigningKeyType::parse("spki")?, SigningKeyType::Spki);
/// assert_eq!(SigningKeyType::Gpg.format(), "gpg");
/// assert!(SigningKeyType::parse("ED25519").is_err());
/// assert!(SigningKeyType::parse("dummy").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningKeyType {
    /// `ed25519`: one ed25519 key in `secret-key-file`.
    Ed25519,
    /// `spki`: the PEM `PRIVATE KEY` blocks of `secret-key-file`.
    Spki,
    /// `gpg`: the GnuPG secret key that `gpg-key` selects.
    Gpg,
}

impl SigningKeyType {
    /// Returns the text of the type: `ed25519`, `spki`, or `gpg`.
    pub fn as_str(self) -> &'static str {
        match self {
            SigningKeyType::Ed25519 => "ed25519",
            SigningKeyType::Spki => "spki",
            SigningKeyType::Gpg => "gpg",
        }
    }
}

/// The text is decoded, and is `ed25519`, `spki`, or `gpg`, with no other
/// bytes. The parse refuses each other text with
/// [`ValueError::malformed_value`]. The text `dummy` gets a reason that
/// names the dummy engine.
impl Value for SigningKeyType {
    fn parse(raw: &str) -> Result<SigningKeyType, ValueError> {
        let text = decode_string(raw)?;
        match text.as_str() {
            "ed25519" => Ok(SigningKeyType::Ed25519),
            "spki" => Ok(SigningKeyType::Spki),
            "gpg" => Ok(SigningKeyType::Gpg),
            "dummy" => Err(ValueError::malformed_value(
                text,
                "the dummy engine is not a signing key, its signature is its key",
            )),
            _ => Err(ValueError::malformed_value(
                text,
                "the type is ed25519, spki, or gpg",
            )),
        }
    }

    fn format(&self) -> String {
        self.as_str().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::value_error;

    /// Checks that `parse(format(v)) == v`.
    fn round_trips<V: Value + PartialEq + std::fmt::Debug>(value: V) {
        let text = value.format();
        assert_eq!(V::parse(&text), Ok(value), "{text:?}");
    }

    #[test]
    fn signing_key_type_values() {
        for (text, kind) in [
            ("ed25519", SigningKeyType::Ed25519),
            ("spki", SigningKeyType::Spki),
            ("gpg", SigningKeyType::Gpg),
        ] {
            assert_eq!(SigningKeyType::parse(text), Ok(kind));
            assert_eq!(kind.as_str(), text);
            round_trips(kind);
        }
        assert_eq!(
            SigningKeyType::parse("dummy").unwrap_err().to_string(),
            "malformed value 'dummy': the dummy engine is not a signing key, its signature is \
             its key"
        );
        for raw in ["", "rsa", "ED25519", " gpg", r"\sgpg"] {
            let text = decode_string(raw).unwrap();
            assert_eq!(
                SigningKeyType::parse(raw).unwrap_err().to_string(),
                format!("malformed value '{text}': the type is ed25519, spki, or gpg"),
                "{raw:?}"
            );
        }
        assert_eq!(
            SigningKeyType::parse(r"ed\q").unwrap_err().to_string(),
            r"invalid escape '\q'"
        );
    }

    #[test]
    fn tristate_values() {
        assert_eq!(<Tristate as Value>::parse("yes"), Ok(Tristate::Yes));
        assert_eq!(<Tristate as Value>::parse("maybe"), Ok(Tristate::Maybe));
        assert_eq!(
            <Tristate as Value>::parse("true").unwrap_err().to_string(),
            "value 'true' is not no, maybe, or yes"
        );
        for value in [Tristate::No, Tristate::Maybe, Tristate::Yes] {
            round_trips(value);
        }
    }

    #[test]
    fn sign_verify_values() {
        assert_eq!(SignVerify::parse("1"), Ok(SignVerify::All));
        assert_eq!(SignVerify::parse(""), Ok(SignVerify::Off));
        assert_eq!(
            SignVerify::parse(r"ed25519;\sspki"),
            Ok(SignVerify::Engines(vec![
                "ed25519".to_owned(),
                " spki".to_owned()
            ]))
        );
        assert!(SignVerify::parse(r"\q").is_err());
        assert!(SignVerify::parse("true\\").is_err());
        // An escape sequence decodes to no letter, so the text is a name.
        assert_eq!(
            SignVerify::parse(r"\strue"),
            Ok(SignVerify::Engines(vec![" true".to_owned()]))
        );
        round_trips(SignVerify::Off);
        round_trips(SignVerify::All);
        round_trips(SignVerify::Engines(vec![
            " ed25519".to_owned(),
            "spki".to_owned(),
        ]));
        for names in [
            &["true"][..],
            &["0"],
            &["1"],
            &["false"],
            &["a", "b"],
            &["a;b"],
            &[""],
            &["", "a"],
        ] {
            round_trips(SignVerify::Engines(
                names.iter().map(|name| (*name).to_owned()).collect(),
            ));
        }
        assert_eq!(
            SignVerify::Engines(vec!["a".to_owned(), "b".to_owned()]).format(),
            "a;b;"
        );
        assert_eq!(SignVerify::Engines(Vec::new()).format(), "");
        assert_eq!(SignVerify::parse(""), Ok(SignVerify::Off));
    }

    #[test]
    fn size_values_read_the_raw_text() {
        assert_eq!(
            SizeSpec::parse("2GB"),
            Ok(SizeSpec {
                value: 2,
                unit: SizeUnit::Giga
            })
        );
        assert_eq!(
            SizeSpec::parse(r"\s1GB").unwrap_err().to_string(),
            r"value '\s1GB' is not of the form 123MB, 123GB, or 123TB"
        );
        for unit in [SizeUnit::Mega, SizeUnit::Giga, SizeUnit::Tera] {
            round_trips(SizeSpec { value: 500, unit });
        }
    }

    #[test]
    fn newtypes_keep_their_bounds() {
        assert_eq!(LockTimeout::parse("-1").map(LockTimeout::get), Ok(-1));
        assert_eq!(
            LockTimeout::parse("-2").unwrap_err().to_string(),
            "-2 is below -1"
        );
        assert!(LockTimeout::parse("x").is_err());
        round_trips(LockTimeout::new_const(300));
        round_trips(LockTimeout::new_const(-1));

        assert_eq!(
            FreeSpacePercent::parse("0").map(FreeSpacePercent::get),
            Ok(0)
        );
        assert_eq!(
            FreeSpacePercent::parse("100").map(FreeSpacePercent::get),
            Ok(100)
        );
        for bad in ["-1", "101", "4294967296"] {
            assert_eq!(
                FreeSpacePercent::parse(bad).unwrap_err().to_string(),
                format!("{bad} is out of the range 0-100")
            );
        }
        round_trips(FreeSpacePercent::new_const(3));

        assert_eq!(
            CollectionIdValue::parse("org.ex.C").map(CollectionIdValue::into_string),
            Ok("org.ex.C".to_owned())
        );
        assert_eq!(
            CollectionIdValue::parse("a b").unwrap_err().to_string(),
            "value 'a b' is not a valid collection id"
        );
        round_trips(CollectionIdValue::try_from("org.ex.C").unwrap());

        assert_eq!(
            RemotesConfigPath::parse("").unwrap_err().to_string(),
            "is empty"
        );
        assert_eq!(
            RemotesConfigPath::try_from("a\0b").unwrap_err().to_string(),
            "holds a NUL byte"
        );
        assert_eq!(
            RemotesConfigPath::parse("../x").unwrap_err().to_string(),
            "../x has a `..` component, which a relative path in a config cannot have"
        );
        #[cfg(unix)]
        {
            let path = RemotesConfigPath::parse("/abs/../x").unwrap();
            assert_eq!(path.as_path(), Path::new("/abs/../x"));
            round_trips(path);
        }
        assert_eq!(RemotesConfigPath::parse(r"\sr.d").unwrap().as_str(), " r.d");
        round_trips(RemotesConfigPath::try_from(" r.d").unwrap());
    }

    #[test]
    fn config_paths_refuse_a_relative_parent() {
        assert_eq!(
            ConfigPath::parse("").map(ConfigPath::into_string),
            Ok(String::new())
        );
        assert_eq!(ConfigPath::parse(r"a\sb").unwrap().as_str(), "a b");
        assert_eq!(
            ConfigPath::parse("../x").unwrap_err().to_string(),
            "../x has a `..` component, which a relative path in a config cannot have"
        );
        assert!(ConfigPath::parse(r"\q").is_err());
        #[cfg(unix)]
        {
            let path = ConfigPath::parse("/abs/../x").unwrap();
            assert_eq!(path.as_path(), Path::new("/abs/../x"));
            round_trips(path);
        }
        round_trips(ConfigPath::try_from(" k.pem").unwrap());
        round_trips(ConfigPath::try_from("").unwrap());
    }

    /// `gpgkeypath` is the raw value split on `;`: no escape is decoded, one
    /// empty entry at the end is removed, and each other empty entry stays.
    #[test]
    fn keyring_paths_split_the_raw_value() {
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
            (";;", &["", ""]),
        ];
        for (raw, want) in cases {
            let paths = KeyringPaths::parse(raw).unwrap();
            assert_eq!(paths.entries(), *want, "{raw:?}");
            round_trips(paths);
        }
        assert_eq!(
            KeyringPaths::parse("/a;../k").unwrap_err().to_string(),
            "../k has a `..` component, which a relative path in a config cannot have"
        );
        #[cfg(unix)]
        assert!(KeyringPaths::parse("/etc/../k").is_ok());
        assert_eq!(KeyringPaths::default().format(), "");
        assert_eq!(KeyringPaths::parse("a;;").unwrap().format(), "a;;");
    }

    #[test]
    fn listen_addresses_are_checked() {
        let addrs = ListenAddrs::parse("127.0.0.1:80;[::1]:81;").unwrap();
        assert_eq!(
            addrs.addrs(),
            [
                "127.0.0.1:80".parse::<SocketAddr>().unwrap(),
                "[::1]:81".parse().unwrap()
            ]
        );
        assert_eq!(addrs.format(), "127.0.0.1:80;[::1]:81;");
        round_trips(addrs);
        assert_eq!(
            ListenAddrs::parse("").unwrap_err().to_string(),
            "is empty; remove the key for the default address"
        );
        assert_eq!(
            ListenAddrs::parse("localhost:80").unwrap_err(),
            ValueError::malformed_item(
                "localhost:80",
                "the item is ADDR:PORT, an IP address and a port"
            )
        );
        assert_eq!(
            ListenAddrs::parse("a\\").unwrap_err().to_string(),
            "value ends with a lone backslash"
        );
        assert_eq!(
            ListenAddrs::try_from(Vec::new()).unwrap_err().to_string(),
            "is empty; remove the key for the default address"
        );
    }

    #[test]
    fn listen_addresses_refuse_a_flow_label() {
        let addr: SocketAddr =
            std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, 80, 5, 0).into();
        let err = ListenAddrs::try_from(vec![addr]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "malformed item '[::1]:80': the address has a flow label, which a config \
             cannot hold"
        );
        assert_eq!(
            value_error("ex-ostrya server", "listen", "x", err).to_string(),
            "invalid format: malformed [ex-ostrya server] listen item '[::1]:80': the \
             address has a flow label, which a config cannot hold"
        );
        let parsed = ListenAddrs::parse("[::1]:80").unwrap();
        assert!(matches!(parsed.addrs(), [SocketAddr::V6(v6)] if v6.flowinfo() == 0));
        assert_eq!(parsed.format(), "[::1]:80;");
        round_trips(parsed);
    }

    #[test]
    fn pem_paths_refuse_an_empty_path_and_a_relative_parent() {
        assert_eq!(
            PemPath::parse("").unwrap_err().to_string(),
            "is empty; remove the key or name a file"
        );
        assert_eq!(
            PemPath::parse("../c.pem").unwrap_err().to_string(),
            "../c.pem has a `..` component, which a relative path in a config cannot have"
        );
        assert_eq!(
            PemPath::parse(r"\q").unwrap_err().to_string(),
            r"invalid escape '\q'"
        );
        let path = PemPath::parse(r"\sc.pem").unwrap();
        assert_eq!(path.as_path(), Path::new(" c.pem"));
        round_trips(path);
        #[cfg(unix)]
        round_trips(PemPath::try_from("/etc/../c.pem").unwrap());
        assert_eq!(
            PemPath::try_from("~/c.pem").map(PemPath::into_string),
            Ok("~/c.pem".to_owned())
        );
    }

    #[test]
    fn positive_integers_and_upload_streams_keep_their_bounds() {
        assert_eq!(PositiveInt::parse("1").map(PositiveInt::get), Ok(1));
        assert_eq!(
            PositiveInt::parse("9223372036854775807").map(PositiveInt::get),
            Ok(9_223_372_036_854_775_807)
        );
        for bad in ["0", "-1", "-9223372036854775808"] {
            assert_eq!(
                PositiveInt::parse(bad).unwrap_err().to_string(),
                format!("is {bad}; the value is a positive integer")
            );
        }
        for bad in ["9223372036854775808", "+1", "1 ", "x", ""] {
            assert_eq!(
                PositiveInt::parse(bad).unwrap_err().to_string(),
                "is not an integer",
                "{bad:?}"
            );
        }
        round_trips(PositiveInt::try_from(1).unwrap());
        round_trips(PositiveInt::try_from(i64::MAX).unwrap());

        assert_eq!(UploadStreams::parse("1").map(UploadStreams::get), Ok(1));
        assert_eq!(UploadStreams::parse("31").map(UploadStreams::get), Ok(31));
        for bad in ["0", "32", "-1", "4294967297"] {
            assert_eq!(
                UploadStreams::parse(bad).unwrap_err().to_string(),
                format!("is {bad}; the value is 1 to 31")
            );
        }
        assert_eq!(
            UploadStreams::parse("0x4").unwrap_err().to_string(),
            "is not an integer"
        );
        for n in [1, 16, 31] {
            round_trips(UploadStreams::try_from(n).unwrap());
        }
    }

    #[test]
    fn key_group_names_drop_a_repeated_name() {
        let names = KeyGroupNames::parse("b;a;b;").unwrap();
        assert_eq!(names.names(), ["b", "a"]);
        let names = KeyGroupNames::parse("c;a;c;b;a;c;").unwrap();
        assert_eq!(names.names(), ["c", "a", "b"]);
        round_trips(names);
        let names = KeyGroupNames::parse(";").unwrap();
        assert_eq!(names.names(), [""]);
        round_trips(names);
        round_trips(KeyGroupNames::try_from(vec!["a;b".to_owned(), " c".to_owned()]).unwrap());
        assert_eq!(
            KeyGroupNames::parse("").unwrap_err().to_string(),
            "is empty; remove the key or name a key group"
        );
        assert_eq!(
            KeyGroupNames::parse(r"k\q").unwrap_err().to_string(),
            r"invalid escape '\q'"
        );
        assert_eq!(
            KeyGroupNames::try_from(Vec::new()).unwrap_err().to_string(),
            "is empty; remove the key or name a key group"
        );
    }

    #[test]
    fn collection_id_lists_are_checked() {
        assert_eq!(
            CollectionIdList::parse("org.ex.B;org.ex.A;org.ex.B;").map(CollectionIdList::into_ids),
            Ok(vec!["org.ex.B".to_owned(), "org.ex.A".to_owned()])
        );
        assert_eq!(
            CollectionIdList::parse("").unwrap_err().to_string(),
            "holds no collection id"
        );
        for (raw, id) in [(";", ""), ("org.ex.A;;org.ex.B", ""), ("org/ex", "org/ex")] {
            assert_eq!(
                CollectionIdList::parse(raw).unwrap_err().to_string(),
                format!("holds the invalid collection id '{id}'"),
                "{raw:?}"
            );
        }
        assert!(CollectionIdList::parse(r"org.ex.A\q").is_err());
        round_trips(CollectionIdList::parse("org.ex.A;org.ex.B").unwrap());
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

    /// `sign-verify` is a boolean or a key-file list of engine names. A `;`
    /// alone separates the names, and only an empty name after the last `;`
    /// is dropped. Each name is taken as written.
    #[test]
    fn parses_the_sign_verify_spellings() {
        fn engines(names: &[&str]) -> Result<SignVerify, ValueError> {
            Ok(SignVerify::Engines(
                names.iter().map(|name| (*name).to_owned()).collect(),
            ))
        }
        assert_eq!(SignVerify::parse("true"), Ok(SignVerify::All));
        assert_eq!(SignVerify::parse("1"), Ok(SignVerify::All));
        assert_eq!(SignVerify::parse("false"), Ok(SignVerify::Off));
        assert_eq!(SignVerify::parse("0"), Ok(SignVerify::Off));
        assert_eq!(SignVerify::parse(""), Ok(SignVerify::Off));
        assert_eq!(SignVerify::parse("ed25519"), engines(&["ed25519"]));
        // A `,` is a character of a name.
        assert_eq!(
            SignVerify::parse("ed25519,ed25519"),
            engines(&["ed25519,ed25519"])
        );
        // A `;` after the last name adds no name.
        assert_eq!(SignVerify::parse("ed25519;"), engines(&["ed25519"]));
        assert_eq!(
            SignVerify::parse("ed25519;ed25519"),
            engines(&["ed25519", "ed25519"])
        );
        // An empty name before the last `;` stays.
        assert_eq!(SignVerify::parse(";"), engines(&[""]));
        assert_eq!(SignVerify::parse(";ed25519"), engines(&["", "ed25519"]));
        assert_eq!(SignVerify::parse("ed25519;;"), engines(&["ed25519", ""]));
        assert_eq!(
            SignVerify::parse("ed25519;;ed25519"),
            engines(&["ed25519", "", "ed25519"])
        );
        // A name is not trimmed.
        assert_eq!(
            SignVerify::parse("ed25519; ed25519"),
            engines(&["ed25519", " ed25519"])
        );
        // `\;` is a `;` in a name.
        assert_eq!(
            SignVerify::parse(r"ed25519\;spki"),
            engines(&["ed25519;spki"])
        );
    }

    #[test]
    fn group_ref_new_refuses_an_empty_name() {
        crate::config_group! {
            /// A named group of a test.
            pub group test_named = named "ex-test n", closed {}
        }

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
