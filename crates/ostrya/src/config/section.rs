//! The typed reads: the reads of `RepoConfig` and of one section of a named
//! group.

use std::borrow::Cow;
use std::marker::PhantomData;

use ostrya_core::KeyFile;

use super::typed::{OutputOf, ValueOf, lists};
use super::value::{Value, ValueError, decode_string, encode_string, value_error};
use super::{Group, Key, RepoConfig, SingleKey};
use crate::error::{Error, Result};

/// The value in effect of a key, and where it comes from.
///
/// A read takes the first source that gives a value, in this order:
///
/// 1. [`Forced`](Lookup::Forced): an override of the handle that applies
///    when the file sets the key.
/// 2. [`File`](Lookup::File): the value of the file.
/// 3. [`Fallback`](Lookup::Fallback): an override of the handle that applies
///    when the file does not set the key.
/// 4. [`Default`](Lookup::Default): the built-in default of the key.
///
/// The reads of [`RepoConfig`] and of [`Section`] take no override, so they
/// give [`File`](Lookup::File) or [`Default`](Lookup::Default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lookup<V> {
    /// The value comes from an override of the handle that wins over the
    /// file.
    Forced(V),
    /// The value comes from the file.
    File(V),
    /// The value comes from an override of the handle for a key that the
    /// file does not set.
    Fallback(V),
    /// The value is the built-in default of the key.
    Default(V),
}

impl<V> Lookup<V> {
    /// Returns the value.
    pub fn value(&self) -> &V {
        match self {
            Lookup::Forced(v) | Lookup::File(v) | Lookup::Fallback(v) | Lookup::Default(v) => v,
        }
    }

    /// Returns the value by value.
    pub fn into_value(self) -> V {
        match self {
            Lookup::Forced(v) | Lookup::File(v) | Lookup::Fallback(v) | Lookup::Default(v) => v,
        }
    }
}

/// A reference to one section of the named group `G`, by the name of the
/// section.
///
/// The value of a key that names another group has this type.
/// [`RepoConfig::resolve`] gives the section. The text form is the name of
/// the section, which is not empty.
///
/// # Examples
///
/// ```
/// use ostrya::config::GroupRef;
///
/// ostrya::config_group! {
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

/// One section of the named group `G` in `config`.
///
/// [`RepoConfig::section`], [`RepoConfig::sections`], and
/// [`RepoConfig::resolve`] give a section. A read takes a key of the group
/// `G` alone, and parses the value of the file each time that it is called.
pub struct Section<'a, G: Group> {
    keyfile: &'a KeyFile,
    /// The group header, `NAME "SECTION"`.
    header: Cow<'a, str>,
    group: PhantomData<fn() -> G>,
}

impl<G: Group> Clone for Section<'_, G> {
    fn clone(&self) -> Self {
        Section {
            keyfile: self.keyfile,
            header: self.header.clone(),
            group: PhantomData,
        }
    }
}

impl<G: Group> std::fmt::Debug for Section<'_, G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Section")
            .field("header", &self.header)
            .finish()
    }
}

impl<'a, G: Group> Section<'a, G> {
    /// Returns the name of the section: `SECTION` of the header
    /// `NAME "SECTION"`.
    pub fn name(&self) -> &str {
        &self.header[G::NAME.len() + 2..self.header.len() - 1]
    }

    /// Returns the value in effect of the key `K`: the value of the file, or
    /// the default of the key if the file does not set it.
    ///
    /// The result type is [`Key::Output`]. It is `Option<V>` for a key with
    /// no default that is not required.
    ///
    /// # Errors
    ///
    /// - The error of the value type if the value does not parse.
    ///   [`ValueError`] states the text.
    /// - [`Error::InvalidFormat`] if the key is required and absent.
    pub fn get<K: Key<G>>(&self) -> Result<K::Output> {
        read_in_effect::<G, K>(self.keyfile, &self.header)
    }

    /// Returns the value of the key `K` in the file, or `None` if the file
    /// does not set it. The default of the key does not apply.
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`] states the text.
    pub fn file_value<K: Key<G>>(&self) -> Result<Option<K::Value>> {
        read_file::<G, K>(self.keyfile, &self.header)
    }

    /// Returns the value in effect of the key `K` and its source, or `None`
    /// if the file does not set the key and the key has no default.
    ///
    /// A section has no override, so the source is [`Lookup::File`] or
    /// [`Lookup::Default`].
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`] states the text.
    pub fn lookup<K: Key<G>>(&self) -> Result<Option<Lookup<K::Value>>> {
        lookup::<G, K>(self.keyfile, &self.header)
    }
}

/// Typed reads of the keys of `config`.
impl RepoConfig {
    /// Returns the value in effect of the key `K` of a single group: the
    /// value of `config`, or the default of the key if `config` does not set
    /// it.
    ///
    /// The result type is [`Key::Output`]. It is `Option<V>` for a key with
    /// no default that is not required. The call parses the value of the
    /// file each time that it is called.
    ///
    /// # Errors
    ///
    /// - The error of the value type if the value does not parse.
    ///   [`ValueError`] states the text.
    /// - [`Error::InvalidFormat`] if the key is required and absent.
    ///
    /// # Examples
    ///
    /// ```
    /// use ostrya::config::{RepoConfig, repo};
    ///
    /// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\nfsync=false\n")?;
    /// assert!(!cfg.get::<repo::Fsync>()?);
    /// assert_eq!(cfg.get::<repo::TmpExpirySecs>()?, 86400);
    /// assert_eq!(cfg.get::<repo::CollectionId>()?, None);
    /// # Ok::<(), ostrya::Error>(())
    /// ```
    pub fn get<K>(&self) -> Result<OutputOf<K>>
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
    {
        const { assert!(!<K as SingleKey>::Group::NAMED, "a key of a named group") };
        read_in_effect::<K::Group, K>(&self.keyfile, <K as SingleKey>::Group::NAME)
    }

    /// Returns the value of the key `K` of a single group in `config`, or
    /// `None` if `config` does not set it. The default of the key does not
    /// apply.
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`] states the text.
    pub fn file_value<K>(&self) -> Result<Option<ValueOf<K>>>
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
    {
        const { assert!(!<K as SingleKey>::Group::NAMED, "a key of a named group") };
        read_file::<K::Group, K>(&self.keyfile, <K as SingleKey>::Group::NAME)
    }

    /// Returns the value in effect of the key `K` of a single group and its
    /// source, or `None` if `config` does not set the key and the key has no
    /// default.
    ///
    /// The source is [`Lookup::File`] or [`Lookup::Default`].
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`] states the text.
    pub fn lookup<K>(&self) -> Result<Option<Lookup<ValueOf<K>>>>
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
    {
        const { assert!(!<K as SingleKey>::Group::NAMED, "a key of a named group") };
        lookup::<K::Group, K>(&self.keyfile, <K as SingleKey>::Group::NAME)
    }

    /// Returns the section `name` of the named group `G` in `config`, or
    /// `None` if `config` has no such section.
    ///
    /// The call gives `None` for an empty `name` and for a `name` that
    /// holds `"`. [`sections`](RepoConfig::sections) skips the headers of
    /// such sections, so they are not sections of the group.
    pub fn section<G: Group>(&self, name: &str) -> Option<Section<'_, G>> {
        const { assert!(G::NAMED, "a single group has no section") };
        if !is_section_name(name) {
            return None;
        }
        let header = section_header::<G>(name);
        if !self.keyfile.has_group(&header) {
            return None;
        }
        Some(Section {
            keyfile: &self.keyfile,
            header: Cow::Owned(header),
            group: PhantomData,
        })
    }

    /// Returns each section of the named group `G` in `config`, in the order
    /// of the file.
    ///
    /// The call skips a header of the group whose section name is empty or
    /// holds `"`, for example `[NAME ""]` or `[NAME "a" "b"]`.
    pub fn sections<G: Group>(&self) -> impl Iterator<Item = Section<'_, G>> {
        const { assert!(G::NAMED, "a single group has no section") };
        let keyfile = &self.keyfile;
        keyfile.groups().filter_map(move |header| {
            section_name::<G>(header)?;
            Some(Section {
                keyfile,
                header: Cow::Borrowed(header),
                group: PhantomData,
            })
        })
    }

    /// Returns the section that `reference` names.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] if `config` has no such section. A name that
    /// holds `"` names no section, as [`section`](RepoConfig::section)
    /// states.
    pub fn resolve<G: Group>(&self, reference: &GroupRef<G>) -> Result<Section<'_, G>> {
        self.section::<G>(reference.name()).ok_or_else(|| {
            Error::InvalidFormat(format!(
                "the config has no [{}] group",
                section_header::<G>(reference.name())
            ))
        })
    }
}

/// Returns the header of the section `name` of the named group `G`.
pub(crate) fn section_header<G: Group>(name: &str) -> String {
    format!("{} \"{name}\"", G::NAME)
}

/// Returns the section name in `header`, a header of the named group `G`, or
/// `None` for the header of another group and for a section name that
/// [`is_section_name`] refuses.
fn section_name<G: Group>(header: &str) -> Option<&str> {
    let name = header
        .strip_prefix(G::NAME)?
        .strip_prefix(" \"")?
        .strip_suffix('"')?;
    is_section_name(name).then_some(name)
}

/// Returns `true` if `name` is the name of a section: it is not empty and
/// holds no `"`.
fn is_section_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('"')
}

/// Returns the value of the key `K` in the group `header` of `keyfile`, or
/// `None` if the key is absent.
fn read_file<G: Group, K: Key<G>>(keyfile: &KeyFile, header: &str) -> Result<Option<K::Value>> {
    const {
        assert!(
            lists(G::KEYS, K::NAME),
            "the key is not in the key list of its group"
        )
    };
    let Some(raw) = keyfile.get_value(header, K::NAME) else {
        return Ok(None);
    };
    K::Value::parse(raw)
        .map(Some)
        .map_err(|err| value_error(header, K::NAME, raw, err))
}

/// Returns the value of the key `K` in the group `header` of `keyfile` and
/// its source, or the default of the key.
fn lookup<G: Group, K: Key<G>>(
    keyfile: &KeyFile,
    header: &str,
) -> Result<Option<Lookup<K::Value>>> {
    Ok(match read_file::<G, K>(keyfile, header)? {
        Some(value) => Some(Lookup::File(value)),
        None => K::default_value().map(Lookup::Default),
    })
}

/// Returns the output of a read of the key `K` in the group `header` of
/// `keyfile`.
fn read_in_effect<G: Group, K: Key<G>>(keyfile: &KeyFile, header: &str) -> Result<K::Output> {
    let value = lookup::<G, K>(keyfile, header)?.map(Lookup::into_value);
    K::output(value).ok_or_else(|| Error::InvalidFormat(format!("[{header}] has no {}", K::NAME)))
}
