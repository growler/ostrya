//! The typed reads: the reads of `RepoConfig`, the extension traits of a
//! section of a remote and of a client group, and the checks of a section.

use std::path::PathBuf;

use ostrya_core::KeyFile;
use ostrya_core::config::{
    ConfigView, is_section_name, lookup, read_file, read_in_effect, section_header, section_name,
};

use super::{
    ConfigPath, Group, GroupRef, Key, KeyOrigin, KeyPath, Lookup, OutputOf, RemoteFile,
    RemoteSource, RepoConfig, Section, SingleKey, TextInEffect, Value, ValueOf, client,
    encode_string_list, key, lists, remote, str_eq, trust,
};
use crate::error::{Error, Result};

mod sealed {
    /// The seal of the extension traits of a section.
    pub trait Sealed {}

    impl<G: super::Group> Sealed for super::Section<'_, G> {}
}

/// The reads of a section of [`remote::Group`] that the key types do not
/// give alone.
///
/// The trait is sealed. The crate implements it for
/// `Section<'_, remote::Group>`. A caller imports it to call its method.
pub trait RemoteSectionExt: sealed::Sealed {
    /// Returns the ids of [`remote::MirroredCollectionIds`], or an empty list
    /// if the key is absent.
    ///
    /// The call also refuses an id that is the [`remote::CollectionId`] of
    /// the section. It reads `collection-id` after the list.
    ///
    /// # Errors
    ///
    /// - The errors of a read of [`remote::MirroredCollectionIds`].
    /// - [`Error::Core`] if `collection-id` holds a malformed escape
    ///   sequence.
    /// - [`Error::InvalidFormat`] if an id is the `collection-id` of the
    ///   section. The text is `[remote "NAME"] mirrored-collection-ids holds
    ///   'ID', the collection-id of the remote`.
    fn mirrored_collection_ids(&self) -> Result<Vec<String>>;
}

impl RemoteSectionExt for Section<'_, remote::Group> {
    fn mirrored_collection_ids(&self) -> Result<Vec<String>> {
        let Some(ids) = self.file_value::<remote::MirroredCollectionIds>()? else {
            return Ok(Vec::new());
        };
        let ids = ids.into_ids();
        if let Some(own) = self.get::<remote::CollectionId>()?
            && let Some(id) = ids.iter().find(|id| **id == own)
        {
            return Err(Error::InvalidFormat(format!(
                "[{}] {} holds '{id}', the collection-id of the remote",
                self.header(),
                <remote::MirroredCollectionIds as Key<remote::Group>>::NAME
            )));
        }
        Ok(ids)
    }
}

/// The reads of a section of [`client::Group`] that the key types do not
/// give alone.
///
/// The trait is sealed. The crate implements it for
/// `Section<'_, client::Group>`. A caller imports it to call its method.
pub trait ClientSectionExt: sealed::Sealed {
    /// Returns the value in effect of [`client::AllowUnsigned`].
    ///
    /// The value of the file applies when the section sets the key. Else the
    /// value is `true` if the section does not set [`client::Verify`], and
    /// `false` if it does. The call reads `verify` only when the section does
    /// not set `allow-unsigned`. It does not apply the rule of
    /// [`ClientAccess::from_config`](crate::access::ClientAccess::from_config)
    /// that `allow-unsigned=false` needs `verify`.
    ///
    /// # Errors
    ///
    /// The errors of a read of [`client::AllowUnsigned`], and of a read of
    /// [`client::Verify`] when the section does not set `allow-unsigned`.
    fn allow_unsigned(&self) -> Result<bool>;
}

impl ClientSectionExt for Section<'_, client::Group> {
    fn allow_unsigned(&self) -> Result<bool> {
        match self.get::<client::AllowUnsigned>()? {
            Some(value) => Ok(value),
            None => Ok(self.get::<client::Verify>()?.is_none()),
        }
    }
}

/// The reads of a section that the crate uses alone.
pub(crate) trait SectionExt<'a, G: Group> {
    /// Returns the raw text of the key `K`, or `None` if the key is absent.
    fn raw_value<K: Key<G>>(&self) -> Option<&'a str>;

    /// Returns `true` if the section sets the key `K`.
    fn contains<K: Key<G>>(&self) -> bool;

    /// Returns the names of the keys of the section, in the order of the
    /// file.
    fn key_names(&self) -> impl Iterator<Item = &'a str> + use<'a, G, Self>;

    /// Returns the path of the key `K`, with the source of the section, or
    /// `None` if the key is absent.
    ///
    /// # Errors
    ///
    /// The errors of a read of `K`.
    fn key_path<K>(&self) -> Result<Option<KeyPath>>
    where
        K: Key<G, Value = ConfigPath>;

    /// Returns the entries of [`remote::GpgKeyPath`] as paths with the source
    /// of the section.
    ///
    /// # Errors
    ///
    /// The errors of a read of [`remote::GpgKeyPath`].
    #[cfg(feature = "verify-gpg")]
    fn gpgkeypath_paths(&self) -> Result<Vec<KeyPath>>
    where
        remote::GpgKeyPath: Key<G, Value = super::KeyringPaths, Output = super::KeyringPaths>;

    /// Returns the inline trusted key of the sign-api engine `engine`: the
    /// key `verification-ENGINE-key`, or `None` if the key is absent or the
    /// port has no key type for the engine.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key.
    fn verification_key(&self, engine: &str) -> Result<Option<String>>
    where
        remote::VerificationEd25519Key: Key<G, Output = Option<String>>,
        remote::VerificationSpkiKey: Key<G, Output = Option<String>>;

    /// Returns the path of the file of trusted keys of the sign-api engine
    /// `engine`: the key `verification-ENGINE-file`, with the source of the
    /// section, or `None` if the key is absent or the port has no key type
    /// for the engine.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key.
    fn verification_file(&self, engine: &str) -> Result<Option<KeyPath>>
    where
        remote::VerificationEd25519File: Key<G, Value = ConfigPath>,
        remote::VerificationSpkiFile: Key<G, Value = ConfigPath>;

    /// Checks the rules of the X.509 keys of the spki engine that need more
    /// than the value of one key.
    ///
    /// An anchor source is [`remote::VerificationSpkiCaFile`] or
    /// [`remote::VerificationSpkiIdentity`]. The call reads no file.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] with one of these texts, where `HEADER` is the
    /// header of the section:
    ///
    /// - `[HEADER] holds 'verification-spki-ca-file', and no
    ///   verification-spki-identity: an anchor needs an identity` if the
    ///   section sets the CA file and no identity.
    /// - `[HEADER] holds 'KEY', and no anchor source: set
    ///   verification-spki-ca-file or verification-spki-identity` if the
    ///   section sets `verification-spki-intermediates-file`,
    ///   `verification-spki-eku`, `verification-spki-crl-file`, or
    ///   `verification-spki-revocation` and no anchor source.
    fn check_x509(&self) -> Result<()>
    where
        remote::VerificationSpkiCaFile: Key<G>,
        remote::VerificationSpkiIdentity: Key<G>,
        remote::VerificationSpkiIntermediatesFile: Key<G>,
        remote::VerificationSpkiEku: Key<G>,
        remote::VerificationSpkiCrlFile: Key<G>,
        remote::VerificationSpkiRevocation: Key<G>;
}

impl<'a, G: Group> SectionExt<'a, G> for Section<'a, G> {
    fn raw_value<K: Key<G>>(&self) -> Option<&'a str> {
        const {
            assert!(
                lists(G::KEYS, K::NAME),
                "the key is not in the key list of its group"
            )
        };
        self.keyfile().get_value(self.header(), K::NAME)
    }

    fn contains<K: Key<G>>(&self) -> bool {
        self.raw_value::<K>().is_some()
    }

    fn key_names(&self) -> impl Iterator<Item = &'a str> + use<'a, G> {
        self.keyfile().keys(self.header())
    }

    fn key_path<K>(&self) -> Result<Option<KeyPath>>
    where
        K: Key<G, Value = ConfigPath>,
    {
        Ok(self
            .file_value::<K>()?
            .map(|path| key_path_of(self, path.into_string())))
    }

    #[cfg(feature = "verify-gpg")]
    fn gpgkeypath_paths(&self) -> Result<Vec<KeyPath>>
    where
        remote::GpgKeyPath: Key<G, Value = super::KeyringPaths, Output = super::KeyringPaths>,
    {
        Ok(self
            .get::<remote::GpgKeyPath>()?
            .into_entries()
            .into_iter()
            .map(|entry| key_path_of(self, entry))
            .collect())
    }

    fn verification_key(&self, engine: &str) -> Result<Option<String>>
    where
        remote::VerificationEd25519Key: Key<G, Output = Option<String>>,
        remote::VerificationSpkiKey: Key<G, Output = Option<String>>,
    {
        match engine {
            "ed25519" => Ok(self.get::<remote::VerificationEd25519Key>()?),
            "spki" => Ok(self.get::<remote::VerificationSpkiKey>()?),
            _ => Ok(None),
        }
    }

    fn verification_file(&self, engine: &str) -> Result<Option<KeyPath>>
    where
        remote::VerificationEd25519File: Key<G, Value = ConfigPath>,
        remote::VerificationSpkiFile: Key<G, Value = ConfigPath>,
    {
        match engine {
            "ed25519" => self.key_path::<remote::VerificationEd25519File>(),
            "spki" => self.key_path::<remote::VerificationSpkiFile>(),
            _ => Ok(None),
        }
    }

    fn check_x509(&self) -> Result<()>
    where
        remote::VerificationSpkiCaFile: Key<G>,
        remote::VerificationSpkiIdentity: Key<G>,
        remote::VerificationSpkiIntermediatesFile: Key<G>,
        remote::VerificationSpkiEku: Key<G>,
        remote::VerificationSpkiCrlFile: Key<G>,
        remote::VerificationSpkiRevocation: Key<G>,
    {
        let header = self.header();
        let ca_file = self.contains::<remote::VerificationSpkiCaFile>();
        let identity = self.contains::<remote::VerificationSpkiIdentity>();
        if ca_file && !identity {
            return Err(Error::InvalidFormat(format!(
                "[{header}] holds '{}', and no {}: an anchor needs an identity",
                <remote::VerificationSpkiCaFile as Key<G>>::NAME,
                <remote::VerificationSpkiIdentity as Key<G>>::NAME,
            )));
        }
        if !ca_file && !identity {
            for key in [
                <remote::VerificationSpkiIntermediatesFile as Key<G>>::NAME,
                <remote::VerificationSpkiEku as Key<G>>::NAME,
                <remote::VerificationSpkiCrlFile as Key<G>>::NAME,
                <remote::VerificationSpkiRevocation as Key<G>>::NAME,
            ] {
                if self.keyfile().get_value(header, key).is_some() {
                    return Err(Error::InvalidFormat(format!(
                        "[{header}] holds '{key}', and no anchor source: set \
                         verification-spki-ca-file or verification-spki-identity"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Returns `value`, a path of a key of `section`, with the source of the
/// section.
fn key_path_of<G: Group>(section: &Section<'_, G>, value: String) -> KeyPath {
    KeyPath {
        value: PathBuf::from(value),
        origin: match section.source() {
            RemoteSource::Config => KeyOrigin::Config,
            RemoteSource::File(_) => KeyOrigin::RemotesFile,
        },
    }
}

/// The checks of a section, and the text in effect of one of its keys.
pub(crate) trait SectionCheck {
    /// Checks the section.
    ///
    /// # Errors
    ///
    /// The first error that the call finds.
    fn check(&self) -> Result<()>;

    /// Returns the value in effect of the key `key` of the section, as
    /// [`RepoConfig::text_in_effect`] states.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key.
    fn text_in_effect(&self, key: &str) -> Result<TextInEffect>;
}

/// The checks of a remote section.
impl SectionCheck for Section<'_, remote::Group> {
    /// Checks the value of each key of [`remote::Group`] that the section
    /// sets, in the order of the definition, then the rule of
    /// [`mirrored_collection_ids`](RemoteSectionExt::mirrored_collection_ids),
    /// then the rules of [`check_x509`](SectionExt::check_x509).
    ///
    /// The group is open, so the call does not read a key that the group
    /// does not list.
    ///
    /// # Errors
    ///
    /// The error of the first key whose value does not parse, or the error of
    /// [`mirrored_collection_ids`](RemoteSectionExt::mirrored_collection_ids)
    /// or of [`check_x509`](SectionExt::check_x509).
    fn check(&self) -> Result<()> {
        remote::check_file(self.keyfile(), self.header())?;
        self.mirrored_collection_ids()?;
        self.check_x509()
    }

    /// Returns the value in effect of the key `key` of the section, as
    /// [`RepoConfig::text_in_effect`] states.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key, and the errors of
    /// [`mirrored_collection_ids`](RemoteSectionExt::mirrored_collection_ids)
    /// for `mirrored-collection-ids`.
    fn text_in_effect(&self, key: &str) -> Result<TextInEffect> {
        let text = if key == <remote::MirroredCollectionIds as Key<remote::Group>>::NAME {
            if !self.contains::<remote::MirroredCollectionIds>() {
                return Ok(TextInEffect::NoKey);
            }
            Some(encode_string_list(&self.mirrored_collection_ids()?))
        } else {
            match remote::text_in_effect(self.keyfile(), self.header(), None, key) {
                Some(text) => text?,
                None => self
                    .keyfile()
                    .get_value(self.header(), key)
                    .map(str::to_owned),
            }
        };
        Ok(text.map_or(TextInEffect::NoKey, TextInEffect::Value))
    }
}

/// Refuses the key `collection` of a client section, which the group does
/// not take.
///
/// # Errors
///
/// [`Error::InvalidFormat`] with a text that names the form `@ID:PATTERN` of
/// an allow item and a deny item.
pub(crate) fn refuse_removed_keys(section: &Section<'_, client::Group>) -> Result<()> {
    if section
        .keyfile()
        .get_value(section.header(), "collection")
        .is_some()
    {
        return Err(Error::InvalidFormat(format!(
            "[{}] holds the removed key 'collection'; an allow item or a deny item \
             names the refs of a collection as @ID:PATTERN",
            section.header()
        )));
    }
    Ok(())
}

/// The checks of a client section.
impl SectionCheck for Section<'_, client::Group> {
    /// Checks the section: first the key `collection`, as
    /// [`refuse_removed_keys`] does, then a key that [`client::Group`] does
    /// not list, then the value of each key of the group that the section
    /// sets, in the order of the definition.
    ///
    /// # Errors
    ///
    /// The first error that the call finds.
    fn check(&self) -> Result<()> {
        refuse_removed_keys(self)?;
        client::check_file(self.keyfile(), self.header()).map_err(Error::from)
    }

    /// Returns the value in effect of the key `key` of the section, as
    /// [`RepoConfig::text_in_effect`] states.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key, and the errors of
    /// [`allow_unsigned`](ClientSectionExt::allow_unsigned) for
    /// `allow-unsigned`.
    fn text_in_effect(&self, key: &str) -> Result<TextInEffect> {
        let text = if key == <client::AllowUnsigned as Key<client::Group>>::NAME {
            Some(self.allow_unsigned()?.format())
        } else {
            match client::text_in_effect(self.keyfile(), self.header(), None, key) {
                Some(text) => text?,
                None => self
                    .keyfile()
                    .get_value(self.header(), key)
                    .map(str::to_owned),
            }
        };
        Ok(text.map_or(TextInEffect::NoKey, TextInEffect::Value))
    }
}

/// The sign-api engines that a trust group can name.
pub(crate) const TRUST_ENGINES: &[&str] = &["ed25519", "spki"];

/// The keys of the X.509 trust of the spki engine.
pub(crate) const SPKI_X509_KEYS: &[&str] = &[
    "verification-spki-ca-file",
    "verification-spki-intermediates-file",
    "verification-spki-eku",
    "verification-spki-identity",
    "verification-spki-crl-file",
    "verification-spki-revocation",
];

/// Returns the engine that a `verification-ENGINE-key` or
/// `verification-ENGINE-file` key names, or `None` for another key. A key of
/// the X.509 trust of the spki engine, such as
/// `verification-spki-ca-file`, names `spki`.
pub(crate) fn verification_engine(key: &str) -> Option<&str> {
    if SPKI_X509_KEYS.contains(&key) {
        return Some("spki");
    }
    let rest = key.strip_prefix("verification-")?;
    rest.strip_suffix("-key")
        .or_else(|| rest.strip_suffix("-file"))
}

/// Refuses a key of a trust section that [`trust::Group`] does not list.
/// The call names the first such key in the order of the file.
///
/// # Errors
///
/// [`Error::InvalidFormat`] with one of these texts, where `HEADER` is the
/// header of the section:
///
/// - `[HEADER] holds 'KEY', and a trust group sets a commit policy alone`
///   for `gpg-verify-summary` and `sign-verify-summary`.
/// - `[HEADER] holds 'KEY', and 'ENGINE' is not ed25519 or spki` for a key
///   `verification-ENGINE-key` or `verification-ENGINE-file`.
/// - `[HEADER] holds the unknown key 'KEY'` for each other key.
pub(crate) fn refuse_foreign_keys(section: &Section<'_, trust::Group>) -> Result<()> {
    let header = section.header();
    for key in section.key_names() {
        if <trust::Group as Group>::KEYS.contains(&key) {
            continue;
        }
        let reason = match key {
            "gpg-verify-summary" | "sign-verify-summary" => {
                "a trust group sets a commit policy alone".to_owned()
            }
            _ => match verification_engine(key) {
                Some(engine) if !TRUST_ENGINES.contains(&engine) => {
                    format!("'{engine}' is not ed25519 or spki")
                }
                _ => {
                    return Err(Error::InvalidFormat(format!(
                        "[{header}] holds the unknown key '{key}'"
                    )));
                }
            },
        };
        return Err(Error::InvalidFormat(format!(
            "[{header}] holds '{key}', and {reason}"
        )));
    }
    Ok(())
}

/// The checks of a trust section.
impl SectionCheck for Section<'_, trust::Group> {
    /// Checks the section: first a key that [`trust::Group`] does not list,
    /// as [`refuse_foreign_keys`] does, then the value of each key of the
    /// group that the section sets, in the order of the definition, then the
    /// rules of [`check_x509`](SectionExt::check_x509), with the texts of a
    /// remote section.
    ///
    /// The call does not refuse [`trust::VerificationSpkiIdentity`] with no
    /// [`trust::VerificationSpkiCaFile`]. The reader of the group refuses it.
    ///
    /// # Errors
    ///
    /// The first error that the call finds.
    fn check(&self) -> Result<()> {
        refuse_foreign_keys(self)?;
        trust::check_file(self.keyfile(), self.header())?;
        self.check_x509()
    }

    /// Returns the value in effect of the key `key` of the section, as
    /// [`RepoConfig::text_in_effect`] states.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key.
    fn text_in_effect(&self, key: &str) -> Result<TextInEffect> {
        let text = match trust::text_in_effect(self.keyfile(), self.header(), None, key) {
            Some(text) => text?,
            None => self
                .keyfile()
                .get_value(self.header(), key)
                .map(str::to_owned),
        };
        Ok(text.map_or(TextInEffect::NoKey, TextInEffect::Value))
    }
}

/// The checks of a key section.
impl SectionCheck for Section<'_, key::Group> {
    /// Checks the section: first a key that [`key::Group`] does not list,
    /// then the value of each key of the group that the section sets, in the
    /// order of the definition.
    ///
    /// # Errors
    ///
    /// The first error that the call finds.
    fn check(&self) -> Result<()> {
        key::check_file(self.keyfile(), self.header()).map_err(Error::from)
    }

    /// Returns the value in effect of the key `key` of the section, as
    /// [`RepoConfig::text_in_effect`] states.
    ///
    /// # Errors
    ///
    /// The errors of a read of the key.
    fn text_in_effect(&self, key: &str) -> Result<TextInEffect> {
        let text = match key::text_in_effect(self.keyfile(), self.header(), None, key) {
            Some(text) => text?,
            None => self
                .keyfile()
                .get_value(self.header(), key)
                .map(str::to_owned),
        };
        Ok(text.map_or(TextInEffect::NoKey, TextInEffect::Value))
    }
}

/// Typed reads of the keys of `config`.
impl RepoConfig {
    /// Returns the value in effect of the key `K` of a single group.
    ///
    /// The value comes from the first source that gives one, in the order of
    /// [`Lookup`]: a forced value of the handle, the value of `config`, a
    /// fallback value of the handle, and the default of the key. A config
    /// with no handle has no override.
    ///
    /// The result type is [`Key::Output`]. It is `Option<V>` for a key with
    /// no default that is not required. The call parses the value each time
    /// that it is called. A forced value applies with no parse of the value
    /// of the file.
    ///
    /// # Errors
    ///
    /// - The error of the value type if the value does not parse.
    ///   [`ValueError`](super::ValueError) states the text.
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
        read_in_effect::<K::Group, K>(
            &self.keyfile,
            <K as SingleKey>::Group::NAME,
            Some(&self.overrides),
        )
        .map_err(Error::from)
    }

    /// Returns the value of the key `K` of a single group in `config`, or
    /// `None` if `config` does not set it. The overrides of the handle and
    /// the default of the key do not apply.
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`](super::ValueError) states the text.
    pub fn file_value<K>(&self) -> Result<Option<ValueOf<K>>>
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
    {
        const { assert!(!<K as SingleKey>::Group::NAMED, "a key of a named group") };
        read_file::<K::Group, K>(&self.keyfile, <K as SingleKey>::Group::NAME).map_err(Error::from)
    }

    /// Returns the value in effect of the key `K` of a single group and its
    /// source, or `None` if no source gives a value.
    ///
    /// The call takes the sources in the order of [`Lookup`]. A config with
    /// no handle has no override, so the source is [`Lookup::File`] or
    /// [`Lookup::Default`]. A forced value applies with no parse of the value
    /// of the file.
    ///
    /// # Errors
    ///
    /// The error of the value type if the value does not parse.
    /// [`ValueError`](super::ValueError) states the text.
    pub fn lookup<K>(&self) -> Result<Option<Lookup<ValueOf<K>>>>
    where
        K: SingleKey + Key<<K as SingleKey>::Group>,
    {
        const { assert!(!<K as SingleKey>::Group::NAMED, "a key of a named group") };
        lookup::<K::Group, K>(
            &self.keyfile,
            <K as SingleKey>::Group::NAME,
            Some(&self.overrides),
        )
        .map_err(Error::from)
    }

    /// Returns the section `name` of the named group `G`, or `None` if no
    /// source has such a section.
    ///
    /// A section of [`remote::Group`] comes from `config`, or else from the
    /// first `.conf` file of the remotes directory that holds it, in the
    /// order of [`sections`](RepoConfig::sections). A section of each other
    /// group comes from `config`.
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
        self.sources::<G>().find_map(|(keyfile, file)| {
            let header = keyfile.group_name(&header)?;
            Some(Section::from_parts(keyfile, header, file))
        })
    }

    /// Returns each section of the named group `G`.
    ///
    /// The sections of `config` come first, in the order of the file. For
    /// [`remote::Group`], the sections of each `.conf` file of the remotes
    /// directory follow: the files in the byte order of their names, and the
    /// sections of each file in the order of the file. The `.conf` files
    /// give no section of another group.
    ///
    /// The call skips a header of the group whose section name is empty or
    /// holds `"`, for example `[NAME ""]` or `[NAME "a" "b"]`.
    pub fn sections<G: Group>(&self) -> impl Iterator<Item = Section<'_, G>> {
        const { assert!(G::NAMED, "a single group has no section") };
        self.sources::<G>().flat_map(|(keyfile, file)| {
            keyfile.groups().filter_map(move |header| {
                section_name::<G>(header)?;
                Some(Section::from_parts(keyfile, header, file))
            })
        })
    }

    /// Returns the section that `reference` names.
    ///
    /// The call finds the section as [`section`](RepoConfig::section) does.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] if no source has such a section. A name that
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

    /// Refuses a key of the group `G` that the closed group does not list.
    ///
    /// For a single group, the call checks the group `[NAME]` of `config`.
    /// For a named group, it checks each section of the group in `config`,
    /// in the order of the file, as [`Section::refuse_unknown_keys`] does.
    /// The call checks nothing if
    /// [`Group::CLOSED`] of `G` is `false`. It checks each key against the key
    /// list of `G` alone, and gives the unknown-key text for a key outside
    /// the list. It names the first such key in the order of the file.
    ///
    /// For the removed key `collection` of a client group, the call gives
    /// the unknown-key text. [`check`](RepoConfig::check) gives a text that
    /// starts with `[HEADER] holds the removed key 'collection'` for this
    /// key.
    ///
    /// For the keys `gpg-verify-summary`, `sign-verify-summary`, and
    /// `verification-ENGINE-key` and `verification-ENGINE-file` of an engine
    /// other than `ed25519` and `spki` in a trust group, the call also gives
    /// the unknown-key text. [`check`](RepoConfig::check) and the readers of a
    /// trust group give a text that states the reason, as [`trust`] states.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] with the text `[HEADER] holds the unknown key
    /// 'KEY'`, where `HEADER` is the header of the group.
    ///
    /// # Examples
    ///
    /// ```
    /// use ostrya::config::RepoConfig;
    ///
    /// ostrya::config_group! {
    ///     pub group tool = "ex-tool", closed {
    ///         Jobs: Option<u32> = "jobs";
    ///     }
    /// }
    ///
    /// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n[ex-tool]\njobs=4\n")?;
    /// cfg.refuse_unknown_keys::<tool::Group>()?;
    /// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n[ex-tool]\nzzz=1\n")?;
    /// assert_eq!(
    ///     cfg.refuse_unknown_keys::<tool::Group>().unwrap_err().to_string(),
    ///     "invalid format: [ex-tool] holds the unknown key 'zzz'"
    /// );
    /// # Ok::<(), ostrya::Error>(())
    /// ```
    pub fn refuse_unknown_keys<G: Group>(&self) -> Result<()> {
        ConfigView::new(&self.keyfile)
            .refuse_unknown_keys::<G>()
            .map_err(Error::from)
    }

    /// Returns the key files that hold the sections of the group `G`, each
    /// with the name of its `.conf` file, or `None` for `config`.
    fn sources<G: Group>(&self) -> impl Iterator<Item = (&KeyFile, Option<&str>)> {
        let is_remote = const { str_eq(G::NAME, <remote::Group as Group>::NAME) };
        let files: &[RemoteFile] = if is_remote { &self.remote_files } else { &[] };
        std::iter::once((&self.keyfile, None)).chain(
            files
                .iter()
                .map(|file| (&file.keyfile, Some(file.name.as_str()))),
        )
    }
}
