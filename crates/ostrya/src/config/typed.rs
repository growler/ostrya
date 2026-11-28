//! The traits of a group and of a key, and the const checks of their names.

use super::Value;

/// The seal of [`Group`]. A type outside the crate gets [`Group`] through
/// [`UserGroup`] alone.
pub(crate) mod sealed {
    /// The seal of [`Group`](super::Group).
    pub trait Sealed {}
}

/// A group of `config`: a single group, such as `[core]`, or a named group,
/// such as `[remote "NAME"]`.
///
/// The trait is sealed. The crate implements it for its own groups, and a
/// blanket impl implements it for each type that implements [`UserGroup`].
/// [`config_group!`](crate::config_group) writes one marker type for each
/// group.
///
/// # Examples
///
/// ```
/// use ostrya::config::{Group, repo};
///
/// assert_eq!(<repo::Group as Group>::NAME, "core");
/// assert!(!<repo::Group as Group>::NAMED);
/// assert!(<repo::Group as Group>::KEYS.contains(&"fsync"));
/// ```
pub trait Group: sealed::Sealed + 'static {
    /// The group name of a single group, or the first word of the header of
    /// a named group.
    ///
    /// The header of a named group is `NAME "SECTION"`. For example, `NAME`
    /// is `remote` for `[remote "origin"]`.
    const NAME: &'static str;
    /// `true` for a named group, `[NAME "SECTION"]`, and `false` for a single
    /// group, `[NAME]`.
    const NAMED: bool;
    /// `true` if a key that [`KEYS`](Group::KEYS) does not list is not valid
    /// in the group.
    ///
    /// The crate enforces the flag for its own groups:
    /// [`RepoConfig::check`](crate::config::RepoConfig::check) and the reader
    /// of the group, such as
    /// [`ClientAccess::from_config`](crate::access::ClientAccess::from_config),
    /// refuse a key that the group does not list. These calls do not check
    /// the key list of a group of a library user. A library user checks it
    /// with [`Section::refuse_unknown_keys`](crate::config::Section::refuse_unknown_keys)
    /// or [`RepoConfig::refuse_unknown_keys`](crate::config::RepoConfig::refuse_unknown_keys).
    const CLOSED: bool;
    /// The key names of the group, in the order of the definition.
    ///
    /// A typed read or write of a key that is not in this list does not
    /// compile. The check runs when the compiler instantiates the call, so
    /// it fails `cargo build`, and `cargo check` does not run it.
    const KEYS: &'static [&'static str];
    /// The names of the keys of the group that take an override of the
    /// repository handle.
    ///
    /// [`config_group!`](crate::config_group) writes the name of each key
    /// with the word `overridable`. The list is empty for a named group.
    ///
    /// This list and [`SETTABLE`](Group::SETTABLE) decide which keys of the
    /// group take an override or a create value. An impl of
    /// [`Overridable`] or [`Settable`] by a library user changes neither
    /// list.
    const OVERRIDABLE: &'static [&'static str];
    /// The names of the keys of the group that a create can write into a new
    /// `config`.
    ///
    /// [`config_group!`](crate::config_group) writes the name of each key of
    /// a single group without the word `fixed`. The list is empty for a
    /// named group.
    const SETTABLE: &'static [&'static str];
}

/// A group of `config` that a library user defines.
///
/// A blanket impl makes each `UserGroup` a [`Group`]. The impl checks the
/// name and the key list at compile time:
///
/// - The group name starts with `ex-`.
/// - The group name is not `ex-integrity` or `ex-ostrya`, and it does not
///   start with `ex-ostrya` and a space. The port uses these names.
/// - The group name holds no `[`, `]`, `"`, or line break.
/// - Each key name is a key that a key file can hold: it is not empty, it
///   does not start or end with a space or a tab, it holds no `=` and no
///   line break, and it does not start with `#` or `[`.
/// - No key name occurs two times.
/// - Each name of [`OVERRIDABLE`](UserGroup::OVERRIDABLE) and of
///   [`SETTABLE`](UserGroup::SETTABLE) is a name of
///   [`KEYS`](UserGroup::KEYS). Both lists of a named group are empty.
///
/// The check fails the build with error E0080 and the text of the rule.
/// [`config_group!`](crate::config_group) runs the check where it defines
/// the group, so a group that no code uses is also checked, and the check
/// fails `cargo check` too. The check of an impl that a caller writes by
/// hand runs when the compiler instantiates a call that uses the group. It
/// fails `cargo build`, and `cargo check` does not run it.
///
/// # Examples
///
/// A group with the name `ex-debles` compiles:
///
/// ```
/// ostrya::config_group! {
///     pub group debles = "ex-debles" {
///         Target: Option<String> = "target";
///     }
/// }
/// ```
///
/// The port reserves `ex-ostrya` and each name that starts with `ex-ostrya`
/// and a space:
///
/// ```compile_fail,E0080
/// ostrya::config_group! {
///     pub group server = "ex-ostrya server" {
///         Target: Option<String> = "target";
///     }
/// }
/// ```
///
/// A user group name starts with `ex-`:
///
/// ```compile_fail,E0080
/// ostrya::config_group! {
///     pub group debles = "debles" {
///         Target: Option<String> = "target";
///     }
/// }
/// ```
pub trait UserGroup: 'static {
    /// The value of [`Group::NAME`].
    const NAME: &'static str;
    /// The value of [`Group::NAMED`].
    const NAMED: bool;
    /// The value of [`Group::CLOSED`].
    const CLOSED: bool;
    /// The value of [`Group::KEYS`].
    const KEYS: &'static [&'static str];
    /// The value of [`Group::OVERRIDABLE`].
    const OVERRIDABLE: &'static [&'static str];
    /// The value of [`Group::SETTABLE`].
    const SETTABLE: &'static [&'static str];
}

impl<T: UserGroup> sealed::Sealed for T {}

impl<T: UserGroup> Group for T {
    const NAME: &'static str = {
        assert!(
            starts_with(T::NAME, "ex-"),
            "a user group name starts with `ex-`"
        );
        assert!(!is_reserved(T::NAME), "reserved group name");
        assert!(
            !has_group_structural(T::NAME),
            "a group name cannot hold `[`, `]`, `\"`, or a line break"
        );
        T::NAME
    };
    const NAMED: bool = T::NAMED;
    const CLOSED: bool = T::CLOSED;
    const KEYS: &'static [&'static str] = {
        let mut i = 0;
        while i < T::KEYS.len() {
            assert!(
                is_key_text(T::KEYS[i]),
                "a key name that a key file cannot hold"
            );
            i += 1;
        }
        assert!(
            !has_duplicate(T::KEYS),
            "a key name occurs two times in the key list"
        );
        T::KEYS
    };
    const OVERRIDABLE: &'static [&'static str] = {
        assert!(
            lists_all(T::KEYS, T::OVERRIDABLE),
            "a name of `OVERRIDABLE` is not in `KEYS`"
        );
        assert!(
            !T::NAMED || T::OVERRIDABLE.is_empty(),
            "`OVERRIDABLE` of a named group is not empty"
        );
        T::OVERRIDABLE
    };
    const SETTABLE: &'static [&'static str] = {
        assert!(
            lists_all(T::KEYS, T::SETTABLE),
            "a name of `SETTABLE` is not in `KEYS`"
        );
        assert!(
            !T::NAMED || T::SETTABLE.is_empty(),
            "`SETTABLE` of a named group is not empty"
        );
        T::SETTABLE
    };
}

/// One key of the group `G`.
///
/// Each key is a zero-sized type. The type states the key name, the value
/// type, the built-in default, and the type that a read gives.
/// [`config_group!`](crate::config_group) writes these types. A caller can
/// also write the impls by hand. [`Group::KEYS`] must then list
/// [`NAME`](Key::NAME), or a typed read or write of the key does not
/// compile. This check runs when the compiler instantiates the call, so it
/// fails `cargo build`, and `cargo check` does not run it.
///
/// A key type of a library user can name a key that a group of the port
/// lists, for example `fsync` of [`repo::Group`](super::repo::Group). A
/// read of that key type gives the value with the value type of the key
/// type. [`Group::OVERRIDABLE`] and [`Group::SETTABLE`] decide which keys of
/// a group take an override or a create value. An impl of [`Overridable`]
/// or [`Settable`] by a library user changes neither list.
///
/// A read of a section takes a key of the group of the section alone:
///
/// ```
/// use ostrya::config::RepoConfig;
///
/// ostrya::config_group! {
///     pub group a = named "ex-a" {
///         X: Option<String> = "x";
///     }
/// }
/// ostrya::config_group! {
///     pub group b = named "ex-b" {
///         X: Option<String> = "x";
///     }
/// }
///
/// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n[ex-a \"s\"]\nx=1\n")?;
/// let section = cfg.section::<a::Group>("s").unwrap();
/// assert_eq!(section.get::<a::X>()?.as_deref(), Some("1"));
/// # Ok::<(), ostrya::Error>(())
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::RepoConfig;
///
/// ostrya::config_group! {
///     pub group a = named "ex-a" {
///         X: Option<String> = "x";
///     }
/// }
/// ostrya::config_group! {
///     pub group b = named "ex-b" {
///         X: Option<String> = "x";
///     }
/// }
///
/// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n[ex-a \"s\"]\nx=1\n")?;
/// let section = cfg.section::<a::Group>("s").unwrap();
/// let _ = section.get::<b::X>()?;
/// # Ok::<(), ostrya::Error>(())
/// ```
pub trait Key<G: Group>: 'static {
    /// The key name.
    const NAME: &'static str;
    /// The value type of the key.
    type Value: Value;
    /// The type that a read of the value in effect gives.
    ///
    /// It is [`Value`](Key::Value) for a key with a default and for a
    /// required key, and `Option<Value>` for each other key.
    type Output;
    /// Returns the built-in default of the key, or `None` if the key has no
    /// default.
    fn default_value() -> Option<Self::Value>;
    /// Makes the output of a read from the value in effect.
    ///
    /// `value` is `None` if the key is absent and has no default. The result
    /// is `None` if the key is required and `value` is `None`.
    fn output(value: Option<Self::Value>) -> Option<Self::Output>;
}

/// A key of a single group.
///
/// The trait names the group of the key, so
/// [`RepoConfig::get`](super::RepoConfig::get) takes the key as its one type
/// argument. [`config_group!`](crate::config_group) implements it for each
/// key of a single group. A key of a named group does not implement it, so
/// a read of such a key on `RepoConfig` does not compile:
///
/// ```
/// use ostrya::config::RepoConfig;
///
/// ostrya::config_group! {
///     pub group tool = "ex-tool" {
///         Jobs: u32 = "jobs", default 4;
///     }
/// }
///
/// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n")?;
/// assert_eq!(cfg.get::<tool::Jobs>()?, 4);
/// # Ok::<(), ostrya::Error>(())
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::RepoConfig;
///
/// ostrya::config_group! {
///     pub group tool = named "ex-tool" {
///         Jobs: u32 = "jobs", default 4;
///     }
/// }
///
/// let cfg = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\n")?;
/// let _ = cfg.get::<tool::Jobs>()?;
/// # Ok::<(), ostrya::Error>(())
/// ```
pub trait SingleKey: 'static {
    /// The group of the key.
    type Group: Group;
}

/// A key of a single group that takes an override of the repository handle.
///
/// [`OpenOptions::force`](crate::OpenOptions::force),
/// [`OpenOptions::fallback`](crate::OpenOptions::fallback), and
/// [`CreateOptions::fallback`](crate::CreateOptions::fallback) take such a
/// key. They also check at compile time that [`Group::OVERRIDABLE`] of the
/// group lists the key.
///
/// The word `overridable` of [`config_group!`](crate::config_group) adds
/// this trait and the name of the key to [`Group::OVERRIDABLE`]. A key that
/// does not implement it takes no override:
///
/// ```
/// use ostrya::config::{Overridable, repo};
///
/// fn takes<K: Overridable>() {}
/// takes::<repo::Fsync>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Overridable, repo};
///
/// fn takes<K: Overridable>() {}
/// takes::<repo::Mode>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Overridable, repo};
///
/// fn takes<K: Overridable>() {}
/// takes::<repo::Locking>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Overridable, repo};
///
/// fn takes<K: Overridable>() {}
/// takes::<repo::DisableXattrs>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Overridable, repo};
///
/// fn takes<K: Overridable>() {}
/// takes::<repo::CollectionId>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Overridable, ex_ostrya};
///
/// fn takes<K: Overridable>() {}
/// takes::<ex_ostrya::RemotesConfigDir>();
/// ```
pub trait Overridable: SingleKey {}

/// A key of a single group that a create can write into a new `config`.
///
/// [`CreateOptions::set`](crate::CreateOptions::set) takes such a key. It
/// also checks at compile time that [`Group::SETTABLE`] of the group lists
/// the key.
///
/// [`config_group!`](crate::config_group) adds this trait to each key of a
/// single group, except a key with the word `fixed`, and adds the name of
/// each such key to [`Group::SETTABLE`]. `[core] mode` and
/// `[core] repo_version` do not implement it, because the create writes
/// them itself:
///
/// ```
/// use ostrya::config::{Settable, repo};
///
/// fn takes<K: Settable>() {}
/// takes::<repo::Locking>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Settable, repo};
///
/// fn takes<K: Settable>() {}
/// takes::<repo::Mode>();
/// ```
///
/// ```compile_fail,E0277
/// use ostrya::config::{Settable, repo};
///
/// fn takes<K: Settable>() {}
/// takes::<repo::RepoVersion>();
/// ```
///
/// A key of a library user without the word `fixed` implements the trait:
///
/// ```
/// use ostrya::config::Settable;
///
/// ostrya::config_group! {
///     pub group tool = "ex-tool" {
///         Strict: bool = "strict", default false;
///     }
/// }
///
/// fn takes<K: Settable>() {}
/// takes::<tool::Strict>();
/// ```
///
/// The word `fixed` removes the trait:
///
/// ```compile_fail,E0277
/// use ostrya::config::Settable;
///
/// ostrya::config_group! {
///     pub group tool = "ex-tool" {
///         Strict: bool = "strict", default false, fixed;
///     }
/// }
///
/// fn takes<K: Settable>() {}
/// takes::<tool::Strict>();
/// ```
pub trait Settable: SingleKey {}

/// The value type of the key `K` of a single group.
pub(crate) type ValueOf<K> = <K as Key<<K as SingleKey>::Group>>::Value;

/// The output type of the key `K` of a single group.
pub(crate) type OutputOf<K> = <K as Key<<K as SingleKey>::Group>>::Output;

/// Returns `true` if `s` starts with `prefix`.
const fn starts_with(s: &str, prefix: &str) -> bool {
    let (s, prefix) = (s.as_bytes(), prefix.as_bytes());
    if s.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if s[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` if `a` and `b` are the same text.
pub(crate) const fn str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && starts_with(a, b)
}

/// Returns `true` if the port uses the group name `name`: `ex-integrity`,
/// `ex-ostrya`, or a name that starts with `ex-ostrya` and a space.
pub(crate) const fn is_reserved(name: &str) -> bool {
    str_eq(name, "ex-integrity") || str_eq(name, "ex-ostrya") || starts_with(name, "ex-ostrya ")
}

/// Returns `true` if the group name `name` is empty or holds `[`, `]`, `"`,
/// or a line break.
pub(crate) const fn has_group_structural(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'[' | b']' | b'"' | b'\n' | b'\r') {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if a key file can hold the key name `key`.
///
/// The rules are the key rules of [`KeyFile::set_value`]: the key is not
/// empty, does not start or end with a space or a tab, holds no `=` and no
/// line break, and does not start with `#` or `[`.
///
/// [`KeyFile::set_value`]: ostrya_core::KeyFile::set_value
pub(crate) const fn is_key_text(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some((&first, _)) = bytes.split_first() else {
        return false;
    };
    let last = bytes[bytes.len() - 1];
    if matches!(first, b' ' | b'\t' | b'#' | b'[') || matches!(last, b' ' | b'\t') {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'=' | b'\n' | b'\r') {
            return false;
        }
        i += 1;
    }
    true
}

/// Returns `true` if a name occurs two times in `keys`.
pub(crate) const fn has_duplicate(keys: &[&str]) -> bool {
    let mut i = 0;
    while i < keys.len() {
        let mut j = i + 1;
        while j < keys.len() {
            if str_eq(keys[i], keys[j]) {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `keys` holds `key`.
pub(crate) const fn lists(keys: &[&str], key: &str) -> bool {
    let mut i = 0;
    while i < keys.len() {
        if str_eq(keys[i], key) {
            return true;
        }
        i += 1;
    }
    false
}

/// Returns `true` if `keys` holds each name of `names`.
const fn lists_all(keys: &[&str], names: &[&str]) -> bool {
    let mut i = 0;
    while i < names.len() {
        if !lists(keys, names[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_names_are_the_names_of_the_port() {
        for name in [
            "ex-integrity",
            "ex-ostrya",
            "ex-ostrya server",
            "ex-ostrya client",
        ] {
            assert!(is_reserved(name), "{name:?}");
        }
        for name in [
            "ex-debles",
            "ex-ostrya-x",
            "ex-integrityx",
            "ex-ostryax",
            "ex-",
        ] {
            assert!(!is_reserved(name), "{name:?}");
        }
        assert!(starts_with("ex-debles", "ex-"));
        assert!(!starts_with("debles", "ex-"));
        assert!(!starts_with("ex", "ex-"));
    }

    #[test]
    fn group_structural_characters_are_refused() {
        for name in ["", "a[b", "a]b", "a\"b", "a\nb", "a\rb"] {
            assert!(has_group_structural(name), "{name:?}");
        }
        for name in ["ex-a", "ex-a b", "ex-\u{e9}"] {
            assert!(!has_group_structural(name), "{name:?}");
        }
    }

    #[test]
    fn key_text_follows_the_key_file_rules() {
        for key in ["k", "a#b", "a[b", "a b", "k\u{a0}"] {
            assert!(is_key_text(key), "{key:?}");
            assert!(
                ostrya_core::KeyFile::default()
                    .set_value("g", key, "v")
                    .is_ok()
            );
        }
        for key in [
            "", " k", "k ", "\tk", "k\t", "a=b", "a\nb", "a\rb", "#k", "[k",
        ] {
            assert!(!is_key_text(key), "{key:?}");
            assert!(
                ostrya_core::KeyFile::default()
                    .set_value("g", key, "v")
                    .is_err()
            );
        }
    }

    #[test]
    fn duplicates_and_membership() {
        assert!(!has_duplicate(&[]));
        assert!(!has_duplicate(&["a", "b", "ab"]));
        assert!(has_duplicate(&["a", "b", "a"]));
        assert!(lists(&["a", "b"], "b"));
        assert!(!lists(&["a", "b"], "c"));
        assert!(!lists(&["ab"], "a"));
        assert!(lists_all(&["a", "b"], &[]));
        assert!(lists_all(&["a", "b"], &["b", "a"]));
        assert!(!lists_all(&["a", "b"], &["a", "c"]));
    }
}
