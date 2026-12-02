//! Tests of the groups that a library user defines with `config_group!`, as
//! a tool such as debles defines them: the reads through `RepoConfig::parse`
//! and through a repository, the sections of a named group, the marker
//! traits, and the error texts.

mod common;

use common::TmpDir;
use ostrya::config::{
    ConfigError, Group, Lookup, Overridable, RepoConfig, Settable, Value, ValueError,
};
use ostrya::{CreateOptions, Error, OpenOptions, Repo, RepoMode};
use ostrya_rt::block_on;

ostrya::config_group! {
    /// `[ex-debles]`
    pub group debles = "ex-debles" {
        /// The target of a build.
        Target: Option<String> = "target";
        /// The number of parallel jobs.
        Parallel: u32 = "parallel", default 4, overridable;
        /// `true` for a strict build.
        Strict: bool = "strict", default false, fixed;
    }
}

ostrya::config_group! {
    /// `[ex-debles image "NAME"]`
    pub group image = named "ex-debles image", closed {
        /// The architecture of the image.
        Arch: String = "arch", required;
        /// The tags of the image.
        Tags: Vec<String> = "tags", default Vec::new();
    }
}

ostrya::config_group! {
    /// `[ex-debles lock]`
    pub group lock = "ex-debles lock", closed {
        /// The owner of the lock.
        Owner: Option<String> = "owner";
    }
}

/// A value whose text the type gives as it holds it, with no escape.
#[derive(Debug, Clone)]
pub struct RawText {
    text: String,
}

impl Value for RawText {
    fn parse(raw: &str) -> Result<Self, ValueError> {
        Ok(RawText {
            text: raw.to_owned(),
        })
    }

    fn format(&self) -> String {
        self.text.clone()
    }
}

ostrya::config_group! {
    /// `[ex-raw]`
    pub group raw = "ex-raw" {
        /// A text that the key file holds as the value type gives it.
        Text: Option<RawText> = "text";
    }
}

const BASE: &str = "[core]\nrepo_version=1\nmode=bare\n";

#[test]
fn a_user_group_reads_through_a_parsed_config() {
    let cfg =
        RepoConfig::parse(&format!("{BASE}[ex-debles]\ntarget=x86_64\nstrict=true\n")).unwrap();
    assert_eq!(
        cfg.get::<debles::Target>().unwrap().as_deref(),
        Some("x86_64")
    );
    assert_eq!(cfg.get::<debles::Parallel>().unwrap(), 4);
    assert_eq!(
        cfg.lookup::<debles::Parallel>().unwrap(),
        Some(Lookup::Default(4))
    );
    assert!(cfg.get::<debles::Strict>().unwrap());
    assert_eq!(cfg.file_value::<debles::Parallel>().unwrap(), None);

    let empty = RepoConfig::parse(BASE).unwrap();
    assert_eq!(empty.get::<debles::Target>().unwrap(), None);
    assert_eq!(empty.lookup::<debles::Target>().unwrap(), None);
}

#[test]
fn a_user_group_reads_through_a_repository() {
    let dir = TmpDir::new("config-user-group");
    let root = dir.path().join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let mut keyfile = repo.config().keyfile().clone();
        keyfile
            .set_string("ex-debles", "target", "aarch64")
            .unwrap();
        keyfile
            .set_string("ex-debles image \"base\"", "arch", "arm64")
            .unwrap();
        repo.write_config(&keyfile).await.unwrap();

        let repo = Repo::open(&root).await.unwrap();
        assert_eq!(
            repo.config().get::<debles::Target>().unwrap().as_deref(),
            Some("aarch64")
        );
        let base = repo.config().section::<image::Group>("base").unwrap();
        assert_eq!(base.get::<image::Arch>().unwrap(), "arm64");
    });
}

#[test]
fn a_named_user_group_lists_its_sections() {
    let cfg = RepoConfig::parse(&format!(
        "{BASE}[ex-debles image \"base\"]\narch=amd64\ntags=a;b;\n\
         [ex-debles]\nparallel=2\n\
         [ex-debles image \"extra\"]\narch=arm64\n"
    ))
    .unwrap();
    let images: Vec<(String, String, Vec<String>)> = cfg
        .sections::<image::Group>()
        .map(|s| {
            (
                s.name().to_owned(),
                s.get::<image::Arch>().unwrap(),
                s.get::<image::Tags>().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        images,
        [
            (
                "base".to_owned(),
                "amd64".to_owned(),
                vec!["a".to_owned(), "b".to_owned()]
            ),
            ("extra".to_owned(), "arm64".to_owned(), Vec::new()),
        ]
    );
    assert_eq!(cfg.get::<debles::Parallel>().unwrap(), 2);
}

#[test]
fn the_marker_traits_follow_the_words_of_the_keys() {
    fn overridable<K: Overridable>() {}
    fn settable<K: Settable>() {}
    overridable::<debles::Parallel>();
    settable::<debles::Target>();
    settable::<debles::Parallel>();
}

#[test]
fn a_bad_value_names_the_group_and_the_key() {
    let cfg = RepoConfig::parse(&format!("{BASE}[ex-debles]\nparallel=-3\n")).unwrap();
    assert_eq!(
        cfg.get::<debles::Parallel>().unwrap_err().to_string(),
        "invalid format: [ex-debles] parallel -3 is out of the range 0-4294967295"
    );
    let cfg = RepoConfig::parse(&format!("{BASE}[ex-debles]\nstrict=yes\n")).unwrap();
    assert_eq!(
        cfg.get::<debles::Strict>().unwrap_err().to_string(),
        "keyfile: value 'yes' for ex-debles.strict is not a boolean"
    );
    let cfg = RepoConfig::parse(&format!("{BASE}[ex-debles image \"x\"]\ntags=a\n")).unwrap();
    assert_eq!(
        cfg.section::<image::Group>("x")
            .unwrap()
            .get::<image::Arch>()
            .unwrap_err()
            .to_string(),
        "invalid format: [ex-debles image \"x\"] has no arch"
    );
}

/// The closed check of a user group refuses an unknown key with the text
/// of the closed groups of the port. It does nothing for an open group, and
/// `RepoConfig::check` does not run it.
#[test]
fn the_closed_check_of_a_user_group_refuses_an_unknown_key() {
    let cfg = RepoConfig::parse(&format!(
        "{BASE}[ex-debles]\nzzz=1\n\
         [ex-debles image \"base\"]\narch=amd64\n\
         [ex-debles image \"extra\"]\narch=arm64\nsize=9\nzzz=1\n\
         [ex-debles lock]\nowner=me\nyyy=2\n"
    ))
    .unwrap();
    cfg.check().unwrap();
    cfg.refuse_unknown_keys::<debles::Group>().unwrap();
    assert_eq!(
        cfg.refuse_unknown_keys::<image::Group>()
            .unwrap_err()
            .to_string(),
        "invalid format: [ex-debles image \"extra\"] holds the unknown key 'size'"
    );
    assert_eq!(
        cfg.refuse_unknown_keys::<lock::Group>()
            .unwrap_err()
            .to_string(),
        "invalid format: [ex-debles lock] holds the unknown key 'yyy'"
    );
    let base = cfg.section::<image::Group>("base").unwrap();
    base.refuse_unknown_keys().unwrap();
    let extra = cfg.section::<image::Group>("extra").unwrap();
    let err = extra.refuse_unknown_keys().unwrap_err();
    assert!(matches!(err, ConfigError::InvalidFormat(_)), "{err}");
    assert_eq!(
        err.to_string(),
        "invalid format: [ex-debles image \"extra\"] holds the unknown key 'size'"
    );
    let cfg = RepoConfig::parse(BASE).unwrap();
    cfg.refuse_unknown_keys::<image::Group>().unwrap();
    cfg.refuse_unknown_keys::<lock::Group>().unwrap();
}

/// The public closed check of a trust group gives the unknown-key text for
/// each key that the group does not list. `RepoConfig::check` gives the text
/// of the reader of the trust groups for a key of a summary check.
#[test]
fn the_closed_check_of_a_trust_group_gives_the_unknown_key_text() {
    use ostrya::config::trust;

    for (key, reader) in [
        (
            "gpg-verify-summary",
            "holds 'gpg-verify-summary', and a trust group sets a commit policy alone",
        ),
        (
            "sign-verify-summary",
            "holds 'sign-verify-summary', and a trust group sets a commit policy alone",
        ),
        (
            "verification-foo-key",
            "holds 'verification-foo-key', and 'foo' is not ed25519 or spki",
        ),
        ("zzz", "holds the unknown key 'zzz'"),
    ] {
        let cfg = RepoConfig::parse(&format!(
            "{BASE}[ex-ostrya trust \"t\"]\nsign-verify=ed25519\n{key}=1\n"
        ))
        .unwrap();
        let unknown =
            format!("invalid format: [ex-ostrya trust \"t\"] holds the unknown key '{key}'");
        assert_eq!(
            cfg.refuse_unknown_keys::<trust::Group>()
                .unwrap_err()
                .to_string(),
            unknown
        );
        let section = cfg.section::<trust::Group>("t").unwrap();
        assert_eq!(
            section.refuse_unknown_keys().unwrap_err().to_string(),
            unknown
        );
        assert_eq!(
            cfg.check().unwrap_err().to_string(),
            format!("invalid format: [ex-ostrya trust \"t\"] {reader}")
        );
    }
}

#[test]
fn the_group_constants_follow_the_definition() {
    assert_eq!(<debles::Group as Group>::NAME, "ex-debles");
    const { assert!(!<debles::Group as Group>::NAMED) };
    const { assert!(!<debles::Group as Group>::CLOSED) };
    assert_eq!(
        <debles::Group as Group>::KEYS,
        ["target", "parallel", "strict"]
    );
    assert_eq!(<image::Group as Group>::NAME, "ex-debles image");
    const { assert!(<image::Group as Group>::NAMED) };
    const { assert!(<image::Group as Group>::CLOSED) };
    assert_eq!(<image::Group as Group>::KEYS, ["arch", "tags"]);
}

#[test]
fn the_marker_lists_follow_the_words_of_the_keys() {
    assert_eq!(<debles::Group as Group>::OVERRIDABLE, ["parallel"]);
    assert_eq!(<debles::Group as Group>::SETTABLE, ["target", "parallel"]);
    assert!(<image::Group as Group>::OVERRIDABLE.is_empty());
    assert!(<image::Group as Group>::SETTABLE.is_empty());
}

/// A user key with the word `overridable` takes a forced value and a
/// fallback value of the handle. A settable user key takes a create value.
#[test]
fn a_user_key_takes_an_override_and_a_create_value() {
    let dir = TmpDir::new("config-user-group-overrides");
    let root = dir.path().join("repo");
    block_on(async {
        let created = CreateOptions::new(RepoMode::Archive)
            .set::<debles::Target>("riscv64".to_owned())
            .set::<debles::Parallel>(3)
            .fallback::<debles::Parallel>(9)
            .create(&root)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("config")).unwrap(),
            "[core]\nrepo_version=1\nmode=archive-z2\n\n[ex-debles]\ntarget=riscv64\nparallel=3\n"
        );
        assert_eq!(
            created.config().lookup::<debles::Parallel>().unwrap(),
            Some(Lookup::File(3))
        );

        let forced = OpenOptions::new()
            .force::<debles::Parallel>(2)
            .open(&root)
            .await
            .unwrap();
        assert_eq!(
            forced.config().lookup::<debles::Parallel>().unwrap(),
            Some(Lookup::Forced(2))
        );
        assert_eq!(
            forced.config().file_value::<debles::Parallel>().unwrap(),
            Some(3)
        );
    });

    let other = dir.path().join("other");
    let repo = block_on(
        CreateOptions::new(RepoMode::Archive)
            .fallback::<debles::Parallel>(9)
            .create(&other),
    )
    .unwrap();
    assert_eq!(
        repo.config().lookup::<debles::Parallel>().unwrap(),
        Some(Lookup::Fallback(9))
    );
}

/// A create refuses a `set` text that a key file cannot hold, and writes
/// nothing.
#[test]
fn a_create_refuses_a_set_text_that_a_key_file_cannot_hold() {
    let dir = TmpDir::new("config-user-group-bad-text");
    let root = dir.path().join("repo");
    let text = RawText {
        text: "a\n[core]\nmode=bare".to_owned(),
    };
    let err = block_on(
        CreateOptions::new(RepoMode::Archive)
            .set::<raw::Text>(text)
            .create(&root),
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err}");
    assert!(!root.exists());
}
