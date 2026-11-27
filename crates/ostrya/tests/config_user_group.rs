//! Tests of the groups that a library user defines with `config_group!`, as
//! a tool such as debles defines them: the reads through `RepoConfig::parse`
//! and through a repository, the sections of a named group, the marker
//! traits, and the error texts.

mod common;

use common::TmpDir;
use ostrya::config::{Group, Lookup, Overridable, RepoConfig, Settable};
use ostrya::{CreateOptions, Repo, RepoMode};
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
