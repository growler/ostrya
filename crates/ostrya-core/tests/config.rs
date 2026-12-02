#![forbid(unsafe_code)]

//! The typed config API of `ostrya-core` alone.
//!
//! A tool that links `ostrya-core` and not `ostrya` defines its own groups,
//! reads them and the keys of `[core]` from a key file, and edits the key
//! file through the key types.

use ostrya_core::config::{
    ConfigEdit, ConfigError, ConfigView, Group, Lookup, RemoteSource, Tristate, ex_integrity, repo,
};
use ostrya_core::{KeyFile, RepoMode};

ostrya_core::config_group! {
    /// The keys of a tool.
    pub group tool = "ex-tool" {
        /// The number of parallel jobs.
        Jobs: u32 = "jobs", default 4;
    }
}

ostrya_core::config_group! {
    /// The images of a tool.
    pub group image = named "ex-tool image", closed {
        /// The architecture of an image.
        Arch: String = "arch", required;
        /// The tags of an image.
        Tags: Vec<String> = "tags", default Vec::new();
    }
}

const TEXT: &str = "[core]\nrepo_version=1\nmode=bare\n\n[ex-tool]\njobs=8\n\n\
                    [ex-tool image \"base\"]\narch=amd64\n\n\
                    [ex-tool image \"extra\"]\narch=arm64\ntags=a;b;\n";

#[test]
fn a_tool_reads_and_edits_its_groups_and_core() -> Result<(), ConfigError> {
    let mut kf = KeyFile::parse(TEXT)?;
    let view = ConfigView::new(&kf);
    assert_eq!(view.get::<tool::Jobs>()?, 8);
    assert_eq!(view.get::<repo::Mode>()?, RepoMode::Bare);
    assert_eq!(view.lookup::<repo::Fsync>()?, Some(Lookup::Default(true)));
    assert_eq!(view.get::<ex_integrity::Fsverity>()?, None);

    ConfigEdit::new(&mut kf).set::<ex_integrity::Fsverity>(Tristate::No)?;
    assert_eq!(kf.get_value("ex-integrity", "fsverity"), Some("no"));
    let view = ConfigView::new(&kf);
    assert_eq!(view.get::<ex_integrity::Fsverity>()?, Some(Tristate::No));
    assert_eq!(
        view.lookup::<ex_integrity::Fsverity>()?,
        Some(Lookup::File(Tristate::No))
    );
    Ok(())
}

#[test]
fn a_tool_reads_and_edits_the_sections_of_a_named_group() -> Result<(), ConfigError> {
    let mut kf = KeyFile::parse(TEXT)?;
    let view = ConfigView::new(&kf);
    view.refuse_unknown_keys::<image::Group>()?;
    let names: Vec<&str> = view.sections::<image::Group>().map(|s| s.name()).collect();
    assert_eq!(names, ["base", "extra"]);
    let base = view.section::<image::Group>("base").unwrap();
    assert_eq!(base.source(), RemoteSource::Config);
    assert_eq!(base.get::<image::Arch>()?, "amd64");
    assert_eq!(base.get::<image::Tags>()?, Vec::<String>::new());
    let extra = view.section::<image::Group>("extra").unwrap();
    assert_eq!(extra.get::<image::Tags>()?, ["a", "b"]);
    extra.refuse_unknown_keys()?;

    let mut edit = ConfigEdit::new(&mut kf);
    edit.section_mut::<image::Group>("base")?
        .set::<image::Tags>(vec!["x".to_owned()])?;
    edit.section_mut::<image::Group>("new")?
        .set::<image::Arch>("riscv64".to_owned())?;
    let err = edit.section_mut::<image::Group>("a\"b").err().unwrap();
    assert!(matches!(err, ConfigError::InvalidInput(_)));
    assert_eq!(
        err.to_string(),
        "invalid input: the section name \"a\\\"b\" of a [ex-tool image \"NAME\"] group holds \
         '[', ']', '\"', or a line break"
    );

    kf.set_value("ex-tool image \"new\"", "zzz", "1")?;
    let view = ConfigView::new(&kf);
    assert_eq!(
        view.section::<image::Group>("base")
            .unwrap()
            .get::<image::Tags>()?,
        ["x"]
    );
    assert_eq!(
        view.section::<image::Group>("new")
            .unwrap()
            .get::<image::Arch>()?,
        "riscv64"
    );
    assert_eq!(
        view.refuse_unknown_keys::<image::Group>()
            .unwrap_err()
            .to_string(),
        "invalid format: [ex-tool image \"new\"] holds the unknown key 'zzz'"
    );
    assert_eq!(<image::Group as Group>::NAME, "ex-tool image");
    Ok(())
}
