//! The man pages of the commands of `ostrya-mountd` and of `ostrya-container`:
//! `ostrya-mountd.8`, `mount.ostrya.8`, and `ostrya-container.1`. The two
//! crates share this file.
//!
//! Each page is generated from the `clap` definition of its command with the
//! renderers of the `ostrya` man pages. Each page has two forms: the roff
//! page in the directory `man` of the crate, and the Markdown page of the
//! documentation site in `docs/en/man`. The file
//! `man/extra/<name>.<section>.roff` is added to the end of the page. It
//! holds the sections that `clap` does not describe. Each command has a test
//! that renders its page in the two forms and compares each one with its
//! file. Run the tests with `OSTRYA_BLESS_MAN=1` to write the files again:
//!
//! ```text
//! OSTRYA_BLESS_MAN=1 cargo test -p ostrya-mountd man_page
//! OSTRYA_BLESS_MAN=1 cargo test -p ostrya-container man_page
//! ```

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use clap::Command;

#[path = "../../ostrya-cli/src/man/markdown.rs"]
#[allow(dead_code)]
mod markdown;
#[path = "../../ostrya-cli/src/man/roff.rs"]
#[allow(dead_code)]
mod roff;

use markdown::Block;
use roff::{
    arg_description, local_options, long_about, option_label, positional_args, positional_label,
    push_extra, push_item, push_name, push_synopsis, push_text, push_title, with_full_stop,
};

/// The environment variable that lets the test write the page again.
const BLESS: &str = "OSTRYA_BLESS_MAN";

/// The directory of the Markdown pages, relative to the crate directory.
const MARKDOWN_DIR: &str = "../../docs/en/man";

/// Renders the page `name` in the section `section` of the command `cmd`,
/// with the hand-written sections `extra`.
fn render_page(mut cmd: Command, name: &str, section: &str, extra: &str) -> String {
    cmd.build();
    let manual = match section {
        "1" => "User Commands",
        _ => "System Administration Commands",
    };
    let mut out = String::new();
    push_title(&mut out, name, section, manual);
    push_name(
        &mut out,
        name,
        &cmd.get_about().map(ToString::to_string).unwrap_or_default(),
    );
    push_synopsis(&mut out, &cmd);
    out.push_str(".SH DESCRIPTION\n");
    push_text(&mut out, &with_full_stop(long_about(&cmd)), ".PP");
    let positionals = positional_args(&cmd);
    if !positionals.is_empty() {
        out.push_str(".SH ARGUMENTS\n");
        for arg in positionals {
            push_item(&mut out, &positional_label(arg), &arg_description(arg));
        }
    }
    out.push_str(".SH OPTIONS\n");
    for arg in local_options(&cmd, &HashSet::new()) {
        push_item(&mut out, &option_label(arg), &arg_description(arg));
    }
    push_extra(&mut out, extra);
    out
}

/// Renders the Markdown page `name` in the section `section` of the command
/// `cmd`, with the hand-written sections `extra`.
fn render_markdown_page(mut cmd: Command, name: &str, section: &str, extra: &str) -> String {
    cmd.build();
    let page = markdown::page_id(name, section);
    let mut blocks = Vec::new();
    markdown::push_title(&mut blocks, name, section);
    markdown::push_name(
        &mut blocks,
        &page,
        name,
        &cmd.get_about().map(ToString::to_string).unwrap_or_default(),
    );
    markdown::push_synopsis(&mut blocks, &page, &cmd);
    markdown::push_description(&mut blocks, &page, &cmd);
    let positionals = positional_args(&cmd);
    if !positionals.is_empty() {
        markdown::push_section(&mut blocks, &page, "Arguments");
        blocks.push(Block::Definitions(
            positionals
                .into_iter()
                .map(|arg| markdown::positional_item(arg, &page, &arg_description(arg)))
                .collect(),
        ));
    }
    markdown::push_section(&mut blocks, &page, "Options");
    blocks.push(Block::Definitions(
        local_options(&cmd, &HashSet::new())
            .into_iter()
            .map(|arg| markdown::option_item(arg, &page, &arg_description(arg)))
            .collect(),
    ));
    blocks.extend(
        markdown::convert_body(extra, &page)
            .unwrap_or_else(|error| panic!("man/extra/{name}.{section}.roff: {error}")),
    );
    markdown::render(&blocks)
}

/// Asserts that the committed page `name` in the section `section` is the
/// page that the `clap` definition `cmd` renders, in its roff form and in its
/// Markdown form. The call fails if an explicit ID repeats in the Markdown
/// page. If a form differs, the call fails. Only then does it read
/// `OSTRYA_BLESS_MAN`. If the variable is set, the call writes the page
/// again.
pub(crate) fn assert_page_matches(cmd: Command, name: &str, section: &str) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = crate_dir.join("man");
    let file = format!("{name}.{section}");
    let extra = std::fs::read_to_string(dir.join("extra").join(format!("{file}.roff")))
        .expect("read the hand-written sections");
    let markdown_text = render_markdown_page(cmd.clone(), name, section, &extra);
    let repeated = markdown::repeated_ids(&markdown_text);
    assert!(
        repeated.is_empty(),
        "an explicit ID repeats in the Markdown page of {file}: {repeated:?}"
    );
    let text = render_page(cmd, name, section, &extra);
    let markdown_dir = crate_dir.join(MARKDOWN_DIR);
    let markdown_file = markdown::page_file(name, section);
    let stale: Vec<(PathBuf, String)> = [
        (dir.join(&file), text),
        (markdown_dir.join(&markdown_file), markdown_text),
    ]
    .into_iter()
    .filter(|(path, text)| std::fs::read_to_string(path).ok().as_deref() != Some(text.as_str()))
    .collect();
    if stale.is_empty() {
        return;
    }
    assert!(
        std::env::var_os(BLESS).is_some(),
        "{file} or {markdown_file} differs from the clap definition. Run \
         `{BLESS}=1 cargo test -p {} man_page` to write it again.",
        env!("CARGO_PKG_NAME")
    );
    std::fs::create_dir_all(&markdown_dir).expect("create the Markdown directory");
    for (path, text) in stale {
        std::fs::write(path, text).expect("write the man page");
    }
}
