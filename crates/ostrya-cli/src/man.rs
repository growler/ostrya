//! The man pages of the `ostrya` command.
//!
//! The pages are generated from the `clap` definition of [`Cli`]. Each page
//! has two forms: the roff page in `crates/ostrya-cli/man`, and the Markdown
//! page of the documentation site in `docs/en/man`. The test in this module
//! renders each page in the two forms and compares each one with its file. It
//! also writes `docs/en/man/index.md`, the list of the pages. When a file
//! differs, the test fails. Run the test with `OSTRYA_BLESS_MAN=1` to write
//! the files again:
//!
//! ```text
//! OSTRYA_BLESS_MAN=1 cargo test -p ostrya-cli --bin ostrya man_pages
//! ```
//!
//! The module is compiled for tests alone, so the `ostrya` binary carries no
//! generator. The pages describe the default feature set, so the module is
//! compiled only when each feature that adds a subcommand or an option is on.
//!
//! # Pages
//!
//! - `ostrya.1` has the global options and the list of subcommands.
//! - `ostrya-<name>.1` has one subcommand. A nested subcommand, such as
//!   `remote add`, is a section of the page of its parent.
//! - Each page of [`FILE_PAGES`], such as `ostrya-repo.5`, describes a file
//!   format and has no subcommand.
//!
//! A file `man/extra/<page>.roff`, for example `man/extra/ostrya.1.roff`, is
//! added to the end of the page of the same name, before SEE ALSO. It holds
//! the sections that `clap` does not describe, such as ENVIRONMENT and
//! EXAMPLES. The body of a page of [`FILE_PAGES`] is its file in
//! `man/extra` alone.
//!
//! # Text
//!
//! The help text is written in the roff `man` macros. A `-` becomes `\-`, so
//! an option name in the text stays an ASCII hyphen-minus. A pair of
//! backticks becomes bold text. A word with a character that is not a letter,
//! such as an option name, gets `\%`, so groff does not hyphenate it. A
//! paragraph with an indented line is kept without fill.
//!
//! The submodule `roff` holds the generic roff renderer, and the submodule
//! `markdown` the generic Markdown renderer. The man page test of
//! `ostrya-mountd` includes the same two files. The Markdown renderer
//! converts each file of `man/extra` from roff, and fails on a macro or an
//! escape that it does not accept.

use std::collections::HashSet;
use std::path::Path;

use clap::{Arg, Command, CommandFactory};

use super::Cli;

mod markdown;
mod roff;

use markdown::{Block, Definition};
use roff::{
    about, arg_description, escape, escape_quoted, local_options, long_about, option_label,
    positional_args, positional_label, push_extra, push_item, push_name, push_synopsis, push_text,
    push_title, usage, visible_subcommands, with_full_stop,
};

/// The name of the top-level command and of the manual in each title line.
const NAME: &str = "ostrya";

/// The environment variable that lets the test write the pages again.
const BLESS: &str = "OSTRYA_BLESS_MAN";

/// The directory of the Markdown pages, relative to the crate directory.
const MARKDOWN_DIR: &str = "../../docs/en/man";

/// The file of the list of the Markdown pages.
const MARKDOWN_INDEX: &str = "index.md";

/// The pages of `ostrya-mountd`, which its own test writes, as a name, a
/// section, and the one-line summary. The list of the Markdown pages names
/// them.
const MOUNTD_PAGES: &[(&str, &str, &str)] = &[
    (
        "ostrya-mountd",
        "8",
        "Mount composefs trees of ostrya repositories for unprivileged callers",
    ),
    (
        "mount.ostrya",
        "8",
        "Mount a commit of an ostrya repository as a read-only composefs tree",
    ),
];

/// The page of `ostrya-container`, which its own test writes, in the form of
/// [`MOUNTD_PAGES`].
const CONTAINER_PAGE: (&str, &str, &str) = (
    "ostrya-container",
    "1",
    "Run a commit of an ostree repository as a container",
);

/// A page that describes a file format and has no subcommand.
struct FilePage {
    /// The page name, such as `ostrya-repo`.
    name: &'static str,
    /// The manual section, such as `5`.
    section: &'static str,
    /// The title of the manual in the title line.
    manual: &'static str,
    /// The one-line summary of the NAME section.
    summary: &'static str,
    /// The pages of the SEE ALSO section, as a name and a section.
    see_also: &'static [(&'static str, &'static str)],
}

/// The pages that describe a file format.
const FILE_PAGES: &[FilePage] = &[FilePage {
    name: "ostrya-repo",
    section: "5",
    manual: "File Formats",
    summary: "The layout of an ostrya repository",
    see_also: &[
        ("ostrya", "1"),
        ("ostrya-config", "1"),
        ("ostrya-init", "1"),
    ],
}];

/// Returns the file name and the roff text of each page.
///
/// `extra` is the directory of the hand-written sections.
fn render_pages(extra: &Path) -> Vec<(String, String)> {
    let (top, globals) = built_command();

    let mut pages = Vec::new();
    let file = format!("{NAME}.1");
    let text = render_top_page(&top, &read_extra(extra, &file));
    pages.push((file, text));
    for sub in visible_subcommands(&top) {
        let file = format!("{NAME}-{}.1", sub.get_name());
        let text = render_subcommand_page(sub, &globals, &read_extra(extra, &file));
        pages.push((file, text));
    }
    for page in FILE_PAGES {
        let file = format!("{}.{}", page.name, page.section);
        let body = read_extra(extra, &file);
        assert!(!body.is_empty(), "man/extra has no body for {file}");
        pages.push((file, render_file_page(page, &body)));
    }
    pages
}

/// Returns the built top-level command and the ids of its global options.
fn built_command() -> (Command, HashSet<String>) {
    let mut top = Cli::command();
    // `build` sets the full name of each subcommand, such as `ostrya remote
    // add`, which the usage text shows. It also adds the `help` subcommand
    // and copies each global option into each subcommand.
    top.build();
    let globals: HashSet<String> = top
        .get_arguments()
        .filter(|arg| arg.is_global_set())
        .map(|arg| arg.get_id().to_string())
        .collect();
    (top, globals)
}

/// Returns the hand-written sections for the page `file`, or an empty string.
fn read_extra(extra: &Path, file: &str) -> String {
    std::fs::read_to_string(extra.join(format!("{file}.roff"))).unwrap_or_default()
}

/// Renders a page of [`FILE_PAGES`] with the hand-written `body`.
fn render_file_page(page: &FilePage, body: &str) -> String {
    let mut out = String::new();
    push_title(&mut out, page.name, page.section, page.manual);
    push_name(&mut out, page.name, page.summary);
    push_extra(&mut out, body);
    out.push_str(".SH SEE ALSO\n");
    let see_also: Vec<String> = page
        .see_also
        .iter()
        .map(|(name, section)| format!("\\fB{}\\fR({section})", escape(name)))
        .collect();
    out.push_str(&see_also.join(",\n"));
    out.push('\n');
    out
}

/// Renders `ostrya.1`.
fn render_top_page(top: &Command, extra: &str) -> String {
    let mut out = String::new();
    push_title(&mut out, NAME, "1", "User Commands");
    push_name(&mut out, NAME, &about(top));
    push_synopsis(&mut out, top);
    out.push_str(".SH DESCRIPTION\n");
    push_text(&mut out, &with_full_stop(long_about(top)), ".PP");

    let options: Vec<&Arg> = top
        .get_arguments()
        .filter(|arg| arg.is_global_set() && !arg.is_hide_set())
        .collect();
    if !options.is_empty() {
        out.push_str(".SH OPTIONS\n");
        out.push_str("The options below are global. Each one is accepted before and after\n");
        out.push_str("the subcommand name.\n");
        for arg in options {
            push_item(&mut out, &option_label(arg), &arg_description(arg));
        }
    }

    out.push_str(".SH COMMANDS\n");
    for sub in visible_subcommands(top) {
        let page = format!("\\fB{NAME}\\-{}\\fR(1)", escape(sub.get_name()));
        push_item(&mut out, &page, &about(sub));
    }

    push_extra(&mut out, extra);
    out
}

/// Renders `ostrya-<name>.1` for the subcommand `cmd`.
fn render_subcommand_page(cmd: &Command, globals: &HashSet<String>, extra: &str) -> String {
    let name = format!("{NAME}-{}", cmd.get_name());
    let mut out = String::new();
    push_title(&mut out, &name, "1", "User Commands");
    push_name(&mut out, &name, &about(cmd));
    push_synopsis(&mut out, cmd);
    out.push_str(".SH DESCRIPTION\n");
    push_text(&mut out, &with_full_stop(long_about(cmd)), ".PP");

    let positionals = positional_args(cmd);
    if !positionals.is_empty() {
        out.push_str(".SH ARGUMENTS\n");
        for arg in positionals {
            push_item(&mut out, &positional_label(arg), &arg_description(arg));
        }
    }

    out.push_str(".SH OPTIONS\n");
    for arg in local_options(cmd, globals) {
        push_item(&mut out, &option_label(arg), &arg_description(arg));
    }
    out.push_str(".PP\n");
    out.push_str(&format!(
        "The global options are listed in \\fB{NAME}\\fR(1).\n"
    ));

    let nested = visible_subcommands(cmd);
    if !nested.is_empty() {
        out.push_str(".SH COMMANDS\n");
        for sub in nested {
            push_nested(&mut out, sub.get_name(), sub, globals);
        }
    }

    push_extra(&mut out, extra);
    out.push_str(".SH SEE ALSO\n");
    out.push_str(&format!("\\fB{NAME}\\fR(1)\n"));
    out
}

/// Renders the nested subcommand `cmd` as a section with the title `title`.
///
/// A deeper level of nesting is a further section with a longer title.
fn push_nested(out: &mut String, title: &str, cmd: &Command, globals: &HashSet<String>) {
    out.push_str(&format!(".SS \"{}\"\n", escape_quoted(title)));
    push_text(out, &with_full_stop(long_about(cmd)), ".PP");
    out.push_str(".PP\n.nf\n");
    out.push_str(&escape(&usage(cmd)));
    out.push_str("\n.fi\n");

    let positionals = positional_args(cmd);
    if !positionals.is_empty() {
        out.push_str(".PP\nArguments:\n");
        for arg in positionals {
            push_item(out, &positional_label(arg), &arg_description(arg));
        }
    }
    let options = local_options(cmd, globals);
    if !options.is_empty() {
        out.push_str(".PP\nOptions:\n");
        for arg in options {
            push_item(out, &option_label(arg), &arg_description(arg));
        }
    }
    for sub in visible_subcommands(cmd) {
        push_nested(out, &format!("{title} {}", sub.get_name()), sub, globals);
    }
}

/// Returns the file name and the Markdown text of each page, and of the list
/// of the pages.
///
/// `extra` is the directory of the hand-written sections.
fn render_markdown_pages(extra: &Path) -> Vec<(String, String)> {
    let (top, globals) = built_command();

    let mut pages = Vec::new();
    let mut commands = Vec::new();
    let text = render_top_markdown(&top, &read_extra(extra, &format!("{NAME}.1")));
    pages.push((markdown::page_file(NAME, "1"), text));
    commands.push((NAME.to_owned(), about(&top)));
    for sub in visible_subcommands(&top) {
        let name = format!("{NAME}-{}", sub.get_name());
        let extra = read_extra(extra, &format!("{name}.1"));
        let text = render_subcommand_markdown(sub, &globals, &extra);
        pages.push((markdown::page_file(&name, "1"), text));
        commands.push((name, about(sub)));
    }
    for page in FILE_PAGES {
        let body = read_extra(extra, &format!("{}.{}", page.name, page.section));
        pages.push((
            markdown::page_file(page.name, page.section),
            render_file_markdown(page, &body),
        ));
    }
    pages.push((MARKDOWN_INDEX.to_owned(), render_markdown_index(&commands)));
    pages
}

/// Converts the hand-written sections `extra` of the page `file`, whose ID
/// is `page`.
fn markdown_body(extra: &str, page: &str, file: &str) -> Vec<Block> {
    markdown::convert_body(extra, page)
        .unwrap_or_else(|error| panic!("man/extra/{file}.roff: {error}"))
}

/// Renders `ostrya.1.md`.
fn render_top_markdown(top: &Command, extra: &str) -> String {
    let page = markdown::page_id(NAME, "1");
    let mut blocks = Vec::new();
    markdown::push_title(&mut blocks, NAME, "1");
    markdown::push_name(&mut blocks, &page, NAME, &about(top));
    markdown::push_synopsis(&mut blocks, &page, top);
    markdown::push_description(&mut blocks, &page, top);

    let options: Vec<&Arg> = top
        .get_arguments()
        .filter(|arg| arg.is_global_set() && !arg.is_hide_set())
        .collect();
    if !options.is_empty() {
        markdown::push_section(&mut blocks, &page, "Options");
        blocks.push(Block::Paragraph(vec![
            "The options below are global. Each one is accepted before and after".to_owned(),
            "the subcommand name.".to_owned(),
        ]));
        blocks.push(Block::Definitions(
            options
                .into_iter()
                .map(|arg| markdown::option_item(arg, &page, &arg_description(arg)))
                .collect(),
        ));
    }

    markdown::push_section(&mut blocks, &page, "Commands");
    blocks.push(Block::Definitions(
        visible_subcommands(top)
            .into_iter()
            .map(|sub| {
                let name = format!("{NAME}-{}", sub.get_name());
                Definition {
                    terms: vec![markdown::page_link(&name, "1")],
                    body: markdown::item_blocks(
                        &page,
                        &format!("the command `{name}`"),
                        &about(sub),
                    ),
                }
            })
            .collect(),
    ));

    blocks.extend(markdown_body(extra, &page, &format!("{NAME}.1")));
    markdown::render(&blocks)
}

/// Renders `ostrya-<name>.1.md` for the subcommand `cmd`.
fn render_subcommand_markdown(cmd: &Command, globals: &HashSet<String>, extra: &str) -> String {
    let name = format!("{NAME}-{}", cmd.get_name());
    let page = markdown::page_id(&name, "1");
    let mut blocks = Vec::new();
    markdown::push_title(&mut blocks, &name, "1");
    markdown::push_name(&mut blocks, &page, &name, &about(cmd));
    markdown::push_synopsis(&mut blocks, &page, cmd);
    markdown::push_description(&mut blocks, &page, cmd);

    let positionals = positional_args(cmd);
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
    let options = local_options(cmd, globals);
    if !options.is_empty() {
        blocks.push(Block::Definitions(
            options
                .into_iter()
                .map(|arg| markdown::option_item(arg, &page, &arg_description(arg)))
                .collect(),
        ));
    }
    blocks.push(Block::Paragraph(vec![format!(
        "The global options are listed in {}.",
        markdown::page_link(NAME, "1")
    )]));

    let nested = visible_subcommands(cmd);
    if !nested.is_empty() {
        markdown::push_section(&mut blocks, &page, "Commands");
        for sub in nested {
            push_nested_markdown(
                &mut blocks,
                &page,
                &[cmd.get_name(), sub.get_name()],
                sub,
                globals,
            );
        }
    }

    blocks.extend(markdown_body(extra, &page, &format!("{name}.1")));
    markdown::push_section(&mut blocks, &page, "See also");
    blocks.push(Block::Paragraph(vec![markdown::page_link(NAME, "1")]));
    markdown::render(&blocks)
}

/// Renders the nested subcommand `cmd` as a level-3 section of the page with
/// the ID `page`.
///
/// `path` holds the names of the subcommand and of its parents below the
/// top-level command, such as `remote` and `add`. A deeper level of nesting
/// is a further section with a longer path.
fn push_nested_markdown(
    blocks: &mut Vec<Block>,
    page: &str,
    path: &[&str],
    cmd: &Command,
    globals: &HashSet<String>,
) {
    let id = format!("{page}-{}", path[1..].join("-"));
    blocks.push(Block::Heading {
        level: 3,
        text: path.join(" "),
        id: id.clone(),
    });
    blocks.extend(markdown::help_blocks(&with_full_stop(long_about(cmd))));
    blocks.push(Block::Code(usage(cmd).lines().map(str::to_owned).collect()));

    let positionals = positional_args(cmd);
    if !positionals.is_empty() {
        blocks.push(Block::Paragraph(vec!["Arguments:".to_owned()]));
        blocks.push(Block::Definitions(
            positionals
                .into_iter()
                .map(|arg| markdown::positional_item(arg, &id, &arg_description(arg)))
                .collect(),
        ));
    }
    let options = local_options(cmd, globals);
    if !options.is_empty() {
        blocks.push(Block::Paragraph(vec!["Options:".to_owned()]));
        blocks.push(Block::Definitions(
            options
                .into_iter()
                .map(|arg| markdown::option_item(arg, &id, &arg_description(arg)))
                .collect(),
        ));
    }
    for sub in visible_subcommands(cmd) {
        let mut path = path.to_vec();
        path.push(sub.get_name());
        push_nested_markdown(blocks, page, &path, sub, globals);
    }
}

/// Renders the Markdown page of a page of [`FILE_PAGES`] with the
/// hand-written `body`.
fn render_file_markdown(page: &FilePage, body: &str) -> String {
    let id = markdown::page_id(page.name, page.section);
    let file = format!("{}.{}", page.name, page.section);
    let mut blocks = Vec::new();
    markdown::push_title(&mut blocks, page.name, page.section);
    markdown::push_name(&mut blocks, &id, page.name, page.summary);
    blocks.extend(markdown_body(body, &id, &file));
    markdown::push_section(&mut blocks, &id, "See also");
    let count = page.see_also.len();
    blocks.push(Block::Paragraph(
        page.see_also
            .iter()
            .enumerate()
            .map(|(index, (name, section))| {
                let link = markdown::page_link(name, section);
                if index + 1 < count { link + "," } else { link }
            })
            .collect(),
    ));
    markdown::render(&blocks)
}

/// Renders `index.md`, the list of the Markdown pages.
///
/// `commands` holds the name and the summary of each page in section 1.
fn render_markdown_index(commands: &[(String, String)]) -> String {
    let mut blocks = vec![
        Block::Heading {
            level: 1,
            text: "Manual pages".to_owned(),
            id: "man".to_owned(),
        },
        Block::Paragraph(vec![
            "The manual pages are the reference of the `ostrya` command, of its".to_owned(),
            "configuration file, of the layout of a repository, of the launcher".to_owned(),
            "`ostrya-container`, and of the commands of `ostrya-mountd`. The page of a".to_owned(),
            "command gives each option and each argument of the command.".to_owned(),
        ]),
    ];
    let mut include = vec![":::include".to_owned()];
    let mut push_list =
        |blocks: &mut Vec<Block>, title: &str, id: &str, pages: Vec<(&str, &str, &str)>| {
            blocks.push(Block::Heading {
                level: 2,
                text: title.to_owned(),
                id: id.to_owned(),
            });
            blocks.push(Block::Bullets(
                pages
                    .iter()
                    .map(|(name, section, summary)| {
                        include.push(format!("## {}", markdown::page_link(name, section)));
                        vec![Block::Paragraph(vec![format!(
                            "{} -- {}",
                            markdown::page_link(name, section),
                            markdown::inline(summary)
                        )])]
                    })
                    .collect(),
            ));
        };
    push_list(
        &mut blocks,
        "Commands",
        "man-commands",
        commands
            .iter()
            .map(|(name, summary)| (name.as_str(), "1", summary.as_str()))
            .chain([CONTAINER_PAGE])
            .collect(),
    );
    push_list(
        &mut blocks,
        "File formats",
        "man-file-formats",
        FILE_PAGES
            .iter()
            .map(|page| (page.name, page.section, page.summary))
            .collect(),
    );
    push_list(
        &mut blocks,
        "System administration commands",
        "man-admin",
        MOUNTD_PAGES.to_vec(),
    );
    include.push(":::".to_owned());
    blocks.push(Block::Paragraph(include));
    markdown::render(&blocks)
}

/// Returns the pages of `pages` whose file in `dir` is missing or differs.
fn stale_files<'a>(dir: &Path, pages: &'a [(String, String)]) -> Vec<&'a (String, String)> {
    pages
        .iter()
        .filter(|(name, text)| {
            std::fs::read_to_string(dir.join(name)).ok().as_deref() != Some(text.as_str())
        })
        .collect()
}

/// Returns the names of the files in `dir` for which `orphan` is true.
fn orphan_files(dir: &Path, orphan: impl Fn(&str) -> bool) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| orphan(name))
                .collect()
        })
        .unwrap_or_default()
}

/// The committed pages are the pages that the `clap` definition renders.
///
/// The pages describe the default feature set, which the shipped binary
/// has, so the test runs only when each feature that adds a subcommand or an
/// option is on. The test compares the roff pages, the Markdown pages, and the
/// list of the Markdown pages with their files. If a file differs or is
/// missing, or if a page file has no subcommand and is not in [`FILE_PAGES`],
/// the test fails. A Markdown file is extra if it is not a page of this
/// binary, not the list, not a page of [`MOUNTD_PAGES`], and not
/// [`CONTAINER_PAGE`]. Only then does it read `OSTRYA_BLESS_MAN`. If the
/// variable is set, the test writes the files again and removes each extra
/// file. The test also fails if an explicit ID repeats in the Markdown pages.
#[test]
fn man_pages_match_the_committed_files() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = crate_dir.join("man");
    let extra = dir.join("extra");
    let markdown_dir = crate_dir.join(MARKDOWN_DIR);
    let pages = render_pages(&extra);
    let markdown_pages = render_markdown_pages(&extra);
    let names: HashSet<&str> = pages.iter().map(|(name, _)| name.as_str()).collect();
    let mut markdown_names: HashSet<String> = markdown_pages
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    markdown_names.extend(
        MOUNTD_PAGES
            .iter()
            .chain([&CONTAINER_PAGE])
            .map(|(name, section, _)| markdown::page_file(name, section)),
    );

    let all_markdown: String = markdown_pages
        .iter()
        .map(|(_, text)| text.as_str())
        .collect();
    let repeated = markdown::repeated_ids(&all_markdown);
    assert!(
        repeated.is_empty(),
        "an explicit ID repeats in the Markdown pages: {repeated:?}"
    );

    let stale = stale_files(&dir, &pages);
    let markdown_stale = stale_files(&markdown_dir, &markdown_pages);
    let orphans = orphan_files(&dir, |name| is_page_file(name) && !names.contains(name));
    let markdown_orphans = orphan_files(&markdown_dir, |name| {
        name.ends_with(".md") && !markdown_names.contains(name)
    });
    let unused_extra = orphan_files(&extra, |name| {
        name.strip_suffix(".roff")
            .is_none_or(|page| !names.contains(page))
    });
    assert!(
        unused_extra.is_empty(),
        "man/extra has files for no page: {unused_extra:?}"
    );
    if stale.is_empty()
        && orphans.is_empty()
        && markdown_stale.is_empty()
        && markdown_orphans.is_empty()
    {
        return;
    }

    if std::env::var_os(BLESS).is_none() {
        let stale: Vec<&str> = stale
            .iter()
            .chain(&markdown_stale)
            .map(|(name, _)| name.as_str())
            .collect();
        panic!(
            "the man pages differ from the clap definition: changed or missing \
             {stale:?}, no subcommand {orphans:?}, extra Markdown files \
             {markdown_orphans:?}. Run \
             `{BLESS}=1 cargo test -p ostrya-cli --bin ostrya man_pages` to write \
             them again."
        );
    }
    for (dir, stale, orphans) in [
        (&dir, stale, orphans),
        (&markdown_dir, markdown_stale, markdown_orphans),
    ] {
        std::fs::create_dir_all(dir).expect("create the man directory");
        for (name, text) in stale {
            std::fs::write(dir.join(name), text).expect("write a man page");
        }
        for name in orphans {
            std::fs::remove_file(dir.join(name)).expect("remove a man page");
        }
    }
}

/// The body converter refuses each macro and each escape that it does not
/// accept, a font that is open at a macro or at the end, a `.nf` with no
/// `.fi`, and a `.TP` or `.TQ` term with no definition text.
#[test]
fn the_body_converter_refuses_what_it_does_not_accept() {
    for body in [
        ".SH NAME\n.RS\ntext\n",
        ".SH\ntext\n",
        ".B bold\n",
        ".br\n",
        ".TP 8\nterm\ntext\n",
        ".IP \\(em 2\ntext\n",
        ".IP\ntext\n",
        ".TQ\nterm\n",
        ".TP\n\\fBa\\fR\n.TQ 8\n\\fBb\\fR\ntext\n",
        "text\n.fi\n",
        ".nf\ncode\n.PP\n.fi\n",
        "text \\fPprevious\\fR\n",
        "a \\(em dash\n",
        "a \\*(Tm string\n",
        "a \\& mark\n",
        "a \\\" comment\n",
        "\\fBopen\n.PP\ntext\n",
        "\\fBopen at the end\n",
        ".nf\n\\fBopen in a code block\n.fi\n",
        ".nf\ncode\n",
        "'br\n",
        ".TP\n\\fBa\\fR\n.TP\n\\fBb\\fR\ntext\n",
        ".TP\n\\fBa\\fR\n.PP\ntext\n",
        ".TP\n\\fBa\\fR\n.SH NEXT\ntext\n",
        ".TP\n\\fBa\\fR\n.SS Next\ntext\n",
        ".TP\n\\fBa\\fR\n.IP \\(bu 2\ntext\n",
        ".TP\n\\fBa\\fR\n",
        ".TP\n\\fBa\\fR\n.TQ\n\\fBb\\fR\n.PP\ntext\n",
        ".TP\n\\fBa\\fR\n.TQ\n\\fBb\\fR\n",
    ] {
        assert!(
            markdown::convert_body(body, "page-1").is_err(),
            "the body {body:?} converts"
        );
    }
    let body = ".SH EXIT STATUS\n.TP\n\\fB0\\fR\nSuccess.\n.PP\n.nf\nostrya \\-\\-repo=repo log \\fImain\\fR\n.fi\n";
    let blocks = markdown::convert_body(body, "page-1").expect("the body converts");
    assert_eq!(
        markdown::render(&blocks),
        "## Exit status {#page-1-exit-status}\n\n[`0`]{#page-1-exit-status-0}\n:   Success.\n\n```text\nostrya --repo=repo log main\n```\n"
    );
}

/// A `.TQ` term after a `.TP` term shares the definition text of the
/// `.TP` term.
#[test]
fn a_tq_term_shares_the_definition_of_its_tp_term() {
    let body = ".TP\n\\fBa\\fR\n.TQ\n\\fBb\\fR\ntext\n";
    let blocks = markdown::convert_body(body, "page-1").expect("the body converts");
    assert_eq!(
        markdown::render(&blocks),
        "[`a`]{#page-1-a}\n[`b`]{#page-1-b}\n:   text\n"
    );
}

/// `\(bu` is a bullet item of `.IP`, and the character `•` in text and in a
/// code block.
#[test]
fn the_body_converter_writes_a_bullet_character() {
    let body = ".IP \\(bu 2\nitem\n.PP\na \\(bu b\n.nf\nc \\(bu d\n.fi\n";
    let blocks = markdown::convert_body(body, "page-1").expect("the body converts");
    assert_eq!(
        markdown::render(&blocks),
        "- item\n\na \u{2022} b\n\n```text\nc \u{2022} d\n```\n"
    );
}

/// A line that starts with a caption word of docbake and a colon gets a
/// backslash before the colon, in a body and in help text.
#[test]
fn a_caption_word_at_the_start_of_a_line_is_escaped() {
    let body = "Listing: each ref.\nTABLE: a word.\n.PP\nfigure: a word.\nA Table: here.\n";
    let blocks = markdown::convert_body(body, "page-1").expect("the body converts");
    assert_eq!(
        markdown::render(&blocks),
        "Listing\\: each ref.\nTABLE\\: a word.\n\nfigure\\: a word.\nA Table: here.\n"
    );
    assert_eq!(
        markdown::render(&markdown::help_blocks("Table: the text.")),
        "Table\\: the text.\n"
    );
}

/// A bold page name with its section is a link if the page is on the site,
/// and plain text if it is not.
#[test]
fn a_bold_page_reference_is_a_link_or_plain_text() {
    let body = "See \\fBostrya\\-config(1)\\fR, \\fBmount.ostrya(8)\\fR, and \\fBfsync(2)\\fR.\n";
    let blocks = markdown::convert_body(body, "page-1").expect("the body converts");
    assert_eq!(
        markdown::render(&blocks),
        "See [ostrya-config(1)](ostrya-config.1.md), [mount.ostrya(8)](mount.ostrya.8.md), and fsync(2).\n"
    );
}

/// The writer of a definition list fails on an option or an argument with no
/// help text, and names the page and the item.
#[test]
fn an_item_with_no_help_text_fails() {
    let message = |result: std::thread::Result<Definition>| -> String {
        let payload = result.err().expect("the item with no help text is written");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(
        message(std::panic::catch_unwind(|| {
            let option = Arg::new("empty")
                .long("empty")
                .action(clap::ArgAction::SetTrue);
            markdown::option_item(&option, "page-1", "")
        })),
        "page-1: the option `--empty` has no help text"
    );
    assert_eq!(
        message(std::panic::catch_unwind(|| {
            let positional = Arg::new("path").value_name("PATH");
            markdown::positional_item(&positional, "page-1-sub", " ")
        })),
        "page-1-sub: the argument `PATH` has no help text"
    );
}

/// The check of the explicit IDs finds an ID that repeats.
#[test]
fn a_repeated_explicit_id_is_found() {
    assert_eq!(
        markdown::repeated_ids("# A {#a}\n\n[`-b`]{#b}\n\n## C {#a}\n"),
        ["a"]
    );
}

/// Returns true if `name` is the file name of a man page, such as
/// `ostrya.1` or `ostrya-repo.5`.
fn is_page_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, section)| {
        !stem.is_empty() && section.len() == 1 && section.as_bytes()[0].is_ascii_digit()
    })
}
