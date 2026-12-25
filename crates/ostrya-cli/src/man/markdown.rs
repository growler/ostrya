//! The Markdown form of the man pages: the pages of the documentation site.
//!
//! The man pages of `ostrya`, of `ostrya-mountd`, and of `ostrya-container`
//! share this file, as they share `roff.rs`. The writer of each binary chooses
//! the pages and their sections. The parts of a `clap` command come from
//! `roff.rs`.
//!
//! A page is CommonMark with the extensions of docbake: a heading with an
//! explicit ID, a definition list, and a span with an ID. A page has no
//! Markdown emphasis.
//!
//! - The title of a page is its name and its section, and its ID is the file
//!   name with `-` for each `.`: `# ostrya-pull(1) {#ostrya-pull-1}`.
//! - Each section is a level-2 heading in sentence case, with the page ID as
//!   the prefix of its ID. A nested subcommand is a level-3 heading.
//! - The options and the arguments are definition lists. The term of an
//!   option is its label in a code span, in a span with an ID:
//!   `` [`--mirror`]{#ostrya-pull-1-opt-mirror} ``.
//! - A pair of backticks in the help text is a code span.
//! - A page name with a section, such as `ostrya-config(1)`, is a link to
//!   that page if the page is on the site.
//!
//! [`convert_body`] converts a hand-written roff body. It accepts the macros
//! `.SH`, `.SS`, `.TP`, `.TQ`, `.IP`, `.PP`, `.nf`, and `.fi`, the escapes
//! `\-`, `\e`, `\fB`, `\fI`, `\fR`, and `\(bu`, and the mark `\%`. `\(bu` is
//! the mark of a bullet item of `.IP`, and the character `•` in text and in
//! a code block. It refuses each other macro and escape.

use std::collections::HashSet;

use clap::{Arg, Command};

use super::roff::{long_about, takes_value, usage, value_name, with_full_stop};

/// A block of a Markdown page.
pub(crate) enum Block {
    /// A heading of the level `level`, with its text and its ID.
    Heading {
        level: usize,
        text: String,
        id: String,
    },
    /// A paragraph, as Markdown lines.
    Paragraph(Vec<String>),
    /// A code block, as lines of text.
    Code(Vec<String>),
    /// A definition list.
    Definitions(Vec<Definition>),
    /// A bullet list. Each item is a list of blocks.
    Bullets(Vec<Vec<Block>>),
    /// A numbered list. Each item is its number and a list of blocks.
    Numbered(Vec<(String, Vec<Block>)>),
}

/// One item of a definition list.
pub(crate) struct Definition {
    /// The terms, as Markdown lines. More than one term shares the body.
    pub(crate) terms: Vec<String>,
    /// The definition.
    pub(crate) body: Vec<Block>,
}

/// Returns the ID of the page `name` in the section `section`:
/// `mount.ostrya` and `8` give `mount-ostrya-8`.
pub(crate) fn page_id(name: &str, section: &str) -> String {
    format!("{name}-{section}").replace('.', "-")
}

/// Returns the file name of the page `name` in the section `section`.
pub(crate) fn page_file(name: &str, section: &str) -> String {
    format!("{name}.{section}.md")
}

/// Returns a link to the page `name` in the section `section`.
pub(crate) fn page_link(name: &str, section: &str) -> String {
    format!("[{name}({section})]({})", page_file(name, section))
}

/// Writes the title of the page `name` in the section `section`.
pub(crate) fn push_title(blocks: &mut Vec<Block>, name: &str, section: &str) {
    blocks.push(Block::Heading {
        level: 1,
        text: format!("{name}({section})"),
        id: page_id(name, section),
    });
}

/// Writes a level-2 heading with the sentence-case title `title`.
pub(crate) fn push_section(blocks: &mut Vec<Block>, page: &str, title: &str) {
    blocks.push(Block::Heading {
        level: 2,
        text: escape(title),
        id: format!("{page}-{}", slug(title)),
    });
}

/// Writes the Name section: the page name and the one-line summary.
pub(crate) fn push_name(blocks: &mut Vec<Block>, page: &str, name: &str, summary: &str) {
    push_section(blocks, page, "Name");
    blocks.push(Block::Paragraph(vec![start_of_line(&format!(
        "{} -- {}",
        escape(name),
        inline(summary)
    ))]));
}

/// Writes the Synopsis section from the usage text of `clap`.
pub(crate) fn push_synopsis(blocks: &mut Vec<Block>, page: &str, cmd: &Command) {
    push_section(blocks, page, "Synopsis");
    blocks.push(Block::Code(usage(cmd).lines().map(str::to_owned).collect()));
}

/// Writes the Description section from the full description of `cmd`.
pub(crate) fn push_description(blocks: &mut Vec<Block>, page: &str, cmd: &Command) {
    push_section(blocks, page, "Description");
    blocks.extend(help_blocks(&with_full_stop(long_about(cmd))));
}

/// Returns the blocks of help text.
///
/// A paragraph with a line that starts with whitespace is a code block.
pub(crate) fn help_blocks(text: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    for paragraph in text.trim().split("\n\n") {
        if paragraph.lines().any(|line| line.starts_with([' ', '\t'])) {
            blocks.push(Block::Code(
                paragraph
                    .trim_end()
                    .lines()
                    .map(|line| line.trim_end().to_owned())
                    .collect(),
            ));
        } else {
            let text: Vec<&str> = paragraph.lines().map(str::trim).collect();
            blocks.push(Block::Paragraph(lines(&inline(&text.join("\n")))));
        }
    }
    blocks
}

/// Returns the definition of the option `arg` with the description `text`.
///
/// `prefix` is the ID of the page, or of the nested subcommand.
pub(crate) fn option_item(arg: &Arg, prefix: &str, text: &str) -> Definition {
    let mut names = Vec::new();
    if let Some(short) = arg.get_short() {
        names.push(format!("-{short}"));
    }
    if let Some(long) = arg.get_long() {
        names.push(format!("--{long}"));
    }
    let mut label = names.join(", ");
    if takes_value(arg) {
        let value = value_name(arg);
        let optional = arg
            .get_num_args()
            .is_some_and(|range| range.min_values() == 0);
        if optional {
            label.push_str(&format!("[={value}]"));
        } else {
            label.push(if arg.is_require_equals_set() {
                '='
            } else {
                ' '
            });
            label.push_str(&value);
        }
    }
    let name = match arg.get_long() {
        Some(long) => long.to_owned(),
        None => arg.get_short().map(String::from).unwrap_or_default(),
    };
    Definition {
        terms: vec![format!("[`{label}`]{{#{prefix}-opt-{name}}}")],
        body: item_blocks(prefix, &format!("the option `{label}`"), text),
    }
}

/// Returns the blocks of the help text `text` of the item `item` of a
/// definition list in the page or the nested subcommand with the ID
/// `prefix`.
///
/// It panics if the text is empty, because a definition with no text joins
/// its term to the next term.
pub(crate) fn item_blocks(prefix: &str, item: &str, text: &str) -> Vec<Block> {
    assert!(!text.trim().is_empty(), "{prefix}: {item} has no help text");
    help_blocks(text)
}

/// Returns the definition of the positional argument `arg` with the
/// description `text`.
///
/// `prefix` is the ID of the page, or of the nested subcommand.
pub(crate) fn positional_item(arg: &Arg, prefix: &str, text: &str) -> Definition {
    let name = value_name(arg);
    let mut label = name.clone();
    if arg
        .get_num_args()
        .is_some_and(|range| range.max_values() > 1)
    {
        label.push_str("...");
    }
    let id = name.to_lowercase().replace(' ', "-");
    Definition {
        terms: vec![format!("[`{label}`]{{#{prefix}-arg-{id}}}")],
        body: item_blocks(prefix, &format!("the argument `{label}`"), text),
    }
}

/// Returns the Markdown text of `blocks`.
pub(crate) fn render(blocks: &[Block]) -> String {
    let mut text = blocks_lines(blocks).join("\n");
    text.push('\n');
    text
}

/// Returns each explicit ID that `text` has more than one time.
pub(crate) fn repeated_ids(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut repeated = Vec::new();
    for part in text.split("{#").skip(1) {
        if let Some((id, _)) = part.split_once('}')
            && !seen.insert(id)
        {
            repeated.push(id.to_owned());
        }
    }
    repeated
}

/// Returns the lines of `blocks`, with a blank line between two blocks.
fn blocks_lines(blocks: &[Block]) -> Vec<String> {
    let mut out = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        if index > 0 {
            out.push(String::new());
        }
        out.extend(block_lines(block));
    }
    out
}

/// Returns the lines of one block.
fn block_lines(block: &Block) -> Vec<String> {
    match block {
        Block::Heading { level, text, id } => {
            vec![format!("{} {text} {{#{id}}}", "#".repeat(*level))]
        }
        Block::Paragraph(lines) => lines.clone(),
        Block::Code(lines) => {
            let longest = lines
                .iter()
                .map(|line| longest_backtick_run(line))
                .max()
                .unwrap_or(0);
            let fence = "`".repeat(longest.max(2) + 1);
            let mut out = vec![format!("{fence}text")];
            out.extend(lines.iter().cloned());
            out.push(fence);
            out
        }
        Block::Definitions(items) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(String::new());
                }
                out.extend(item.terms.iter().cloned());
                out.extend(indent(blocks_lines(&item.body), ":   ", "    "));
            }
            out
        }
        Block::Bullets(items) => items
            .iter()
            .flat_map(|item| indent(blocks_lines(item), "- ", "  "))
            .collect(),
        Block::Numbered(items) => items
            .iter()
            .flat_map(|(number, item)| {
                let mark = format!("{number}. ");
                let rest = " ".repeat(mark.len());
                indent(blocks_lines(item), &mark, &rest)
            })
            .collect(),
    }
}

/// Puts `first` before the first line and `rest` before each other line
/// that is not empty.
fn indent(lines: Vec<String>, first: &str, rest: &str) -> Vec<String> {
    lines
        .into_iter()
        .enumerate()
        .map(|(index, line)| {
            if index == 0 {
                format!("{first}{line}")
            } else if line.is_empty() {
                line
            } else {
                format!("{rest}{line}")
            }
        })
        .collect()
}

/// Returns the length of the longest run of backticks in `line`.
fn longest_backtick_run(line: &str) -> usize {
    line.split(|ch| ch != '`').map(str::len).max().unwrap_or(0)
}

/// Returns `text` as lines, each with [`start_of_line`] applied.
fn lines(text: &str) -> Vec<String> {
    text.lines().map(start_of_line).collect()
}

/// Puts a backslash before a mark at the start of `line` that Markdown
/// reads as the start of a block: a list, a heading, a definition, or the
/// underline of a heading. A line that starts with `Table:`, `Figure:`, or
/// `Listing:`, in any case, which docbake reads as a caption, gets a
/// backslash before the colon.
fn start_of_line(line: &str) -> String {
    if line.starts_with(['-', '+', '#', ':', '=']) {
        return format!("\\{line}");
    }
    let digits = line.len()
        - line
            .trim_start_matches(|ch: char| ch.is_ascii_digit())
            .len();
    if digits > 0 && line[digits..].starts_with(['.', ')']) {
        return format!("{}\\{}", &line[..digits], &line[digits..]);
    }
    for word in ["table", "figure", "listing"] {
        if line
            .get(..word.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(word))
            && line[word.len()..].starts_with(':')
        {
            return format!("{}\\{}", &line[..word.len()], &line[word.len()..]);
        }
    }
    line.to_owned()
}

/// Converts one or more lines of help text. Each pair of backticks becomes
/// a code span. A backtick with no pair stays a backtick.
pub(crate) fn inline(text: &str) -> String {
    let parts: Vec<&str> = text.split('`').collect();
    if parts.len().is_multiple_of(2) {
        return plain(text);
    }
    let pieces: Vec<Piece> = parts
        .iter()
        .enumerate()
        .map(|(index, part)| Piece {
            font: if index % 2 == 1 {
                Font::Bold
            } else {
                Font::Roman
            },
            text: (*part).to_owned(),
        })
        .collect();
    render_pieces(&pieces)
}

/// Escapes plain text and makes each page name with a section on the site
/// a link.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    let mut previous: Option<char> = None;
    while index < text.len() {
        let rest = &text[index..];
        let starts_word = previous.is_none_or(|ch| !is_name_char(ch) && ch != '/');
        if starts_word && let Some((len, name, section)) = page_reference(rest) {
            out.push_str(&page_link(name, section));
            index += len;
            previous = Some(')');
            continue;
        }
        let ch = rest.chars().next().expect("index is inside the text");
        if is_special(ch) {
            out.push('\\');
        }
        out.push(ch);
        index += ch.len_utf8();
        previous = Some(ch);
    }
    out
}

/// Escapes plain text with no link.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_special(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Returns true if `ch` has a meaning in Markdown text and needs a
/// backslash before it.
fn is_special(ch: char) -> bool {
    matches!(
        ch,
        '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '~' | '&'
    )
}

/// Returns true if `ch` can be part of a page name.
fn is_name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_')
}

/// Returns the length, the name, and the section of a reference to a page
/// on the site at the start of `text`, such as `ostrya-config(1)`.
fn page_reference(text: &str) -> Option<(usize, &str, &str)> {
    let end = text
        .find(|ch: char| {
            !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '.')
        })
        .unwrap_or(text.len());
    let name = &text[..end];
    let on_site = name == "ostrya"
        || name == "mount.ostrya"
        || name
            .strip_prefix("ostrya-")
            .is_some_and(|rest| !rest.is_empty() && !rest.ends_with('-') && !rest.contains('.'));
    if !on_site {
        return None;
    }
    let section = section_reference(&text[end..])?;
    Some((end + 3, name, section))
}

/// Returns the section of a reference such as `(1)` at the start of `text`.
fn section_reference(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    (bytes.len() >= 3 && bytes[0] == b'(' && bytes[1].is_ascii_digit() && bytes[2] == b')')
        .then(|| &text[1..2])
}

/// Returns a slug of `text` for an ID: the ASCII letters and digits in lower
/// case, with one `-` for each run of other characters.
fn slug(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_owned()
}

/// Returns a `.SH` title in sentence case: the first letter in upper case,
/// each other letter in lower case. A word such as `MOUNT(8)` names a page,
/// and is all lower case.
fn sentence_case(title: &str) -> String {
    let mut out = Vec::new();
    for (index, word) in title.split(' ').enumerate() {
        let lower = word.to_lowercase();
        let names_page = word.len() > 3 && section_reference(&word[word.len() - 3..]).is_some();
        if index == 0 && !names_page {
            let mut chars = lower.chars();
            let first: String = chars
                .next()
                .map(|ch| ch.to_uppercase().collect())
                .unwrap_or_default();
            out.push(first + chars.as_str());
        } else {
            out.push(lower);
        }
    }
    out.join(" ")
}

/// The font of a run of roff text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Font {
    Roman,
    Bold,
    Italic,
}

/// A run of text in one font. A line break is a `\n` in the text.
struct Piece {
    font: Font,
    text: String,
}

/// A run of pieces in one kind of text.
enum Item {
    /// Roman text.
    Roman(String),
    /// Bold and italic pieces with no roman text between them.
    Run {
        text: String,
        has_bold: bool,
        all_bold: bool,
    },
}

/// Returns the Markdown text of `pieces`.
///
/// A run of bold and italic pieces with bold text becomes one code span, and
/// a run of italic text alone becomes plain text. A bold page name before a
/// section, such as `ostrya-config` and `(1)`, and a bold page name with its
/// section, such as `ostrya-config(1)`, become a link if the page is on the
/// site, and plain text if it is not. A code span cannot hold a line
/// break, so the break of a code span moves to the first space after it.
fn render_pieces(pieces: &[Piece]) -> String {
    let mut items: Vec<Item> = Vec::new();
    for piece in pieces {
        match (piece.font, items.last_mut()) {
            (Font::Roman, Some(Item::Roman(text))) => text.push_str(&piece.text),
            (Font::Roman, _) => items.push(Item::Roman(piece.text.clone())),
            (
                font,
                Some(Item::Run {
                    text,
                    has_bold,
                    all_bold,
                }),
            ) => {
                text.push_str(&piece.text);
                *has_bold |= font == Font::Bold;
                *all_bold &= font == Font::Bold;
            }
            (font, _) => items.push(Item::Run {
                text: piece.text.clone(),
                has_bold: font == Font::Bold,
                all_bold: font == Font::Bold,
            }),
        }
    }

    let mut out = String::new();
    let mut pending_break = false;
    let mut index = 0;
    while index < items.len() {
        match std::mem::replace(&mut items[index], Item::Roman(String::new())) {
            Item::Roman(mut text) => {
                if pending_break && let Some(at) = text.find([' ', '\n']) {
                    if text[at..].starts_with(' ') {
                        text.replace_range(at..at + 1, "\n");
                    }
                    pending_break = false;
                }
                out.push_str(&plain(&text));
            }
            Item::Run {
                text,
                has_bold,
                all_bold,
            } => {
                let section = match items.get(index + 1) {
                    Some(Item::Roman(next)) => section_reference(next).map(str::to_owned),
                    _ => None,
                };
                let is_name = |name: &str| {
                    !name.is_empty() && name.chars().all(|ch| is_name_char(ch) || ch == '@')
                };
                let whole_reference = text.len() > 3
                    && text
                        .get(text.len() - 3..)
                        .and_then(section_reference)
                        .is_some()
                    && is_name(&text[..text.len() - 3]);
                if all_bold && whole_reference {
                    out.push_str(&plain(&text));
                } else if all_bold
                    && is_name(&text)
                    && let Some(section) = section
                {
                    out.push_str(&plain(&format!("{text}({section})")));
                    if let Some(Item::Roman(next)) = items.get_mut(index + 1) {
                        next.replace_range(..3, "");
                    }
                } else if !has_bold {
                    out.push_str(&plain(&text));
                } else {
                    if text.contains('\n') {
                        pending_break = true;
                    }
                    out.push_str(&code_span(&text.replace('\n', " ")));
                }
            }
        }
        index += 1;
    }
    out
}

/// Returns a code span of `text`.
///
/// The delimiter is a run of backticks whose length no run of backticks in
/// `text` has. A space pads a text that starts or ends with a backtick.
fn code_span(text: &str) -> String {
    let runs: HashSet<usize> = text
        .split(|ch| ch != '`')
        .map(str::len)
        .filter(|len| *len > 0)
        .collect();
    let mut len = 1;
    while runs.contains(&len) {
        len += 1;
    }
    let fence = "`".repeat(len);
    if text.starts_with('`') || text.ends_with('`') {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}

/// The list or the definition list that holds the text of a body.
enum Container {
    /// No list.
    Top,
    /// A definition list.
    Definitions,
    /// A bullet list.
    Bullets,
    /// A numbered list.
    Numbered,
}

/// The state of [`convert_body`].
struct Body<'a> {
    page: &'a str,
    blocks: Vec<Block>,
    container: Container,
    /// The open list, if `container` is not [`Container::Top`].
    list: Option<Block>,
    /// The number of term lines that come next.
    terms_due: usize,
    /// The text of the current paragraph.
    pieces: Vec<Piece>,
    /// The lines of the open code block.
    code: Option<Vec<String>>,
    /// The current font. It carries across text lines and code lines.
    font: Font,
    /// The ID of the current `.SH` section.
    section: String,
    ids: HashSet<String>,
}

/// Converts the roff body `body` of the page with the ID `page`.
///
/// It fails on a macro or an escape that it does not accept, on a font that
/// is open at a macro or at the end, on a `.nf` with no `.fi`, and on a
/// `.TP` or `.TQ` term with no definition text.
pub(crate) fn convert_body(body: &str, page: &str) -> Result<Vec<Block>, String> {
    let mut state = Body {
        page,
        blocks: Vec::new(),
        container: Container::Top,
        list: None,
        terms_due: 0,
        pieces: Vec::new(),
        code: None,
        font: Font::Roman,
        section: page.to_owned(),
        ids: HashSet::new(),
    };
    for (number, line) in body.lines().enumerate() {
        state
            .line(line)
            .map_err(|error| format!("line {}: {error}", number + 1))?;
    }
    if state.code.is_some() {
        return Err("a .nf with no .fi".to_owned());
    }
    if state.terms_due > 0 {
        return Err("a .TP with no term".to_owned());
    }
    state.end_paragraph();
    state.close_list()?;
    if state.font != Font::Roman {
        return Err("a font is open at the end".to_owned());
    }
    Ok(state.blocks)
}

impl Body<'_> {
    /// Reads one line of the body.
    fn line(&mut self, line: &str) -> Result<(), String> {
        if self.code.is_some() {
            if line == ".fi" {
                if self.font != Font::Roman {
                    return Err("a font is open at the macro \".fi\"".to_owned());
                }
                let code = self.code.take().expect("a code block is open");
                self.push_block(Block::Code(code));
                return Ok(());
            }
            if line.starts_with(['.', '\'']) {
                return Err(format!("the macro {line:?} in a .nf block"));
            }
            let mut pieces = Vec::new();
            parse_text(line, &mut self.font, &mut pieces)?;
            let text = pieces.into_iter().map(|piece| piece.text).collect();
            self.code.as_mut().expect("a code block is open").push(text);
            return Ok(());
        }
        if line.starts_with('\'') {
            return Err(format!("the control line {line:?}"));
        }
        let Some(request) = line.strip_prefix('.') else {
            return self.text(line);
        };
        if self.terms_due > 0 {
            if request.starts_with("TQ") || request.is_empty() {
                return Err(format!("the macro {line:?} in place of a term"));
            }
            return Err(format!("the macro {line:?} after a .TP with no term"));
        }
        self.end_paragraph();
        if self.font != Font::Roman {
            return Err(format!("a font is open at the macro {line:?}"));
        }
        let (name, args) = request.split_once(' ').unwrap_or((request, ""));
        match (name, args) {
            ("SH", title) if !title.is_empty() => {
                self.close_list()?;
                let title = sentence_case(&unescape(unquote(title))?);
                self.section = format!("{}-{}", self.page, slug(&title));
                self.blocks.push(Block::Heading {
                    level: 2,
                    text: escape(&title),
                    id: self.section.clone(),
                });
            }
            ("SS", title) if !title.is_empty() => {
                self.close_list()?;
                let title = unescape(unquote(title))?;
                self.blocks.push(Block::Heading {
                    level: 3,
                    text: escape(&title),
                    id: format!("{}-{}", self.page, slug(&title)),
                });
            }
            ("PP", "") => self.close_list()?,
            ("TP", "") => {
                self.check_definition()?;
                if !matches!(self.container, Container::Definitions) {
                    self.close_list()?;
                    self.container = Container::Definitions;
                    self.list = Some(Block::Definitions(Vec::new()));
                }
                if let Some(Block::Definitions(items)) = &mut self.list {
                    items.push(Definition {
                        terms: Vec::new(),
                        body: Vec::new(),
                    });
                }
                self.terms_due = 1;
            }
            ("TQ", "") => {
                let open = matches!(&self.list, Some(Block::Definitions(items))
                    if items.last().is_some_and(|item| item.body.is_empty() && !item.terms.is_empty()));
                if !open {
                    return Err("a .TQ that does not follow a term".to_owned());
                }
                self.terms_due = 1;
            }
            ("IP", "") => {
                if matches!(self.container, Container::Top) {
                    return Err("a .IP with no mark outside a list".to_owned());
                }
            }
            ("IP", args) => {
                let mark = args.split(' ').next().unwrap_or_default();
                if mark == "\\(bu" {
                    if !matches!(self.container, Container::Bullets) {
                        self.close_list()?;
                        self.container = Container::Bullets;
                        self.list = Some(Block::Bullets(Vec::new()));
                    }
                    if let Some(Block::Bullets(items)) = &mut self.list {
                        items.push(Vec::new());
                    }
                } else if let Some(number) = mark.strip_suffix('.').filter(|number| {
                    !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
                }) {
                    if !matches!(self.container, Container::Numbered) {
                        self.close_list()?;
                        self.container = Container::Numbered;
                        self.list = Some(Block::Numbered(Vec::new()));
                    }
                    if let Some(Block::Numbered(items)) = &mut self.list {
                        items.push((number.to_owned(), Vec::new()));
                    }
                } else {
                    return Err(format!("the .IP mark {mark:?}"));
                }
            }
            ("nf", "") => self.code = Some(Vec::new()),
            _ => return Err(format!("the macro {line:?}")),
        }
        Ok(())
    }

    /// Reads one line of text.
    fn text(&mut self, line: &str) -> Result<(), String> {
        if self.terms_due > 0 {
            self.terms_due -= 1;
            let mut pieces = Vec::new();
            parse_text(line, &mut self.font, &mut pieces)?;
            if self.font != Font::Roman {
                return Err("a font is open at the end of a term".to_owned());
            }
            let term = render_pieces(&pieces);
            let first = first_code(&pieces)
                .unwrap_or_else(|| pieces.iter().map(|piece| piece.text.as_str()).collect());
            let mut id = format!("{}-{}", self.section, slug(&first));
            let mut suffix = 2;
            while self.ids.contains(&id) {
                id = format!("{}-{}-{suffix}", self.section, slug(&first));
                suffix += 1;
            }
            self.ids.insert(id.clone());
            if let Some(Block::Definitions(items)) = &mut self.list
                && let Some(item) = items.last_mut()
            {
                item.terms.push(format!("[{term}]{{#{id}}}"));
            }
            return Ok(());
        }
        if !self.pieces.is_empty() {
            push_piece(&mut self.pieces, self.font, "\n");
        }
        parse_text(line, &mut self.font, &mut self.pieces)
    }

    /// Ends the current paragraph and adds it to the current container.
    fn end_paragraph(&mut self) {
        if self.pieces.is_empty() {
            return;
        }
        let pieces = std::mem::take(&mut self.pieces);
        let text = render_pieces(&pieces);
        self.push_block(Block::Paragraph(lines(&text)));
    }

    /// Adds `block` to the current item of the open list, or to the page.
    fn push_block(&mut self, block: Block) {
        let item = match &mut self.list {
            Some(Block::Definitions(items)) => items.last_mut().map(|item| &mut item.body),
            Some(Block::Bullets(items)) => items.last_mut(),
            Some(Block::Numbered(items)) => items.last_mut().map(|(_, item)| item),
            _ => None,
        };
        match item {
            Some(item) => item.push(block),
            None => self.blocks.push(block),
        }
    }

    /// Fails if the last item of the open definition list has no
    /// definition text.
    fn check_definition(&self) -> Result<(), String> {
        if let Some(Block::Definitions(items)) = &self.list
            && items.last().is_some_and(|item| item.body.is_empty())
        {
            return Err("a term with no definition text".to_owned());
        }
        Ok(())
    }

    /// Closes the open list. It fails if the last item of a definition list
    /// has no definition text.
    fn close_list(&mut self) -> Result<(), String> {
        self.check_definition()?;
        if let Some(list) = self.list.take() {
            self.blocks.push(list);
        }
        self.container = Container::Top;
        Ok(())
    }
}

/// Returns the text of the first run of `pieces` that becomes a code span.
fn first_code(pieces: &[Piece]) -> Option<String> {
    let mut run = String::new();
    let mut has_bold = false;
    for piece in pieces {
        if piece.font == Font::Roman {
            if has_bold {
                return Some(run);
            }
            run.clear();
        } else {
            run.push_str(&piece.text);
            has_bold |= piece.font == Font::Bold;
        }
    }
    has_bold.then_some(run)
}

/// Removes the quotes around a macro argument.
fn unquote(text: &str) -> &str {
    text.strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text)
}

/// Returns the text of a macro argument with its escapes resolved and its
/// fonts dropped.
fn unescape(text: &str) -> Result<String, String> {
    let mut pieces = Vec::new();
    let mut font = Font::Roman;
    parse_text(text, &mut font, &mut pieces)?;
    if font != Font::Roman {
        return Err(format!("a font is open at the end of {text:?}"));
    }
    Ok(pieces.into_iter().map(|piece| piece.text).collect())
}

/// Adds `text` in the font `font` to `pieces`.
fn push_piece(pieces: &mut Vec<Piece>, font: Font, text: &str) {
    match pieces.last_mut() {
        Some(piece) if piece.font == font => piece.text.push_str(text),
        _ => pieces.push(Piece {
            font,
            text: text.to_owned(),
        }),
    }
}

/// Reads one line of roff text into `pieces`. `font` is the font at the
/// start of the line, and the font at its end on return.
fn parse_text(line: &str, font: &mut Font, pieces: &mut Vec<Piece>) -> Result<(), String> {
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            let mut buf = [0; 4];
            push_piece(pieces, *font, ch.encode_utf8(&mut buf));
            continue;
        }
        match chars.next() {
            Some('-') => push_piece(pieces, *font, "-"),
            Some('e') => push_piece(pieces, *font, "\\"),
            Some('%') => {}
            Some('f') => {
                *font = match chars.next() {
                    Some('B') => Font::Bold,
                    Some('I') => Font::Italic,
                    Some('R') => Font::Roman,
                    other => {
                        return Err(format!(
                            "the escape \\f{}",
                            other.map(String::from).unwrap_or_default()
                        ));
                    }
                };
            }
            Some('(') => {
                let name: String = chars.by_ref().take(2).collect();
                if name != "bu" {
                    return Err(format!("the escape \\({name}"));
                }
                push_piece(pieces, *font, "\u{2022}");
            }
            other => {
                return Err(format!(
                    "the escape \\{}",
                    other.map(String::from).unwrap_or_default()
                ));
            }
        }
    }
    Ok(())
}
