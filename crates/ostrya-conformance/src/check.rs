//! The static check of the record files, which runs no binary.
//!
//! [`check`] checks a matrix and returns a [`Report`]. [`verify_evidence`]
//! checks the `evidence:` values against the tests that cargo lists.

use std::collections::{BTreeMap, BTreeSet};

use crate::corpus;
use crate::oracle;
use crate::probe;
use crate::record::{DESCRIPTIVE_FIELDS, EXECUTABLE_FIELDS, MODES, Matrix, OUTCOMES, Record, Tier};
use crate::setup;
use crate::syntax;

/// The result of [`check`].
pub struct Report {
    /// The number of records in the matrix files.
    pub records: usize,
    /// The number of cells that the records expand into.
    pub cells: usize,
    /// One message for each rule violation.
    pub errors: Vec<String>,
}

impl Report {
    /// Returns `true` if the check found no rule violation.
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Checks every record and every expanded cell of a matrix.
///
/// The check runs no binary. It adds one message to [`Report::errors`] for
/// each rule violation. [`record::load`](crate::record::load) checks the
/// deb822 syntax before this function gets the matrix.
///
/// # Checks
///
/// The rules for the fields and their values:
///
/// - Each field name is in [`DESCRIPTIVE_FIELDS`] or [`EXECUTABLE_FIELDS`].
/// - `tier` names a [`Tier`]. `outcome` is in [`OUTCOMES`].
/// - `severity` is `interop` or `identity`.
/// - `identity` is `full`, `not-required`, `n-a`, or `unobserved`.
/// - `created-by`, `populated-by`, and `operated-by` are `t` or `p`.
/// - Each value of `modes`, `src-mode`, and `dst-mode` is in [`MODES`].
/// - Each corpus that a record names is in [`CORPORA`](corpus::CORPORA), and
///   each oracle is in [`ORACLES`](oracle::ORACLES).
/// - Each setup that a record names is in [`SETUPS`](setup::SETUPS), and the
///   probe is in [`PROBES`](probe::PROBES).
///
/// The rules for the outcome:
///
/// - `outcome: unobserved` needs a `question` field.
/// - `outcome: lossy` needs a `loss` field.
/// - `outcome: unimplemented-cli` needs a `cli-gap` field.
/// - A `cli-gap` field needs `outcome: unimplemented-cli`. When ostrya gets
///   the command that a cell names, the cell gets a different outcome, and a
///   `cli-gap` field that stays names a closed gap.
///
/// The `question` and `loss` fields have no converse rule. A `question` field
/// records what is still to observe, under any outcome.
///
/// The rules for the executable fields:
///
/// - A record does not state both `run` and `probe`.
/// - No two setups of one record bind the same placeholder.
/// - Each `run` and `ref-run` line is valid for [`split`](syntax::split) and
///   names a command. A line with the value `n-a` is not checked.
/// - A setup of the record binds each placeholder of a `run` or `ref-run`
///   line. The placeholder [`IMPLICIT`](setup::IMPLICIT) is always bound.
/// - `expect-exit` and `ref-expect-exit` are integers.
/// - `expect-stdout`, `expect-stderr`, `ref-expect-stdout`, and
///   `ref-expect-stderr` are valid for [`parse_claim`](syntax::parse_claim).
/// - `ref-may-abort` is a signal number, and the record has a `note` field
///   that records the observed crash.
/// - A record with `ref-run: n-a` has no `ref-expect-exit`,
///   `ref-expect-stdout`, `ref-expect-stderr`, or `ref-may-abort` field.
///
/// The rules for the whole matrix:
///
/// - No two cells have the same id.
/// - In the families `M0` and `M1`, the `modes` values of each row cover the
///   seven [`MODES`] once each.
/// - A record names each probe of [`PROBES`](probe::PROBES).
/// - Each `spec:` value names a heading of a design document. See
///   [Spec anchors](#spec-anchors).
///
/// # Spec anchors
///
/// A `spec:` value is `<document>#<anchor>`. The document name resolves first
/// in the matrix directory, which holds `cli-behavior.md`, `cli-surface.md`,
/// and `harness.md`.
/// Then it resolves in the parent directory, which holds `decisions.md`,
/// `roadmap.md`, and the chapter files of the format reference in
/// `en/format/`.
///
/// The rule for the anchor comes from the document name:
///
/// - A document name that starts with `en/` names a page of the docbake site.
///   The anchor is the ID that docbake 0.4.1 gives the heading. An explicit
///   ID `{#id}` at the end of a heading gives the ID `id`, and the heading
///   then has no automatic ID. Each other heading gets the automatic ID of
///   docbake.
/// - Each other document name names a document that GitHub renders. The
///   anchor is the fragment that GitHub makes from the heading text.
///
/// So a resolved value names the heading as a link to the document does. For
/// a page of the site, the link is the docbake link `<page>.md#<anchor>`.
///
/// If the parent directory has no `en/format/index.md`, `check` does not
/// check the `spec:` values. This is the case when the record files are apart
/// from the design documents, for example in a privileged run from a copied
/// directory.
pub fn check(matrix: &Matrix) -> Report {
    let mut errors = Vec::new();

    for record in &matrix.records {
        fields(record, &mut errors);
        vocabulary(record, &mut errors);
        outcome_fields(record, &mut errors);
        executable(record, &mut errors);
    }
    duplicates(matrix, &mut errors);
    completeness(matrix, &mut errors);
    unused_probes(matrix, &mut errors);
    spec_anchors(matrix, &mut errors);

    Report {
        records: matrix.records.len(),
        cells: matrix.cells.len(),
        errors,
    }
}

fn fields(record: &Record, errors: &mut Vec<String>) {
    for field in &record.paragraph.fields {
        let known = DESCRIPTIVE_FIELDS.contains(&field.name.as_str())
            || EXECUTABLE_FIELDS.contains(&field.name.as_str());
        if !known {
            errors.push(format!(
                "{}:{}: field `{}` is not recognized",
                record.paragraph.file.display(),
                field.line,
                field.name
            ));
        }
    }
}

fn vocabulary(record: &Record, errors: &mut Vec<String>) {
    let origin = record.origin();

    if let Some(tier) = record.get("tier")
        && Tier::parse(tier).is_none()
    {
        errors.push(format!("{origin}: `tier: {tier}` names no tier"));
    }
    if let Some(outcome) = record.get("outcome")
        && !OUTCOMES.contains(&outcome)
    {
        errors.push(format!(
            "{origin}: `outcome: {outcome}` is not in the vocabulary"
        ));
    }
    if let Some(severity) = record.get("severity")
        && !["interop", "identity"].contains(&severity)
    {
        errors.push(format!(
            "{origin}: `severity: {severity}` is not `interop` or `identity`"
        ));
    }
    if let Some(identity) = record.get("identity")
        && !["full", "not-required", "n-a", "unobserved"].contains(&identity)
    {
        errors.push(format!(
            "{origin}: `identity: {identity}` is not in the vocabulary"
        ));
    }
    for field in ["created-by", "populated-by", "operated-by"] {
        if let Some(value) = record.get(field)
            && !["t", "p"].contains(&value)
        {
            errors.push(format!("{origin}: `{field}: {value}` is not `t` or `p`"));
        }
    }
    for mode in record
        .list("modes")
        .into_iter()
        .chain(record.list("src-mode"))
        .chain(record.list("dst-mode"))
    {
        if !MODES.contains(&mode) {
            errors.push(format!("{origin}: `{mode}` is not a repository mode"));
        }
    }
    for name in record.list("corpus") {
        if !corpus::is_registered(name) {
            errors.push(format!("{origin}: corpus `{name}` is not registered"));
        }
    }
    for name in record.list("oracle") {
        if !oracle::is_registered(name) {
            errors.push(format!("{origin}: oracle `{name}` is not registered"));
        }
    }
}

/// Checks the field that each of three outcomes needs: `unobserved` needs
/// `question`, `lossy` needs `loss`, and `unimplemented-cli` needs `cli-gap`.
///
/// The `cli-gap` tie holds in both directions. When ostrya gets the command
/// that a cell names, the cell gets a different outcome. A `cli-gap:` that
/// stays on the record then names a closed gap. The other two fields have no
/// converse rule. `question:` records what is still to observe, under any
/// outcome.
fn outcome_fields(record: &Record, errors: &mut Vec<String>) {
    let origin = record.origin();
    let required = match record.get("outcome") {
        Some("unobserved") => Some("question"),
        Some("lossy") => Some("loss"),
        Some("unimplemented-cli") => Some("cli-gap"),
        _ => None,
    };
    if let Some(field) = required
        && record.get(field).is_none()
    {
        errors.push(format!(
            "{origin}: `outcome: {}` needs a `{field}` field",
            record.outcome()
        ));
    }
    if record.get("cli-gap").is_some() && record.get("outcome") != Some("unimplemented-cli") {
        errors.push(format!(
            "{origin}: `cli-gap` belongs to `outcome: unimplemented-cli`, and \
             this record states `outcome: {}`",
            record.outcome()
        ));
    }
}

fn executable(record: &Record, errors: &mut Vec<String>) {
    let origin = record.origin();

    if record.get("run").is_some() && record.get("probe").is_some() {
        errors.push(format!(
            "{origin}: a record states `run` or `probe`, not both"
        ));
    }
    if let Some(name) = record.get("probe")
        && !probe::is_registered(name)
    {
        errors.push(format!("{origin}: probe `{name}` is not registered"));
    }

    let mut bound: BTreeSet<String> = BTreeSet::new();
    bound.insert(setup::IMPLICIT.to_owned());
    for name in record.list("setup") {
        let Some(bindings) = setup::bindings_of(name) else {
            errors.push(format!("{origin}: setup `{name}` is not registered"));
            continue;
        };
        for placeholder in bindings {
            if !bound.insert((*placeholder).to_owned()) {
                errors.push(format!("{origin}: two setups bind `${placeholder}`"));
            }
        }
    }

    for field in ["run", "ref-run"] {
        let Some(line) = record.get(field) else {
            continue;
        };
        if line == "n-a" {
            continue;
        }
        match syntax::split(line) {
            Err(err) => errors.push(format!("{origin}: `{field}`: {err}")),
            Ok(arguments) if arguments.is_empty() => {
                errors.push(format!("{origin}: `{field}` names no command"));
            }
            Ok(_) => {}
        }
        match syntax::placeholders(line) {
            Err(err) => errors.push(format!("{origin}: `{field}`: {err}")),
            Ok(names) => {
                for name in names {
                    if !bound.contains(&name) {
                        errors.push(format!(
                            "{origin}: `{field}` names `${name}`, which no setup binds"
                        ));
                    }
                }
            }
        }
    }

    for field in ["expect-exit", "ref-expect-exit"] {
        if let Some(text) = record.get(field)
            && text.trim().parse::<i32>().is_err()
        {
            errors.push(format!("{origin}: `{field}: {text}` is not a number"));
        }
    }
    for field in [
        "expect-stdout",
        "expect-stderr",
        "ref-expect-stdout",
        "ref-expect-stderr",
    ] {
        if let Some(text) = record.get(field)
            && let Err(err) = syntax::parse_claim(text)
        {
            errors.push(format!("{origin}: `{field}`: {err}"));
        }
    }

    if let Some(text) = record.get("ref-may-abort") {
        if text.trim().parse::<i32>().is_err() {
            errors.push(format!(
                "{origin}: `ref-may-abort: {text}` is not a signal number"
            ));
        }
        if record.get("note").is_none() {
            errors.push(format!(
                "{origin}: `ref-may-abort` needs a `note:` recording the crash \
                 that was observed"
            ));
        }
    }

    if record.get("ref-run") == Some("n-a") {
        for field in [
            "ref-expect-exit",
            "ref-expect-stdout",
            "ref-expect-stderr",
            "ref-may-abort",
        ] {
            if record.get(field).is_some() {
                errors.push(format!(
                    "{origin}: `ref-run: n-a` leaves `{field}` with nothing to assert against"
                ));
            }
        }
    }
}

fn duplicates(matrix: &Matrix, errors: &mut Vec<String>) {
    let mut seen: BTreeMap<&str, &Record> = BTreeMap::new();
    for cell in &matrix.cells {
        let record = matrix.record(cell);
        if let Some(first) = seen.insert(&cell.id, record) {
            errors.push(format!(
                "{}: cell `{}` is also stated at {}",
                record.origin(),
                cell.id,
                first.origin()
            ));
        }
    }
}

/// Checks that the `modes` values of each row of `M0` and `M1` cover the seven
/// modes once each.
fn completeness(matrix: &Matrix, errors: &mut Vec<String>) {
    let mut counts: BTreeMap<(String, String), BTreeMap<String, usize>> = BTreeMap::new();
    for cell in &matrix.cells {
        if !["M0", "M1"].contains(&cell.family.as_str()) {
            continue;
        }
        let Some(mode) = &cell.mode else { continue };
        *counts
            .entry((cell.family.clone(), cell.row.clone()))
            .or_default()
            .entry(mode.clone())
            .or_insert(0) += 1;
    }

    for ((family, row), modes) in counts {
        for mode in MODES {
            match modes.get(mode).copied().unwrap_or(0) {
                1 => {}
                0 => errors.push(format!(
                    "{family} row `{row}` states no outcome for `{mode}`"
                )),
                count => errors.push(format!(
                    "{family} row `{row}` states `{mode}` {count} times"
                )),
            }
        }
    }
}

fn unused_probes(matrix: &Matrix, errors: &mut Vec<String>) {
    let named: BTreeSet<&str> = matrix
        .records
        .iter()
        .filter_map(|record| record.get("probe"))
        .collect();
    for (name, _) in probe::PROBES {
        if !named.contains(name) {
            errors.push(format!(
                "probe `{name}` is registered and no record names it"
            ));
        }
    }
}

/// Checks that each `spec:` value names a heading of its document.
///
/// The `# Spec anchors` section of [`check`] states the rules. A file that
/// cannot be read gives an empty set of headings.
fn spec_anchors(matrix: &Matrix, errors: &mut Vec<String>) {
    if !matrix.dir.join("../en/format/index.md").is_file() {
        return;
    }
    let mut cache: BTreeMap<(std::path::PathBuf, bool), BTreeSet<String>> = BTreeMap::new();

    for record in &matrix.records {
        for field in &record.paragraph.fields {
            if field.name != "spec" {
                continue;
            }
            for value in field.value.split_whitespace() {
                let Some((document, anchor)) = value.split_once('#') else {
                    errors.push(format!(
                        "{}:{}: `spec: {value}` names no heading",
                        record.paragraph.file.display(),
                        field.line
                    ));
                    continue;
                };
                let candidates = [
                    matrix.dir.join(document),
                    matrix.dir.join("..").join(document),
                ];
                let Some(path) = candidates.iter().find(|path| path.is_file()) else {
                    errors.push(format!(
                        "{}:{}: `spec: {value}` names no document `{document}`",
                        record.paragraph.file.display(),
                        field.line
                    ));
                    continue;
                };
                let site = document.starts_with("en/");
                let headings = cache.entry((path.clone(), site)).or_insert_with(|| {
                    match std::fs::read_to_string(path) {
                        Ok(text) if site => site_anchors(&text),
                        Ok(text) => heading_anchors(&text),
                        Err(_) => BTreeSet::new(),
                    }
                });
                if !headings.contains(anchor) {
                    errors.push(format!(
                        "{}:{}: `spec: {value}` names no heading of `{document}`",
                        record.paragraph.file.display(),
                        field.line
                    ));
                }
            }
        }
    }
}

/// Returns each anchor that GitHub gives the headings of a Markdown
/// document.
///
/// A repeated anchor gets the suffix `-1`, then `-2`, and up.
fn heading_anchors(text: &str) -> BTreeSet<String> {
    let mut counts = BTreeMap::new();
    heading_titles(text, false)
        .into_iter()
        .map(|title| numbered(&mut counts, anchor_of(&title)))
        .collect()
}

/// Returns each ID that docbake 0.4.1 gives the headings of a page of the
/// site.
///
/// A heading with an explicit ID `{#id}` at its end gets the ID `id`. The ID
/// starts directly after `{#`, so `{# id}` is not an explicit ID. docbake
/// also reads the attribute forms `{ #id}` and `{.cls #id}`. This function
/// does not read them, because the pages use the form `{#id}` alone.
///
/// Each other heading gets an automatic ID in two steps:
///
/// 1. The function takes the ID that [`site_anchor_of`] returns. If an
///    earlier heading without an explicit ID got the same ID in this step,
///    the function adds the suffix `-1`, `-2`, and up, and takes the first
///    ID that no earlier heading got in this step.
/// 2. If an earlier heading has the ID of step 1 as its final ID, the
///    function adds the suffix `-1`, `-2`, and up to it, and takes the first
///    ID that no earlier heading has. An explicit ID is a final ID.
///
/// So the headings `Repeat {#repeat}`, `Repeat`, and `Repeat` get the IDs
/// `repeat`, `repeat-1`, and `repeat-1-1`. docbake refuses a page with an
/// explicit ID that an earlier heading has, so a later explicit ID does not
/// change an automatic ID.
///
/// The function numbers a repeat in the page alone. In the HTML of a site,
/// docbake numbers a repeat across all the pages of the build. A docbake
/// link `<page>.md#<anchor>` takes the anchor of the page alone, and
/// docbake changes it to the ID in the HTML.
fn site_anchors(text: &str) -> BTreeSet<String> {
    let mut automatic = BTreeSet::new();
    let mut anchors = BTreeSet::new();
    for title in heading_titles(text, true) {
        let id = match explicit_id(&title) {
            Some(id) => id.to_owned(),
            None => {
                let id = first_free(&automatic, site_anchor_of(&title));
                automatic.insert(id.clone());
                first_free(&anchors, id)
            }
        };
        anchors.insert(id);
    }
    anchors
}

/// Returns the text of each heading of a Markdown document, in order.
///
/// The function reads an ATX heading: 0 to 3 spaces, 1 to 6 `#`, and then a
/// space, a tab, or the end of the line. It does not read a setext heading.
/// In the text, each link `[text](url)` gives its text alone.
///
/// A heading in a fenced code block is text, so the function skips the
/// content of each fence. A fence starts with 0 to 3 spaces and 3 or more
/// backticks or tildes, and can have an info string. The info string of a
/// backtick fence has no backtick. The closing fence has the same character,
/// at least the same length, and no info string. If `includes` is `true`,
/// the function also skips the content of each `:::include` block. docbake
/// reads each line of such a block as a file to include, and makes no
/// heading of it.
fn heading_titles(text: &str, includes: bool) -> Vec<String> {
    let mut titles = Vec::new();
    let mut open: Option<(char, usize)> = None;
    let mut included = false;

    for line in text.lines() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent > 3 {
            continue;
        }
        let line = &line[indent..];
        if let Some((ch, len)) = open {
            if let Some((closing, length, info)) = fence(line)
                && closing == ch
                && length >= len
                && info.trim().is_empty()
            {
                open = None;
            }
            continue;
        }
        if let Some((ch, len, _)) = fence(line) {
            open = Some((ch, len));
            continue;
        }
        if includes {
            if included {
                included = line.trim() != ":::";
                continue;
            }
            if line.trim() == ":::include" {
                included = true;
                continue;
            }
        }
        let hashes = line.len() - line.trim_start_matches('#').len();
        let rest = &line[hashes..];
        if (1..=6).contains(&hashes) && (rest.is_empty() || rest.starts_with([' ', '\t'])) {
            titles.push(link_texts(rest.trim()));
        }
    }
    titles
}

/// Returns the character and the length of the fence at the start of
/// `line`, and the info string after it.
fn fence(line: &str) -> Option<(char, usize, &str)> {
    let ch = line.chars().next().filter(|ch| matches!(ch, '`' | '~'))?;
    let len = line.len() - line.trim_start_matches(ch).len();
    let info = &line[len..];
    (len >= 3 && !(ch == '`' && info.contains('`'))).then_some((ch, len, info))
}

/// Returns the text of a heading with each link `[text](url)` changed to its
/// text.
fn link_texts(title: &str) -> String {
    let mut text = String::new();
    let mut rest = title;
    while let Some(open) = rest.find('[') {
        let Some((label, after)) = rest[open + 1..].split_once("](") else {
            break;
        };
        let Some(close) = after.find(')') else {
            break;
        };
        text.push_str(&rest[..open]);
        text.push_str(label);
        rest = &after[close + 1..];
    }
    text.push_str(rest);
    text
}

/// Returns `base` the first time, then `base` with the suffix `-1`, `-2`, and
/// up for each repeat that `counts` records.
fn numbered(counts: &mut BTreeMap<String, usize>, base: String) -> String {
    let seen = counts.entry(base.clone()).or_insert(0);
    let anchor = if *seen == 0 {
        base
    } else {
        format!("{base}-{seen}")
    };
    *seen += 1;
    anchor
}

/// Returns `base` if `taken` does not hold it. Else returns the first of
/// `base` with the suffix `-1`, `-2`, and up that `taken` does not hold.
fn first_free(taken: &BTreeSet<String>, base: String) -> String {
    if !taken.contains(&base) {
        return base;
    }
    let mut n = 1;
    loop {
        let id = format!("{base}-{n}");
        if !taken.contains(&id) {
            return id;
        }
        n += 1;
    }
}

/// Returns the explicit ID at the end of the text of a heading.
///
/// The ID is the first word after `{#` in the last `{#...}` group, and the
/// group must end the text. The word starts directly after `{#`. A group
/// with no word there, `{#}` or `{# id}`, gives no ID.
fn explicit_id(title: &str) -> Option<&str> {
    let group = title.strip_suffix('}')?;
    let start = group.rfind("{#")?;
    group[start + 2..]
        .split(char::is_whitespace)
        .next()
        .filter(|id| !id.is_empty())
}

/// Returns the automatic ID that docbake 0.4.1 gives a heading.
///
/// The function reads the Markdown text of the heading. A code span gives
/// its content, because the backticks are punctuation. The rule:
///
/// 1. Change each letter to lower case.
/// 2. Keep each letter and each ASCII digit. Change each space, tab, hyphen,
///    and underscore to a hyphen. Drop each other character.
/// 3. Change each sequence of hyphens to one hyphen.
/// 4. Remove each character before the first letter, and the hyphen at the
///    end.
/// 5. If no character stays, the ID is `heading`.
///
/// So the heading "Commit -- `(a{sv}aya(say)sstayay)`" gets the ID
/// `commit-asvayasaysstayay`. docbake also keeps a combining mark and a
/// decimal digit of other scripts, which this function drops. No heading of
/// the site has such a character.
fn site_anchor_of(title: &str) -> String {
    let mut anchor = String::new();
    for ch in title.chars().flat_map(char::to_lowercase) {
        if ch.is_alphabetic() || ch.is_ascii_digit() {
            anchor.push(ch);
        } else if matches!(ch, ' ' | '\t' | '-' | '_') && !anchor.ends_with('-') {
            anchor.push('-');
        }
    }
    let start = anchor.find(char::is_alphabetic).unwrap_or(anchor.len());
    match anchor[start..].trim_end_matches('-') {
        "" => "heading".to_owned(),
        anchor => anchor.to_owned(),
    }
}

/// Returns the anchor that GitHub makes from the text of one heading.
///
/// The function changes the text to lower case and changes each space to a
/// hyphen. It drops each character that is not a letter, a digit, a hyphen,
/// or an underscore. A heading that ends in `-- words` gives four hyphens in
/// sequence: one for the space, two for the dashes, and one for the next space.
fn anchor_of(title: &str) -> String {
    title
        .to_lowercase()
        .chars()
        .filter_map(|ch| match ch {
            ' ' => Some('-'),
            '-' | '_' => Some(ch),
            _ if ch.is_alphanumeric() => Some(ch),
            _ => None,
        })
        .collect()
}

/// Checks each test path of the `evidence:` values against the tests that
/// cargo lists.
///
/// The function runs `cargo test --workspace --all-features -- --list` in
/// `workspace`, so it compiles the tests of the workspace. The `Ok` vector
/// holds one message for each test path that names no listed test.
///
/// # Test paths
///
/// - The value `-` of `evidence:` is not checked.
/// - Commas split a value into citations. A comma in parentheses does not
///   split. The first word of each citation is its path.
/// - A test path has two or more `::` separators and holds only ASCII
///   letters, digits, `_`, and `:`.
/// - A path with one `::` (`crate::area`) names an area of tests. This
///   function does not check it, and it gives no message.
/// - A fixture file or a document name is not a test path. This function
///   does not check it, and it gives no message.
/// - A test path matches a listed test if the last `::` segments are equal.
///
/// # Errors
///
/// - An error if `cargo` does not start.
/// - An error if `cargo test --list` exits with a failure status. The message
///   holds the status and the standard error of cargo.
pub fn verify_evidence(
    matrix: &Matrix,
    workspace: &std::path::Path,
) -> Result<Vec<String>, String> {
    let output = std::process::Command::new("cargo")
        .current_dir(workspace)
        .args(["test", "--workspace", "--all-features", "--", "--list"])
        .output()
        .map_err(|err| format!("running cargo test --list: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo test --list exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let listing = String::from_utf8_lossy(&output.stdout).into_owned();
    let listed_functions = listed_functions(&listing);

    let mut problems = Vec::new();
    for record in &matrix.records {
        let Some(evidence) = record.get("evidence") else {
            continue;
        };
        if evidence == "-" {
            continue;
        }
        for token in split_citations(evidence) {
            let path = token.split_whitespace().next().unwrap_or(token);
            let Some(function) = test_function_name(path) else {
                continue;
            };
            if !listed_functions.contains(function) {
                problems.push(format!(
                    "{}: evidence `{path}` names no test cargo lists",
                    record.origin()
                ));
            }
        }
    }
    Ok(problems)
}

/// Returns the bare function name of each test that `cargo test -- --list`
/// reports.
///
/// Each line is a full test name and then `: test` or `: bench`. The name of a
/// unit test has its module path (`module::tests::function`). The name of an
/// integration test is the function name alone (`function`). The function
/// keeps the last segment of each name, so the set compares with the last
/// segment of a citation.
///
/// A citation that names only the end of a real test name does not match.
/// For example, `commit_matches_the_tool` does not match the real
/// `bare_user_only_commit_matches_the_tool`. The last segment of that test is
/// its whole name.
fn listed_functions(listing: &str) -> BTreeSet<&str> {
    listing
        .lines()
        .filter_map(|line| {
            line.strip_suffix(": test")
                .or_else(|| line.strip_suffix(": bench"))
        })
        .map(|name| name.rsplit("::").next().unwrap_or(name))
        .collect()
}

/// Splits an `evidence:` value at the commas that separate citations.
///
/// A comma in a remark in parentheses does not split.
fn split_citations(evidence: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (index, ch) in evidence.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(evidence[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(evidence[start..].trim());
    parts
}

/// Returns the bare function name that a test-path citation names, or `None`
/// if `path` is not a test path.
///
/// A test path has two or more `::` separators. The form is
/// `crate::file::function` for an integration test and
/// `crate::module::function` for a unit test. A path with one `::`
/// (`crate::area`, as in `ostrya::read_modes`) names an area of tests, and
/// this function does not check it.
///
/// A match on the last segment covers both forms, because
/// `cargo test -- --list` always ends a test name at the function name. The
/// module path of the crate can be in front of it or not.
fn test_function_name(path: &str) -> Option<&str> {
    let looks_like_a_test = path.matches("::").count() >= 2
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':');
    looks_like_a_test.then(|| path.rsplit("::").next().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deb822::{Field, Paragraph};
    use crate::record::Cell;
    use std::path::PathBuf;

    fn record(fields: &[(&str, &str)]) -> Record {
        Record {
            paragraph: Paragraph {
                file: PathBuf::from("t"),
                line: 1,
                fields: fields
                    .iter()
                    .map(|(name, value)| Field {
                        name: (*name).to_owned(),
                        value: (*value).to_owned(),
                        line: 1,
                    })
                    .collect(),
            },
        }
    }

    #[test]
    fn a_duplicate_cell_id_is_reported() {
        let matrix = Matrix {
            dir: PathBuf::from("t"),
            records: vec![record(&[("family", "M10")]), record(&[("family", "M10")])],
            cells: vec![
                Cell {
                    id: "m10/x".to_owned(),
                    family: "M10".to_owned(),
                    row: "x".to_owned(),
                    mode: None,
                    corpus: None,
                    op: None,
                    record: 0,
                },
                Cell {
                    id: "m10/x".to_owned(),
                    family: "M10".to_owned(),
                    row: "x".to_owned(),
                    mode: None,
                    corpus: None,
                    op: None,
                    record: 1,
                },
            ],
        };
        let mut errors = Vec::new();
        duplicates(&matrix, &mut errors);
        assert_eq!(
            errors,
            vec!["t:1: cell `m10/x` is also stated at t:1".to_owned()]
        );
    }

    #[test]
    fn completeness_flags_a_mode_missing_from_a_row() {
        let present = [
            "archive",
            "bare",
            "bare-user",
            "bare-user-only",
            "bare-user-shared",
            "bare-user-private",
        ];
        let matrix = Matrix {
            dir: PathBuf::from("t"),
            records: vec![record(&[("family", "M0")])],
            cells: present
                .iter()
                .map(|mode| Cell {
                    id: format!("m0/C0/{mode}"),
                    family: "M0".to_owned(),
                    row: "C0".to_owned(),
                    mode: Some((*mode).to_owned()),
                    corpus: Some("C0".to_owned()),
                    op: None,
                    record: 0,
                })
                .collect(),
        };
        let mut errors = Vec::new();
        completeness(&matrix, &mut errors);
        assert_eq!(
            errors,
            vec!["M0 row `C0` states no outcome for `bare-split-xattrs`".to_owned()]
        );
    }

    #[test]
    fn executable_flags_an_unbound_placeholder() {
        let record = record(&[("run", "ostrya init --repo=$NOPE")]);
        let mut errors = Vec::new();
        executable(&record, &mut errors);
        assert_eq!(
            errors,
            vec![format!(
                "{}: `run` names `$NOPE`, which no setup binds",
                record.origin()
            )]
        );
    }

    #[test]
    fn a_crash_tolerance_without_a_note_is_reported() {
        let record = record(&[("run", "ostrya refs"), ("ref-may-abort", "6")]);
        let mut errors = Vec::new();
        executable(&record, &mut errors);
        assert_eq!(
            errors,
            vec![format!(
                "{}: `ref-may-abort` needs a `note:` recording the crash that \
                 was observed",
                record.origin()
            )]
        );
    }

    #[test]
    fn a_crash_tolerance_naming_no_signal_is_reported() {
        let record = record(&[
            ("run", "ostrya refs"),
            ("ref-may-abort", "sigabrt"),
            ("note", "observed"),
        ]);
        let mut errors = Vec::new();
        executable(&record, &mut errors);
        assert_eq!(
            errors,
            vec![format!(
                "{}: `ref-may-abort: sigabrt` is not a signal number",
                record.origin()
            )]
        );
    }

    #[test]
    fn unused_probes_are_reported() {
        let records: Vec<Record> = probe::PROBES
            .into_iter()
            .skip(1)
            .map(|(name, _)| record(&[("probe", name)]))
            .collect();
        let matrix = Matrix {
            dir: PathBuf::from("t"),
            records,
            cells: Vec::new(),
        };
        let mut errors = Vec::new();
        unused_probes(&matrix, &mut errors);
        let (expected, _) = probe::PROBES[0];
        assert_eq!(
            errors,
            vec![format!(
                "probe `{expected}` is registered and no record names it"
            )]
        );
    }

    #[test]
    fn outcome_fields_requires_the_correlated_field() {
        let mut errors = Vec::new();
        outcome_fields(&record(&[("outcome", "lossy")]), &mut errors);
        assert_eq!(
            errors,
            vec!["t:1: `outcome: lossy` needs a `loss` field".to_owned()]
        );
    }

    #[test]
    fn outcome_fields_passes_when_the_correlated_field_is_present() {
        let mut errors = Vec::new();
        outcome_fields(
            &record(&[("outcome", "lossy"), ("loss", "xattr order")]),
            &mut errors,
        );
        assert!(errors.is_empty());
    }

    #[test]
    fn a_cli_gap_left_behind_by_a_landed_command_is_reported() {
        let mut errors = Vec::new();
        outcome_fields(
            &record(&[("outcome", "full"), ("cli-gap", "config set")]),
            &mut errors,
        );
        assert_eq!(
            errors,
            vec![
                "t:1: `cli-gap` belongs to `outcome: unimplemented-cli`, and \
                 this record states `outcome: full`"
                    .to_owned()
            ]
        );
    }

    #[test]
    fn a_cli_gap_under_its_own_outcome_passes() {
        let mut errors = Vec::new();
        outcome_fields(
            &record(&[("outcome", "unimplemented-cli"), ("cli-gap", "config set")]),
            &mut errors,
        );
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[test]
    fn a_question_under_another_outcome_passes() {
        let mut errors = Vec::new();
        outcome_fields(
            &record(&[("outcome", "refused-both"), ("question", "record the text")]),
            &mut errors,
        );
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[test]
    fn an_anchor_lowercases_and_drops_punctuation() {
        assert_eq!(
            anchor_of("Commit modifier: canonical permissions, consume, and devino"),
            "commit-modifier-canonical-permissions-consume-and-devino"
        );
        assert_eq!(
            anchor_of("`config set` and `config unset`"),
            "config-set-and-config-unset"
        );
        assert_eq!(
            anchor_of("Port extension: bare-user-shared mode"),
            "port-extension-bare-user-shared-mode"
        );
    }

    #[test]
    fn a_dashed_heading_yields_four_hyphens() {
        assert_eq!(
            anchor_of("P2 -- options missing from commands that exist"),
            "p2----options-missing-from-commands-that-exist"
        );
    }

    #[test]
    fn heading_anchors_skips_a_fenced_block_and_numbers_a_repeat() {
        let anchors = heading_anchors(
            "# Title\n```\n# not a heading\n```\n## Refs\ntext\n## Refs\n### Trailing #\n",
        );
        assert!(anchors.contains("title"));
        assert!(!anchors.contains("not-a-heading"));
        assert!(anchors.contains("refs"));
        assert!(anchors.contains("refs-1"));
        assert!(anchors.contains("trailing-"));
    }

    #[test]
    fn a_site_anchor_collapses_hyphens_and_drops_punctuation() {
        assert_eq!(
            site_anchor_of("Commit -- `(a{sv}aya(say)sstayay)`"),
            "commit-asvayasaysstayay"
        );
        assert_eq!(
            site_anchor_of("Config file (`<repo>/config`, GKeyFile / INI)"),
            "config-file-repoconfig-gkeyfile-ini"
        );
        assert_eq!(site_anchor_of("GET /_ostrya/refs/v1"), "get-ostryarefsv1");
        assert_eq!(
            site_anchor_of("snake_case_name and dot.name: colon"),
            "snake-case-name-and-dotname-colon"
        );
        assert_eq!(site_anchor_of("123 digits 4.5"), "digits-45");
        assert_eq!(
            site_anchor_of("-leading and trailing-"),
            "leading-and-trailing"
        );
        assert_eq!(site_anchor_of("123"), "heading");
    }

    /// Returns the set of the given anchors.
    fn anchor_set(anchors: &[&str]) -> BTreeSet<String> {
        anchors.iter().map(|anchor| (*anchor).to_owned()).collect()
    }

    #[test]
    fn site_anchors_take_an_explicit_id_and_skip_an_include_block() {
        let anchors = site_anchors(
            "# Format {#format}\n\
             ```\n## Fenced\n```\n\
             :::include\n## [Chapter](chapter.md)\n:::\n\
             ## Repeat {#repeat}\n\
             ## Repeat\n\
             ## Repeat\n\
             ## Trailing ##\n",
        );
        assert_eq!(
            anchors,
            anchor_set(&["format", "repeat", "repeat-1", "repeat-1-1", "trailing"])
        );
    }

    #[test]
    fn a_site_repeat_skips_each_id_that_an_earlier_heading_has() {
        let cases: [(&str, &[&str]); 5] = [
            (
                "## Repeat {#repeat}\n## Repeat\n## Repeat\n",
                &["repeat", "repeat-1", "repeat-1-1"],
            ),
            (
                "## Repeat\n## Repeat\n## Repeat-1\n",
                &["repeat", "repeat-1", "repeat-1-1"],
            ),
            (
                "## X {#repeat-1}\n## Repeat\n## Repeat\n",
                &["repeat-1", "repeat", "repeat-1-1"],
            ),
            (
                "## Repeat-1\n## Repeat\n## Repeat\n",
                &["repeat-1", "repeat", "repeat-2"],
            ),
            (
                "## Repeat\n## Repeat {#y}\n## Repeat\n",
                &["repeat", "y", "repeat-1"],
            ),
        ];
        for (page, ids) in cases {
            assert_eq!(site_anchors(page), anchor_set(ids), "{page}");
        }
        assert_eq!(
            site_anchors("## X {#repeat}\n## Y {#repeat-1}\n## Repeat\n"),
            anchor_set(&["repeat", "repeat-1", "repeat-2"])
        );
    }

    #[test]
    fn a_site_heading_ends_with_an_explicit_id_alone() {
        assert_eq!(
            site_anchors("## Foo {#foo-id} ##\n## Bar {# bar-id}\n## Trailing #\n##\n"),
            anchor_set(&["foo-foo-id", "bar-bar-id", "trailing", "heading"])
        );
    }

    #[test]
    fn a_site_anchor_keeps_a_letter_of_another_script() {
        assert_eq!(
            site_anchors("## Über ΣΑΣ\n## ÄÖ straße\n"),
            anchor_set(&["über-σασ", "äö-straße"])
        );
    }

    #[test]
    fn the_heading_scan_reads_fences_indents_and_links() {
        let page = "```rust title=\"x\"\n## In an info fence\n```\n\
                    ~~~\n## In a tilde fence\n```\n## Still tilde\n~~~\n\
                    ````\n```\n## In a long fence\n```\n## Still long\n````\n\
                    \x20  ## Indented three\n\
                    \x20   ## Indented four\n\
                    ## See [the link](https://example.com/a) here\n\
                    ```` ```x\n## After a backtick info string\n\
                    ````\n## In an open fence\n";
        assert_eq!(
            heading_titles(page, false),
            [
                "Indented three",
                "See the link here",
                "After a backtick info string"
            ]
        );
        assert_eq!(
            site_anchors(page),
            anchor_set(&[
                "indented-three",
                "see-the-link-here",
                "after-a-backtick-info-string"
            ])
        );
        assert_eq!(
            heading_anchors("## See [the link](https://example.com/a) here\n"),
            anchor_set(&["see-the-link-here"])
        );
    }

    #[test]
    fn an_explicit_id_is_the_first_word_of_the_last_group() {
        assert_eq!(explicit_id("Foo {#foo}"), Some("foo"));
        assert_eq!(explicit_id("Foo{#foo}"), Some("foo"));
        assert_eq!(explicit_id("Foo {#a b}"), Some("a"));
        assert_eq!(explicit_id("Two {#one} {#two}"), Some("two"));
        assert_eq!(explicit_id("Foo {#}"), None);
        assert_eq!(explicit_id("Foo {# foo}"), None);
        assert_eq!(explicit_id("Foo {#id} bar"), None);
    }

    /// Creates a scratch directory and its child `conformance`, and returns
    /// the child.
    ///
    /// The layout is that of the design documents and the record files. The
    /// parent holds `en/format/index.md`, `en/format/object-store-layout.md`,
    /// and `en/format/extensions/config-keys.md`, and the child holds one `doc.md`.
    fn scratch_docs(tag: u32) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "ostrya-conformance-spec-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("conformance");
        std::fs::create_dir_all(&dir).expect("the scratch directories are created");
        let format = root.join("en/format");
        std::fs::create_dir_all(format.join("extensions"))
            .expect("the format directories are created");
        std::fs::write(format.join("index.md"), "# Format {#format}\n")
            .expect("the index of the format reference is written");
        std::fs::write(
            format.join("object-store-layout.md"),
            "# Object store layout {#format-object-store-layout}\n\n\
             ## Commit -- `(a{sv}aya(say)sstayay)`\n",
        )
        .expect("the chapter file is written");
        std::fs::write(
            format.join("extensions/config-keys.md"),
            "# Configuration keys of the port {#format-extensions-config-keys}\n",
        )
        .expect("the chapter file of the port extensions is written");
        std::fs::write(dir.join("doc.md"), "## P2 -- options that exist\n")
            .expect("the sibling document is written");
        dir
    }

    #[test]
    fn a_spec_anchor_that_names_no_heading_is_reported() {
        let dir = scratch_docs(line!());
        let matrix = Matrix {
            dir: dir.clone(),
            records: vec![
                record(&[("spec", "doc.md#p2")]),
                record(&[("spec", "doc.md#p2----options-that-exist")]),
                record(&[("spec", "doc.md#p2-options-that-exist")]),
                record(&[(
                    "spec",
                    "en/format/object-store-layout.md#format-object-store-layout",
                )]),
                record(&[(
                    "spec",
                    "en/format/object-store-layout.md#object-store-layout",
                )]),
                record(&[(
                    "spec",
                    "en/format/object-store-layout.md#commit-asvayasaysstayay",
                )]),
                record(&[(
                    "spec",
                    "en/format/object-store-layout.md#commit----asvayasaysstayay",
                )]),
                record(&[("spec", "en/format/object-store-layout.md#nope")]),
                record(&[(
                    "spec",
                    "en/format/extensions/config-keys.md#format-extensions-config-keys",
                )]),
                record(&[("spec", "en/format/extensions/config-keys.md#nope")]),
                record(&[("spec", "absent.md#anything")]),
                record(&[("spec", "doc.md")]),
            ],
            cells: Vec::new(),
        };
        let mut errors = Vec::new();
        spec_anchors(&matrix, &mut errors);
        std::fs::remove_dir_all(dir.parent().expect("the scratch root")).ok();

        assert_eq!(
            errors,
            vec![
                "t:1: `spec: doc.md#p2` names no heading of `doc.md`".to_owned(),
                "t:1: `spec: doc.md#p2-options-that-exist` names no heading of `doc.md`".to_owned(),
                "t:1: `spec: en/format/object-store-layout.md#object-store-layout` names no \
                 heading of `en/format/object-store-layout.md`"
                    .to_owned(),
                "t:1: `spec: en/format/object-store-layout.md#commit----asvayasaysstayay` names \
                 no heading of `en/format/object-store-layout.md`"
                    .to_owned(),
                "t:1: `spec: en/format/object-store-layout.md#nope` names no heading of \
                 `en/format/object-store-layout.md`"
                    .to_owned(),
                "t:1: `spec: en/format/extensions/config-keys.md#nope` names no heading of \
                 `en/format/extensions/config-keys.md`"
                    .to_owned(),
                "t:1: `spec: absent.md#anything` names no document `absent.md`".to_owned(),
                "t:1: `spec: doc.md` names no heading".to_owned(),
            ]
        );
    }

    #[test]
    fn records_apart_from_the_design_documents_are_left_unchecked() {
        let dir = scratch_docs(line!());
        std::fs::remove_file(
            dir.parent()
                .expect("the scratch root")
                .join("en/format/index.md"),
        )
        .expect("the index of the format reference is removed");

        let matrix = Matrix {
            dir: dir.clone(),
            records: vec![record(&[("spec", "doc.md#p2")])],
            cells: Vec::new(),
        };
        let mut errors = Vec::new();
        spec_anchors(&matrix, &mut errors);
        std::fs::remove_dir_all(dir.parent().expect("the scratch root")).ok();

        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[test]
    fn every_spec_anchor_of_the_shipped_matrix_resolves() {
        let matrix = crate::record::load(&crate::default_matrix_dir())
            .expect("the shipped record files load");
        let mut errors = Vec::new();
        spec_anchors(&matrix, &mut errors);
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    #[test]
    fn a_citation_matching_a_real_tests_suffix_is_still_flagged() {
        // `commit_matches_the_tool` names no test. The one real test that ends
        // in these characters is `bare_user_only_commit_matches_the_tool`,
        // which is a different name.
        let functions = listed_functions("bare_user_only_commit_matches_the_tool: test\n");
        assert!(!functions.contains("commit_matches_the_tool"));
        assert!(functions.contains("bare_user_only_commit_matches_the_tool"));
    }

    #[test]
    fn listed_functions_strips_a_unit_tests_module_path() {
        let functions = listed_functions("bspatch::tests::offtin_sign_magnitude: test\n");
        assert!(functions.contains("offtin_sign_magnitude"));
        assert!(!functions.contains("bspatch::tests::offtin_sign_magnitude"));
    }

    #[test]
    fn test_function_name_takes_the_trailing_segment_of_a_test_path() {
        assert_eq!(
            test_function_name("ostrya::write::archive_objects_are_byte_identical_to_the_fixture"),
            Some("archive_objects_are_byte_identical_to_the_fixture")
        );
    }

    #[test]
    fn test_function_name_ignores_a_loose_area_reference() {
        assert_eq!(test_function_name("ostrya::read_modes"), None);
    }

    #[test]
    fn split_citations_keeps_a_comma_inside_a_parenthetical_together() {
        assert_eq!(
            split_citations(
                "ostrya::commit (cross-mode commit identity across archive, bare-user, and bare-user-shared)"
            ),
            vec![
                "ostrya::commit (cross-mode commit identity across archive, bare-user, and bare-user-shared)"
            ]
        );
    }

    #[test]
    fn split_citations_splits_top_level_commas() {
        assert_eq!(
            split_citations("ostrya::summary, ostrya::delta_generate, ostrya::sign (partial, on)"),
            vec![
                "ostrya::summary",
                "ostrya::delta_generate",
                "ostrya::sign (partial, on)"
            ]
        );
    }
}
