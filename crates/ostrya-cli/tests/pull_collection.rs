//! `ostrya pull --collection`: the pull of the refs of a collection from the
//! remotes whose `collection-id` or `mirrored-collection-ids` names it. An
//! HTTP candidate is an `ostrya serve` process. An ssh candidate runs the
//! built `ostrya send` through a stand-in ssh client, which runs the remote
//! command locally.

#![cfg(all(feature = "serve", feature = "send"))]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

/// The collection that the tests pull.
const ID: &str = "org.example.Os";
/// The ref that the tests pull.
const REF: &str = "os/stable";
/// A timestamp of the commits.
const TS: u64 = 1_700_000_000;

/// The stand-in ssh client. Its first argument is a file that gets the
/// standard error of the remote command. It skips `-p PORT` and the host, and
/// runs the remote command string with `sh`.
const STANDIN: &str = r#"stderr_file=$1; shift
if [ "$1" = "-p" ]; then shift 2; fi
shift
sh -c "$*" 2> "$stderr_file"
"#;

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ostrya-cli-pull-collection-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TmpDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Quotes `s` for a POSIX shell.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A run of the built `ostrya` on the repository `repo`, with no ssh command
/// and no repository from the environment.
fn ostrya(repo: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ostrya"))
        .arg(format!("--repo={}", repo.display()))
        .args(args)
        .env_remove("OSTRYA_SSH_COMMAND")
        .env_remove("OSTREE_REPO")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Runs `ostrya` as [`ostrya`] does, and returns its standard output. If the
/// command fails, the test fails.
fn ok(repo: &Path, args: &[&str]) -> String {
    let out = ostrya(repo, args);
    assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    stdout(&out)
}

/// Checks that `ostrya fsck` passes on `repo` and skips no partial commit, so
/// the pull removed each marker that it wrote.
fn assert_fsck_complete(repo: &Path) {
    let text = ok(repo, &["fsck"]);
    assert!(!text.contains("partial commits not verified"), "{text}");
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// Creates an archive repository at `path` with the collection id `own`.
fn init(path: &Path, own: Option<&str>) {
    let mut args = vec!["init".to_owned(), "--mode=archive".to_owned()];
    if let Some(own) = own {
        args.push(format!("--collection-id={own}"));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    ok(path, &args);
}

/// Commits a small tree with the marker `marker` to the ref `name` of
/// `repo`, with the timestamp `timestamp`, and returns the commit. The
/// command binds the commit to the ref and to the collection of the
/// repository.
fn commit(repo: &Path, marker: &str, name: &str, timestamp: u64) -> String {
    commit_with(repo, marker, name, timestamp, &[])
}

/// Commits as [`commit`] does, with the extra arguments `extra`.
fn commit_with(repo: &Path, marker: &str, name: &str, timestamp: u64, extra: &[&str]) -> String {
    let tree = repo.with_file_name(format!("tree-{marker}"));
    std::fs::create_dir_all(tree.join("dir")).unwrap();
    std::fs::write(tree.join("a"), format!("{marker}\n")).unwrap();
    std::fs::write(tree.join("dir/b"), b"beta\n").unwrap();
    let out = ok(
        repo,
        &[
            "commit",
            &format!("--branch={name}"),
            &format!("--timestamp=@{timestamp}"),
            "-s",
            marker,
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .chain([tree.to_str().unwrap()])
        .collect::<Vec<_>>(),
    );
    out.trim().to_owned()
}

/// A running `ostrya serve` process. A drop of this value kills the process.
struct Serving {
    child: Child,
    url: String,
}

impl Serving {
    /// Starts the server over `repo` on a port that the kernel chooses, and
    /// reads the URL that the server writes.
    fn start(repo: &Path) -> Serving {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ostrya"))
            .arg(format!("--repo={}", repo.display()))
            .args(["serve", "--listen=127.0.0.1:0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.starts_with("http"), "serve wrote {line:?}");
        Serving {
            child,
            url: line.trim_end().to_owned(),
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Returns the keys of a remote at `url` with the collection id `id`.
fn http_remote(name: &str, url: &str, id: &str) -> String {
    format!("\n[remote \"{name}\"]\nurl={url}\ngpg-verify=false\ncollection-id={id}\n")
}

/// Returns the keys of a remote over ssh to the repository `repo`, through
/// the stand-in ssh client `standin` and the built `ostrya send`.
fn ssh_remote(name: &str, repo: &Path, standin: &Path) -> String {
    format!(
        "\n[remote \"{name}\"]\npull-url=ssh://localhost{}\nssh-command=sh {} {}\n\
         send-command={} send --client=puller\ngpg-verify=false\ncollection-id={ID}\n",
        repo.display(),
        standin.display(),
        standin.with_extension("stderr").display(),
        quote(env!("CARGO_BIN_EXE_ostrya"))
    )
}

/// Appends `sections` to the config of the repository at `repo`.
fn configure(repo: &Path, sections: &str) {
    let config = repo.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(sections);
    std::fs::write(&config, text).unwrap();
}

/// Returns the commit of the ref file at `relpath` of the repository `repo`,
/// or `None` if there is no such file.
fn ref_file(repo: &Path, relpath: &str) -> Option<String> {
    std::fs::read_to_string(repo.join(relpath))
        .ok()
        .map(|text| text.trim().to_owned())
}

/// Checks the shape of a pull that succeeded: one statistics line on
/// standard output, and `warnings` as the lines on standard error.
fn assert_pulled(out: &Output, warnings: usize) {
    assert!(out.status.success(), "{}", stderr(out));
    let line = stdout(out);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.contains(" content objects fetched; "), "{line}");
    assert!(line.ends_with(" content written\n"), "{line}");
    let err = stderr(out);
    assert_eq!(err.lines().count(), warnings, "{err}");
    assert!(err.lines().all(|l| l.starts_with("warning: ")), "{err}");
}

/// An HTTP candidate and an ssh candidate each give the ref with the newer
/// commit, with the refs named and with no operand. A remote of another
/// collection is not a candidate. The pull writes the collection refs and no
/// remote ref, and the repository passes fsck.
#[test]
fn the_newest_commit_comes_over_http_or_ssh() {
    let dir = TmpDir::new("mixed");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    init(&a, Some(ID));
    init(&b, Some(ID));
    let a_stable = commit(&a, "a1", REF, TS);
    let a_next = commit(&a, "a2", "os/next", TS + 20);
    let b_stable = commit(&b, "b1", REF, TS + 10);
    let b_next = commit(&b, "b2", "os/next", TS);
    let serving = Serving::start(&a);
    let standin = dir.path().join("standin");
    std::fs::write(&standin, STANDIN).unwrap();

    for operands in [&[REF, "os/next"][..], &[][..]] {
        let client = dir.path().join(format!("client-{}", operands.len()));
        init(&client, None);
        configure(
            &client,
            &format!(
                "{}{}{}",
                http_remote("a", &serving.url, ID),
                ssh_remote("b", &b, &standin),
                http_remote("other", "http://127.0.0.1:1/", "org.example.Other"),
            ),
        );

        let mut args = vec!["pull", "--collection", ID];
        args.extend_from_slice(operands);
        let out = ostrya(&client, &args);
        assert_pulled(&out, 0);
        let mirrors = format!("refs/mirrors/{ID}");
        assert_eq!(
            ref_file(&client, &format!("{mirrors}/{REF}")),
            Some(b_stable.clone())
        );
        assert_eq!(
            ref_file(&client, &format!("{mirrors}/os/next")),
            Some(a_next.clone())
        );
        assert!(!client.join("refs/remotes/a").exists());
        assert!(!client.join("refs/remotes/b").exists());
        assert_fsck_complete(&client);
    }
    assert_ne!(a_stable, b_next);
}

/// A candidate that fails to answer is skipped with one warning line. With
/// no operand, the pull takes each ref of the collection. Into a repository
/// with the same collection id, the pull writes the local refs.
#[test]
fn a_failing_candidate_is_skipped_and_the_local_refs_are_written() {
    let dir = TmpDir::new("skip");
    let a = dir.path().join("a");
    let client = dir.path().join("client");
    init(&a, Some(ID));
    init(&client, Some(ID));
    let stable = commit(&a, "a1", REF, TS);
    let next = commit(&a, "a2", "os/next", TS);
    let serving = Serving::start(&a);
    configure(
        &client,
        &format!(
            "{}{}",
            http_remote("dead", "http://127.0.0.1:1/", ID),
            http_remote("a", &serving.url, ID)
        ),
    );

    let out = ostrya(
        &client,
        &["pull", "--collection", ID, "--network-retries=0"],
    );
    assert_pulled(&out, 1);
    assert!(
        stderr(&out).starts_with("warning: remote dead skipped: "),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        ref_file(&client, &format!("refs/heads/{REF}")),
        Some(stable)
    );
    assert_eq!(ref_file(&client, "refs/heads/os/next"), Some(next));
    assert!(!client.join("refs/mirrors").join(ID).exists());
}

/// A ref that no candidate lists fails the pull with exit 1, and the pull
/// writes no ref.
#[test]
fn a_ref_that_no_candidate_lists_fails() {
    let dir = TmpDir::new("missing");
    let a = dir.path().join("a");
    let client = dir.path().join("client");
    init(&a, Some(ID));
    init(&client, None);
    commit(&a, "a1", REF, TS);
    let serving = Serving::start(&a);
    configure(&client, &http_remote("a", &serving.url, ID));

    let out = ostrya(&client, &["pull", "--collection", ID, REF, "os/absent"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        stderr(&out),
        format!("error: pull: no remote of collection '{ID}' lists the ref 'os/absent'\n")
    );
    assert!(!client.join("refs/mirrors").join(ID).exists());
}

/// The command refuses `--collection` with `--url`, `--mirror`, and
/// `--disable-verify-bindings`, and an id that no remote has. A malformed
/// `collection-id` of any remote fails the command.
#[test]
fn the_command_refuses_what_a_collection_pull_cannot_take() {
    let dir = TmpDir::new("refusals");
    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", "http://127.0.0.1:1/", ID));

    for option in [
        "--url=http://127.0.0.1:1/",
        "--mirror",
        "--disable-verify-bindings",
    ] {
        let out = ostrya(&client, &["pull", "--collection", ID, option, REF]);
        assert_ne!(out.status.code(), Some(0), "{option}");
        assert!(
            stderr(&out).contains("cannot be used with"),
            "{option}: {}",
            stderr(&out)
        );
    }

    let out = ostrya(&client, &["pull", "--collection", "org.example.None", REF]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        stderr(&out),
        "error: no remote has collection-id or mirrored-collection-ids org.example.None\n"
    );

    let out = ostrya(&client, &["pull", "--collection", "fresh", REF]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        "error: invalid input: invalid collection id: fresh\n"
    );

    configure(
        &client,
        "\n[remote \"bad\"]\nurl=http://127.0.0.1:1/\ncollection-id=a\\zb\n",
    );
    let out = ostrya(&client, &["pull", "--collection", ID, REF]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("invalid escape"), "{}", stderr(&out));
}

/// An `ostrya serve` of another collection lists the refs of ID in the
/// collection map of its listing. The pull takes the collection ref, and
/// ignores the local ref of the same name in field 0, which is newer and
/// bound to the other collection. With no operand, the listing request
/// selects no local ref, and the pull takes the collection ref too.
#[test]
fn a_server_of_another_collection_lists_the_refs_in_its_map() {
    let dir = TmpDir::new("map");
    let scratch = dir.path().join("scratch");
    let b = dir.path().join("b");
    init(&scratch, Some(ID));
    init(&b, Some("org.example.Other"));
    let mirrored = commit(&scratch, "s1", REF, TS + 10);
    ok(&b, &["pull-local", scratch.to_str().unwrap(), REF]);
    ok(
        &b,
        &[
            "refs",
            "--collections",
            &format!("--create={ID}:{REF}"),
            &mirrored,
        ],
    );
    let local = commit(&b, "b1", REF, TS + 50);
    assert_ne!(local, mirrored);
    let serving = Serving::start(&b);

    for operands in [&[REF][..], &[][..]] {
        let client = dir.path().join(format!("client-{}", operands.len()));
        init(&client, None);
        configure(&client, &http_remote("b", &serving.url, ID));
        let mut args = vec!["pull", "--collection", ID];
        args.extend_from_slice(operands);
        let out = ostrya(&client, &args);
        assert_pulled(&out, 0);
        assert_eq!(
            ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
            Some(mirrored.clone())
        );
        assert!(!client.join("refs/heads").join(REF).exists());
        assert_fsck_complete(&client);
    }
}

/// With no operand, a pull in which no candidate lists a ref of the
/// collection fails with exit 1 and writes no ref.
#[test]
fn no_operand_and_no_listed_ref_fails() {
    let dir = TmpDir::new("none");
    let b = dir.path().join("b");
    let client = dir.path().join("client");
    init(&b, Some("org.example.Other"));
    init(&client, None);
    commit(&b, "b1", REF, TS);
    let serving = Serving::start(&b);
    configure(&client, &http_remote("b", &serving.url, ID));

    let out = ostrya(&client, &["pull", "--collection", ID]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        stderr(&out),
        format!("error: pull: no remote lists a ref of collection '{ID}'\n")
    );
    assert!(!client.join("refs/mirrors").join(ID).exists());
}

/// An operand is REF or @ID:REF, and both forms name the ref REF of the
/// collection, from an HTTP candidate and from a `file://` candidate. The
/// pull writes `refs/mirrors/ID/REF`, or `refs/heads/REF` into a repository
/// whose `collection-id` is ID.
#[test]
fn collection_operands_take_plain_and_at_id_forms() {
    let dir = TmpDir::new("operands");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let stable = commit(&a, "a1", REF, TS);
    let next = commit(&a, "a2", "os/next", TS);
    let serving = Serving::start(&a);
    let next_operand = format!("@{ID}:os/next");

    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", &serving.url, ID));
    let out = ostrya(&client, &["pull", "--collection", ID, REF, &next_operand]);
    assert_pulled(&out, 0);
    let mirrors = format!("refs/mirrors/{ID}");
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/{REF}")),
        Some(stable.clone())
    );
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/os/next")),
        Some(next.clone())
    );

    let own = dir.path().join("own");
    init(&own, Some(ID));
    configure(
        &own,
        &http_remote("a", &format!("file://{}", a.display()), ID),
    );
    let out = ostrya(&own, &["pull", "--collection", ID, REF, &next_operand]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(ref_file(&own, &format!("refs/heads/{REF}")), Some(stable));
    assert_eq!(ref_file(&own, "refs/heads/os/next"), Some(next));
    assert!(!own.join("refs/mirrors").join(ID).exists());
}

/// `pull --collection --commit-metadata-only` of a revision chain fetches
/// the commit objects of the path, and writes the collection ref of the
/// head at the base commit. `rev-parse @ID:REF#ENTRY...` then prints the
/// final commit. A revision chain with --depth=1 fails with exit 1 before
/// the first request.
#[test]
fn a_collection_pull_takes_a_revision_chain() {
    let dir = TmpDir::new("rev-chain");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let leaf = commit(&a, "leaf", "parts/leaf", TS);
    let mid = commit_with(
        &a,
        "mid",
        "parts/mid",
        TS,
        &[&format!("--related=leaf/x={leaf}")],
    );
    let base = commit_with(&a, "base", REF, TS, &[&format!("--related=mid/x={mid}")]);
    let serving = Serving::start(&a);
    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", &serving.url, ID));
    let operand = format!("{REF}#mid/x#leaf/x");

    let out = ostrya(
        &client,
        &[
            "pull",
            "--collection",
            ID,
            "--commit-metadata-only",
            &operand,
        ],
    );
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(base)
    );
    for commit in [&mid, &leaf] {
        assert!(holds_commit(&client, commit), "{commit}");
    }
    let chain = format!("@{ID}:{operand}");
    assert_eq!(ok(&client, &["rev-parse", &chain]), format!("{leaf}\n"));

    let other = dir.path().join("other");
    init(&other, None);
    configure(&other, &http_remote("a", "http://127.0.0.1:1", ID));
    let out = ostrya(&other, &["pull", "--collection", ID, "--depth=1", &operand]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        format!(
            "error: invalid input: a pull of the revision chain {operand} takes the depth 0 \
             alone, and the depth is 1\n"
        )
    );
    assert!(!other.join("refs/mirrors").join(ID).exists());
}

/// An operand @C:REF of another collection fails the pull with exit 1
/// before the first request, so the candidate at a closed port gives no
/// warning.
#[test]
fn an_operand_of_another_collection_is_refused_before_a_request() {
    let dir = TmpDir::new("other-operand");
    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", "http://127.0.0.1:1/", ID));

    let out = ostrya(
        &client,
        &[
            "pull",
            "--collection",
            ID,
            REF,
            "@org.example.Other:os/next",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        stderr(&out),
        format!(
            "error: invalid input: the ref @org.example.Other:os/next is not a ref of the \
             collection {ID}\n"
        )
    );
    assert!(!client.join("refs/mirrors").join(ID).exists());
}

/// Returns `true` if the archive repository `repo` holds the commit object of
/// `commit`.
fn holds_commit(repo: &Path, commit: &str) -> bool {
    repo.join("objects")
        .join(&commit[..2])
        .join(format!("{}.commit", &commit[2..]))
        .is_file()
}

/// A commit operand names the commit that the pull takes. `REF@<A1>` writes
/// `refs/mirrors/ID/REF` to A1, which is not the tip of REF on the candidate,
/// and `@ID:REF@<A1>` beside it counts as the same operand.
/// `@ID:os/next@<N>` writes `refs/mirrors/ID/os/next`. `<A2>` fetches A2 and
/// writes no ref. Into a repository whose collection id is ID, `REF@<A1>`
/// writes `refs/heads/REF`.
#[test]
fn collection_commit_operands_name_the_commit() {
    let dir = TmpDir::new("commit-operands");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let a1 = commit(&a, "a1", REF, TS);
    let a2 = commit(&a, "a2", REF, TS + 10);
    let next = commit(&a, "n1", "os/next", TS);
    let serving = Serving::start(&a);
    let ref_a1 = format!("{REF}@{a1}");
    let id_ref_a1 = format!("@{ID}:{REF}@{a1}");
    let id_next = format!("@{ID}:os/next@{next}");
    let mirrors = format!("refs/mirrors/{ID}");

    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", &serving.url, ID));
    let out = ostrya(
        &client,
        &["pull", "--collection", ID, &ref_a1, &id_ref_a1, &id_next],
    );
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/{REF}")),
        Some(a1.clone())
    );
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/os/next")),
        Some(next.clone())
    );
    assert!(!holds_commit(&client, &a2));

    let bare = dir.path().join("bare");
    init(&bare, None);
    configure(&bare, &http_remote("a", &serving.url, ID));
    let out = ostrya(&bare, &["pull", "--collection", ID, &a2]);
    assert_pulled(&out, 0);
    assert!(holds_commit(&bare, &a2));
    assert!(!bare.join(&mirrors).exists());
    assert!(!bare.join("refs/heads").join(&a2).exists());

    let own = dir.path().join("own");
    init(&own, Some(ID));
    configure(&own, &http_remote("a", &serving.url, ID));
    let out = ostrya(&own, &["pull", "--collection", ID, &ref_a1]);
    assert_pulled(&out, 0);
    assert_eq!(ref_file(&own, &format!("refs/heads/{REF}")), Some(a1));
    assert!(!own.join(&mirrors).exists());
    assert_fsck_complete(&own);
}

/// REF and @ID:REF name one ref of the collection, and count as one operand.
/// The pull takes the tip A2 of REF and writes `refs/mirrors/ID/REF` to it.
/// The pull refuses REF beside REF@CHECKSUM, and REF@<C1> beside
/// @ID:REF@<C2>, which write one ref with two different texts.
#[test]
fn the_two_forms_of_one_collection_ref_count_as_one_operand() {
    let dir = TmpDir::new("two-forms-one-operand");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    commit(&a, "a1", REF, TS);
    let a2 = commit(&a, "a2", REF, TS + 10);
    let serving = Serving::start(&a);
    let id_ref = format!("@{ID}:{REF}");

    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", &serving.url, ID));
    let out = ostrya(&client, &["pull", "--collection", ID, REF, &id_ref]);
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(a2)
    );
}

/// A malformed commit operand, REF beside REF@CHECKSUM, and REF@<C1> beside
/// @ID:REF@<C2>, fail the pull with exit 1 before the first request, so the
/// candidate at a closed port gives no warning. REF@CHECKSUM and
/// @ID:REF@CHECKSUM count as one operand only with one checksum. The pull
/// writes no ref.
#[test]
fn a_malformed_collection_commit_operand_is_refused_before_a_request() {
    let dir = TmpDir::new("malformed-commit-operand");
    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", "http://127.0.0.1:1/", ID));
    let checksum = "5a".repeat(32);
    let ref_at = format!("{REF}@{checksum}");
    let ref_at_empty = format!("{REF}@");
    let id_ref_at_other = format!("@{ID}:{REF}@{}", "6b".repeat(32));

    for (operands, message) in [
        (
            vec![ref_at_empty.as_str()],
            format!("error: Invalid refspec {REF}@\n"),
        ),
        (
            vec![REF, ref_at.as_str()],
            format!(
                "error: pull: the refs {REF} and {ref_at} write one ref refs/mirrors/{ID}/{REF}\n"
            ),
        ),
        (
            vec![ref_at.as_str(), id_ref_at_other.as_str()],
            format!(
                "error: pull: the refs {ref_at} and {id_ref_at_other} write one ref \
                 refs/mirrors/{ID}/{REF}\n"
            ),
        ),
    ] {
        let mut args = vec!["pull", "--collection", ID];
        args.extend_from_slice(&operands);
        let out = ostrya(&client, &args);
        assert_eq!(out.status.code(), Some(1), "{operands:?}");
        assert_eq!(stdout(&out), "");
        assert_eq!(stderr(&out), message);
        assert!(!client.join("refs/mirrors").join(ID).exists());
    }
}

/// A remote whose `mirrored-collection-ids` holds ID, with no
/// `collection-id`, is a candidate, and its server gives the ref from
/// `refs/mirrors/ID/`. A remote of another collection that does not mirror
/// ID is not a candidate: its closed port gives no warning.
#[test]
fn a_mirrored_collection_remote_is_a_candidate() {
    let dir = TmpDir::new("mirrored");
    let b = dir.path().join("b");
    init(&b, Some("org.example.Other"));
    let mirrored = commit(&b, "b1", &format!("@{ID}:{REF}"), TS);
    let serving = Serving::start(&b);

    let client = dir.path().join("client");
    init(&client, None);
    configure(
        &client,
        &format!(
            "{}\n[remote \"b\"]\nurl={}\ngpg-verify=false\nmirrored-collection-ids={ID};\n",
            http_remote("other", "http://127.0.0.1:1/", "org.example.Other"),
            serving.url
        ),
    );
    let out = ostrya(&client, &["pull", "--collection", ID, REF]);
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(mirrored)
    );
    assert_fsck_complete(&client);
}

/// A pull that names the remote does not read `mirrored-collection-ids`, so
/// a bad value does not stop it. The pull takes REF and @ID:REF. A pull with
/// --collection reads the key of each remote and fails on the bad value.
#[test]
fn a_pull_that_names_the_remote_does_not_read_mirrored_collection_ids() {
    let dir = TmpDir::new("names-remote");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let stable = commit(&a, "a1", REF, TS);
    let next = commit(&a, "a2", "os/next", TS);
    let serving = Serving::start(&a);
    let client = dir.path().join("client");
    init(&client, None);
    configure(
        &client,
        &format!(
            "{}mirrored-collection-ids=\n",
            http_remote("a", &serving.url, ID)
        ),
    );

    let out = ostrya(&client, &["pull", "a", REF, &format!("@{ID}:os/next")]);
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("refs/remotes/a/{REF}")),
        Some(stable)
    );
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/os/next")),
        Some(next)
    );

    let out = ostrya(&client, &["pull", "--collection", ID, REF]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        "error: invalid format: [remote \"a\"] mirrored-collection-ids holds no collection id\n"
    );
}

/// `pull --mirror` writes a plain ref of a server whose summary states the
/// collection id ID to `refs/mirrors/ID/REF`. A ref named two times counts
/// one time. REF and @ID:REF write one ref, so the command refuses them
/// with exit 1 and writes no ref.
#[test]
fn a_mirror_pull_writes_the_collection_of_the_summary() {
    let dir = TmpDir::new("mirror");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let stable = commit(&a, "a1", REF, TS);
    ok(&a, &["summary", "-u"]);
    let serving = Serving::start(&a);
    let client = dir.path().join("client");
    init(&client, None);
    configure(&client, &http_remote("a", &serving.url, ID));

    let at_ref = format!("@{ID}:{REF}");
    let out = ostrya(&client, &["pull", "--mirror", "a", REF, &at_ref]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        format!(
            "error: pull: the refs {REF} and {at_ref} write one ref refs/mirrors/{ID}/{REF}
"
        )
    );
    assert_eq!(ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")), None);

    let out = ostrya(&client, &["pull", "--mirror", "a", REF, REF]);
    assert_pulled(&out, 0);
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(stable)
    );
    assert_eq!(ref_file(&client, &format!("refs/heads/{REF}")), None);
}

/// A candidate at a `file://` address is a local repository. The pull reads
/// its refs and objects through the file system, and prints the statistics
/// line of `pull-local`. A pull of the same remote with no `--collection`
/// reads the same local repository, prints the same line, and writes the
/// remote ref `a:REF`. A `file://` address with a host part fails the
/// collection pull with exit 1 and writes no ref.
#[test]
fn a_file_candidate_is_a_local_repository() {
    let dir = TmpDir::new("file");
    let a = dir.path().join("a");
    let client = dir.path().join("client");
    init(&a, Some(ID));
    init(&client, None);
    let stable = commit(&a, "a1", REF, TS);
    configure(
        &client,
        &http_remote("a", &format!("file://{}", a.display()), ID),
    );

    let out = ostrya(&client, &["pull", "--collection", ID, REF]);
    assert!(out.status.success(), "{}", stderr(&out));
    let line = stdout(&out);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.contains(" content objects imported; "), "{line}");
    assert!(line.ends_with(" content written\n"), "{line}");
    assert_eq!(stderr(&out), "");
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(stable.clone())
    );
    assert_fsck_complete(&client);

    let out = ostrya(&client, &["pull", "a", REF]);
    assert!(out.status.success(), "{}", stderr(&out));
    let line = stdout(&out);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(line.contains(" content objects imported; "), "{line}");
    assert!(line.ends_with(" content written\n"), "{line}");
    assert_eq!(stderr(&out), "");
    assert_eq!(
        ref_file(&client, &format!("refs/remotes/a/{REF}")),
        Some(stable)
    );

    let other = dir.path().join("other");
    init(&other, None);
    configure(
        &other,
        &http_remote("a", &format!("file://localhost{}", a.display()), ID),
    );
    let out = ostrya(&other, &["pull", "--collection", ID, REF]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).starts_with("error: pull: remote 'a': the file address 'file://localhost"),
        "{}",
        stderr(&out)
    );
    assert!(!other.join("refs/mirrors").join(ID).exists());
}

/// A candidate at a `file://` address takes `--subpath`. The pull imports
/// the objects of the subpath, prints the statistics line of `pull-local`,
/// writes the collection ref, and leaves the commit partial with a
/// zero-length marker.
#[test]
fn a_file_candidate_takes_a_subpath() {
    let dir = TmpDir::new("file-subpath");
    let a = dir.path().join("a");
    let client = dir.path().join("client");
    init(&a, Some(ID));
    init(&client, None);
    let stable = commit(&a, "a1", REF, TS);
    configure(
        &client,
        &http_remote("a", &format!("file://{}", a.display()), ID),
    );

    let out = ostrya(
        &client,
        &["pull", "--collection", ID, "--subpath=/dir", REF],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let line = stdout(&out);
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.contains(" metadata, 1 content objects imported; "),
        "{line}"
    );
    assert!(line.ends_with(" content written\n"), "{line}");
    assert_eq!(
        ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")),
        Some(stable.clone())
    );
    let marker = client.join("state").join(format!("{stable}.commitpartial"));
    assert_eq!(std::fs::metadata(&marker).unwrap().len(), 0);
}

/// With `[core] auto-update-summary=true`, a collection pull from an HTTP
/// candidate and from a `file://` candidate writes `refs/mirrors/ID/REF`, and
/// then the summary, which lists the ref in its collection map. The write
/// removes the old `summary.sig`. A second pull that changes no ref writes no
/// summary.
#[test]
fn a_collection_pull_writes_the_auto_summary() {
    const MARKER: &[u8] = b"marker signature";
    let dir = TmpDir::new("auto-summary");
    let a = dir.path().join("a");
    init(&a, Some(ID));
    let stable = commit(&a, "a1", REF, TS);
    let serving = Serving::start(&a);
    let file_url = format!("file://{}", a.display());

    for (kind, url) in [("http", serving.url.as_str()), ("file", file_url.as_str())] {
        let client = dir.path().join(format!("client-{kind}"));
        init(&client, None);
        configure(&client, &http_remote("a", url, ID));
        ok(
            &client,
            &["config", "set", "core.auto-update-summary", "true"],
        );
        let summary = client.join("summary");
        let sig = client.join("summary.sig");
        std::fs::write(&sig, MARKER).unwrap();

        let out = ostrya(&client, &["pull", "--collection", ID, REF]);
        assert!(out.status.success(), "{kind}: {}", stderr(&out));
        assert_eq!(stderr(&out), "", "{kind}");
        assert_eq!(
            ref_file(&client, &format!("refs/mirrors/{ID}/{REF}")).as_ref(),
            Some(&stable),
            "{kind}"
        );
        let bytes = std::fs::read(&summary).expect("the pull wrote the summary");
        let parsed = ostrya::Summary::parse(&bytes).unwrap();
        assert!(parsed.refs.is_empty(), "{kind}");
        let map: Vec<(String, Vec<(String, String)>)> = parsed
            .collection_map()
            .unwrap()
            .into_iter()
            .map(|(id, refs)| {
                let refs = refs
                    .into_iter()
                    .map(|entry| (entry.name, entry.commit.to_hex()))
                    .collect();
                (id, refs)
            })
            .collect();
        assert_eq!(
            map,
            [(ID.to_owned(), vec![(REF.to_owned(), stable.clone())])],
            "{kind}"
        );
        assert!(!sig.exists(), "{kind}");

        std::fs::remove_file(&summary).unwrap();
        std::fs::write(&sig, MARKER).unwrap();
        let out = ostrya(&client, &["pull", "--collection", ID, REF]);
        assert!(out.status.success(), "{kind}: {}", stderr(&out));
        assert!(!summary.exists(), "{kind}");
        assert_eq!(std::fs::read(&sig).unwrap(), MARKER, "{kind}");
    }
}

/// A pull that fetches from an HTTP candidate and imports from a `file://`
/// candidate prints two statistics lines: the line of the fetch, and then
/// the line of the import. The client is a `bare-user` repository, so the
/// import writes content, and each line gives a part of the content written.
/// A second pull that gets no object prints one line.
#[test]
fn an_http_and_a_file_candidate_print_both_statistics_lines() {
    let dir = TmpDir::new("http-file");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let client = dir.path().join("client");
    init(&a, Some(ID));
    init(&b, Some(ID));
    let a_stable = commit(&a, "a1", REF, TS + 10);
    commit(&a, "a2", "os/next", TS);
    commit(&b, "b1", REF, TS);
    let b_next = commit(&b, "b2", "os/next", TS + 10);
    let serving = Serving::start(&a);
    ok(&client, &["init", "--mode=bare-user"]);
    configure(
        &client,
        &format!(
            "{}{}",
            http_remote("a", &serving.url, ID),
            http_remote("b", &format!("file://{}", b.display()), ID),
        ),
    );

    let out = ostrya(&client, &["pull", "--collection", ID, REF, "os/next"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stderr(&out), "");
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(" content objects fetched; "), "{text}");
    assert!(lines[0].contains(" transferred in "), "{text}");
    assert!(lines[0].ends_with(" content written"), "{text}");
    assert!(!lines[0].ends_with("; 0 bytes content written"), "{text}");
    let (counts, written) = lines[1].split_once(" content objects imported; ").unwrap();
    assert!(written.ends_with(" content written"), "{text}");
    assert_ne!(written, "0 bytes content written", "{text}");
    let (metadata, content) = counts.split_once(" metadata, ").unwrap();
    assert!(metadata.parse::<u32>().unwrap() > 0, "{text}");
    assert!(content.parse::<u32>().unwrap() > 0, "{text}");
    let mirrors = format!("refs/mirrors/{ID}");
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/{REF}")),
        Some(a_stable)
    );
    assert_eq!(
        ref_file(&client, &format!("{mirrors}/os/next")),
        Some(b_next)
    );
    assert_fsck_complete(&client);

    let text = ok(&client, &["pull", "--collection", ID, REF, "os/next"]);
    assert_eq!(text.lines().count(), 1, "{text}");
}

/// `Repo::remote_list_collection_refs` lists the refs of an ssh remote
/// through the built `ostrya send`, and ends the session. After a clean end
/// of the session, a remote command that exits with a failure status does
/// not change the result. A remote command that exits with a failure status
/// before it serves the session gives `Error::Remote` with that status.
#[test]
fn a_query_over_ssh_ends_the_session() {
    let dir = TmpDir::new("query-ssh");
    let b = dir.path().join("b");
    let client = dir.path().join("client");
    init(&b, Some(ID));
    init(&client, None);
    let stable = commit(&b, "b1", REF, TS);
    let standin = dir.path().join("standin");
    std::fs::write(&standin, STANDIN).unwrap();
    let after = dir.path().join("after");
    std::fs::write(&after, format!("{STANDIN}exit 3\n")).unwrap();
    let before = dir.path().join("before");
    std::fs::write(&before, "exit 3\n").unwrap();
    configure(
        &client,
        &format!(
            "{}{}{}",
            ssh_remote("b", &b, &standin),
            ssh_remote("after", &b, &after),
            ssh_remote("before", &b, &before)
        ),
    );

    ostrya_rt::block_on(async {
        let repo = ostrya::Repo::open(&client).await.unwrap();
        for remote in ["b", "after"] {
            let refs: Vec<(String, String)> = repo
                .remote_list_collection_refs(remote, ID, &[REF])
                .await
                .unwrap()
                .into_iter()
                .map(|(name, commit)| (name, commit.to_hex()))
                .collect();
            assert_eq!(refs, [(REF.to_owned(), stable.clone())], "{remote}");
        }
        let err = repo
            .remote_list_collection_refs("before", ID, &[REF])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ostrya::Error::Remote(_)) && err.to_string().contains("exit status: 3"),
            "{err:?}"
        );
    });
}
