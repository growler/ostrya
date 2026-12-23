# CLI surface required by the conformance matrix

This file states the command-line surface of the `ostrya` command. It is derived
from two roles:

- harness driver -- the interoperability harness invokes the command to build or
  operate a repository in a matrix cell;
- conformance target -- the port's own CLI-behavior suite invokes the command,
  so the option set, the output format, and the exit status are compared against
  the tool. The upstream shell suite is never read, run, or vendored
  (`CLAUDE.md`, "Licensing and clean-room discipline").

The comparison below is against `ostree` 2026.1, recorded by running `<command>
--help` as a black box. The port side is `ostrya` at commit 16d19ed.

The harness reads the repository directly where a command is absent: refs from
`refs/heads/<ref>`, the mode and keys from `config`, the object inventory by
walking `objects/`, commit and dirtree content by decoding the GVariant in the
harness, and the checkout manifest by walking a checked-out tree. So the absence
of the reading commands costs conformance coverage and does not block the
matrix. One command has no substitute.

## Scope of CLI compatibility

The goal is functional compatibility. A command the port carries does the work
the tool's command does, over the same option names and values, and writes the
same bytes into the repository. The commit checksum is the oracle wherever one
exists.

The goal is not character-for-character compatibility. These are outside the
scope, and a difference in any of them is recorded rather than removed:

- the wording, the punctuation, and the character offsets of a diagnostic;
- the exit path a refusal takes, so long as the port exits non-zero and writes
  no object and no ref;
- the dialect an option's value is read in, where the tool reads it through a C
  library the port does not link;
- the compile-time and run-time limits such a library imposes;
- the order of lines the tool emits from a hash container.

Byte-exact fidelity is required of the repository, and never of the terminal.
`../en/format/index.md` states what must match byte for byte. Where an output
format is reproduced exactly, that is because a matrix cell reads it, and the
cell states it.

This scope decides the shape of an option the port cannot reproduce exactly. The
port refuses a value it cannot carry, rather than accepting it under a meaning
of its own. Refusing costs the caller a command line; accepting under a
different meaning writes different bytes, which is the failure this project
exists to avoid.

## P0 -- blocks the harness

Done, Phase 17a.

`init --repo=PATH --mode=MODE --collection-id=ID` now exists, wired to the
already-existing `Repo::create`/`Repo::create_at`. Every matrix cell whose
`created-by` is `p` -- every cell in the D2 direction of `m1-operate.matrix` and
half of every transfer family -- is reachable through the CLI.

The accepted `--mode` values are `archive`, `archive-z2`, `bare`, `bare-user`,
`bare-user-only`, and the port extensions `bare-user-shared` and
`bare-user-private`; `archive` and `archive-z2` name the same mode, and the
config always serializes as `archive-z2`. The port refuses each other value the
way "Global conventions" describes. One of these values is `bare-split-xattrs`,
which the tool accepts; "Global conventions" records this divergence.

## P1 -- reading and resolution

These are the postcondition checks in nearly every cell, so each one implemented
removes harness special-casing. The ones still absent have a harness substitute,
so they block conformance coverage rather than the matrix itself.

Done, Phase 17b:

- `refs` -- `--list`, `--delete`, `--create=NEWREF`, `-r/--revision`,
  `-A/--alias`, `-c/--collections`, `--force`, and the `PREFIX` positional,
  which the tool takes one or more of.
- `rev-parse` -- `-S/--single`, and the `REV` positional, which the tool also
  takes one or more of.
- `cat` -- `COMMIT` and one or more `PATH`.

Their output formats are recorded in `cli-behavior.md`, "CLI output formats",
`refs`, `rev-parse`, and `cat`. Twenty-four tool behaviors around them are
observed and deliberately not reproduced:

- the tool names an `-A` alias that lives under `refs/remotes/<remote>/` by its
  path below the remote, dropping the remote and printing a name that resolves
  to nothing; the port prints the `remote:name` refspec, so `refs -A` output
  differs for a remote alias and agrees for every local one. `refs -A --delete`
  removes each alias nested under a prefix by that same name, so the tool
  removes no remote alias a prefix reached and removes a local ref carrying the
  name instead where one exists: against the remote alias
  `refs/remotes/origin/zz/q` and the local ref `refs/heads/zz/q`, `refs -A
  --delete origin:zz` removes the local ref and keeps the alias, where the port
  removes the alias the prefix named. Both exit 0 and print nothing, so the refs
  tree is the only witness. A prefix naming a remote alias exactly removes it in
  both, and every local alias agrees;

- `refs -A --create` naming a target under `refs/remotes` makes the tool write
  the `remote:name` refspec as the link body, which names no file under
  `refs/heads`, so the tool leaves an alias it cannot resolve: its own
  `rev-parse xal` reports `error: Refspec 'xal' not found` and its own default
  listing stops on the link. The port writes the path to the target ref's file,
  which resolves under both implementations, and prints the target ref's refspec
  in the `-A` listing wherever a link leaves the alias's own ref root. Both
  implementations therefore print `xal -> origin:rr/x` for an alias each wrote
  itself, and the tool reading the port's link prints the path below `refs/`
  (`remotes/origin/rr/x`) instead;

- a whole-remote `PREFIX` -- `<remote>:` or `<remote>:.` -- selects every ref of
  that remote in both implementations, and the tool names each selected ref by
  joining the prefix's ref half with the name below it, so the `.` of that join
  stays in the name: `refs --list origin:` prints `origin:./rr/x`, `refs -A
  origin:` prints `./rr/remal`, and `refs --delete origin:` is refused on the
  joined name with `error: Invalid refspec origin:./rr/x`, naming one matched
  ref in directory order. The port prints the `origin:rr/x` refspec in both
  listings, and refuses the same delete naming the prefix as given. `refs -A
  --delete origin:` takes the same shape over the aliases the prefix selects:
  the tool refuses on `./rr/remal` and the port on the prefix, and where the
  remote holds no alias both exit 0 and remove nothing. The default listing and
  `-r` agree verbatim, both refuse the delete and remove nothing, and a
  whole-remote prefix matching no ref exits 0 in both, including where a prefix
  ahead of it in the same `--delete` removed the remote's last ref;

- `refs --delete` refuses a ref under `refs/heads` that an alias under
  `refs/heads` names, with `error: Ref '<refspec>' has an active alias:
  '<alias>'`, in both implementations. Where one prefix matches more than one
  guarded ref, or more than one alias names one matched ref, each names the pair
  its own enumeration reaches first: the port takes the first in refspec order
  on both sides, and the tool's order is neither refspec nor directory order
  throughout -- with the guarded refs `test/zzz` and `test/aaa` it names
  `test/zzz`, the earlier directory entry, and with the aliases `zal` and `aal`
  both naming `main` it names `aal`, the later one. Both refuse the same
  invocations and exit 1. The port removes none of what that prefix matched, in
  the plain form and in the `-A` form alike, and the tool removes the members of
  the prefix's selected set its own removal order reached ahead of the guarded
  one, so the two leave different refs trees wherever that order puts an
  unguarded member first: over the refs `test/main` and `test/other` with
  `test/al -> ../test/main` and `topal -> test/other`, `refs --delete test`
  refuses on `test/main` and removes `test/al`, and over one guarded ref among
  sixteen unguarded ones it removes some of the sixteen. That removal order is
  the order the pair above is named in, so a prefix whose guarded member it
  reaches first removes nothing in the tool as well. A guarded member stands in
  both, and the refs a prefix ahead of the refused one matched are removed in
  both;

- one dangling alias -- a symlink under `refs/` whose target ref does not exist
  -- makes the tool fail every invocation whose enumeration reaches it, with
  `error: Listing refs: openat(<path>): No such file or directory` and exit 1:
  the default listing, `--list`, and `-r`; a `PREFIX` naming a directory that
  holds the link, in a listing and in a `--delete`, which then removes nothing;
  and `--create`, `--create --force`, and `-A --create`, each of which writes no
  ref. A link under `refs/mirrors` reaches the `-c` listing alone, and `-c
  --create=<id>:<ref>` completes over a link under `refs/heads`. `-A` lists the
  dangling alias, and `-A` with a `PREFIX` naming it exactly prints nothing. The
  port skips the dangling entry everywhere else: it lists the rest, writes each
  `--create` form whose NEWREF is not the link, and removes what a prefix
  matched. A `--create` or a `--create --force` whose NEWREF is the link exits 1
  in both, and the port refuses it as the next item states. `--delete` naming
  the link itself exits 0 and leaves the link in place in both;

- a ref write or a ref removal at the path of an alias. The tool replaces the
  link with a ref file, or removes the link. The port refuses the ref with
  `error: ref not writable: <name>: names an alias` at exit 1, and the link and
  its target stay (`../en/format/object-store-layout.md`, "Ref files"). These
  forms of `refs` part the two:

  - `refs --create=<alias> --force REV`. Without `--force`, both refuse a NEWREF
    that resolves, with `error: --create specified but ref <alias> already
    exists`;
  - `refs --create=<alias> REV`, with or without `--force`, where the alias is
    dangling. The tool refuses it with `error: Listing refs: openat(<alias>): No
    such file or directory`, so both exit 1 and write no ref;
  - `refs --delete PREFIX`, where the prefix selects an alias under
    `refs/heads`, `refs/remotes`, or `refs/mirrors/<id>/`, and `refs -c --delete
    <id>`, where the id selects an alias under `refs/heads` or
    `refs/mirrors/<id>/`. Here `<id>` is not the `collection-id` of the
    repository. The library writes an alias under `refs/mirrors/<id>/`, and the
    `ostrya` command and the tool write none there. An out-of-band write also
    puts one there. The tool removes the alias. The port refuses it before the
    prefix removes its first ref, after the alias guard where the guard runs.
    With `-c`, the port refuses it before the command removes its first ref. So
    with the ref `origin:rr/x` and the alias `origin:rr/remal`, `refs --delete
    origin:rr` gives `error: ref not writable: origin:rr/remal: names an alias`
    at exit 1 and removes no ref, and the tool removes both. With the ref
    `@<id>:a/b` and the alias `@<id>:a/c`, `refs --delete @<id>:a` and `refs -c
    --delete <id>` give `error: ref not writable: @<id>:a/c: names an alias` at
    exit 1 and remove no ref. `refs -A --delete` removes an alias under
    `refs/heads` or `refs/remotes` in both. `-c` wins over `-A`, so the port
    also refuses the alias in `refs -c -A --delete`;

  `commit -b`, a pull, and `summary -u` take the same refusal ("P2", `commit`,
  `pull`, and `summary`);

- a symlink under `refs/` that names a directory. In both implementations, `refs
  -A --create` refuses a target that is no ref, such as a directory or a
  dangling alias. No command of the port writes a link that names its own
  directory. Port writers make a link that names a directory in these ways:

  - `Repo::set_ref_alias_immediate` and `UpdateGuard::set_ref_alias` refuse a
    target that is an alias, and accept a target of each other type, so each
    writes such a link in one step. With the ref `deep/nest/ing`,
    `set_ref_alias_immediate(&Ref::local("dal"), &Ref::local("deep"))` returns
    `Ok`, and `Repo::list_refs` then leaves the link out. On an empty
    repository, `set_ref_alias_immediate(&Ref::local("a/b"), &Ref::local("a"))`
    returns `Ok` and writes `refs/heads/a/b -> ../a`, a link that names its own
    directory.
  - A writer removes the target ref of an alias and keeps the alias. Then a
    writer writes a ref below the target path. `refs --delete` of a remote ref
    keeps the alias. So after `refs -A --create=up9 origin:rb`, which writes
    `refs/heads/up9 -> ../remotes/origin/rb`, `refs --delete origin:rb` exits 0.
    The link body of an alias omits the leading directories that the alias and
    its target share. The alias guard of `refs --delete` reads the body without
    its leading `../` components as a name under `refs/heads`. So `refs
    --delete` of a local ref keeps an alias that shares leading directories with
    the ref. After `refs -A --create=a/b/al a/c/r`, which writes the body
    `../c/r`, `-A` prints `a/b/al -> c/r`, and `refs --delete a/c/r` exits 0.
    After `refs -A --create=test/al2 test/other`, which writes the body `other`,
    `refs --delete test/other` exits 0. The guard refuses `refs --delete top`
    with the alias `test/al -> top`, whose body is `../top`. It also refuses
    `refs --delete b/r` with the alias `a/al -> b/r`, whose body is `../b/r`.
    These writers also remove the target and keep the alias: a delete refspec
    `:DST` of `ostrya push` that `ostrya receive` takes,
    `Repo::remove_refs_immediate`, `Repo::set_ref_immediate`,
    `UpdateGuard::set_ref`, and `Transaction::set_ref` with the checksum `None`,
    and `Transaction::set_ref_expecting` with `new` set to `None`. These writers
    then write a ref below the target path: `commit -b`, `commit --tag`, `refs
    --create`, `pull`, `pull-local`, and a push. Each ref write, ref removal,
    and alias write of the port refuses a path that has a symlink above the ref.
    The library gives `Error::RefNotWritable` with the reason `passes through an
    alias`. The `ostrya` commands read the ref before the write, and that read
    of a path below a symlink fails first: `error: invalid format:
    refs/heads/<name> passes through a symlink; ostrya refuses a symlink in the
    repository` at exit 1. A push that `ostrya receive` takes gets the
    ref-denied text `ref '<name>' names a directory or a path below a ref file
    or an alias, which a ref write cannot replace`. `commit --tag` gives `error:
    --tag specified but ref <name> already exists`. So no writer of the port
    writes a ref through the link. `refs --create=lnk/x REV` below a link exits
    1 in both and writes no ref. The tool reports the listing error of the link
    (`cli-behavior.md`, "Symlinks under refs").

  In both implementations, `-A` lists the link as `lnk -> deep`. In each
  implementation, a link that names its own directory (`refs/heads/selfdir ->
  .`) gives the same results as a link to another directory. The other results
  part as follows:

  - The tool reports `error: Listing refs: Is a directory` and exits 1 from the
    default listing, `--list`, `-r`, `fsck`, `summary -u`, and `prune
    --refs-only`. The default `prune` of the tool reads no ref and exits 0.
  - The prefix forms of the tool complete over the link. A `PREFIX` that names
    the link enumerates the directory that the link points at. So `refs lnk`
    prints `nest/ing` where `refs/heads/lnk` links to `deep` and `deep/nest/ing`
    is a ref. A `--delete PREFIX` that matches other refs removes them and
    exits 0. A `--delete` that names the link reports `error: Listing refs:
    opendir(lnk): Not a directory` and exits 1.
  - The port reads each symlink under `refs/` as an alias, and descends into a
    real directory alone. An alias whose target is a directory names no ref
    (`../en/format/object-store-layout.md`, "Ref files", the alias rule). So
    each listing form leaves the link out and exits 0, and so do `fsck` and
    `prune`. A `--delete` removes the refs that its prefix matches and exits 0.
    A `PREFIX` and a `--delete` that name the link match no ref and exit 0.
    `ostrya push` with no refspec reads only the ref files that `push-branches`
    selects and that the filter of `--collection` keeps. A link that the key
    selects names no ref, so the key selects no ref there, and the ssh client
    does not start for it. The listing of `ostrya push` reads no entry under
    `refs/mirrors/ID/` of the own collection id or of an id that is not valid.
    `summary -u` leaves the link out of the summary and exits 0. Where `summary
    -u` writes the anchor commit and the link is `refs/heads/ostree-metadata`,
    the port refuses the anchor ref with `error: ref not writable:
    ostree-metadata: names an alias`, exits 1, and writes no summary;

- an invalid collection id aborts the tool when it names a directory under
  `refs/mirrors`. The tool prints `ostree_collection_ref_new: assertion
  'collection_id == NULL || ostree_validate_collection_id (collection_id, NULL)'
  failed`, and a signal ends it. The port lists what that path holds. The tool
  refuses an invalid id given as a `-c` positional with `error: Listing refs:
  Invalid collection ID <id>` and exit 1. The port does not validate a `-c`
  positional. So a `-c` positional that names no directory under `refs/mirrors`
  matches no collection ref in the port, which prints nothing and exits 0. The
  port validates a collection id where `-c --create` writes one and where `-c
  --delete` removes one. `-c --delete` checks each ref that its positionals
  select and that it removes, before it removes a ref. The `-c` listing of the
  port leaves out the mirror refs of the own `collection-id`, so they stay, and
  the check does not read them. If the ref store refuses one selected ref by its
  id or its name, the command removes no ref and exits 1. A mirror ref whose id
  fails the collection-id rule or is longer than 255 bytes, or whose name fails
  the ref-name rule, gives `error: Invalid refspec @<id>:<name>`. A ref under
  `refs/heads` whose name fails the ref-name rule gives `error: Invalid refspec
  <name>`. The ref-name rule refuses a name with `:`. The `-c` listing of the
  tool prints no row for a ref of a remote whose name fails the ref-name rule,
  such as `a:b`, `-bad`, or `.hid/x`. The `-c` listing of the port prints the
  row. `refs -c --delete <id>` checks no ref of a remote, so in both it removes
  the mirror refs of `<id>`, keeps the ref of the remote, and exits 0;

- a file under `refs/heads` whose name holds `:`, for example
  `refs/heads/origin:main` in a repository with `[core] collection-id`. Such a
  file comes from an out-of-band change alone. The `-c` listing of the tool does
  not print the ref. `refs -c --delete <own id>` of the tool removes the other
  refs under `refs/heads`, keeps the file, and exits 0. The `-c` listing of the
  port prints `(<own id>, origin:main)`. `refs -c --delete <own id>` of the port
  reports `error: Invalid refspec origin:main`, exits 1, and removes no ref. In
  both, `refs/remotes/origin/main` stays. `refs --delete` of the port with a
  plain, a remote, or a `-A` prefix checks each name that the prefix selects
  before it removes the first ref of the prefix. A name that is not a valid
  local or remote ref, such as `test/x:y`, gives `error: Invalid refspec
  test/x:y`, exits 1, and the prefix removes no ref. The port reads a file under
  `refs/heads` whose name parses as a remote ref, such as `origin:main`, as that
  remote ref;

- a ref under `refs/mirrors/<own id>/`, where `<own id>` is the `collection-id`
  of the repository. Such a ref comes from an out-of-band change alone, because
  no writer of the port writes it. The `-c` listing of the tool prints a `(<own
  id>, <name>)` row for it, and prints one row for a name that `refs/heads` also
  holds. The port ignores that directory, and its `-c` listing prints the rows
  of `refs/heads` alone for the own id. The other rows agree. `refs -c
  --create=<own id>:<ref>` writes `refs/heads/<ref>` in both, and `refs -c
  --delete <own id>` keeps the directory in both;

- a damaged `refs/mirrors/`: a symlink at `refs/mirrors` or directly under it, a
  directory under `refs/mirrors` that cannot be read and that is not the
  directory of the `collection-id` of the repository, or an alias body under
  `refs/mirrors` larger than 4096 bytes. In the tool, a link under
  `refs/mirrors` reaches the `-c` listing alone (the dangling alias above).
  `refs -A` and `refs --delete` with no `-c` of the port read the aliases of the
  repository through `Repo::list_ref_aliases`, which also reads `refs/mirrors/`.
  They print and remove no alias under `refs/mirrors/`, but a damaged
  `refs/mirrors/` fails them at exit 1. A symlink gives `error: invalid format:
  <path> passes through a symlink; ostrya refuses a symlink in the repository`,
  where `<path>` is the path of the symlink, and `refs --delete` then removes no
  ref. The port refuses a damaged repository here;

- a ref under `refs/remotes/<remote>/` of a remote whose `collection-id` is the
  `collection-id` of the repository. The `-c` listing of the tool prints a
  `(<own id>, <name>)` row for it. For a name that `refs/heads` also holds, the
  row of the tool shows the commit of the remote ref. The `-c` listing of the
  port prints no row for such a remote, so the rows of the own id are the rows
  of `refs/heads` alone. Thus `refs -c --delete <own id>` of the port does not
  map a ref of a remote to a local ref. The other rows agree;

- one pair `(<id>, <name>)` that a mirror ref and the refs of remotes with the
  `collection-id` `<id>` hold. The `-c` listing prints one row for the pair in
  both. In the tool, a ref of a remote wins over the mirror ref. Among remotes,
  the winner of the tool does not follow the config order: `origin2` wins over
  `origin` in both orders of the remote groups. In the port, the mirror ref
  wins, and among remotes the first remote in the byte order of the names wins.
  So `refs -c -r` can print a different commit for the pair. The rows of the
  other pairs agree, and `refs -c --delete <id>` removes the mirror refs of
  `<id>` alone in both;

- two states of a remote in the `-c` listing:

  - A remote group whose name is not a valid remote name, such as `[remote
    "-x"]`, with a valid foreign `collection-id`. The tool lists the refs of the
    remote. The port lists no ref of the remote.
  - A ref file of a remote with a valid foreign `collection-id` that holds no
    checksum, such as `garbage`. The tool prints the row and exits 0. The port
    fails `refs -c` at exit 1 with `error: invalid checksum: hex checksum is not
    64 characters`;

- `refs -c --create=<id>`, whose NEWREF holds no `:` and therefore no ref name,
  makes the tool print a GLib assertion line (`g_regex_match_full: assertion
  'string != NULL' failed`) ahead of its own `error: Invalid ref name (null)`;
  the port prints the error line alone, so the two agree on the message, the
  exit status, and the refs tree, and the tool writes one line more on standard
  error;

- a symlink chain has no depth bound in `cat`: the tool resolves 20000 links,
  dies on a signal at 100000, and dies the same way on a self-referencing link
  (recovered with a link whose target is its own name). The port follows 256
  links, above the depth any real tree holds, and reports `error: Too many
  levels of symbolic links` beyond it;

- `refs --create=NEWREF` where NEWREF ends in `^` and its base names no ref
  kills the tool on a signal (exit 139), with `--force`, with `-A`, and with
  `-c` as `--create=<id>:<ref>^` alike, after leaving `refs/` untouched. The
  port reports `error: Invalid refspec NEWREF`, which is the tool's own refusal
  for that name at the step a resolvable base reaches (`cli-behavior.md`, "CLI
  output formats", `refs`, "NEWREF check order");

- an empty refspec is the zero-length case of the abbreviated-checksum scan in
  the tool, and the count that decides it is of commits: `rev-parse ''` resolves
  in a repository holding exactly one commit, reports `error: Refspec  not
  unique` where it holds more, and reports `error: Invalid refspec ` in a
  repository holding no commit, where the empty name reaches the ref store and
  fails the refspec rule. `refs --create= REV` reads the same scan as an
  existence check, so it reports `error: --create specified but ref  already
  exists` against the one-commit repository and `error: Refspec  not unique`
  against a repository holding two commits. The port refuses the empty name in
  every repository with `error: Invalid refspec `, which is the tool's own text
  for the repository holding no commit, and exits 1 wherever the tool exits 1;

- a `PREFIX` the ref rule refuses is reported by the tool as `error: Listing
  refs: Invalid refspec <PREFIX>` and by the port as `error: Invalid refspec
  <PREFIX>`, in every listing form and in `--delete`. Both exit 1, print the
  same standard output, and leave the same refs tree, so the two lines differ by
  the tool's `Listing refs: ` context prefix, which the port carries nowhere:
  one condition has one message wherever a name reaches the library
  (`cli-behavior.md`, "CLI output formats", `refs`, "Listing and prefixes");

- a `PREFIX` whose path under `refs/` runs through a ref file -- `plain/x` over
  the ref `plain`, `origin:rr/x/y` over the ref `origin:rr/x` -- is refused by
  both, in every listing form and in `--delete`, before the prefix matches
  anything. The tool reports `error: Listing refs: fstatat(<path>): Not a
  directory`, naming the path below the repository, and the port reports `error:
  i/o error: Not a directory (os error 20)`, the one message it gives that
  condition. Both exit 1, print the same standard output, and leave the same
  refs tree, so the two lines differ by the path and the syscall the tool names.
  With `-c` the positional is a collection id and no path is read, which is the
  collection-id divergence above. A `PREFIX` that reaches a ref file through an
  alias symlink, `al/x`, gets the same refusal from the tool. The port follows
  no symlink, and it refuses the path below the alias: each listing form and
  `--delete` report `error: invalid format: refs/heads/al/x passes through a
  symlink; ostrya refuses a symlink in the repository`, exit 1, and delete
  nothing;

- a ref name that names a directory under `refs/` draws one message from the
  port, `error: not a ref: <name>: is not a regular file`, and three from the
  tool, two of which carry a name the port cannot reproduce. Against
  `refs/heads/d`, a directory holding the ref `d/inner`, the tool reports
  `error: Conflict: inner exists under d when attempting write` for `refs
  --create=d`, naming one ref read in directory order, with `--force` and
  without it; over the ref `deep/nest/ing`, `refs --create=deep plain` reports
  `error: Conflict: nest/ing exists under deep when attempting write`, so the
  line names the path below the directory that the scan reached; `error:
  renameat(tmplink.<random>, d): Is a directory` for `refs -A --create=d`,
  naming its own temporary file; and `error: Couldn't open ref 'd': Is a
  directory` for `rev-parse d` and `cat d PATH`, which names the ref half of a
  refspec alone, so `rev-parse origin:rr` reports `'rr'`. Each of those exits 1
  and leaves `refs/` unchanged, the tool's temporary link included. The tool's
  `--create` refusal is a scan for a ref below the name, run under `refs/heads`
  alone, so four shapes the scan passes are replaced by the ref file at exit 0
  with nothing printed and the tree below them removed: an empty directory,
  which `refs --delete` leaves behind in both implementations when it removes a
  directory's last ref, so `refs --delete deep/nest/ing` and then `refs
  --create=deep/nest plain` writes the ref file; a directory holding directories
  alone, so `refs --create=deep plain` after that same delete replaces `deep`
  and removes `nest`; any directory under `refs/remotes`, so `refs
  --create=origin:rr plain` removes the refs `origin:rr/x` and
  `origin:rr/deep/y`; and any directory under `refs/mirrors` through `-c
  --create=<id>:<name>`. The port refuses all four and writes nothing. Under
  `-A` a NEWREF naming a remote reaches no directory check in either
  implementation, the tool refusing at its remote-alias step and the port at the
  existence check ahead of it, so `refs -A --create=origin:rr plain` reports
  `error: Cannot create alias to remote ref: origin` and `error: not a ref:
  origin:rr: is not a regular file`, both exiting 1 and writing nothing. A
  directory named as an `-A --create` target names no ref in both
  implementations, so `refs -A --create=al deep` and `refs -A --create=al
  deep/nest` report the line of the existence check, `error: Cannot create alias
  to non-existent ref: <target>`, in both;

- a ref name whose path under `refs/` runs through a ref file -- `plain/x` over
  the ref `plain`, `origin:rr/x/y` over the remote ref `origin:rr/x`, `al/x`
  through an alias symlink -- is the `ENOTDIR` sibling of that case, refused by
  both wherever a ref name is resolved or written. The tool names the path below
  the repository and the syscall, `error: openat(refs/heads/plain/x): Not a
  directory`, for `refs --create=plain/x`, `refs -A --create=plain/x`, the
  positional revision of a plain `--create`, `rev-parse plain/x`, and `cat
  plain/x PATH`, and the same line for a name that reaches the ref file through
  an alias symlink; for `origin:rr/x/y` it reports `error:
  openat(refs/remotes/origin/rr/x/y): Not a directory`; under `-c
  --create=<id>:<ref>` the write reaches the mirror path and it reports `error:
  open(O_TMPFILE): Not a directory`, naming no path. As an `-A --create` target,
  both implementations report the target as a name no ref holds, `error: Cannot
  create alias to non-existent ref: plain/x`, the existence check standing ahead
  of the name at that one site. The port reads a path through a ref file as no
  ref: `rev-parse plain/x`, `cat plain/x PATH`, and the positional revision of a
  plain `--create` report `error: Refspec 'plain/x' not found`. A write of such
  a name reports the file that the write cannot use as a directory, `error:
  invalid format: refs/heads/plain is not a directory` for `refs
  --create=plain/x` and `refs -A --create=plain/x`, and `error: invalid format:
  refs/remotes/origin/rr/x is not a directory` for `refs
  --create=origin:rr/x/y`. A name below an alias symlink, `al/x`, reports
  `error: invalid format: refs/heads/al/x passes through a symlink; ostrya
  refuses a symlink in the repository` at each site. Both exit 1 and leave
  `refs/` unchanged;

- a revision resolving to a commit the store does not hold is refused in
  different words: the tool names the loose object file it looked for, `error:
  No such metadata object <checksum>.commit`, and the port names the object type
  the library looked up, `error: object not found: Commit <checksum>`. Both exit
  1 and write nothing, at `cat` and at a revision carrying a `^` suffix, whose
  walk loads the base commit, and `checkout` and `export` give the same pair on
  surfaces later sub-phases compare. The port's line is the one message the
  library gives any absent object, and the tool words the family per command --
  the same absent checksum reports `error: Couldn't find file object
  '<checksum>'` from `ostree show` -- so the wording for a dirtree, a dirmeta,
  or a file object belongs with the phase that lands the commands reading them.
  Phase 17d settled it: `show` reaches a bare checksum with no object type and
  reports the tool's own `Couldn't find file object` line, which the port
  reproduces, while `log` and `ls` resolve a commit and so draw the pair above.
  The checksum is refused nowhere else: `rev-parse <checksum>` prints it at exit
  0, `refs --create=NEWREF <checksum>` writes the ref file, and `commit
  --parent=<checksum>` writes a commit naming it, in both implementations, so a
  ref pointing at an absent commit arrives through either CLI and reading a
  revision through it reports the same pair;

- a ref file holding a checksum in any rendering other than the 64 lowercase hex
  characters is refused by the tool wherever that ref is resolved, with `error:
  Invalid character '<byte>' in rev '<content>'`, naming the first character it
  refuses by byte value, and the port's reader takes either case and resolves
  it. `commit -b BRANCH` is one of those sites, reached through the implicit
  parent, and the one site where the divergence changes what a write produces:
  over a ref file holding the uppercase rendering of a commit checksum the tool
  reports that line and exits 1, and the port exits 0 and writes a commit
  carrying the lowercased checksum as its parent. Content that is no checksum at
  all is refused by both in different words, each exiting 1 and leaving the ref
  file in place: the tool names the content, `error: Invalid rev <content>`, and
  the port gives the library's own rendering, `error: invalid checksum: hex
  checksum is not 64 characters`, rather than the capitalized resolution wording
  this site otherwise carries, because `report_resolution_failure`
  (`crates/ostrya-cli/src/main.rs`) maps `RefNotFound` and `NoParentCommit`
  alone. Both implementations write the lowercase form, so only an out-of-band
  write puts such content in a ref file, and the port keeps the tolerant reader
  because the same parser reads a checksum out of delta metadata. The rule for a
  64-character name agrees in both, and is in
  `../en/format/object-store-layout.md`, "Revision syntax".

Each revision operand of the port also reads `@ID:NAME`, the ref `NAME` of the
collection `ID`. This form is a port extension.
`../en/format/object-store-layout.md`, "Revision syntax", states its rule.

`refs` of the port takes `@ID:NAME` without `-c` as a port extension
(`../decisions.md`, "The ref syntax"). The `-c` forms keep the meaning of the
tool. The port extension has these rules:

- `refs --create=@ID:NAME REV` writes `refs/mirrors/ID/NAME`, or
  `refs/heads/NAME` when `ID` is the `[core] collection-id` of the repository.
  `--force` applies as to a local ref. A NEWREF `@ID:NAME` that fails the
  collection-id rule or the ref-name rule gives `error: Invalid refspec
  <NEWREF>`.
- A `PREFIX` `@ID:` matches each ref under `refs/mirrors/ID/`, as `REMOTE:`
  matches each ref of a remote. A `PREFIX` `@ID:PREFIX` matches the ref
  `@ID:PREFIX` and each ref below it. A listing prints each such ref as
  `@ID:NAME`. Without `--list`, a prefix `@ID:PREFIX` prints the part below it
  as `@ID:NAME`, by the rule of a remote prefix. A listing with no `PREFIX`
  prints no collection ref. `@ID:NAME` and a `PREFIX` `@ID:` do not find a ref
  of a remote that `refs -c` lists under `ID`.
- `refs --delete @ID:`, with an empty rest, gives `error: Invalid refspec @ID:`
  and exits 1 if it matches a ref, as `refs --delete REMOTE:` does. The rule
  applies to each `ID`, also to `OWN`, and to `refs --delete -A @OWN:`. The
  prefix removes no ref. If it matches no ref, the command exits 0. `refs
  --delete @ID:PREFIX` removes the refs that the prefix matches, and no local
  ref. The refusal of a ref that an alias names does not apply to a prefix
  `@ID:` or `@ID:PREFIX` of another id. The `ostrya` command and the tool write
  no alias under `refs/mirrors/`. The library writes one with
  `Repo::set_ref_alias_immediate` and `UpdateGuard::set_ref_alias`.
- A `PREFIX` `@OWN:PREFIX`, where `OWN` is the `[core] collection-id` of the
  repository and `PREFIX` is a local ref name, is the `PREFIX` `PREFIX`. `@OWN:`
  matches each local ref. A `PREFIX` `@OWN:REST`, where `REST` is not a local
  ref name, gives `error: Invalid refspec @OWN:REST` and exits 1. Examples are
  `@OWN:origin:main` and `@OWN:@ID:`. The target `@OWN:REMOTE:NAME` of `-A
  --create` is a collection ref of the refusal below.
- `-A` refuses a collection ref of another id: `-A --create=@ID:NAME` with
  `error: Cannot create alias as collection ref: @ID:NAME`, the target
  `@ID:NAME` with `error: Cannot create alias to collection ref: @ID:NAME`, and
  a `PREFIX` `@ID:` or `@ID:PREFIX`, in a listing and with `--delete`, with
  `error: -A takes no collection prefix: <PREFIX>`. Each refusal exits
  1. A refusal of a `--create` form writes nothing. The prefixes before a
     refused `PREFIX` keep their effect: a listing prints their rows, and
     `--delete` removes the refs that they selected. `-A --create=@OWN:NAME`
     writes the local alias `NAME`.

`refs --create` and `refs --delete` of the port read `[core]
auto-update-summary` by the rule of `ostrya commit` ("P2", `commit`), and do not
read its alias `commit-update-summary`. They read the key only after a run that
writes or removes a ref or an alias under `refs/heads/` or `refs/mirrors/`. Then
they write the summaries as `ostrya commit` does, with no new `ostree-metadata`
commit, and with no `sign-summary` each write removes the old `summary.sig`, as
in the tool. `--create` writes the summaries after the ref write, and does not
compare the old value, so `--force` to the commit that NEWREF already names
writes them, as in the tool. `--delete` writes them one time, after the last
`PREFIX` that runs. A removal call counts if it removes the refs or fails with
an I/O error. The ref store checks each ref before the first removal, so an
error other than an I/O error comes before any removal, unless the tree changes
out of band. After such a run, a value that is not a boolean makes the tool and
the port exit 1, with the refs written or removed and no summary. A `--delete`
that matches no ref writes no summary in the tool and in the port.
`cli-behavior.md`, `refs`, "The summary update", records the tool. The two
commands differ in these points:

- With `commit-update-summary=true` alone, `refs --create=NEWREF REF` writes
  `summary` in the tool. The port does not read `commit-update-summary`, and
  writes none.
- A run that writes or removes remote refs alone, `refs --create=REMOTE:NAME`
  and `refs --delete REMOTE:NAME`, writes `summary` in the tool. The port writes
  none and does not read the key. No record observes the tool with
  `auto-update-summary=yes` for these runs. The port exits 0.
- An alias under `refs/heads/` whose target is under `refs/remotes/` is in no
  summary of the port. A run that writes or removes such an alias writes the
  summary again with no change, and removes `summary.sig`. No record observes
  the tool for this case.
- `refs --delete ALIAS` without `-A` removes the alias in the tool and writes
  `summary`. The port refuses the alias, as the divergence of `refs --delete`
  above states, and writes no summary.
- The port signs the summary with the key groups that `sign-summary` of
  `[ex-ostrya server]` names, and also writes the summary of each auth item
  under `extensions/ostrya/summary/`, as on `commit`. The tool never signs this
  summary.
- If a `PREFIX` of `--delete` fails after an earlier `PREFIX` removed a ref that
  a summary lists, the port prints the error line, writes the summary, and
  exits 1. If the summary write fails too, its error line comes second. No
  record observes the tool for this case.
- `--delete ostree-metadata` in a repository with a collection id removes the
  anchor ref, and the port then writes a summary with no anchor. No record
  observes the tool for this case.

Abbreviated checksum resolution is shared: a run of one to 63 lowercase hex
characters names the one commit object whose checksum starts with it, wherever a
revision is taken, and a prefix more than one commit carries reports `error:
Refspec <prefix> not unique` at exit 1 in both. The scan of `objects/` inside
`Repo::resolve_rev` landed in Phase 17f as item `X1`, with the `commit -b`
consequence as `F10a`: a branch name prefixing a commit and naming no ref
parents its commit on that commit in both implementations. The rule and the
sites it reaches are in `../en/format/object-store-layout.md`, "Abbreviated
checksums".

One resolution behavior the tool has and the port does not, recorded in
`../en/format/object-store-layout.md`, "Branch names no revision reaches":

- the tool's ref enumeration skips a ref whose name fails the ref-name rule
  without a word, and the port enumerates it. Only an out-of-band write puts
  such a name in a repository, because both implementations refuse it on every
  write path. Over a ref of that shape, `refs`, `refs --list`, `refs -r`, a
  `PREFIX` above it, `fsck`, and `summary -u` each print the other refs and exit
  0 in the tool. The port's `fsck` enumerates the name and loads the commit it
  holds, so a ref of that shape over an absent commit ends the port's run at
  exit 1 where the tool's run passes, which is one of the divergences the `fsck`
  entry under "P2" records. And `prune --refs-only` in the tool reads the commit
  that ref holds as unreachable and deletes it, so after an out-of-band write of
  the ref `odd~1` and `ostree prune --refs-only` the ref file stands over an
  absent commit object and `ostrya cat 'odd~1' PATH` reports `error: object not
  found`. The port enumerates the name, so its own `prune --refs-only` over the
  same repository keeps the commit and leaves the ref file standing over it,
  which is the pair
  `ostrya_cli::cli::prune_refs_only_parts_on_a_shadowed_ref_name` states over
  the names `odd~1` and `main^`. A ref name ending in `^` carries the same
  consequence and is recorded under "P2"; the two are one class.

One class of non-ASCII characters in a ref name parts the two implementations,
recorded in `../en/format/object-store-layout.md`, "Ref name validation":

- the tool accepts a nonspacing combining mark (Unicode category Mn), such as
  `U+0301`, and a non-ASCII connector punctuation character (category Pc), such
  as `U+203F`, in a component of a ref name. The port refuses them with `error:
  Invalid refspec <name>` at exit 1 and writes no ref. The port accepts a
  non-ASCII character only if `char::is_alphanumeric` is true for it, and it
  also refuses the characters of that kind that the tool refuses (spacing
  combining marks, circled and enclosed letters, and characters that the Unicode
  tables of the tool do not hold). So the port never writes a name that the tool
  might skip, and the difference is a refusal alone. The set of characters that
  the port refuses over `char::is_alphanumeric` stands in a table in
  `ostrya-core`, taken from a probe of the tool 2026.1 against Unicode 17.0.0,
  the Unicode version of Rust 1.97.1.

Done, Phase 17d:

- `show` -- `--raw`, `--print-related`, `--print-variant-type=TYPE`,
  `--list-metadata-keys`, `--print-metadata-key=KEY`, `--print-hex`,
  `--list-detached-metadata-keys`, `--print-detached-metadata-key=KEY`,
  `--print-sizes`, `-B/--no-byteswap`, `--gpg-homedir=HOMEDIR`,
  `--gpg-verify-remote=REMOTE`.
- `log` -- the default form and `--raw`.
- `ls` -- `-d/--dironly`, `-R/--recursive`, `-C/--checksum`, `-X/--xattrs`,
  `--nul-filenames-only`, `COMMIT`, and zero or more `PATH`.
- `config get` -- the dotted key, `--group=GROUP`, and the port extension
  `--effective`.

Their output formats, and the GVariant text form they share, are recorded in
`cli-behavior.md`, "The GVariant text form", "`show`", "`log`", "`ls`", and
"`config get`". `show --print-variant-type=TYPE` takes every definite GVariant
type string in both implementations: Phase 17f widened `ostrya-gvariant`'s
`Type` to `n`, `q`, `i`, `x`, `h`, `d`, `o`, `g`, and the maybe types, which
`commit --add-metadata` writes into a commit's metadata dict. `Value` carries
the matching variants -- `I16`, `U16`, `I32`, `I64`, `Double`, and `Maybe` --
with `o` and `g` held as `Str` and `h` as `I32`; the two enums are listed in the
rustdoc of `ostrya_gvariant::Type` and `Value`. The indefinite characters part
the two. The tool takes `r`, `*` and `?` and prints `**` for each, where the
port refuses the type string with `error: invalid format: invalid type signature
"<type>" at offset <n>: unsupported type character` at exit 1. Fourteen tool
behaviors around these commands are observed and deliberately not reproduced:

- a `--print-variant-type` signature that is not a type at all kills the tool
  with a signal (`--print-variant-type=zz` exits 139 after two GLib assertions),
  and the port refuses it with `error: invalid format: invalid type signature
  "<type>" at offset 0: unsupported type character` at exit 1;
- `show --print-variant-type` memory-maps the file in the tool and the port
  reads it whole, up to sixteen mebibytes, refusing a larger one by name. A
  metadata object the format defines stays far below that;
- the tool takes more than one `OBJECT` and reads the first, ignoring the rest;
  the port refuses the second with clap's `error: unexpected argument '<value>'
  found`. Both exit 1 only in the port's case, so an invocation naming two
  objects reports in one and reads in the other;
- a revision resolving to a commit the store does not hold is refused in the
  words "P1 -- reading and resolution" above records, now at `log` and `ls` as
  well: the tool names the loose object file and the port names the object type.
  `show` is the one command of the three where the two agree, the tool's own
  wording there being `error: Couldn't find file object '<checksum>'`, which the
  port reproduces because a bare checksum reaches `show` with no type;
- a write error on standard output other than a closed pipe, in
  `--list-metadata-keys`, `--print-metadata-key`,
  `--list-detached-metadata-keys`, and `--print-detached-metadata-key` of
  `show`. With standard output on `/dev/full`, the tool exits 0 with nothing on
  standard error (`ostree` 2026.1, 2026-12-04). The port reports `error: i/o
  error: No space left on device (os error 28)` and exits 1. Into a pipe with no
  reader, both exit 0 with nothing on standard error (`cli-behavior.md`, "CLI
  output formats", "`show`", "The metadata key modes");
- the GPG signature report a signed commit draws carries five differences from
  the tool's, none of them a repository fact. The instant the signature was made
  is rendered by the tool through gpgme in the host's locale and time zone (`Wed
  05 Aug 2026 17:11:19 CEST`) and by the port in UTC in the shape its own
  `Date:` line carries (`2026-08-05 15:11:19 +0000`); matching the tool would
  need a locale database and the host time zone, neither of which the port
  carries. The port writes one blank line more before the `Found N signatures:`
  heading. For a signature a signing subkey made, the tool writes a `Primary key
  ID <key-id>` line after the verdict line, and the port writes the signing
  subkey's key id alone; over a signature the cryptography refuses the tool
  writes that line whichever key made the signature, the primary key included,
  and the port draws no such line in either case. The fourth difference is the
  line a key state draws. The port states three verdict lines: `Can't check
  signature: public key not found`, `Good signature from "<user id>"`, and `BAD
  signature from "<user id>"`. Over a good signature, over an absent key, and
  over a signature that does not verify, the tool states the same line word for
  word. Over a revoked key the tool states `Key revoked` and the port states
  `BAD signature from "<user id>"`. Over a key that states an expiry the tool
  adds one line after the verdict line -- `Key expires <instant>` while the key
  is live, and `Key expired <instant>` from the instant it has passed -- which
  the port leaves out. The fifth difference stands over a signature the
  cryptography refused, where neither implementation holds the instant or the
  algorithm name: the tool draws the Unix epoch in the host locale and time zone
  (`Thu 01 Jan 1970 01:00:00 CET`) and `[unknown name]`, and the port draws an
  empty instant and `unknown`. Over a good signature the algorithm name, the
  short key id, and the user id are the same in both, measured against `ostree`
  2026.1 over a commit each implementation signed with the same key, read back
  through the other's `show --gpg-verify-remote=<remote>`. In that measurement,
  the trusted set holds one export of the key. Two exports of one key with
  different primary user ids can part the user id, when a `gpgkeypath` keyring
  holds one export and another keyring of the trusted set holds the other. The
  port reports the user id of the export that it loads first. In each load order
  measured, the tool reported the primary user id of the export that `gpg` made
  later. The short key id and the user id are the same in both over a signature
  that does not verify as well: both name the signing key by its trailing
  sixteen hex digits, and the tool names the certificate that holds that key on
  its `Primary key ID` line. The key the port names there is the one its own
  trusted keyring resolved for the signature. `ostree gpg-sign --delete` in
  2026.1 removes such a signature under four selectors -- the key id and the
  whole fingerprint of the signing key, and the key id and the whole fingerprint
  of the certificate -- measured over a signature a signing subkey made. The
  port holds both keys in its own record. No command of the port removes a
  signature (`sign`, "`-d/--delete`");
- a `--gpg-verify-remote=REMOTE` that is not a valid remote name parts the two.
  A build of the port with the `gpg` feature refuses it at exit 1 with `error:
  invalid input: invalid remote name: REMOTE`, after the commit report and
  before it reads a keyring. A build without the `gpg` feature verifies no GPG
  signature, and it prints the commit report at exit 0 for each
  `--gpg-verify-remote` value: a name that is not valid, a remote with no config
  section, and a `gpgkeypath` entry that does not exist. The tool reads
  `<repo>/REMOTE.trustedkeys.gpg` when the config holds a section of that name,
  so a name such as `../x` reads a keyring outside the repository. Both commands
  check the remote only for a commit that carries a GPG signature;
- a `gpgkeypath` entry of the `--gpg-verify-remote` remote that does not exist
  parts the wording. An empty entry, as in `gpgkeypath=;<k>`, is such an entry.
  So is `\q`: both commands read the value with no escape decoding. Both
  commands print the commit report and then exit 1. The tool writes `error:
  opendir(ENTRY): No such file or directory`, and `error: opendir(): No such
  file or directory` for an empty entry. The port writes `error: signature:
  gpgkeypath entry 'ENTRY' cannot be read: No such file or directory (os error
  2)`. For a remote of a `.conf` file, ENTRY is the path of the remotes
  directory joined with the entry, and ENTRY is empty for an empty entry. A
  relative entry resolves against the repository root in the port, and against
  the working directory in the tool ("Global conventions");
- a `gpgkeypath` file over 4 MiB, or with more than 256 certificates, parts the
  two. The port refuses the file by its path, and the report exits 1 after the
  commit report. Two `gpgkeypath` directories give `Good signature from "<user
  id>"` in `ostree` 2026.1: a directory that holds the keyring and a file of 4
  MiB and one byte of zero bytes, and a directory that holds a file of 5 MiB of
  blank lines and then the armored keyring. The answer of the tool to a keyring
  with more than 256 certificates is not observed ("GPG verification
  differences", item 5);
- a `gpgkeypath` file that holds the bytes `-----BEGIN PGP` and whose armor the
  port cannot decode to a keyring parts the two. Examples are a line of text
  before the armor, an armor header that is not valid UTF-8, and a block that is
  not valid base64 after a valid block. The tool reads the armor of such a file.
  With the armored export of the key after a line of text, it gives `Good
  signature from "<user id>"`. With a revoked export, it reports `Key revoked`.
  The port refuses the file by its path, and the report exits 1 after the commit
  report ("GPG verification differences", item 8);
- a `gpgkeypath` file that frames as a whole OpenPGP packet stream and that the
  parser of the port refuses parts the two. The port refuses the file by its
  path, and the report exits 1 after the commit report. A directory that holds
  the keyring and a file of the three bytes `c6 01 04`, a Public-Key packet that
  holds only a version byte, gives `Good signature from "<user id>"` at exit 0
  in `ostree` 2026.1 ("GPG verification differences", item 3);
- the global trusted directory of a `--gpg-verify-remote` remote with no keyring
  of its own parts the two where the port cannot list it or open a file of it.
  Both commands print the commit report with no `Found` line and exit 1. For a
  directory that cannot be listed, the tool writes `error: Reading keyring
  directory '<dir>': opendir(<dir>): Permission denied`, and the port writes
  `error: signature: the global trusted directory '<dir>' cannot be listed:
  Permission denied (os error 13)`. For a file that cannot be opened, the tool
  writes `error: Reading keyring directory '<dir>': openat(z.gpg): Permission
  denied`, and the port writes `error: signature: the keyring '<dir>/z.gpg'
  cannot be opened: Permission denied (os error 13)`. An `OSTREE_GPG_HOME` that
  names a regular file gives no key and no message in `ostree` 2026.1, and the
  signature report at exit 0. The port refuses it with `error: signature: the
  global trusted directory '<path>' cannot be listed: Not a directory (os error
  20)` at exit 1 after the commit report;
- a file of that global trusted directory, or a `REMOTE.trustedkeys.gpg`
  keyring, that is not a binary OpenPGP packet stream parts the two. The port
  refuses such a keyring by its name, and the report exits 1 after the commit
  report. Text, a keyring followed by text, a GnuPG keybox, and armor are
  examples. `ostree` 2026.1 reads the global files as one stream in `readdir`
  order, and stops at bytes that do not frame with no message. It reads a keybox
  that is first in the stream, or that is the repository keyring ("GPG
  verification differences", items 2, 3, and 8);
- the verdict the report states rests on the port's own trust and validity
  policy, which "GPG verification differences" compares with GnuPG 2.4.9. Eight
  differences stand there, and each one can make a `show` verdict part from the
  tool's: the fixed digest policy, the GnuPG keybox refusal, the refusal a
  keyring the parser rejects draws, the 256-bit minimum digest an Ed25519 key
  carries, the keyring and signature-blob input caps, a revocation read over
  every certificate the trusted set holds for the key rather than over the first
  alone, the key expiry read as the newest statement two exports of one
  certificate carry rather than as the statement the first export makes, and the
  armor that the port does not decode.

`show --gpg-verify-remote=REMOTE` of the port reads `REMOTE.trustedkeys.gpg` in
the repository, or, only when that file is absent, in the remotes directory of
the repository, the global trusted set, and each `gpgkeypath` entry. The tool
reads keyrings from the same kinds of source. Both commands read the global
trusted set only when the repository holds no `REMOTE.trustedkeys.gpg`
(`show/gpg-verify-remote-global-fallback`). An empty file at that path stops the
read, and a symlink to no file does not. With the repository keyring, neither
command lists the global trusted directory, so a file there that cannot be read
or that is not a keyring gives no error. So when the repository keyring and the
global trusted set hold two exports of one key, the export in the repository
keyring supplies the user id in both. The port also reads the global trusted set
only when the remotes directory holds no `REMOTE.trustedkeys.gpg`. The tool
takes `/etc/ostree/remotes.d/` as the remotes directory of the system repository
alone, and the port gives that directory to the system repository by the same
rule ("Global conventions"). `remote gpg-list-keys` of the tool reads a keyring
of that directory when the repository keyring is absent. Not observed: the read
of that keyring by the tool in `show` (`cli-behavior.md`, "`show`", and
`remote`, "The remotes directory"). Both commands also read the repository
keyring before the `gpgkeypath` entries. When a directory is at the path of the
repository keyring and a `gpgkeypath` entry does not exist, the refusal names
the repository keyring in the port, and the tool writes `error: Is a directory`.
`sign --verify --remote` reads no global trusted set (`sign`, "`--remote` of
`--verify`"), so a key of the global trusted set verifies a commit of a remote
with no keyring in `show` and not in `sign`.

In `show`, the port reads the global trusted directory under
`--gpg-verify-remote` alone. `ostree show COMMIT` with no `--gpg-verify-remote`
also reads it, and trusts its keys. The port reads `gpgkeys.gpg` of the
repository and the files of `--gpg-homedir` alone there, so a commit that a key
of the global trusted directory signed gives `Can't check signature: public key
not found` in the port and `Good signature from "<user id>"` in the tool. The
port reads each file of `--gpg-homedir` whose extension is `gpg`, binary or
armored. The read of `--gpg-homedir` by the tool is not compared.

Not observed: the answer of the tool to a repeated `show --print-metadata-key`
or `--print-detached-metadata-key`. No test runs the tool with a repeated key
option. The port refuses the repeat with `error: the argument
'--print-metadata-key <KEY>' cannot be used multiple times`, or the same line
for `--print-detached-metadata-key <KEY>`, at exit 1.

A dirtree that holds one name in both its file list and its directory list parts
the two. The format lets the two lists hold one name, and the tool reads such an
object, put in a repository by hand: `ostree fsck` reports no error, `ostree ls`
prints both entries, and `ostree ls -R` aborts on an internal assertion when it
resolves the name as a directory. The port writes no such object, and each port
reader that loads the whole dirtree refuses it with `invalid dirtree: a name
appears in both the file and directory lists`
(`../en/format/metadata-objects.md`, "Dirtree -- `(a(say)a(sayay))`").

`config set` and `config unset` write the whole document with
`UpdateGuard::write_config`. For a value that both accept, the file each writes
holds the same bytes (`cli-behavior.md`, "`config set` and `config unset`"). A
divergence stands at a key naming an empty group or an empty key: `config set .k
v` and `config set g. v` reach GLib's own key-file assertions in the tool, which
prints a `GLib-CRITICAL` line, writes nothing, and exits 0, where the port
refuses the name (`keyfile: group name is empty`, `keyfile: key is empty`),
writes nothing, and exits 1. Both leave the file as it stands.

The port checks the edited document before it writes it, with
`RepoConfig::from_keyfile` and `RepoConfig::check`. The check parses the value
of each key of `[core]`, `[archive]`, `[ex-integrity]`, `[ex-ostrya]`, each
`[remote "NAME"]` group, `[ex-ostrya server]`, and each `[ex-ostrya client
"NAME"]`, `[ex-ostrya trust "NAME"]`, and `[ex-ostrya key "NAME"]` group that
the file sets. It also refuses a `gc-weak-references` list with no positive
entry, a `mirrored-collection-ids` that holds the `collection-id` of the remote,
a key of `[ex-ostrya server]`, of a client group, of a trust group, or of a key
group that the port does not define, and the removed key `collection` of a
client group. The check reads the `config` document alone. It does not check the
remote groups of the `.conf` files of the remotes directory. A refusal exits 1
and writes nothing. Outside `[ex-ostrya server]` and the client, trust, and key
groups, the check does not read a key that the port does not define. It does not
read a group whose name starts with `ex-` that the port does not define. The
port writes such a key as given.

In `[ex-ostrya server]` and in a client group, the check gives the texts of the
reader of the groups, which `ostrya serve`, `ostrya receive`, and `ostrya send`
use at start. In a trust group and in a key group, the check gives the texts of
the readers of these groups, which `ostrya serve` and `ostrya receive` use at
start, for an unknown key. A key of a trust group that is `gpg-verify-summary`,
`sign-verify-summary`, or a `verification-ENGINE-key` or
`verification-ENGINE-file` of an engine other than `ed25519` and `spki` gets the
text of the reader that states the reason, for example `[ex-ostrya trust "t"]
holds 'gpg-verify-summary', and a trust group sets a commit policy alone`. A bad
value gives the text of the typed read of the key. These checks of the readers
stay out of `config set` and `config unset`:

- the refusal of a group name that starts with `ex-ostrya ` and has no known
  form, and of a quoted name with a control character;
- the check that each name of `sign-summary` and of `sign` names an `[ex-ostrya
  key "NAME"]` group, and that `verify` names an `[ex-ostrya trust "NAME"]`
  group;
- the rules between the server keys that the start of `ostrya serve` checks, for
  example `tls-key` with no `tls-cert`;
- the rules of a client group: `auth` holds one or more items, no auth item is
  in two client groups, `tls-accept-claim` needs a `tls:*`, `tls:NAME`, or
  `tls-sha256:HEX` item, `tls-accept-claim=true` refuses `summary=true`, and
  `allow-unsigned=false` needs `verify`;
- the rules of a trust group: an engine name of `sign-verify` that is not
  `ed25519` or `spki`, a group that turns on no check, `gpgkeypath` without
  `gpg-verify=true`, `gpg-verify=true` with no keyring, an empty entry of
  `gpgkeypath`, a verification key of an engine that `sign-verify` does not
  select, and `verification-spki-identity` with no `verification-spki-ca-file`;
- the rules of a key group: a group with no `type`, a key that the type does not
  take, an absent or empty `secret-key-file` or `gpg-key` that the type needs,
  and an empty `certificate-chain-file` or `crl-file`;
- the refusals of a trust group or a key group whose engine the build does not
  have, for example an `spki` key group in a build with no SPKI support.

The check of the key `trust` of a remote refuses a value that is empty or holds
`"` or a control character, with the text of a pull from the remote. It does not
check that the trust group exists.

The port refuses each value that the tool refuses at `config set`, except
`core.parent` (`cli-behavior.md`, "`config set` and `config unset`"). The port
words each refusal in the text of its typed read of the key, and the tool in its
own text. For example, `config set core.fsync maybe` gives `error: keyfile:
value 'maybe' for core.fsync is not a boolean` in the port, and `config set
core.min-free-space-percent 200` gives `error: invalid format: [core]
min-free-space-percent 200 is out of the range 0-100`. `config set
core.repo_version 2` gives `error: invalid format: unsupported repository
version 2`, and `config set core.mode nonsense` gives `error: invalid format:
unknown repository mode 'nonsense'`.

The divergences:

- The port refuses these values at exit 1, and the tool writes them at exit 0:
  `core.lock-timeout-secs=abc`, `core.tmp-expiry-secs=abc`,
  `core.tombstone-commits=maybe`, `core.indexed-deltas=maybe`,
  `core.auto-update-summary=maybe`, `archive.zlib-level=abc`, and `remote
  "o".gpg-verify=maybe`. The text is the text of the typed read, for example
  `error: keyfile: value 'abc' for archive.zlib-level is not an integer`.
- The tool reads the leading digits of a `zlib-level` value that is not an
  integer, and clamps the level to 1 to 9: `3x` gives the bytes of level 3
  ("Global conventions" below). The port refuses such a value at `config set`
  and at `commit`, for example `error: keyfile: value '3x' for
  archive.zlib-level is not an integer`. Both write `zlib-level=99` and clamp it
  to 9.
- The port refuses `core.collection-id=a b` at exit 1 with `error: invalid
  format: [core] collection-id value 'a b' is not a valid collection id`. The
  tool writes the value at exit 0 and opens the repository after the write.
- The port writes `core.parent=/nonexistent` as given at exit 0. The port does
  not read `[core] parent`. The tool opens the path that the value names, and
  refuses a path that it cannot open at exit 1.
- `config unset core.mode` and `config unset core.repo_version` exit 1 in the
  port, with `error: invalid format: config [core] has no mode` and `error:
  invalid format: config [core] has no repo_version`, and write nothing. The
  tool removes the key at exit 0.
- The port refuses also these values, which the tool writes at exit 0: a
  `gc-weak-references` list with no positive entry, a mirrored id that is the
  `collection-id` of the remote, an empty `remotes-config-dir` or one with a
  `..` component, and a relative path with a `..` component in a remote key such
  as `tls-ca-path`.
- The port refuses an unknown key of `[ex-ostrya server]` at exit 1, and the
  tool writes it at exit 0. `config set 'ex-ostrya server.zzz' 1` and `config
  --group='ex-ostrya server' set zzz 1` give `error: invalid format: [ex-ostrya
  server] holds the unknown key 'zzz'` in the port and write nothing. The tool
  writes `[ex-ostrya server]` with `zzz=1`. Such a key in the file blocks each
  `config set` and `config unset` in the port, except the `unset` of the key.
- The port refuses a bad value of a key of `[ex-ostrya server]` at exit 1, and
  the tool writes it at exit 0. For example, `config set 'ex-ostrya
  server.parallel-uploads' 32` gives `error: invalid format: [ex-ostrya server]
  parallel-uploads is 32; the value is 1 to 31` in the port. The tool does not
  read the group.
- The port refuses an unknown key of a group `[ex-ostrya client "NAME"]` at exit
  1, and the tool writes it at exit 0. `config set 'ex-ostrya client "c".zzz' 1`
  and `config --group='ex-ostrya client "c"' set zzz 1` give `error: invalid
  format: [ex-ostrya client "c"] holds the unknown key 'zzz'` in the port and
  write nothing. The tool writes `[ex-ostrya client "c"]` with `zzz=1`. The port
  also refuses the removed key `collection` of a client group, which the tool
  writes. Such a key in the file blocks each `config set` and `config unset` in
  the port, except the `unset` of the key.
- The port refuses a bad value of a key of a client group at exit 1, and the
  tool writes it at exit 0. For example, `config set 'ex-ostrya client "c".auth'
  bogus` gives `error: invalid format: malformed [ex-ostrya client "c"] auth
  item 'bogus': the item is anonymous, tls:*, tls:NAME, tls-sha256:HEX,
  token-sha256:HEX, basic-sha256:USER:HEX, ssh:NAME, or net:CIDR` in the port.
  The tool does not read the group.
- The port refuses an unknown key of a group `[ex-ostrya trust "NAME"]` or
  `[ex-ostrya key "NAME"]` at exit 1, and the tool writes it at exit 0. `config
  set 'ex-ostrya trust "t".zzz' 1` and `config --group='ex-ostrya trust "t"' set
  zzz 1` give `error: invalid format: [ex-ostrya trust "t"] holds the unknown
  key 'zzz'` in the port and write nothing, and the same forms of `'ex-ostrya
  key "k".zzz'` give `error: invalid format: [ex-ostrya key "k"] holds the
  unknown key 'zzz'`. The tool writes the group with `zzz=1`. The port also
  refuses `gpg-verify-summary`, `sign-verify-summary`, and
  `verification-dummy-key` of a trust group, which the tool writes. Such a key
  in the file blocks each `config set` and `config unset` in the port, except
  the `unset` of the key.
- The port refuses a bad value of a key of a trust group or a key group at exit
  1, and the tool writes it at exit 0. For example, `config set 'ex-ostrya trust
  "t".gpg-verify' maybe` gives `error: keyfile: value 'maybe' for ex-ostrya
  trust "t".gpg-verify is not a boolean`, `config set 'ex-ostrya trust
  "t".gpgkeypath' ../k.gpg` gives `error: invalid format: [ex-ostrya trust "t"]
  gpgkeypath ../k.gpg has a `..` component, which a relative path in a config
  cannot have`, and `config set 'ex-ostrya key "k".type' rsa` gives `error:
  invalid format: malformed [ex-ostrya key "k"] type value 'rsa': the type is
  ed25519, spki, or gpg` in the port. The tool does not read the groups. `ostree
  config get` over such a file prints the value, and `ostree refs` exits 0.
- The port refuses a value of the key `trust` of a remote that is empty or holds
  `"` or a control character at exit 1, and the tool writes it at exit 0.
  `config set 'remote "o".trust' ''` gives `error: invalid format: malformed
  [remote "o"] trust value '': the value names a trust group, is not empty, and
  holds no '"' and no control character` in the port. The tool keeps the key and
  ignores it. Over such a value in the file, `config get --effective 'remote
  "o".trust'` exits 1 with the same text in the port.
- The open of the tool checks some keys of the file. Over a bad value of such a
  key, the tool refuses each `config` command at the open, at exit 1, with
  `error: opening repo:` and the reason, and it repairs no such key. These keys
  are `fsync`, `per-object-fsync`, `locking`, `disable-xattrs`,
  `add-remotes-config-dir`, `min-free-space-percent`, `min-free-space-size`,
  `repo_version`, `mode`, and `parent` of `[core]`, and `composefs` and
  `fsverity` of `[ex-integrity]`. The tool does not check the other keys at the
  open. For example, over `tombstone-commits=maybe`, `lock-timeout-secs=abc`,
  `collection-id=a b`, `zlib-level=abc` of `[archive]`, or `gpg-verify=maybe` of
  `[remote "o"]`, `ostree config set core.locking false` and `ostree config
  unset core.absent` exit 0, and a `config set` of the key with a good value
  repairs it.
- A bad value of a key that the check of the port reads blocks each `config set`
  and `config unset` in the port, also the `unset` of an absent key. The command
  that repairs the key is the exception. The text is the text of the check, with
  no `opening repo:` prefix. So over a bad value of a key that the open of the
  tool does not check, the port exits 1 where the tool continues at exit 0. For
  example, over `tombstone-commits=maybe`, `config set core.locking false` gives
  `error: keyfile: value 'maybe' for core.tombstone-commits is not a boolean` in
  the port. The port repairs some keys that the open of the tool checks, for
  example `min-free-space-percent=200` and `per-object-fsync=maybe`.
- Over a bad `fsync`, `locking`, or `lock-timeout-secs` in the file, `config
  set` and `config unset` of the key exit 1 in the port, because the port reads
  these keys from the handle when it takes the update guard. The text has no
  `opening repo:` prefix, for example `error: keyfile: value 'maybe' for
  core.fsync is not a boolean`. The tool refuses `fsync` and `locking` at its
  open, and repairs `lock-timeout-secs=abc` at exit 0.
- Over a bad `mode` or `repo_version`, the port refuses each `config` command at
  the open of the repository, as the tool does. The port also refuses each
  `config` command at the open over an empty `remotes-config-dir` or one with a
  `..` component, and over a `collection-id` with a malformed escape, such as
  `collection-id=a\zb`. The tool does not read `remotes-config-dir`, and it
  opens a repository with `collection-id=a\zb`. Over each of these two values,
  `ostree config set core.locking false` exits 0, and a `config set` of the key
  repairs it. With an explicit `--repo`, the text of the port is `error: opening
  repo:` and the reason, for example `error: opening repo: invalid format:
  unknown repository mode 'nonsense'` and `error: opening repo: keyfile: invalid
  escape '\z'`.

`config set` and `config unset` of a key in the group `remote "<name>"`, where
`<name>` is a remote of a `.conf` file of the remotes directory, refuse at exit
1 with `error: Reloading remotes: Multiple specifications found for remote
"<name>"`, and write nothing. The tool refuses `config set` in the same words.
Not observed: the answer of the tool to `config unset` in this case. Without
`--effective`, `config get` reads `config` alone in both, so it reports a group
that `config` does not hold.

`config get` unescapes a value by the rules of
`../en/format/object-store-layout.md`, "Config file (`<repo>/config`, GKeyFile /
INI)". Not observed: the answer of the tool to two values. The first value holds
an escape that these rules do not name. The second value ends in a lone
backslash. The port refuses the first value at exit 1 with `error: keyfile:
invalid escape '\X'`, where `X` is the character after the backslash. The port
refuses the second value at exit 1 with `error: keyfile: value ends with a lone
backslash`.

`config get --effective` is a port extension, and the tool has no counterpart.
The option prints the value that the port uses, and nothing about the source of
the value. The `ostrya-config(1)` man page states the rules. In summary:

- A key that the port defines prints the parsed value of the file in its
  canonical text, decoded as `config get` decodes the file value. For example,
  `fsync=1` prints `true`, a list ends with `;`, and a `gc-weak-references`
  selector prints its positive entries first. A list item that holds `;` prints
  with no escape, as `config get` prints it. `gpgkeypath` of a remote and of a
  trust group prints with no decode of escape sequences, because the port reads
  the raw value of the key. A value that does not parse exits 1 with the text of
  the typed read, for example `error: keyfile: value 'maybe' for
  core.tombstone-commits is not a boolean`.
- A known key that the file does not set prints its default, also when the file
  does not hold the group. For example, `archive.zlib-level` prints `6`. A key
  with no default exits 1 with `error: Key file does not have key “K” in group
  “G”`. The keys of `[ex-ostrya server]` have no default. In a client group,
  `allow` and `deny` print an empty line, the booleans other than
  `allow-unsigned` print `false`, and `auth`, `verify`, and `sign` have no
  default. `allow-unsigned` prints `true` without `verify` and `false` with it.
  A client group that the file does not hold exits 1 with the text of an absent
  group, also the implicit group `anonymous`, and so does a client group with a
  name that is empty or holds `"`. In a trust group, `gpg-verify` and
  `sign-verify` print `false`, `gpgkeypath` prints an empty line, and the
  verification keys have no default. Each key of a key group has no default. A
  trust group or a key group that the file does not hold exits 1 with the text
  of an absent group, and so does a group with a name that is empty or holds
  `"`.
- The value includes the overrides of the repository handle. For the system
  repository with no `--remotes-config-dir`, `core.add-remotes-config-dir`
  prints `true` when `config` does not set it.
- `ex-integrity.fsverity` prints the value that `composefs` gives to an absent
  key. `ex-ostrya.gc-weak-references` refuses a list with no positive entry.
  `mirrored-collection-ids` of a remote prints each id one time, and refuses an
  id that is the `collection-id` of the remote.
- `ex-ostrya.remotes-config-dir` prints the remotes directory of the repository:
  the absolute path of `--remotes-config-dir`, else the value of the key as
  written, else `/etc/ostree/remotes.d` for the system repository. With no
  remotes directory, it exits 1 with the text of an absent key.
- A key of the group `remote "<name>"` also reads the `.conf` files of the
  remotes directory. A remote that no source defines exits 1 with `error: Key
  file does not have group “remote "<name>"”`, and so does a name that is empty
  or holds `"`.
- Each other key prints the text of the file, as `config get` does. This
  includes `core.parent` and `core.commit-update-summary`.
- `config set`, `config unset`, and an unknown operation refuse `--effective` at
  exit 1 with `error: --effective applies to get alone`, after the check of the
  operand count.

Nothing in this section is absent.

## P2 -- options missing from commands that exist

The command exists and the matrix exercises an option it does not accept.

`commit` accepts `--repo`, `--parent`, `-b/--branch`, `--orphan`,
`-s/--subject`, `--canonical-permissions`, since Phase 17c `--owner-uid=UID`,
`--owner-gid=GID`, `--no-xattrs`, and `--timestamp=TIMESTAMP`, and since Phase
17f `--fsync=POLICY`, `--table-output`, `-m/--body=BODY`, `-F/--body-file=FILE`,
`-e/--editor`, `--no-bindings`, `--bind-ref=BRANCH`,
`--add-metadata-string=KEY=VALUE`, `--add-metadata=KEY=VALUE`,
`--keep-metadata=KEY`, `--add-detached-metadata-string=KEY=VALUE`,
`--statoverride=PATH`, `--skip-list=PATH`, `--mode-ro-executables`,
`--skip-if-unchanged`, `--link-checkout-speedup`, `-I/--devino-canonical`,
`--generate-sizes`, `--bootable`, `--generate-composefs-metadata`, `--base=REV`,
`--tree=dir=PATH or tar=TARFILE or ref=COMMIT`, `--consume`,
`--tar-autocreate-parents`, `--tar-pathname-filter=REGEX,REPLACEMENT`,
`--gpg-sign=KEY-ID`, `--gpg-homedir=HOMEDIR`, `--sign=KEY_ID`,
`--sign-from-file=PATH`, `--sign-type=NAME`, and the port extensions
`--tag=NAME`, `--generate-composefs`, `--oci-config=FILE`,
`--related=NAME=CHECKSUM`, `--inherit-relateds=REV`,
`--replace-related=NAME=CHECKSUM`, `--drop-related=NAME`, `--x509-chain=FILE`,
and `--x509-crl=FILE` ("X.509 chains" in "Port extensions"). Missing:
`--selinux-policy=PATH`, `-P/--selinux-policy-from-base`,
`--selinux-labeling-epoch`.

`--tag=NAME` of the port is one `--bind-ref=NAME` of the tool, and the creation
of the local ref `NAME` at the new commit. `NAME` goes into `ostree.ref-binding`
as a `--bind-ref` name does, so the commit has the checksum that the tool gives
for `--bind-ref=NAME`. After the port publishes the objects, it writes the `-b`
ref and then each tag ref, one ref at a time. A name that is also a `--bind-ref`
name occurs two times in `ostree.ref-binding`. The tool refuses the option with
`error: Unknown option --tag=NAME` at exit 1.

The `-b` and `--tag` values of the port also take the port extension `@ID:NAME`
("The ref syntax" of `../decisions.md`). `@ID:NAME` is the ref
`refs/mirrors/ID/NAME`, or the local ref `NAME` when `ID` is the `[core]
collection-id` of the repository. `ostree.ref-binding` holds the part `NAME`.
The refs of `-b` and `--tag` are in one namespace: the local refs, or the refs
of one collection. A `-b REMOTE:NAME` is in the local namespace, and a commit
with no `-b` and no `--tag` is in the local namespace.
`ostree.collection-binding` holds the id of the namespace, or the `[core]
collection-id` of the repository for the local namespace. The implicit parent of
`-b @ID:NAME` is the commit of that ref.

The port refuses these `--tag` values at exit 1, before it takes the repository
lock. The last item also gives the checks after that point:

- a remote ref `REMOTE:NAME`, with `error: --tag <name> names a remote ref, and
  a tag is a local ref or a collection ref`;
- a value that is not a ref, with `error: Invalid refspec <name>`;
- a local name of 64 lowercase hex characters, also as `@OWN:NAME`, with `error:
  Rev name '<name>' looks like a checksum`;
- the `-b` ref, and a ref given two times. `NAME` and `@OWN:NAME` are one ref;
- refs of two namespaces in `-b` and `--tag`, with `error: <option> <value>
  and <option> <value> name refs of two namespaces, and the refs of a commit are
  in one namespace`;
- a ref that is a path below another ref of `-b` and `--tag` in the same
  directory, with `error: --tag <name> names a path below --branch <branch>`,
  `error: --tag <name> names a path below --tag <tag>`, or `error: --branch
  <branch> names a path below --tag <tag>`. A `-b REMOTE:NAME` is a ref under
  `refs/remotes`, so it is below no tag;
- a value that has an entry at its path under `refs/heads` or `refs/mirrors/ID`:
  a ref, an alias (also a dangling one), a directory, or a special file. A path
  below a ref file, a special file, or an alias is refused too. The message is
  `error: --tag specified but ref <name> already exists`. A symbolic link at
  `refs`, `refs/heads`, `refs/mirrors`, or `refs/mirrors/ID` is above the path,
  and the port refuses it with the same message, also when the target of the
  link holds no entry for the value. The port reads the path again before it
  publishes the objects, and refuses an entry that came after the first read.
  After the second read, another writer can create a ref, an alias, a directory,
  or a special file at the path. It can also create a ref file, a special file,
  or an alias above the path. The port then refuses the value with the same
  message after it publishes the objects. It writes no ref, and the objects stay
  until a prune.

A refusal before the publish writes no object and no ref. Without `-b`, the
option needs `--orphan`, as each commit does. `--orphan --tag=NAME` creates
`NAME` and moves no branch. `--tag` conflicts with `--no-bindings` and with
`--skip-if-unchanged`, and `clap` refuses each pair at exit 1.

A `-b` ref whose path names an alias parts the two. The tool replaces the link
with a ref file that names the new commit, and the target of the alias keeps its
old commit (`../en/format/object-store-layout.md`, "Ref files"). The port
refuses the ref with `error: ref not writable: <branch>: names an alias` at exit
1, after it publishes the objects. It writes no ref, the link stays, and the
objects stay until a prune.

A `-b` ref whose path passes through an alias also parts the two. With the link
`refs/heads/lnk -> d0`, the tool writes `commit -b lnk/x` to `refs/heads/d0/x`
through the link and exits 0. With a dangling `lnk`, the tool reports `error:
open(O_TMPFILE): No such file or directory` and exits 1 (`cli-behavior.md`,
"Symlinks under refs"). The port refuses both with `error: invalid format:
refs/heads/lnk/x passes through a symlink; ostrya refuses a symlink in the
repository` at exit 1, at the read of the tip of the branch, before it writes an
object. It writes no ref, and the link stays.

`--related=NAME=CHECKSUM` of the port names one attachment of the commit in
field 2 of the commit object (`../en/format/metadata-objects.md`, "Commit --
`(a{sv}aya(say)sstayay)`"). The option can occur more than once. The port splits
the value at its last `=`, so `NAME` can hold `=`. `CHECKSUM` is 64 lowercase
hex characters. The commit holds the entries sorted by name in byte order, so
the order of the options does not change the commit checksum. The tool has no
option that writes field 2. `ostree show --print-related` prints the entries
that the port writes, and `ostree fsck` accepts the commit. The port refuses
these values at exit 1:

- a value with no `=`, with `error: Missing '=' in NAME=CHECKSUM argument
  '<value>'`, before it takes the repository lock;
- a `CHECKSUM` that is not 64 lowercase hex characters, with `error: Checksum
  '<checksum>' in '<value>' is not 64 lowercase hexadecimal characters`, before
  it takes the repository lock;
- a `NAME` given two times, with `error: the attachment '<name>' is given more
  than once in --related, --replace-related, and --drop-related`, before it
  takes the repository lock;
- an empty `NAME`, before it reads the tree;
- an attachment that the repository does not hold, or holds partial, before it
  reads the tree.

The port accepts an attachment that has attachments of its own, and reads no
attachment of an attachment. A refusal writes no object and no ref.

`--inherit-relateds=REV` of the port copies field 2 of the commit REV into the
new commit. The port resolves REV as `rev-parse` does, so REV can be a revision
chain, and REV can be partial. The port copies no signature, no supplement, no
metadata, and no parent of REV. `--related` adds an attachment to the copy.
`--replace-related=NAME=CHECKSUM` gives an inherited attachment a new checksum,
and reads its value as `--related` does. `--drop-related=NAME` removes an
inherited attachment, and its full value is the name. The two options can occur
more than once and need `--inherit-relateds`, which can occur one time. The
order of the options has no effect: the commit has the checksum of a commit with
one `--related` for each entry of the result. A replacement with the equal
checksum is accepted, and a REV or a result with no attachment is accepted. The
tool has none of the three options. The port refuses these values at exit 1,
before it takes the repository lock:

- a REV that does not resolve, with the error of `rev-parse` for that REV. An
  absent ref gives `error: Refspec '<rev>' not found`, and a revision chain
  whose entry is absent gives `error: revision chain <rev>: commit <checksum>
  has no attachment <entry>; its attachments are <names>`;
- a REV whose commit is absent, with `error: object not found: Commit
  <checksum>`;
- a REV with a defective entry in field 2 or in `ostrya.related`;
- a REV with two attachments of one name, also when an option names it, with
  `error: --inherit-relateds: commit <checksum> has more than one attachment
  '<name>'`;
- a `--drop-related` or a `--replace-related` with a name that REV does not
  have, with `error: <option>: commit <checksum> has no attachment '<name>'`;
- a `--related` with a name that REV has, also with the equal checksum, with
  `error: --related: commit <checksum> has the attachment '<name>';
  --replace-related changes it`;
- a REV with the attachment `composefs`, with `error: --inherit-relateds: commit
  <checksum> has the attachment 'composefs', the image of its tree; give
  --generate-composefs, --replace-related, or --drop-related`. Each of these
  three options with that attachment lets the port write the commit.

The check of the attachments covers the entries of the new commit alone, so an
attachment that the options drop or replace can be partial or absent.

`--skip-if-unchanged` of the port compares the root contents, the root metadata,
and the attachments of the new commit with the parent. The two lists of
attachments are equal when they hold the same names with the same checksums, in
any order. A parent whose field 2 has a duplicate name or a checksum that is not
32 bytes is never equal. The tool does not compare field 2: over an equal tree,
it skips a commit also when the parent has an attachment. The port then writes a
commit with the attachments of its command line, which can be none
(`commit_skip_if_unchanged_over_attachments_parts_from_the_tool`). For a parent
with no attachment and a command line with no attachment, the two agree. The
port refuses an absent or a partial attachment of the command line before the
compare, so it refuses it also when the tree and the attachments are equal to
the parent.

`--add-detached-metadata-string=ostrya.related=VALUE` gives the detached
metadata key `ostrya.related` a string value. The key is a port extension that
holds the supplements of the commit, and its value must be an `a(say)`
(`../en/format/extensions/related-commits.md`, "Related commits"). The port
refuses the option at exit 1 with ``error: related commits in ostrya.related of
commit <checksum>: type is `s`, not `a(say)` ``, and writes no object and no
ref. The refusal comes at the end of the command, after the signatures.

The five tree-source options carry seven divergences between them, and the walk
of a filesystem source carries the divergences its own paragraph states below.
`--consume` parts from the tool as its own paragraph states below. The
composition rule, the source list, the two type-change refusals, `--base`,
`--generate-sizes` over any source list, and the two tar options otherwise agree
with the tool over every form the cells and the tests hold, each accepted form
checked by the commit checksum and each refusal by its text (`cli-behavior.md`,
"CLI output formats", `commit`, and that file's "The tar import options").

The first is the source a command line naming neither `--tree` nor a positional
`PATH` states. The tool walks the current working directory; the port reads a
tar stream from standard input, which is the form it has carried since Phase 10.
`--tree=tar=-` and `--tree=tar=/dev/stdin`, the spellings the tool reaches
standard input by, are accepted by both and are how a script states the stdin
source in either. The port keeps its own default because an omitted argument
would otherwise walk and commit whatever directory the caller stands in. Two
consequences: `ostrya commit -b b --base=REV` with no source reads standard
input where `ostree commit -b b --base=REV` overlays the working directory on
the base, and `ostrya commit -b b` with standard input on a terminal waits for
that input where `ostree commit -b b` commits the working directory.
`--tree=dir=.` states the tool's default source in either implementation.

The second is the wording of an archive that opens and does not parse. An
archive that does not open reports `error: archive_read_open_filename: Failed to
open '<path>'` from both. Past that the two readers part: the tool reads
whatever libarchive detects -- uncompressed tar, `.tar.gz` by content, `newc`
cpio -- and reports `error: archive_read_open_filename: Unrecognized archive
format` for anything else and `error: archive_read_open_filename: Error reading
'<path>'` for a directory, where the port reads uncompressed tar alone and
reports the reader's own line under `error: i/o error:` for everything else.
Both exit 1 and write no commit.

The third is the expression `--tar-pathname-filter` compiles. Both
implementations compile it with PCRE2: the tool through GLib's `GRegex`, which
links the host's `libpcre2-8`, and the port through the `pcre2` crate, which
vendors PCRE2 10.46 and links it statically. One pattern reaches one engine
family, and the option parts from the tool in four places: the reason string in
a compile failure, the unit that same line's offset counts in, the exit path a
match-time refusal takes, and the PCRE2 version each side carries ("Scope of CLI
compatibility"). `../decisions.md`, "The expression engine of
`--tar-pathname-filter`", states why the port takes PCRE2. The cited test for
this option is `ostrya_cli::cli::commit_tar_pathname_filter_matches_the_tool` in
`crates/ostrya-cli/tests/cli.rs`.

Every construct the cited test states reaches the tool's commit checksum:
literal characters, `.`, the anchors `^`, `$`, `\A`, `\Z`, and `\z`, `\b` and
`\B`, `[...]` classes with ranges and negation, the POSIX class names in the
plain and the `[[:^alpha:]]` form, the `\d`, `\w`, `\s`, `\h`, `\R`, and `\N`
classes and their negations, the character escapes `\n`, `\t`, `\r`, `\f`, `\a`,
`\0`, `\101`, `\xHH`, and `\x{...}`, the Unicode property `\p{...}`, the
single-code-unit `\C`, capturing, non-capturing, named, atomic, and comment
groups, the duplicate-name flag `(?J)`, the literal span `\Q...\E`, the four
lookarounds, the match reset `\K`, alternation, the quantifiers `*`, `+`, `?`,
and `{n}` in greedy, lazy, and possessive form, the backreferences `\1` to `\9`
and `\g{1}`, recursion `(?R)`, a subroutine call `(?1)`, a conditional
`(?(1)a|b)`, a callout `(?C1)`, the backtracking verbs `(*SKIP)` and
`(*ACCEPT)`, the inline options `(?i)`, `(?s)`, `(?m)`, and `(?x)` at any
position, the inline-option group `(?i:...)`, and the start-of-pattern options
`(*UTF)`, `(*UCP)`, `(*NUL)`, `(*LIMIT_MATCH=N)`, `(*LF)`, `(*CRLF)`, and
`(*ANYCRLF)`. The value splits at its first comma, so an expression this option
carries holds no `{n,}`, `{n,m}`, or `{,m}` bound. `(?J)` is measured on both
halves of the value: the expression declares one name on two groups, and the
replacement reads that name back with `\g<name>`.

The compile options are recovered by observation, one probe per option: a
one-member archive committed under one expression, the committed member name
stating whether the expression matched.

- UTF is on. `^.` over the member `é.txt` consumes one character, and `\C`
  consumes one code unit, so it can split that character.
- UCP is on. `\d` matches `U+0663`, `^\w` and `[[:alpha:]]` match `é`, and `\s`
  matches `U+00A0`.
- The newline convention is `any`. A carriage return, a line feed, the pair, a
  vertical tab, a form feed, `U+0085`, `U+2028`, and `U+2029` each end a line,
  so `$` and `\Z` match before one final terminator, `(?m)^` matches after one
  inside a name, and `.` consumes none of them. `\z` matches at the end of the
  name alone.
- Caseless, dotall, extended, and multi-line matching are off, and each is
  reachable inline.

The port states UTF and UCP through the crate's builder. The crate states no
option for the newline convention, so the compiled pattern carries PCRE2's own
`(*ANY)` start-of-pattern option ahead of the value; a convention the value
states itself follows it and wins, in both implementations. The JIT is off in
the port: the interpreter and the JIT part in how they account the match limits
and not in what they match, and the tool's own use of it is not observable.

An empty match advances the splice past one whole character, which leaves that
character in the name, so `(?<=.)x*,Q` over the member `aébc` writes `aQéQbQcQ`
in both.

The replacement syntax is GLib's, which the port reads itself: `\0` to `\9`,
`\g<name>` and `\g<number>`, `\\`, the seven control escapes, and `$` as a
literal; a group the expression does not declare contributes nothing, a name
that `(?J)` puts on several groups resolves to the first of them, by number,
that the match set, and any other replacement escape is refused. A malformed
replacement ends the tool at exit 134 on an assertion whose printed message
names `ot-builtin-commit.c` and `handle_translate_pathname`;
`--tar-pathname-filter='.*,\q'` over any archive reaches it. The port reports
its own line at exit 1.

An expression neither engine compiles is refused by both at exit 1 with no
commit written, and both report `error: --tar-pathname-filter: Error while
compiling regular expression ‘<expression>’ at char N: <reason>`. The line parts
in two places.

The reason string is the first. GLib passes some of PCRE2's own reasons through
and rewords others. The reword set is wider than the five the cited test
compares:

- `[[:bogus:]]` reads `unknown POSIX class name` from both, character for
  character.
- `f{65536}` reads `number too big in {} quantifier` from both.
- `dir1((` reads `missing closing parenthesis` from the port and `missing
  terminating )` from the tool.
- `\q` reads `unrecognized character follows \` from the port and `unrecognised
  character following \` from the tool.
- `(*BOGUS)f` reads `(*VERB) not recognized or malformed` from the port and
  `(*VERB) not recognised` from the tool.

The offset `N` is the second. The port reports the code-unit offset PCRE2
answers, which is a byte offset for the 8-bit library. The tool reads the offset
from the PCRE2 the host links and counts it in characters, and the value follows
that PCRE2 version. With PCRE2 10.48 the tool reports char 2 for `\q`, and the
port, with its compiled-in PCRE2 10.46, reports char 1. The cited test compares
the port's line exactly and the tool's line exactly except for the offset
digits.

The port's offset is 10 for `[[:bogus:]]`, 7 for `f{65536}`, 6 for `dir1((`, 1
for `\q`, and 7 for `(*BOGUS)f`. A non-ASCII character ahead of the error point
adds the extra bytes it occupies to the port's offset. Each probe below carries
one error the list above already states, so the count rule is measured apart
from the error kind. The port's offset stands first, and the tool's offset with
PCRE2 10.48 stands second.

- `é\q` reads 3 and 3, and `éé\q` reads 5 and 4.
- The four-byte `U+1F600` ahead of `\q` reads 5 and 3.
- `é[[:bogus:]]` reads 12 and 11, `édir1((` reads 8 and 7, `éf{65536}` reads 9
  and 8, and `é(*BOGUS)f` reads 9 and 8.
- `ééédir1((` reads 12 and 9.

A match spends a step budget PCRE2 accounts. An expression that requires a
literal ends without spending it: `^(a+)+b` against a member name of 250 `a`
characters needs a `b` the name does not hold, so both answer at exit 0 and
write one commit. `(a+)+\d`, `(a+)+[0-9]`, and `(a|aa)+\d` require no literal
and reach the limit over that name. Both refuse, writing no object and no ref,
and the exit path is the difference: the port reports `error: tar:
--tar-pathname-filter: Error while matching regular expression ‘<expression>’:
match limit exceeded` at exit 1, and the tool ends on a GLib assertion at exit
134 whose printed message names `ot-builtin-commit.c` and
`handle_translate_pathname` and reads `Error while matching regular expression
<expression>: match limit exceeded (g-regex-error-quark, 3)`. A `\C` rewrite
that splits a character reaches the same pair of exit paths: the port stores a
pathname as text and reports `error: tar: --tar-pathname-filter: the rewritten
name of '<name>' is not valid UTF-8` at exit 1, and the tool's assertion reads
`bad offset into UTF string`.

The PCRE2 version is the last difference. The port carries the 10.46 the
`pcre2-sys` crate vendors, pinned to the vendored static build in
`.cargo/config.toml` so a host that installs `libpcre2-dev` cannot supply
another, and the tool carries whatever the host GLib links, which is 10.48 on
the host these probes ran on.

The fourth is a reference defect over a member the filter maps to the empty
string. A directory member mapped onto the empty string names the tree root in
both, which is what makes the prefix strip `^dir1/(.*)$,\1` work, and both write
the same commit for it. A regular file, a symlink, or a hardlink mapped onto the
empty string names the root as a file, and the shape of the archive decides what
reference build 2026.1 does with it. Each outcome below is reproducible under
`--tar-pathname-filter='.*,'`, which maps every member name onto the empty
string, over the archive shape named beside it.

- An archive that holds a directory member together with a regular file member
  or a symlink member commits at exit 0 and writes a dirtree holding an entry
  whose name is empty, which the tool's own `ls` then renders as a second `/`
  line. `dir1/` plus `dir1/file.txt`, `./` plus `./file.txt`, and `d/` plus `d/l
  -> f` each reach it.
- An archive that holds a hardlink member whose link target is also mapped onto
  the empty string aborts on an assertion whose printed message names
  `ostree-mutable-tree.c`, ends on SIGABRT at exit 134, and writes no ref.
  `a.txt` plus a hardlink `b.txt` reaches it, at the top level and inside a
  directory member alike. The link target decides the outcome: `^a\.txt$,`
  aborts and `^b\.txt$,` reports the empty tree.
- An archive that holds no directory member reports `error: Can't commit an
  empty tree` at exit 1. One regular file, one symlink, two regular files, and a
  regular file plus a symlink each reach it.

The aborting run prints the assertion twice, once on stderr behind a line
holding `**` and once on stdout behind `Bail out! `. The source file name in it
is the tool's own output:

```
OSTree:ERROR:src/libostree/ostree-mutable-tree.c:550:ostree_mutable_tree_walk: assertion failed (start < split_path->len): (0 < 0)
```

The port refuses the first such member at exit 1 and writes no commit. The
message names the entry kind: `error: tar: regular file entry has an empty
path`, and `symlink` and `hardlink` in place of `regular file` for those two
kinds. The archive's own root member is the empty string already, so an
expression that leaves it empty is a match on nothing and is not this case.

The fifth is the wording of an entry the tar reader refuses. Both refuse a
device node and a FIFO; the tool reports `error: Unsupported file type for path
"<name>"` and the port reports its own line under `error: tar:`. A member whose
parent no member names is refused by both with `error: No such file or
directory: <name>`. A member whose pathname or link target is not valid UTF-8 is
refused by both at exit 1, with standard output empty and no ref written. The
tool reports `error: Archive entry pathname is not valid UTF-8` for a pathname
and `error: Archive entry symlink target is not valid UTF-8` for a link target.
The port reports the error text of its tar reader under `error: i/o error:`:
`invalid utf8 in file path` for the ustar name, prefix, and link name fields,
and `invalid UTF-8` for a GNU long name and a pax `path` or `linkpath` record. A
symlink member whose size field is not 0 is refused by both at exit 1. The tool
reports `error: Damaged tar archive (bad header checksum)`, and the port reports
`error: i/o error: symlink entry has a non-zero size`.

A file member that lands where an earlier member made a directory is refused by
both at exit 1, with no commit written and with the same message body, `Can't
replace directory with file: <name>`. The tool prefixes the frames its importer
unwound through, and which frames those are depends on the member: a regular
file or a symlink carries `ostree-tar: Failed to handle file: ostree-tar: Failed
to import file:`, and a hardlink placed after its group's first member carries
`ostree-tar: Processing deferred hardlink <first member>: Failed to replace
file:`. The port places each member as it reads it and holds no deferred pass,
so it reports the body alone and reproduces neither chain. The collision needs
no `--tar-pathname-filter`: an archive holding a directory member and a file
member of one name reaches it, and so does a rewrite that maps two members onto
one name. The same collision between two `dir=` sources carries the bare body
from both.

The other direction is a reference defect. A directory member that lands where
an earlier member made a file loses the tool's error and aborts it at exit 134
on an assertion whose printed message names `ot-main.c` and reads `ostree_run:
assertion failed: (success || error)`. An archive holding a file member `f` and
a directory member `x/`, committed under `--tar-pathname-filter='^x/$,f'`,
reaches it. The port reports `error: Can't replace file with directory: <name>`
at exit 1 and writes no commit.

The sixth is the `--table-output` counters over a `ref` source that is not the
first source in the list. The tool counts that source's content objects into
`Content Total` and the port does not, so `--tree=tar=a.tar --tree=ref=only1`
reports `Content Total: 4` from the tool and `3` from the port. A `ref` source
that opens the list reports `0` content objects from both and one metadata
object from the tool against the port's two, the tool assigning the whole tree
wholesale where the port reads the root's entries. Those two counts belong to a
run that reads the root alone. The tool counts into both totals the objects the
source contributes wherever it reads them, and `--generate-sizes` makes it read
the whole tree, so under that option `Metadata Total` and `Content Total` rise
with the source tree's object count and reach the counts a fresh commit of that
tree reports: `3` and `4` over a tree of one directory and four regular files,
and `9` and `7` over a tree of four directories and seven regular files. The
port reports `2` and `0` over each. The commit checksum, `Metadata Written`,
`Content Written`, `Content Cache Hits`, and `Content Bytes Written` agree in
every case; the counters are the only difference, and no cell states the
combination.

The seventh is the wording of a filesystem entry whose name holds a byte that is
not valid UTF-8. Both refuse the commit at exit 1, with standard output empty
and no ref written. The tool reports `error: Invalid UTF-8 in filename <name>`,
the name carrying the replacement character where the invalid byte stands, and
the port reports `error: invalid format: directory entry name is not valid
UTF-8`. The refusal stands ahead of the walk callbacks in both, so a
`--skip-list` or a `--statoverride` path that spells the replacement character
reaches no such entry: each control file holds UTF-8 alone and the walk compares
a control-file path against the walk path by bytes.

Two wordings the port reproduces here are the tool's own C-library shape:
`opendir(<path>): <reason>` for a `dir=` source or a positional `PATH` that does
not open, and `archive_read_open_filename: Failed to open '<path>'` for a `tar=`
source. Both implementations open a `dir=` source no-follow, so a symlink naming
a directory is `Not a directory` in both.

A missing parent that `--tar-autocreate-parents` creates for a hardlink member
takes the owner `0:0` in the port (`TarImportOptions::autocreate_parents` in
`crates/ostrya/src/tar.rs`). No observation of the tool covers a hardlink member
that creates a parent, so this case is not counted among the seven above
(`cli-behavior.md`, "The tar import options").

Not observed: the xattrs that the tool records under `--canonical-permissions`
over a `tar=` source. No observation of the tool covers an archive that carries
xattrs under the option, so this case is not counted among the seven above. The
port keeps the xattrs that the archive carries under the option (`shape` in
`crates/ostrya/src/tar.rs`). Over a filesystem walk, both record no xattrs under
the option (`../en/format/commit-modifier.md`, "Canonical permissions").

Three outcomes of a `tar=` source part, and none is counted among the seven
above (`../en/format/tar.md`, "The tar import"):

- a member whose user name or group name is not valid UTF-8. The tool imports it
  at exit 0, and the name has no effect on the tree. The port refuses the commit
  with `error: i/o error: invalid UTF-8` at exit 1 and writes no object and no
  ref. The tar reader of the port decodes each name as text, and the import gets
  no member from it. Not observed: a pax `atime`, `ctime`, `mtime`, `size`,
  `uid`, or `gid` record that is not valid UTF-8. The port refuses it with the
  same line;
- a member with two `SCHILY.xattr.<name>` records of the same name. The tool
  stores both values. The port stores the value of the last record alone, so the
  two write different file objects and different commit checksums. The tar
  reader of the port keeps one value for each name, so the import does not get
  the first record. No matrix cell states the case;
- an archive with a pax global header (typeflag `g`). The tool ignores the
  global header. The port gives its `uid`, `gid`, and `SCHILY.xattr.<name>`
  records to each member that follows it, and a record of the member replaces
  the global record of the same name. So the two write different file objects,
  dirmeta objects, and commit checksums when the global header holds one of
  these records. A global `path`, `linkpath`, or `size` record has no effect in
  either. A global `mtime`, `atime`, `ctime`, `uname`, or `gname` record has no
  effect on the tree of the port. No matrix cell states the case.

`--consume` removes the sources at a different step, and this is not counted
among the seven above. The tool removes each entry of a `dir=` source when the
walk reads it, before the commit object and the ref (`cli-behavior.md`, "CLI
output formats", `commit`). The port walks each source and does not change it.
After the commit and the refs are written and the output is printed, the port
removes each `dir=` source and the positional `PATH`, in order, with all entries
in it. A run that writes the commit gives the same result in both: the source is
gone, or it is an empty directory when the path text is exactly `.`
(`commit_consume_matches_the_tool` in `crates/ostrya-cli/tests/cli.rs`). These
outcomes part:

- A run that fails after the walk, for example over a timestamp that does not
  parse, a branch name that is not valid, or a later source that does not open.
  The tool leaves the removed entries removed. The port leaves each source in
  place. Neither writes a commit or a ref
  (`commit_consume_keeps_the_source_when_the_run_fails`).
- A path whose last component is `.` and whose text is not exactly `.`, for
  example `./` or `a/.`. The tool reports `error: unlinkat(./): Invalid
  argument` for `./` at exit 1 and writes no commit. The port writes the commit,
  removes the contents, and keeps the directory
  (`commit_consume_keeps_a_directory_spelled_dot`). Not observed: `a/.` in the
  tool.
- A removal that fails. The tool reports `error: unlinkat(<name>): <reason>` at
  exit 1 and writes no commit. The port keeps the commit and the refs, prints
  its output, reports `error: <path>: unlinkat(<name>): <reason>`, removes the
  other sources, and exits 1
  (`commit_consume_reports_a_failed_removal_and_removes_the_other_sources`).
- A run under `--skip-if-unchanged` that writes no commit. The port removes no
  source (`commit_consume_with_skip_if_unchanged_keeps_the_source`). Not
  observed: the tool in this case.
- A path that `--skip-list` names. The tool removes it with the rest of the
  source. The port does not open or remove it, and it keeps each directory that
  holds it, the source directory included. Both write the same commit
  (`commit_consume_matches_the_tool`,
  `commit_consume_keeps_the_entries_that_the_skip_list_names`, and
  `commit_consume_keeps_a_deep_skipped_tree`). A skip list that holds `/` keeps
  the whole source in the port
  (`commit_consume_keeps_the_source_under_a_pruned_walk_root_with_base`).

The walk of a filesystem source carries divergences apart from the seven above:
the wording of each refusal of an entry, and one outcome. The walk reads each
entry with `fstatat` and checks its type ahead of `--skip-list` in both
implementations, and it opens an entry and reads its xattrs only after the skip
list keeps it (`cli-behavior.md`, "CLI output formats", `commit`, "The walk of a
filesystem source"). Both refuse a fifo and a unix socket at exit 1, with no
object and no ref, and a skip list that names the entry does not prevent the
refusal. Both refuse a regular file or a directory that does not open, and an
entry of a directory at mode 0644, whose `fstatat` fails. The wording parts: the
tool names the entry and the call, as in `openat(<name>): Permission denied`,
`opendir(<name>): Permission denied`, `fstatat(<name>): Permission denied`, and
`Not a regular file or symlink: <name>`, and the port reports `i/o error:
Permission denied (os error 13)` and `unsupported: unsupported file type for
entry "<name>"`. The walk root that does not open reads `opendir(<path>):
Permission denied` in both. Observed with `ostree` 2026.1 as uid 1000 in
`archive`, `bare`, `bare-user`, and `bare-user-only`. A skip list that names a
regular file or a directory that does not open gives a commit at exit 0 in both,
with the same commit checksum, with and without `--no-xattrs`. The checked
entries are a file at mode 0000, an empty file at mode 0000, a file at mode
0200, a directory at mode 0000, a directory at mode 0311, and a directory at
mode 0644, in `archive`, `bare-user`, and `bare-user-only`
(`commit_skip_list_of_an_entry_that_does_not_open_matches_the_tool`). One
outcome parts:

- a symlink whose target is not valid UTF-8. The tool commits it at exit 0,
  writes GLib criticals to standard error, two in `archive` and one in `bare`,
  `bare-user`, and `bare-user-only`, and hashes the target as the literal string
  `[Invalid UTF-8]`, so the commit checksum stands for a target the source does
  not hold. In `archive` the stored object holds that string, and in the other
  three modes it holds the original target bytes. The port refuses the commit
  with `error: invalid format: symlink target is not valid UTF-8` at exit 1 and
  writes no object and no ref. This is the rule "refuse rather than
  reinterpret": the file header stores the target as a GVariant string, and the
  port does not store a value of its own in place of the target. No matrix cell
  states the case.

The port reads the `fstatat` and checks the type of each entry of a directory
before it opens the first entry or enters a subdirectory. The walk of the tool
does all steps for one entry, and enters a subdirectory when it reaches it
(`cli-behavior.md`, "CLI output formats", `commit`, "The walk of a filesystem
source"). The port opens the entries in the order of the walk of the tool. So
over a tree with more than one failing entry, the two can report different
entries only where an `fstatat` failure or a type refusal is one of them. The
port reports an entry that does not open with `error: i/o error: <reason> (os
error <n>)`, which names no path.

The one divergence the four Phase 17c options carry sits at the values
`--timestamp` takes. The tool reads a date with a full natural-language reader:
`@SECONDS` since the epoch, an absolute date and time with or without a UTC
offset (a value without one naming the tool's own local time), a ctime-style
rendering, a relative expression such as `now` or `yesterday`, and an empty
value (today's midnight). The port reads two of those forms -- `@SECONDS`, and
an absolute date and time carrying `Z` or `±HH[:MM]` -- because the rest need a
time-zone database or a natural-language date reader. A value the port does not
hold reports `error: Could not parse '<value>'` and exit 1, which is the tool's
own text for a value neither holds, so the two part on acceptance and not on
wording. Both refuse a bare count of seconds (`--timestamp=1234567890`), the `@`
being what states one. Each accepted form was checked against the tool by commit
checksum, the pre-epoch `@-1` and the leap day among them.

The two Phase 17f options carry four divergences between them. One of the four
parts on the text of a parse refusal; none parts on the set of values either
reader accepts, on the checksum a commit reaches, or on the seven
`--table-output` lines. The first is the order in which two refusable option
values are read. Both implementations refuse a `--fsync` value neither reader
holds with `error: Invalid boolean argument '<value>'` at exit 1, and both
refuse it in the same step: while the options are read, ahead of the repository,
ahead of the branch check of `-b` and `--orphan`, ahead of the tree, and ahead
of the timestamp (`cli-behavior.md`, "CLI output formats", `commit`, "Fault
order"). Inside that step the tool reads the options in command-line order,
where the port reads `--owner-uid`, then `--owner-gid`, then `--fsync`. One
refusable value alone parts the two nowhere; two on one command line report the
tool's leftmost and the port's fixed first, so `commit --fsync=on
--owner-uid=abc` reports the fsync value from the tool and the id from the port.

The second is `--disable-fsync`, which `commit --help` does not list and which
the tool accepts there as `--fsync=false`. The port implements the documented
`--fsync=POLICY` alone, that being the option this file listed as missing. The
scope was chosen with the alias observed. `ostrya commit --disable-fsync`
reports `error: unexpected argument '--disable-fsync' found` from `clap` and
exits 1, where the tool commits. The valueless spelling stays with `pull` and
`pull-local`, which document it (`cli-behavior.md`, "The fsync vocabulary",
"Spellings per command").

The third is a reference defect that no cell states. `--table-output` beside
`--skip-if-unchanged` over an unchanged tree prints uninitialized counters from
the tool, at exit 0 with standard error empty. The `Commit:` line names the
unchanged parent and is correct, and `Content Total` and `Content Written` are
zero. The four other counters carry values the run did not produce. `Metadata
Total` and `Metadata Written` hold a different value on every run. `Content
Cache Hits` and `Content Bytes Written` hold one value each across runs: 58 and
3365424192 over five runs of one archive repository over one tree, and the same
two values over a second `bare-user` repository and a second tree, so a cell
pinning them would state a property of the host and of the build. The
combination is excluded from the matrix for that reason. The port prints the
same seven lines with the parent's checksum and zero for each of the six
counters, which is the count of the work a skipped run did and is the same text
on every run.

The fourth is the wording when `--fsync` ends the command line, with no word
after it to take as its value:

```
$ ostree commit -b c -s x --fsync
error: Missing argument for --fsync
$ ostrya commit -b c -s x --fsync
error: a value is required for '--fsync <POLICY>' but none was supplied
```

Both exit 1. This is `clap`'s own text for a missing option value, which every
valued option of the port reports, `--timestamp` among them, so the divergence
belongs to the parser and not to `--fsync`.

The count of sync calls a policy-on commit makes is not among the four. The two
resolve the same policy from the same inputs -- the configured `[core] fsync`
narrowed by the option value, so a repository configured off syncs nothing under
`--fsync=true` -- and both then sync the objects, the publication, and the ref.
The port issues one call more over corpus `C0`, an eight-object commit, syncing
the directory holding the ref beside the ref file (`cli-behavior.md`, "The fsync
vocabulary", "Sync counts of a commit"). One commit with the branch `main`
issues 11 sync calls in the tool and 12 in the port. The extra call is the
`fsync` of `refs/heads` (`commit_fsync_policy_controls_the_syscalls` and
`commit_syncs_every_created_ref_directory` in `crates/ostrya-cli/tests/cli.rs`).
The tool syncs the temp file of the ref with `fdatasync`, and the port syncs it
with `fsync`. This changes the kind of one call, and not the count.

Under `[core] per-object-fsync=true`, one commit of corpus `C0` issues 15 sync
calls in the tool and 16 in the port in `archive` and in `bare-user`. In `bare`
it issues 14 in the tool and 15 in the port. The extra call is the same `fsync`
of `refs/heads` (`commit_per_object_fsync_syncs_content_objects_alone`).

The port runs `fsync` on the directory that holds a ref after it renames a ref
file or an alias link over the ref name, and after it removes a ref. A write
that creates directories for a ref name with `/` also syncs the directory that
holds each created directory, at once, from the top down. So a commit of `a/b/c`
into an empty `refs/heads` syncs `refs/heads`, then `refs/heads/a`, and after
the rename `refs/heads/a/b`. One transaction that creates two directories under
one parent syncs that parent two times: a `pull-local` of `x/1` and `y/1` into
an empty `refs/heads` syncs `refs/heads` two times, and then `refs/heads/x` and
`refs/heads/y`. The tool syncs no directory in a ref write, an alias write, or a
ref removal. In the port, the name that a completed ref operation created or
removed survives a crash, and so does the content of the file. No published byte
differs, and `fsync=false` turns off these syncs in the port.
`../en/format/object-store-layout.md`, "Ref durability", states the rule of each
side.

The nine Phase 17f options that carry the message, the metadata, and the ref
bindings agree with the tool over every form the cells and the unit tests hold.
Each accepted form was checked against the tool by commit checksum, which is
what the subject, the body, the metadata dict, and that dict's entry order all
reach, and each refusal by its text (`cli-behavior.md`, "CLI output formats",
`commit`). The set covered: the body forms and their five refusals; the editor's
template bytes, its file mode, its environment precedence, its shell-command
handling, its place in the fault order, the twenty-three message-parse cases,
and the two refusals; the editing session, which holds no repository lock in
either implementation, so an exclusive operation on the same repository runs
while the message is being written; the `--keep-metadata` parent rules and its
two refusals; the detached dict's own bytes; and the binding sort, the names it
applies no rule to, and the collapse `--no-bindings` makes.

`--add-metadata` carries the GVariant text reader, which was measured apart from
the cells by giving both implementations the same 776 distinct value texts and
comparing the commit checksum for an accepted one and the exact standard-error
line and exit status for a refused one. 749 of the 776 agree. The 366 values
both accept were then read back in four modes -- `--raw`, `-B --raw`,
`--print-metadata-key`, and `-B --print-metadata-key` -- 1464 comparisons of
which 1416 agree. The first two classes below come from the 776 value texts. The
last two come from the read-back of the 366 values. Both sets of differences
fall in four classes:

- A `\u` or `\U` escape that names a surrogate or a code point past U+10FFFF.
  The tool accepts it and builds a string that is not UTF-8. It then prints
  `GLib-CRITICAL **: g_variant_new_string(): requires valid UTF-8`, aborts with
  a signal, and writes no commit. `'\uD800'` and `'\U00110000'` both give this
  result. The port refuses the escape with `3-7:invalid 4-character unicode
  escape` and `3-11:invalid 8-character unicode escape`, at exit 1.
- The offset of the nesting refusal. For `[`, `(`, and `{`, both implementations
  name the token at level 128. For `<`, `just`, a type keyword, and a `@`
  declaration, the tool prints an offset with no relation to the text. The
  offset is `18446646599957580430` for one input and `18446642783772371598` for
  another, so the value is not reproducible. The port names the token as it does
  for the brackets. The reason text and the exit status are the same in both.
- A string that holds a code point that GLib does not count as printable: an
  unassigned code point, a non-character, or a control. The tool prints it as a
  `\uXXXX` or `\UXXXXXXXX` escape, and the port prints the character itself. A
  run of the tool records `'\uffff'`, `'\ud7ff'`, and `'\U0010ffff'`. Both store
  the same bytes, so the commit checksum agrees. The difference is in the
  printed text alone.
- The deepest nesting that the two carry through a commit. The codec of the port
  holds a value-depth budget of 128 levels, counted from the commit object. The
  tool counts from the metadata value. With `--add-metadata=k=` and an array
  nested to each depth, the results are:
  - Through 123, the two write the same commit and read the same text back.
  - At 124 and 125, the commits agree and the read-back differs. The tool prints
    `()` for the value. The port prints the value at 124, and reports `error:
    gvariant: container nesting exceeds the supported depth` at 125.
  - At 126 and 127, the tool writes the commit, and the port reports that same
    line at exit 1.
  - At 128 and more, both readers refuse in the same words.

A `\u` or `\U` escape naming U+0000 is refused by both in the same words and at
the same offset, and the cells cover it in a string, an object path, a
signature, a dictionary key, an array, a variant, a maybe and a tuple. A raw NUL
byte in a string literal is refused by the port alone; the tool takes its value
through `argv`, which carries no NUL, so the case reaches no cell. A fifth class
stands at the subnormal rule:

- A decimal literal that states a subnormal exactly. The tool stores it and the
  port refuses it with `number too big for any type` at exit 1. The exact
  decimal form of a subnormal needs at least 716 significant digits, the
  shortest being the form of 2**-1023, so a literal any shorter rounds to its
  subnormal and both refuse it. The exact forms of 2**-1074 (751 digits),
  2**-1023 (716 digits), and 3 * 2**-1074 (752 digits) were each given to both
  implementations: the tool wrote the commit at exit 0 and the port refused. A
  hexadecimal body states its value in binary, so the port keeps the subnormal
  such a body states exactly and the two agree there. The port does not
  reproduce the decimal case because deciding it needs an exact comparison
  between the decimal literal and the binary value the reader does not carry,
  and refusing keeps it from storing a value of its own (`CLAUDE.md`, "CLI
  compatibility is functional, not literal").

The hexadecimal double reader was measured the same way with a further 1140
value texts: 400 random hexadecimal bodies over the whole exponent range, 530
across the subnormal edge and the overflow edge, and 210 decimal bodies. All
1140 agree, 889 accepted values by commit checksum and 251 refusals by text and
exit status.

Two further divergences sit outside that reader:

- `-F/--body-file` reads at most 128 mebibytes in the port and the whole file in
  the tool. A file past that reports `error: Commit body larger than 134217728
  bytes` at exit 1 where the tool writes the commit. Such a commit is a metadata
  object no reader in the port would load back, so no repository either
  implementation can read reaches the difference (`CLAUDE.md`, "Working
  conventions", which bars an unbounded read).
- The `-e/--editor` file is read back under the same 128-mebibyte bound, the
  editor being free to leave any bytes in it. A file past that reports `error:
  Commit message larger than 134217728 bytes` at exit 1 where the tool writes
  the commit. A file of exactly 134217728 bytes is accepted by both and reaches
  one commit checksum. No cell reaches the bound; the boundary is held by
  `commit_editor_file_is_capped`, which the normal suite skips and `cargo test
  -p ostrya-cli --test cli -- --ignored` runs.

A tree path that does not open reports `error: opendir(<path>): <reason>` from
both, at the same step: after the editor has run, after `--base` resolves, and
before the timestamp is read.

The six Phase 17f options that shape the filesystem walk -- `--statoverride`,
`--skip-list`, `--mode-ro-executables`, `--skip-if-unchanged`,
`--link-checkout-speedup`, and `-I/--devino-canonical` -- agree with the tool
over every form the cells and the tests hold, less the spend rule and the
compare of the attachments below. The file formats, the mode arithmetic, the
ordering against the other mode modifiers, the unmatched-entry checks, and the
skip path's output and exit status are recorded in `cli-behavior.md`, "CLI
output formats", `commit`; the devino rules are in
`../en/format/commit-modifier.md`, "Commit modifier: canonical permissions,
consume, and devino". The declared ids and the fsync policy are read and the
repository opened first. Both control files are read next, ahead of everything
else `commit` does, the statoverride file first, and each reports a path it
cannot open as `error: openat(<path>): <reason>`, a directory as
`error: Is a directory`, and a byte that is not UTF-8 or is NUL as
`error: Invalid UTF-8`. Every form both implementations accept was checked
against the tool by commit checksum, over `archive`, `bare-user`, and `bare` for
the two devino options; the two mode-field classes below are the forms one
accepts and the other does not. Ten divergences stand:

- The order of the `Unmatched statoverride path:` and `Unmatched skip-list
  path:` lines. The tool emits them in a hash order: a file holding `/z1 /a2 /m3
  /b4 /y5` reports `/z1 /a2 /b4 /m3 /y5`. The port emits them in the order the
  file first names each path. Both emit one line per unmatched path, then the
  same summary line, at exit 1 with standard output empty, so the two agree on
  the set and part on the sequence.
- The mode a `--statoverride` value naming a file type the object model does not
  hold lands on. The rule both apply is `(mode & S_IFMT) | value` for an `=`
  entry and `mode | value` otherwise, so a value carrying bits inside the
  file-type field renames the type the mode holds. The class has three arms and
  the two implementations part on two of them, in the same direction: the tool
  writes the renamed mode and the port refuses it.
  - Over a regular file. `=8192` gives mode `0o120000`, a symlink type, and one
    commit checksum for both, an object the tool then renders as a symlink with
    an empty target. Any other renamed type parts: `=4096` gives `0o110000` and
    `=-1` gives `0xffffffff`, which the tool writes at exit 0 in an `archive`
    repository (its own `ls` then refuses the object with `Corrupted archive
    file; invalid mode 36864`) and which aborts it on a signal in a `bare-user`
    one, where the port refuses with `error: invalid file header: mode is not a
    regular file or symlink` at exit 1 in every mode.
  - Over a symlink. A value whose file-type bits land inside `0o120000` leaves a
    symlink and the two agree: `=32768` and `=8192` both give `l00000`, `=33261`
    gives `l00755`, and `=448` gives `l00700`. `=4096` gives `0o130000` and both
    `=16384` and `=49152` give `0o160000`, which the tool writes at exit 0 (its
    own `ls` then refuses the object with `Corrupted archive file; invalid mode
    45056` and `57344`) and which the port refuses with the same `invalid file
    header` line at exit 1.
  - Over a directory, the walk root included. Both refuse at exit 1 and word it
    differently: the tool `error: Invalid directory metadata mode <decimal>; not
    a directory` and the port `error: invalid dirmeta: mode is not a directory
    mode`, checked over `=33261`, `=32768`, `=4096`, `=8192`, `=40960`, and
    `=49152` against `/dir1` and against `/`. Beside `--canonical-permissions`
    the class collapses for the two arms the reduction reaches: the reduction
    records the file type the walk found, so the regular-file and directory arms
    reach the same commit in both, and the symlink arm, which the reduction
    leaves alone, still parts. Values in `0..=07777`, `0o100000 | perm` over a
    regular file, and `0o120000 | perm` over any entry reach the same bytes in
    both.
- The mode field of a `--statoverride` entry. The tool reads it through a C
  `double` reader and the port reads the leading decimal run. Over a 0644 file,
  both exit 0 and land on different commits for `0x1ff` and `0X1FF` (tool
  `-00777`, port `-00644`), `0x10` (`-00664` against `-00644`), `1e3` (`-01754`
  against `-00645`), `2e1` (`-00664` against `-00646`), `.7e3` (`-01674` against
  `-00644`), and `inf`, `nan`, `-inf`, `1e100`, and `4294967296`, which the tool
  turns into `0x80000000` for a mode of `-020000000644` where the port leaves
  the mode alone. `4294967295` is the one member of the class the port refuses,
  through the type-renaming rule above. Every form the documented format states
  -- a mode in decimal, with or without a sign or leading zeros -- agrees, and a
  field holding no digit is the value zero in both. The port does not reproduce
  the reader because the forms it takes sit outside the documented format and
  its out-of-range conversion is platform-defined.
- Either control file is read to at most 128 mebibytes in the port and whole in
  the tool. A file past that reports `error: Control file larger than 134217728
  bytes` at exit 1, the same bound and the same shape `-F/--body-file` takes
  above (`CLAUDE.md`, "Working conventions", which bars an unbounded read). No
  cell reaches the bound.
- `--skip-if-unchanged` beside `--parent=<a commit the repository does not
  hold>`. The tool ends on a signal, exit 139, with standard error empty; the
  port reports `error: object not found: Commit <checksum>` at exit 1. Without
  `--skip-if-unchanged` the two agree, both writing a commit that names the
  absent parent at exit 0.
- The wording when a content object cannot be written. `--owner-uid`,
  `--owner-gid`, and `--canonical-permissions` against a `bare` repository
  record the ownership on the inode, which a non-root user cannot set: the tool
  reports `error: Writing content object: fchown: Operation not permitted`, or
  the same line naming `fchownat`, and the port reports `error: i/o error:
  Operation not permitted (os error 1)`, both at exit
  1. `-I` masks the failure in both, no content object being written for a
     source file the cache resolves, so the same command line succeeds under
     `-I` and fails under `--link-checkout-speedup` and under neither.
- The work a root-pruning skip list still reaches. A skip list holding `/`
  prunes the walk root, so the port opens each source and reads none of it. With
  no `--base` the pruned walk leaves nothing to commit, so over a `dir=` source
  that opens and over a well-formed archive both report `error: Can't commit an
  empty tree` at exit 1. With `--base` the base is the whole tree and both write
  the same commit. The tool carries two further steps under the pruned walk, and
  the port carries neither:
  - Beside `--consume` the tool attempts the source removal. Over an empty
    source directory it removes the directory and reports the empty tree, where
    the port reports the empty tree and leaves the directory in place. Over a
    source directory holding one regular file the removal fails and the tool
    reports `error: unlinkat(<path>): Directory not empty`, where the port
    reports the empty tree; both leave the tree and its content in place. Under
    `--base` the port writes the commit the base states and keeps the whole
    source, because its removal keeps each path the skip list names
    (`commit_consume_keeps_the_source_under_a_pruned_walk_root_with_base`),
    where the tool attempts the removal of the source directory alone.
  - Over `--tree=tar=<path>` the tool reads the stream, the archive format being
    detected only by the read the pruned walk skips. A file that is not an
    archive reports `error: archive_read_open_filename: Unrecognized archive
    format`, where the port reports the empty tree. Under `--base` the same file
    refuses the tool at exit 1 and the port writes the commit the base states at
    exit 0, which is the one arm where a root-pruning skip list parts the two on
    what reaches the repository. With no `--base` both exit 1 in every arm and
    neither writes an object or a ref.
- A `--skip-list` entry is spend-once in the tool and reaches every source in
  the port. Over `--skip-list=/f.txt --tree=dir=A --tree=dir=B` the tool prunes
  the path from `A` alone; the port prunes it from both. With a directory in
  place of the file the port reports `error: No such file or directory: dir1` at
  exit 1 where the tool commits at exit 0.
- `--table-output` beside `--skip-if-unchanged`, recorded with the `--fsync`
  divergences above.
- The compare of the attachments under `--skip-if-unchanged`, recorded with the
  attachment options above. Over an equal tree, the tool skips the commit. The
  port writes a commit if its attachments are different from the attachments of
  the parent.

`--statoverride=` and `--skip-list=` with an empty value belong to the parser
class the `--fsync` note above records: `clap` reports `error: a value is
required for '--statoverride <PATH>' but none was supplied` where the tool takes
the empty path to `openat` and reports `error: openat(): No such file or
directory`. Both exit 1 and write nothing. Every valued option of the port
reports that line, so the difference is the parser's and not these options'.

The claim that neither devino option changes a commit's checksum holds in twelve
of the fourteen checkout variants across the three repository modes, and fails
in two: a `bare-user` repository checked out with `-U`, with or without `-H`.
That checkout hardlinks the stored objects, which carry the repository's own
`user.ostreemeta` xattr, and the plain walk reads it as a real xattr of the
source file and commits it. There the plain commit is the outlier and the
flagged one is the faithful result; `--no-xattrs` on the plain walk reaches a
third checksum. The two implementations agree on all four commits over that
variant, so what parts is the flagged commit from the unflagged one and not one
implementation from the other. Three of the fourteen variants are checkouts both
implementations refuse under `-H`, which the "checkout" paragraph below states;
the eleven both perform were compared, and the two implementations agree on
every one.

The fs-verity seal of a content object whose logical mode has no owner-write bit
(0444, 0555, or 0400) parts the two on `commit`, in a repository that holds
`[ex-integrity] fsverity=yes`. `FS_IOC_ENABLE_VERITY` needs write permission on
the inode, and a writer without `CAP_DAC_OVERRIDE` has that permission only
before the logical mode goes on. The tool applies the logical mode before the
seal, so an unprivileged writer gets `EACCES` and the write fails:

```
error: Writing content object: fsverity: ioctl(FS_IOC_ENABLE_VERITY): Permission denied
```

The port seals before it applies the logical mode and the owner, and writes the
object: the bytes, the inode mode, the owner, and the xattrs that the tool
writes where its write succeeds, as root. With `fsverity=maybe` the port seals
these objects, and the tool ignores each enable failure under `maybe`.
`../en/format/fs-verity.md`, "Write path: fs-verity", gives the write order of
each. The port gives no value a meaning of its own here, so the refusal rule of
"Scope of CLI compatibility" does not apply.

Two wordings the port reproduces are the tool's own and read as defects. The
first is the editor-failure line, which carries no separator between the closing
quote and the reason: `error: There was a problem with the editor
'<EDITOR>'Child process exited with code <N>`. The second is the
`--keep-metadata` missing-parent line, `error: Either --branch or --parent must
be specified when using --keep-metadata`, which is issued whenever the resolved
parent is absent, `--branch` having been given among those cases.

One `commit` divergence sits at the values `--parent` takes, the parenting
behavior itself being shared (`cli-behavior.md`, "CLI output formats", `commit`,
"The parent"). The tool reads the value with a reader that takes a 64-character
lowercase checksum or the literal `none`, and the port resolves any revision
there, which is a superset of that syntax like the leading `--repo` form above.
Each side refuses what it cannot read, at exit 1, writing nothing:

- an abbreviated checksum and a refspec report `error: Invalid rev <value>` from
  the tool, where the port resolves both. A refspec naming a ref, and an
  abbreviated checksum naming one commit, each reach the parent field; one
  naming nothing reports `error: Refspec '<value>' not found`, and a prefix more
  than one commit carries reports `error: Refspec <value> not unique`. The tool
  refuses every one of those values at this site alone: it resolves an
  abbreviated checksum wherever else a revision is taken
  (`../en/format/object-store-layout.md`, "Abbreviated checksums"), so
  `--parent` is the narrower reader and not the narrower rule;
- an empty value reports `error: Invalid rev ` from the tool and `error: Invalid
  refspec ` from the port, the one refusal at this site the port words with its
  refspec validator;
- a non-lowercase rendering reports `error: Invalid character '<byte>' in rev
  '<value>'` from the tool, naming the first byte it refuses by decimal value,
  where the port reads a 64-character uppercase name as a refspec and reports
  `error: Refspec '<value>' not found`. `--parent=NONE` parts the two the same
  way, the literal being lowercase in both;
- an ancestry suffix reports the base alone, `--parent=<checksum>^` giving
  `error: Invalid rev <checksum>` from the tool, where the port walks it and
  carries the resolution wording every subcommand taking a revision gives, so
  the ancestry of a root commit reports `error: Commit <checksum> has no
  parent`.

A second `commit` divergence sits beside the branch-name guard both
implementations carry: `commit -b <64 lowercase hex>` is refused in the same
words at the same step (`../en/format/object-store-layout.md`, "Branch names no
revision reaches"), and what each leaves behind differs. The tool writes the
tree and the commit object before it reads the branch name, so the refusal
leaves them in `objects/` -- seven loose objects for corpus `C0` in mode `bare`,
the commit among them, which its own `fsck` then validates -- where the port
publishes a transaction's objects at commit and therefore publishes none.
Neither writes a ref, so the refs tree is the oracle the two share and
`inventory` is no oracle for that cell. The two faults that stand ahead of the
guard are worded per implementation as well: an unresolvable `--parent` reports
the pair above, and a tree path that does not open reports `error:
opendir(<path>): No such file or directory` from the tool and `error: i/o error:
No such file or directory (os error 2)` from the port. Two boundaries the guard
does not cross, for the sub-phases that land the options they belong to:
`--bind-ref=<64 lowercase hex>` writes that name into the commit's
`ostree.ref-binding` metadata at exit 0, so the tool guards the ref it writes
and not the name it records, and `pull-local` reaches no name rule at all --
against a source holding a ref of that shape it reports `error: Importing
<name>.commit: linkat: No such file or directory`, reading the ref name as a
checksum, with the ref named and with every ref pulled. The port reads a named
ref of that shape as a checksum and refuses it at exit 1, and copies the ref
when every ref is pulled. Such a source arrives by an out-of-band write alone
once the guard is in place.

A third `commit` divergence sits at the branch name ending in `^`, which
resolution reads as ancestry (`../en/format/object-store-layout.md`, "Branch
names no revision reaches"). Both implementations refuse it, neither writes a
ref, and neither publishes an object; the words and the step part. The ref-name
rule refuses the name, so the port refuses at the ref write, after the tree is
read, with `Invalid refspec <name>`, one message for every base. A tree error
such as a path that does not open can come first. The tool reads the branch name
as a revision ahead of the tree and reports that walk: `Invalid refspec <name>`
where the base resolves to a commit holding a parent, `Commit <checksum> has no
parent` where it resolves to a root commit, and a SIGSEGV where the base names
no ref. That crash site is a second one beside the `refs --create=NEWREF` site
"P1" records, and `commit -b 'main^'` and `commit -b 'a^^'` both reach it. An
empty base is the zero-length case of the abbreviated-checksum scan, and the
count that decides it is of commits: against a repository holding no commit `-b
'^'` reports `Invalid refspec `, naming the base it split off, and against one
holding a single commit the base resolves to that root commit, so the walk
reports `Commit <checksum> has no parent`. Reading the name ahead of the tree
also moves one fault order: a tree path that does not open is reported by the
port, which reads the tree first, and never reached by the tool.

The guard is what keeps a ref of that shape out of a repository the port writes.
Where one stands, the tool's ref enumeration skips it without a word and its
`prune --refs-only` reads the commit that ref holds as unreachable and deletes
it, leaving the ref file over an absent object, where the port enumerates the
name and keeps the commit. That is the destructive class the `odd~1` item of
"P1" records for a name outside the ref-name rule, and the two read as one
class: an out-of-band write is the only arrival for either name.
`ostrya_cli::cli::prune_refs_only_parts_on_a_shadowed_ref_name` states the pair
over both names. A `^` inside the name is refused by both implementations, with
`Invalid refspec a^b`.

Four `commit` divergences sit at the three options that derive a metadata key
from the committed tree, `--generate-sizes`, `--bootable`, and
`--generate-composefs-metadata` (`cli-behavior.md`, "CLI output formats",
`commit`). The keys themselves agree: over corpus `C0`, a kernel tree, and a
nested tree, in `archive`, `bare`, `bare-user`, and `bare-user-only`, both
implementations reach one commit checksum for each option, and the packed
`ostree.sizes` records agree entry by entry. The `ostree.sizes` half of that
holds for those three trees, whose payloads the two DEFLATE encoders compress to
equal lengths; the first divergence below gives the general case.

- The metadata dict order parts when either `--bootable` or
  `--generate-composefs-metadata` is combined with a caller-supplied metadata
  key. The port writes the four-group order the key-order rule states. The tool
  holds the dict in a hash-ordered container while either option is given, so
  its order follows the key set: with `--bootable` and one
  `--add-metadata-string=user.k=v` it writes `ostree.linux`, `user.k`,
  `ostree.bootable`, `ostree.ref-binding`, and with the key named `a` instead it
  writes `ostree.linux`, `ostree.bootable`, `a`, `ostree.ref-binding`, which is
  the port's order. The order is part of the checksum, so the two commits differ
  wherever the hash order does. Reproducing it means reproducing one GLib
  version's hash-table iteration, which is the same class as the hash-ordered
  `Unmatched statoverride path` lines this section already records.
  `--generate-sizes` alone keeps the insertion order in both.
- `ostree.sizes` records the size each object takes in the repository, so its
  values follow the writer's DEFLATE encoder. The two encoders reach two lengths
  for most payloads. Measured by committing one tree into an archive repository
  of each implementation and comparing the stored `.filez` size of every file
  object: 41 of 45 objects differ over the port's own Rust sources, 9 of 10 over
  `docs/`, 36 of 40 over a set of distinct system binaries, and 13 of 60 over
  runs of the byte `a` of length 1 to 60. Named payloads, tool size first: a
  payload of 50 `a` bytes stores as 40 and 50, corpus `C9`'s 1 MiB `large.bin`
  as 4424 and 4421, and 20000 random bytes as 20044 and 20039. An archive commit
  under `--generate-sizes` therefore reaches two checksums for any tree holding
  such a payload, which is the case for a real tree; the same tree without the
  option reaches one. The object identity is over the uncompressed bytes, so the
  two repositories stay interoperable. The harness's own `inventory` oracle
  reports the stored size of each loose object, so it parts on the same payloads
  wherever an archive-mode cell names it. The cause is `miniz_oxide` against
  zlib, and the no-C rule keeps the port on `miniz_oxide` (`../decisions.md`,
  "Foundation crates").
- The kernel search's place in the fault order parts. The tool runs it after the
  tree walk and before the timestamp is read and before the empty-key check, so
  `--bootable --timestamp=bogus` over a kernel-less tree reports `error: No such
  file or directory: /usr/lib` there and `error: Could not parse 'bogus'` in the
  port, and `--bootable --add-metadata-string==v` parts the same way. Each fault
  alone is reported identically, and the faults the walk itself raises -- an
  unmatched control-file entry, the empty tree, and a `--skip-if-unchanged`
  match -- stand ahead of the search in both.
- A tree whose `/usr/lib/modules` is a non-directory is refused by the port with
  `error: Not a directory`, the message the tool gives for `/usr/lib`. Reference
  build 2026.1 dies there instead: it prints a GLib assertion failure and ends
  on SIGABRT at exit 134, having written nothing. The rule is the entry type at
  that one path: a regular file, a dangling symlink, and a symlink resolving to
  a directory that holds a kernel each reach the abort, and the same assertion
  line. A symlink at `/usr` or at `/usr/lib` stays outside it, and both
  implementations answer `error: Not a directory` there. No matrix cell states
  the aborting shape as a comparison.

The five signing options agree with the tool over their key grammars, their
refusals, their multiplicity and their ordering (`../en/format/signing.md`,
"Signing details"). The signature stands before the ref in both: a key that
cannot sign leaves the ref where it stood and publishes nothing, and a ref write
that cannot happen leaves the commit and its `.commitmeta` durable in `objects/`
with no ref. Both write the same `.commitmeta` bytes for a given ed25519 key
set, and each one's GPG signature verifies through the other's `show
--gpg-verify-remote`. Fifteen divergences stand.

- The engine of each key. This difference is in the bytes of the repository. The
  tool applies the last `--sign-type` to each `--sign` and `--sign-from-file`
  key. The port gives each key the engine of the nearest `--sign-type` before it
  on the command line, and gives `ed25519` to a key before the first
  `--sign-type`. For `--sign-type=spki --sign=A --sign-type=ed25519 --sign=B`,
  the tool signs A and B with ed25519, and the port signs A with spki and B with
  ed25519. For `--sign=K --sign-type=spki`, the tool signs K with spki, and the
  port refuses the run (the next item). The order of the signatures is the same
  in both: the `--sign` keys, then the `--sign-from-file` keys, then the
  `--gpg-sign` keys.

- A `--sign-type` with no key of its own. The port refuses a `--sign-type` that
  has no key after it and before the next `--sign-type`, at exit 1, with `error:
  --sign-type=NAME has no key of its own; give a key after it and before the
  next --sign-type`. It writes no object and moves no ref. Examples are
  `--sign-type=spki` with no key, `--sign=K --sign-type=spki`, and
  `--sign-type=spki --sign-type=ed25519 --sign=A`. `--gpg-sign` is not a key of
  a `--sign-type`, so the port also refuses `--sign-type=gpg --gpg-sign=K` with
  no other key, where the tool signs with K. The tool reads `--sign-type` only
  where a key needs an engine, so a `--sign-type` with no key commits
  (`commit/sign-type-unread-without-a-key`). The port reads each name in
  command-line order before this check. So it refuses a name that no engine
  carries also with no key, and also before a name of an engine. The tool reads
  the last name alone, so `--sign-type=nosuch --sign-type=ed25519 --sign=K`
  commits in the tool and is refused by the port
  (`commit/sign-type-last-occurrence-decides`).

- The step that reads the `--sign-type` values. The port reads each
  `--sign-type` value as the first step of the command, after the repository
  resolves. This step comes before the control files, the branch check, the
  editor, the tree, and the repository lock. The refusal of a name that no
  engine carries and the refusal of a `--sign-type` with no key of its own come
  at this step. The tool reads the name in its signing step, after it writes the
  tree (`cli-behavior.md`, "CLI output formats", `commit`, "Fault order"). So,
  for a refused name beside an earlier fault, the port gives the refusal of the
  name. An example of an earlier fault is a tree path that does not open. A run
  with a `--sign-type` value that the port refuses at this step, and with a
  `--skip-if-unchanged` that matches, exits 0 in the tool. The port refuses that
  run at exit 1. In a run with a refused name and a key, the tool runs the
  editor of `-e`, and `--consume` empties each filesystem source. The tool then
  refuses the name in its signing step. The port refuses that run before these
  steps, so it runs no editor and deletes no source file. The port reads and
  decodes the keys in the signing step, as the tool does. A refusal at the first
  step writes no object and moves no ref
  (`ostrya_cli::cli::commit_checks_the_sign_type_before_the_tree`).

- `--sign-type=gpg` names an engine the port carries and the tool build does
  not. The tool's build reports `error: Requested signature type is not
  implemented` for `gpg`, where the port signs under `gpg` when it is built with
  the `gpg` feature. Under `spki` both sign: the `ostree` 2026.1 build with
  OpenSSL on the NixOS development host, and the port when it is built with the
  `spki` feature. A tool build without the features `openssl` and `sign-spki`
  refuses `spki` with the same `not implemented` line. Every other name parts in
  neither implementation -- `dummy` reports `error: dummy signature type is only
  for ostree testing`, and a name no engine carries, the empty string,
  `ED25519`, and a whitespace-padded name each report `error: Requested
  signature type is not implemented`. Because the tool carries no `gpg` engine
  here, `--gpg-sign` and `--sign --sign-type=gpg` cannot be compared tool-side
  at all, and no cell states that comparison. Under `--sign-type=gpg` the port
  obeys these rules:

  - The port resolves each `--sign` and `--sign-from-file` key as it resolves a
    `--gpg-sign` selector, before the first signature, and gives the same
    refusals.
  - The port signs with the fingerprint that the lookup gives.
  - `--gpg-homedir` also names the home directory of `--sign` and
    `--sign-from-file`.

- A `--sign-from-file` file whose first line is empty, and a file with no bytes
  at all, both die on a signal in the tool: the first prints a GLib assertion
  about `g_base64_decode_inplace` and ends on SIGSEGV (exit 139), the second
  prints an OSTree assertion failure and ends on SIGABRT (exit 134). The port
  reads the empty first line as a key of zero bytes and reports `error: Invalid
  ed25519 secret key: Ill-formed input: expected 64 bytes, got 0 bytes` at exit
  1, which is the tool's own wording for the same key given on the command line
  as `--sign=`. Both leave the repository as it stands.

- What becomes of the staging directory after a run parts. The port leaves none
  behind, on any path: a transaction removes its `tmp/staging-<bootid>-XXXXXX`
  directory and the `-lock` sibling when it commits, when it aborts, and when it
  drops, which covers every return that unwinds, and a refusal that ends the
  process instead runs the same removal immediately ahead of the exit. The rule
  holds for every subcommand that opens a transaction -- `commit`, `pull`,
  `pull-local`, `summary -u` over a repository carrying a collection id, and
  `static-delta apply-offline` -- and a run of any of them that exits non-zero
  leaves `tmp/` holding no `staging-` entry. The tool keeps one
  `staging-<bootid>-XXXXXX` entry across a refusal and reuses it for every
  transaction of the boot, so a repository it refuses a commit on carries that
  entry beside `tmp/cache`. Measured over one `commit --tree=dir=` naming an
  absent path against a fresh archive repository of each: the tool's `tmp/`
  holds `cache` and one `staging-` entry, the port's holds `cache` alone, both
  at exit 1. A `commit` refusal leaves no published state on either side: no
  object in `objects/`, no `.commitmeta`, and the ref where it stood. This holds
  for a sign failure, for a `dir=` source that does not open, for a `tar=`
  source that does not open, for a `--tar-pathname-filter` value the reader
  refuses, for a `--base` revision that does not resolve, for a `--tree=ref=REV`
  value that does not resolve, for a timestamp the reader refuses, and for a
  branch name the refspec grammar refuses. A `--consume` removal that fails
  comes after the port publishes the commit and the refs, and the port then
  exits 1. A branch name of 64 lowercase hex characters parts the two: the tool
  writes the tree and the commit object before it reads the name, so its refusal
  leaves them in `objects/`, and the port publishes none
  (`ostrya_cli::cli::commit_checksum_branch_name_matches_the_tool`). For a
  branch name that ends in `^` over a repository with no commit, neither writes
  an object (`ostrya_cli::cli::commit_ancestry_branch_name_matches_the_tool`).
  The tool side of the other refspec refusals, such as `a^b`, needs observation.
  No matrix cell states the comparison: `tmp/` carries no published state and
  the oracles read `objects/` and the refs tree.

- The ref write's failure line parts. Forcing one by making `refs/heads`
  read-only reports `error: open(O_TMPFILE): Permission denied` from the tool
  and `error: i/o error: Permission denied (os error 13)` from the port. The
  state each leaves is the same, and that state is the ordering claim.

- A 64-byte `--sign` value whose halves are not an ed25519 key pair signs in the
  tool and is refused by the port. The port's engine requires the trailing 32
  bytes to be the public key of the leading 32-byte seed: one key's seed
  followed by another key's public key reports `error: signature: ed25519 secret
  key: signature error: Mismatched Keypair detected`, and a trailing half that
  is not a curve point reports `Cannot decompress Edwards point`. The tool signs
  both and the signature it stores does not verify against the public half the
  value stated -- `sign --verify --keys-file` over that half reports `error:
  ed25519: Signature couldn't be verified`. The shape is reachable from a
  mistyped key: over a 666-input base64 corpus these two are the only inputs the
  two implementations answer differently.

- A `--sign-from-file` first line longer than 65536 bytes is refused by the port
  with `error: Error reading file <path>: the first line is longer than 65536
  bytes`. The tool reads a line of any length: a first line of 100000 `A`
  characters reports `got 75000 bytes` there. The port bounds the read (see
  `../../CLAUDE.md`, "Working conventions"), and it refuses rather than cut, so
  no run reports a length shorter than the file holds. Both leave the repository
  as it stands.

- The path a `--sign-from-file` open failure names. The tool names the absolute
  path and the port names the path as the command line spelled it, so a relative
  `adir` reports `error: Error opening file <cwd>/adir: Is a directory` from the
  tool and `error: Error opening file adir: Is a directory` from the port. Both
  carry the same reason, exit 1, and write no object and no ref; an absolute
  path reaches one line from both.

- The blocks of an spki `--sign-from-file` file. This difference is in the bytes
  of the repository. Observed with the `ostree` 2026.1 build with OpenSSL on the
  NixOS development host (`cli-behavior.md`, "CLI output formats",
  `static-delta`, "spki secret key files"). Both read PEM `PRIVATE KEY` blocks
  and ignore the text outside them. The tool signs with the first block alone,
  so a file of three blocks gives one signature, and a second block of another
  label or a second block that does not decode does not stop the commit. The
  port signs with a file of one block. It refuses a file of more than one block
  at exit 1 with `error: signature: the key file '<path>' holds more than one
  PEM PRIVATE KEY block`, and moves no ref. It refuses the whole file at exit 1,
  and moves no ref, for a block of another label, a block that does not decode,
  a block that holds no valid PKCS#8 key, and a block with no END line, at any
  position. The message is `error: signature: the key file '<path>', line <n>:
  <reason>`, where the tool reports `error: Unexpected label "<label>"` for a
  first block of another label. The body rules of a public key file apply, so
  the port refuses a body with a blank line, which the tool reads. The body
  rules are those of a `PUBLIC KEY` block under `static-delta`.

- An spki `--sign-from-file` file that holds no `PRIVATE KEY` block: an empty
  file, a file of white space only, and a file of one base64 PKCS#8 line. The
  tool ends on SIGABRT, exit 134. The port reports `error: signature: the key
  file '<path>' holds no PEM PRIVATE KEY block` at exit 1. Both move no ref. The
  port reads the spki file as a key source of the library: a regular file of at
  most 1 MiB. It refuses a directory, a fifo, and a larger file with `error:
  signature: the key file '<path>' is not a regular file` or `is over the
  1048576-byte ceiling`, and does not wait on a fifo. A missing file gives
  `error: Error opening file <path>: No such file or directory`. The 65536-byte
  first-line rule and the NUL rule apply to `ed25519` and `gpg` alone.

- The order the `.commitmeta` dict stores its keys in parts over some key sets.
  The port stores insertion order always. The tool stores that same order over
  most sets and a name-dependent order over some of them: with
  `--add-detached-metadata-string=<name>=1 --sign=<key> --gpg-sign=<id>` it
  stores `<name>`, `ostree.sign.ed25519`, `ostree.gpgsigs` for `zzz`, `aaa`,
  `bar` and `user1`, and `ostree.gpgsigs`, `<name>`, `ostree.sign.ed25519` for
  `foo`, `qqq` and `user.first` -- 6 of 40 generated names. Its order is stable
  per name and ignores the command line: two user keys `foo` and `zzz` store as
  `ostree.gpgsigs`, `zzz`, `foo`, `ostree.sign.ed25519` in either command-line
  order. The stored order carries no meaning, every reader looking keys up by
  name, and `show --list-detached-metadata-keys` sorts, so the two agree there.
  With one engine, or with both engines and no user key, the two agree on the
  stored order too.

- An inline `spki` secret key of `--sign` parts in its decode and in the wording
  of its refusal. Observed with the `ostree` 2026.1 build with OpenSSL on the
  NixOS development host (`cli-behavior.md`, "CLI output formats",
  `static-delta`, "spki inline keys"). The tool skips each character outside the
  base64 alphabet, and it signs with a value that holds `!`, or text after the
  padding. The port removes each space, horizontal tab, LF, form feed, and CR,
  and decodes the rest by the rule of `../en/format/signing.md`, "Signing
  details", "spki". It refuses a value with another character outside the
  alphabet at exit 1 with an `error: invalid base64:` line, and moves no ref.
  The port signs with a key whose base64 ends in `==` and has no `=` or one `=`
  at the end, where the tool refuses that key at exit 1. Both sign with three or
  four `=` at the end of that key, and with a last character whose unused low
  bits are not zero. Both sign with a PKCS#8 key or a SEC1 key whose base64
  holds LF or CRLF line breaks, with the base64 of a PKCS#1 key of an RSA key,
  with the base64 of a SEC1 key of a P-384 key (`cli-behavior.md`, "spki P-384
  keys"), and with the base64 of a PKCS#8 key of an Ed25519 key of version 1 or
  of version 2 (`cli-behavior.md`, "spki Ed25519 keys"). Both sign with a SEC1
  key or a PKCS#8 key of P-256 or of P-384 whose `privateKey` is shorter than
  the field size of the curve and that holds no public point, and read the
  scalar with zero bytes on the left. Both refuse a raw 32-byte scalar, a SEC1
  key with no `parameters` field, the SEC1 key of a P-256 key that holds its
  public point and whose `parameters` field names secp384r1 or secp521r1, and
  the base64 of the full PEM text at exit 1, and move no ref. The tool reports
  `error: Not able to sign the cobject: openssl: Failed to initialize spki key`.
  The port reports `error: signature: spki secret key: expected PKCS#8 DER, SEC1
  DER, or PKCS#1 DER`, also for the P-256 key that names secp384r1. For a SEC1
  key with no `parameters` field it reports `error: signature: spki secret key:
  the SEC1 key does not name its curve`, and for a SEC1 key of a curve outside
  its set, such as secp521r1, `error: signature: spki secret key: the curve
  P-521 is not supported`.

- An spki secret key with explicit curve parameters, of `--sign` or of
  `--sign-from-file`, in a PKCS#8 key, in the `ECPrivateKey` of a PKCS#8 key, or
  in a SEC1 key. The tool signs with such a key ("P2", `sign`). The port refuses
  it at exit 1 with `error: signature: spki secret key: the EC key has explicit
  curve parameters`, or the same reason after `error: signature: the key file
  '<path>', line <n>: `, and moves no ref. A key of a type or on a curve outside
  the set of the port, an RSA key that the port refuses, and a PKCS#8 key that
  the port refuses for its version or for its Ed25519 public key, are refused
  the same way, as `sign` records.

The branch-name term of the signing step's fault order is observable only over a
name the ref-name rule refuses. `-b 'bad//name' --sign=zzz` reports `error:
Invalid refspec bad//name` in both, and so do `-b 'bad name' --sign=zzz` and `-b
'a^b' --sign=zzz`.

On `commit`, the tool reads `[core] auto-update-summary` and its deprecated
alias `commit-update-summary` together. Over the nine combinations of each key
absent, `true`, and `false`, `ostree commit -b x` into an archive repository
writes `summary` exactly when one of the two keys is `true`. So
`auto-update-summary=false` with `commit-update-summary=true` writes it, and so
does the reverse. A value that is not a boolean in either key, `yes` for
example, makes the commit exit 1 with `error: Key file contains key
“auto-update-summary” which has a value that cannot be interpreted.`, also when
the other key is `true`. The ref is written and the summary is not.

`ostrya commit` reads `[core] auto-update-summary` after a run that writes a tag
or a branch that is not a remote ref. It reads the key after it writes the refs
and prints its output. A run that writes no such ref does not read the key and
writes no summary. So `--skip-if-unchanged` with no new commit and `--orphan`
with no ref write no summary, as in the tool. With no `sign-summary`, each write
removes the old `summary.sig`, as in the tool. After a run that writes such a
ref, a value of `auto-update-summary` that is not a boolean makes both commands
exit 1, with the ref written and no summary. The port reports `error: keyfile:
value 'yes' for core.auto-update-summary is not a boolean`. The two commands
differ in these points:

- The port does not read `commit-update-summary`. With
  `commit-update-summary=true` alone, or with `auto-update-summary=false` and
  `commit-update-summary=true`, the tool writes `summary` and the port does not.
  With `commit-update-summary=yes`, the tool exits 1 and the port exits 0. The
  port then writes the summary if `auto-update-summary` is true. Each key of the
  config of the port has one key type, which reads that one key. A value that
  the port computes from more than one key is a method of `RepoConfig`, and the
  port gives `auto-update-summary` no such method. So the port reads
  `auto-update-summary` alone, and `commit-update-summary` has no key type and
  no effect. `ostrya-config(1)` lists `commit-update-summary` under "KEYS
  WITHOUT EFFECT".
- The port signs the summary with the key groups that `sign-summary` of
  `[ex-ostrya server]` names, the GPG keys first. The tool never signs this
  summary.
- The port also writes the summary of each auth item under
  `extensions/ostrya/summary/`, as `ostrya summary -u` does.
- `-b REMOTE:REF` with no `--tag` writes a remote ref alone, and the port then
  does not read `auto-update-summary` and writes no summary. No record observes
  the tool for this case.

In a repository with a collection id, neither command writes a new
`ostree-metadata` commit on a commit, and the summary lists `ostree-metadata` at
its current commit. `ostrya receive` and `ostrya serve` write a new
`ostree-metadata` commit on a push.

`ostrya pull` and `ostrya pull-local` read the key by the same rule after a run
that creates or moves a ref that is not a remote ref ("P2", `pull`). `ostrya
refs --create` and `ostrya refs --delete` read it by the same rule after a run
that writes or removes such a ref ("P1", `refs`). `ostrya media import` reads it
by the same rule after the last pull of a run that writes a ref ("Port
extensions", `media import`). `ostrya receive` and `ostrya serve` read
`auto-update-summary` alone too. They refuse a value of the key that is not a
boolean (`ostrya-config(1)`). None of these commands reads
`commit-update-summary`.

Not observed: the answer of the tool to a repeated `-s/--subject`. No test runs
the tool with a repeated `-s`. The port refuses a repeated `-s` with `error: the
argument '--subject <SUBJECT>' cannot be used multiple times` at exit 1, and it
takes the last value of a repeated `-m/--body`. `cli-behavior.md`, "CLI output
formats", `commit`, "The subject and the body", records that the tool takes the
last value of a repeated `-m`.

`checkout` accepts `--repo`, `-H/--require-hardlinks`, `-C/--force-copy`,
`--composefs`, `--composefs-noverity`, and, since Phase 17c, `-U/--user-mode`
and `--subpath=PATH`, and, since Phase 17f, `--union`, `--union-add`,
`--union-identical`, `--allow-noent`, `--whiteouts`,
`--process-passthrough-whiteouts`, `--from-stdin`, `--from-file=FILE`,
`--skip-list=FILE`, `-M/--bareuseronly-dirs`, `--disable-cache`, and
`--fsync=POLICY`. Missing: `--selinux-policy=PATH`, `--selinux-prefix=PREFIX`.

The destination trees `-U` and `--subpath` produce agree with the tool's file
for file, in `archive`, `bare-user`, and `bare` (`cli-behavior.md`, "Checkout",
"Checkout modes", and `cli-behavior.md`, "Checkout", "Subpath"). The two
composefs switches are independent, and the no-verity one decides whatever the
command-line order: `--composefs`, `--composefs-noverity`, and the two orders of
the pair each write the tool's image bytes over a `bare-user` repository
(`ostrya_cli::cli::checkout_composefs_switches_match_the_tool`).

A composefs image holds a child name of at most 255 bytes. A tar archive commits
a longer name, which a filesystem cannot hold. At 255 bytes both composefs
switches write the tool's image bytes, and `commit
--generate-composefs-metadata` writes the tool's commit. At 256 bytes each of
the three forms exits 1 in both and writes no image, no commit, and no ref
(`ostrya_cli::cli::checkout_composefs_child_name_bound_matches_the_tool`). The
words part, which the standing wording rule covers: the tool reports `error:
Checking out composefs: Processing <checksum>: File name too long`, and the port
reports `error: unsupported: a child name of 256 bytes is longer than the 255
bytes that a composefs image holds`.

A composefs image holds a symlink target inside the block of its inode, so a
target with no extended attributes holds at most 4063 bytes
(`../en/format/composefs.md`, "Inodes"). At 4063 bytes `checkout --composefs`
writes the image in both. At 4064 and at 4095 bytes the tool ends on
`lcfs_write_erofs_to: Assertion 'ctx_erofs->current_end == ctx->bytes_written'
failed` and writes nothing. The port refuses the same trees with
`Error::Unsupported` and writes nothing: `error: unsupported: a symlink target
of 4064 bytes does not fit its inode's block, which holds 4063 bytes of target,
and a composefs image states a target inline` at exit 1
(`ostrya::composefs::holds_a_symlink_target_to_its_inode_block`, which runs the
port alone). The way the tool ends is the whole of the difference, which the
standing exit-path rule covers.

An inode whose extended attributes spend more than 32755 bytes, counting the
full name, the value, and 7 bytes for each attribute, has no composefs image
(`../en/format/composefs.md`, "Inode extended attributes and the name filter").
The tool writes no image, records no digest, and exits non-zero. The port
refuses the tree with `Error::Unsupported`: `error: unsupported: xattr <name>
takes the inode to <n> bytes of extended attributes, above the 32755 bytes a
composefs image holds` at exit 1
(`ostrya::composefs::holds_an_inode_to_the_composefs_xattr_budget`,
`ostrya::composefs::the_composefs_xattr_budget_covers_the_inode`, and
`ostrya::composefs::the_composefs_xattr_budget_covers_a_regular_file`, which run
the port alone). At the budget both write the same image. The words are the
whole of the difference, which the standing wording rule covers. The port also
refuses an attribute name above 255 bytes, prefix included: `error: unsupported:
xattr <name> is <n> bytes long, above the 255 bytes a composefs image states a
name in` (`ostrya::composefs::holds_an_xattr_name_to_the_erofs_length_field`).
The tool side needs observation: no test runs the tool with such a name.

The three union modes and `--allow-noent` agree with the tool over a destination
the test pre-populates, in `archive`, `bare-user`, and `bare`
(`ostrya_cli::cli::checkout_union_modes_match_the_tool`). Two union options on
one command line are refused as a pair, and `--union-identical` is refused
without `-H`, both after the repository opens and the revision resolves, which
is the tool's own order; the port reproduces the tool's four wordings there --
`Cannot specify both --union and --union-add`, `Cannot specify both --union and
--union-identical`, `Cannot specify both --union-add and --union-identical`, and
`--union-identical requires --require-hardlinks`. What `--union-identical` calls
identical is stated in `cli-behavior.md`, "Checkout", "Overwrite policy", and
held against the tool case by case in
`ostrya_cli::cli::checkout_union_identical_identity_matches_the_tool`.

`-H/--require-hardlinks` refuses rather than falling back to a copy, and the
refusal is raised at the entry the checkout would have to copy. The two
implementations agree on the whole table: a directory never refuses, a
zero-length regular file never refuses, a regular file of non-zero length
refuses wherever the repository mode and the checkout mode in force give a copy
-- `archive` under either mode, `bare` under `-U`, and `bare-user` without `-U`
-- and a symlink refuses in `archive` under either mode and in `bare` under
`-U`. A commit holding none of the refusing shapes is written whole at exit 0 in
every mode, an empty commit and a directory-only commit among them. The refusal
stands ahead of the destination disposition, so an entry `--union-add` would
keep and an entry `--union-identical` would call identical are refused all the
same; it stands behind the whiteout verdict, so a marker that removes a name and
a marker that writes a character device are both taken. A destination directory
on another filesystem than the repository is refused before any entry of it is
written, whatever the subtree holds; the destination root reaches the refusal
and so does every directory below it, fresh or reused. The tables are stated in
`cli-behavior.md`, "Checkout", "Required hardlinks" and "Cross-device
destinations", and held against the tool in
`ostrya_cli::cli::checkout_require_hardlinks_refusals_match_the_tool`,
`ostrya_cli::cli::checkout_require_hardlinks_refuses_at_the_entry`,
`ostrya_cli::cli::checkout_require_hardlinks_and_skip_list_and_subpath_match_the_tool`,
and `ostrya_cli::cli::checkout_require_hardlinks_refuses_across_devices`. Where
both take `-H`, the two hardlink the same objects and leave the same entries on
inodes of their own, the zero-length file among the second set
(`ostrya_cli::cli::checkout_require_hardlinks_hardlinks_the_same_objects`);
`ostrya_cli::cli::commit_checkout_speedup_matches_the_tool` checks a `bare`
repository out with `-H` on both sides and reads 14 devino-cache hits out of
each side's own `--table-output` block, against 13 for a `bare-user` repository
checked out with `-U` and 0 for the two forms that hardlink nothing. A
destination directory below the root is reached by a destination symlink into a
second filesystem, which a union mode follows, and the two implementations agree
there on the exit status and on the destination. A `--subpath` naming a file or
a symlink reaches no directory walk and takes no such check: the two agree that
a zero-length regular file is written at exit 0 and that a shape the mode pair
hardlinks is refused at the link.

`bare-user-shared` and `bare-user-private` are modes of the port alone
(`../en/format/extensions/bare-user-shared.md`, "bare-user-shared mode", and
`../en/format/extensions/bare-user-private.md`, "bare-user-private mode"). The
port copies a regular file in these two modes under both checkout modes. So
under `-H` the port refuses a regular file of non-zero length in these two
modes. The two modes store a symlink the way `bare-user` does. So the port
refuses a symlink in neither mode.

`-M/--bareuseronly-dirs` reduces every directory the checkout creates to `mode &
0775`, at the destination root and at every depth below it. A directory the
checkout reuses under a union mode keeps its own mode, a regular file and a
symlink are unaffected, and the process umask reduces nothing further. The
switch is accepted in every repository mode and under both checkout modes, and
it is a no-op in `bare-user-only`, whose directory modes are already below the
mask at commit time. The two implementations produce the same destination tree
in every combination
(`ostrya_cli::cli::checkout_bareuseronly_dirs_matches_the_tool`), and the mask
is stated in `cli-behavior.md`, "Checkout", "Directory mode mask".

`--disable-cache` changes no byte and no metadata of the destination. The tool
keeps an uncompressed-object cache at `<repo>/uncompressed-objects-cache/` and
writes it for an `archive` repository checked out with `-U` and for no other
combination, hardlinking that destination's regular files out of it; the switch
stops it writing one and stops it reading one, so each destination file gets its
own inode. The port keeps no such cache, so its destination already carries the
inode identity the switch asks for and the switch decides nothing. The
destinations compare equal with the switch and without it, on both sides
(`ostrya_cli::cli::checkout_disable_cache_matches_the_tool`).

`--whiteouts` reads two marker names and `--process-passthrough-whiteouts` reads
a third. Each switch reads its own names and no others, and the marker rules,
the type gate per marker, and the destination disposition per union mode are
stated in `cli-behavior.md`, "Checkout", "Whiteouts". The two switches agree
with the tool over every repository mode, every union mode, and a destination
the test pre-populates (`ostrya_cli::cli::checkout_whiteouts_match_the_tool`,
`ostrya_cli::cli::checkout_passthrough_whiteouts_match_the_tool`,
`ostrya_cli::cli::checkout_passthrough_whiteout_dispositions_match_the_tool`,
`ostrya_cli::cli::checkout_whiteout_markers_act_on_regular_files_only`,
`ostrya_cli::cli::checkout_whiteouts_off_materialize_the_markers`). Three
refusals agree at the exit status and part at the words, which the wording rule
covers: a marker named exactly `.wh.` or exactly `.ostree-wh.` under its own
switch (`ostrya_cli::cli::checkout_whiteout_empty_names_are_refused`), and a
passthrough marker whose target the destination holds as a directory under
`--union`
(`ostrya_cli::cli::checkout_passthrough_whiteout_dispositions_match_the_tool`).
`--whiteouts` also widens the union-files disposition over a type conflict, for
every entry and not only for a marker, and the two agree over the destination
root, a nested path, and a destination entry of every type, under both switches
and every union mode
(`ostrya_cli::cli::checkout_whiteouts_widen_a_union_type_conflict`). The rule is
stated in `cli-behavior.md`, "Checkout", "Whiteouts". Either switch alongside
`--composefs` or `--composefs-noverity` is refused at exit 1 with no image
written, under the tool's own words, `Specified options are incompatible with
--composefs`.

The three path-selection options split into two families. `--skip-list=FILE`
names tree paths to prune. `--from-stdin` and `--from-file=FILE` read a batch of
checkouts: the input is a stream of NUL-separated records read as `(REFSPEC,
SUBPATH)` pairs, and each pair checks its own revision out into one destination,
which the invocation's first positional names. `cli-behavior.md`, "Checkout",
"Path selection", states the match rule of the list. `cli-behavior.md`,
"Checkout", "Batch checkouts", states the record format of the stream.

The list's path forms agree with the tool over `archive`, `bare-user`, and
`bare`: a file and a symlink match under their own path, a directory matches
under its trailing-slash spelling alone, the root is `/` and prunes everything,
and no other spelling matches -- a missing leading slash, a doubled slash, a
leading `.`, a surrounding space, and a trailing slash on a file each name
nothing (`ostrya_cli::cli::checkout_skip_list_matches_the_tool`). A trailing
`\r` names nothing either, under the line syntax, which agrees too: blank lines
are ignored, a final line needs no newline, a duplicate changes nothing, a path
that matches nothing is not reported, and there is no comment syntax
(`ostrya_cli::cli::checkout_skip_list_line_syntax_matches_the_tool`). A pruned
root reads nothing of the destination path, so a destination under a directory
that does not exist is accepted at exit 0 in both and that directory is not
created
(`ostrya_cli::cli::checkout_skip_list_root_needs_no_destination_parent`). The
list is rooted at the `--subpath` root where one is given, and no spelling
reaches the single object a file subpath names
(`ostrya_cli::cli::checkout_skip_list_under_a_subpath_matches_the_tool`). It
decides a whiteout marker on the marker's own tree path and ahead of the
whiteout decision, and it does not decide the opaque clear
(`ostrya_cli::cli::checkout_skip_list_precedes_the_whiteout_decision`). Four
refusals -- a file that is absent, one that is a directory, one that cannot be
read, and one holding a NUL byte or a byte sequence that is not UTF-8 -- agree
at the exit status and at the words, the port reproducing the tool's
`openat(<path as spelled>): <reason>`, `Is a directory`, and `Invalid UTF-8`
(`ostrya_cli::cli::checkout_skip_list_refusals_match_the_tool`). A composefs
switch alongside `--skip-list` is refused in both under the tool's own words,
`Specified options are incompatible with --composefs`
(`ostrya_cli::cli::checkout_batch_ignores_subpath_and_takes_composefs`).

An agreement worth stating: `checkout --skip-list` matches a directory under its
trailing-slash spelling alone, where `commit --skip-list` matches it under the
spelling with no trailing slash alone. Each command follows its own rule in both
implementations.

The batch record format agrees as well: the records are NUL-separated, a final
record with no terminator counts, an empty record in the refspec position ends
the stream, a trailing refspec with no record after it names the whole tree, one
trailing `\n` and then one trailing `\r` are dropped from a refspec record and
nothing is dropped from a subpath record, and a subpath record that is not UTF-8
reaches the lookup as the bytes it holds
(`ostrya_cli::cli::checkout_batch_pairs_match_the_tool`). Every pair writes into
the destination the first positional names, under the invocation's own overwrite
mode, so pairs layer under `--union` and a second pair is a collision without
one (`ostrya_cli::cli::checkout_batch_destination_matches_the_tool`).
`--from-stdin` wins over `--from-file` whatever the command-line order, a
repeated `--from-file` takes the last value, and standard input is left unread
where neither switch is given
(`ostrya_cli::cli::checkout_batch_sources_and_precedence_match_the_tool`). A
refspec record that does not resolve ends the run at exit 1 with nothing
written, under the tool's own `Refspec '<value>' not found`; `--allow-noent`
acts per pair and the stream continues, and without it the run stops at the
first failing pair with the earlier pairs' output left in place
(`ostrya_cli::cli::checkout_batch_refusals_match_the_tool`). `--subpath` is
dropped under a batch option, the pair's second record carrying the subpath
instead, and both composefs switches are taken with a batch option, each pair
writing the image of its own revision
(`ostrya_cli::cli::checkout_batch_ignores_subpath_and_takes_composefs`).

A stream that carries no pair reaches none of the refusals the command line
carries into one checkout. The union-option pair, the composefs incompatibility,
the `--union-identical` requirement, and a destination value of no bytes all
stand inside the scope of one checkout in the tool, which the `Processing tree
<checksum>: ` prefix on each of them shows, so an empty stream exits 0 in both
whatever the rest of the line holds and a populated stream is refused at exit 1
in both, with no destination created either way
(`ostrya_cli::cli::checkout_batch_refusals_stand_inside_the_pair_scope`). The
tool resolves the first pair's refspec ahead of those refusals and the port
makes them ahead of the resolution, so a line holding both a refusal and an
unresolvable first refspec draws one message in the tool and the other in the
port. Both exit 1 with no destination, which the standing wording rule covers.

A pair's subpath record is a `--subpath` value, so the two `--subpath` value
divergences below reach it unchanged. An explicitly empty subpath record is one
of them: the tool looks the empty value up and exits 1 (`No such file or
directory: /`), and the port reads a value carrying no name component as the
whole tree and exits 0.

Two divergences stand at the values `--subpath` takes, one at the wording of the
`-H` refusals, two at the composefs switches, two at `--allow-noent`, one at a
repeated boolean flag, four at the path-selection options, and three at the
durability policy:

- a subpath naming nothing ends the checkout at exit 1 in both, leaving no
  destination, and the words part: the tool reports `error: No such file or
  directory: <path>`, naming the path with a leading slash it adds, and a path
  running through a regular file reports `error: Not a directory`. The port
  reports its own `error: checkout: subpath not found: <path>` where the value
  names nothing and `error: checkout: subpath is not a directory: <path>` where
  it runs through an entry that is not a directory, which is the split
  `--allow-noent` acts on;
- `--subpath=.` and a trailing-slash form such as `--subpath=/sub/` are refused
  by the tool, which reads the whole value as a name to look up (`No such file
  or directory: /.`). A leading `.` component (`/./d`), a doubled slash (`//d`
  and `/d//g`), and an embedded `.` component (`/d/./g`) are refused the same
  way, each naming in the message the prefix the tool looked up. The port reads
  a path, so `.` names the tree root, the trailing slash names the same
  directory as the form without it, and a `.` component and a doubled slash
  resolve to the node behind them. A `..` component parts from the `.` forms:
  the port refuses a value that carries one after a name, `--subpath=/dir/..`
  and `--subpath=/dir/../f` among them, at exit 1 with `subpath not found`,
  which is the tool's answer. A value carrying no name component at all,
  `--subpath=..` among them, names the whole tree in the port and exits 1 in the
  tool. Both accept a leading-slash and a relative spelling of a name that
  exists, and `/` names the whole tree in both. Under `--allow-noent` every one
  of these spellings reaches exit 0 on both sides, the tool having written
  nothing and the port having written the tree the value names. An empty
  `--subpath=` is refused by the port at exit 1 whatever else the command line
  carries, since `clap` requires a value for the option (`error: a value is
  required for '--subpath <PATH>' but none was supplied`); the tool refuses it
  at exit 1 on its own (`No such file or directory: /`) and exits 0 under
  `--allow-noent`;
- the wording of each `-H` refusal. The tool writes `error: Bare repository mode
  cannot hardlink in user checkout mode` for `archive` under either checkout
  mode and for `bare` under `-U`, `error: User repository mode requires user
  checkout mode to hardlink` for `bare-user` without `-U`, and `error: Unable to
  do hardlink checkout across devices (src=<dev> destination=<dev>)` for a
  destination on another filesystem. The first text fires for `archive` under a
  faithful checkout, where it names neither `bare` nor a user checkout, so the
  port writes its own words naming the entry and the reason instead. Both exit
  1, and both leave the same destination state: the destination directory
  created and empty for the cross-device refusal and for a tree whose first
  entry refuses, and the entries already written for one that refuses part-way
  through
  (`ostrya_cli::cli::checkout_require_hardlinks_leaves_the_same_destination_on_a_refusal`);
- the tool writes the image through an anonymous temporary file (`O_TMPFILE`)
  that it opens relative to the working directory and links to the destination,
  so a destination on another filesystem ends the export at exit 1 with `error:
  linkat: Invalid cross-device link`. The port writes its temporary file in the
  destination's own directory and renames it over the destination, so the rename
  stays inside one filesystem and every destination is taken. The two agree on
  what the temporary file buys: an export that finishes replaces the destination
  rather than writes into it, and the image lands at mode 0644 whatever the
  process umask and whatever mode the destination held
  (`ostrya_cli::cli::checkout_composefs_switches_match_the_tool`), and an export
  that does not finish leaves a destination that already existed as it was, byte
  for byte and at its own mode
  (`ostrya_cli::cli::checkout_composefs_failure_leaves_no_destination`);
- the tool takes `--composefs` alongside `--union` and `--allow-noent` and
  refuses it alongside `--union-add` or `--union-identical` at exit 1 (`error:
  Specified options are incompatible with --composefs`), writing no image. The
  port takes a single union option alongside `--composefs` and writes the image,
  since a composefs export reads the commit tree and takes no destination entry
  for any of them to decide. Two union options on one line are refused by the
  port ahead of the export, so the pair the port calls mutually exclusive is
  refused whatever else the line carries. The tool refuses `-H`, `-C`, `-M`, and
  `--disable-cache` there under the same words, and the port refuses all four
  with it: each decides how a checkout materializes an entry, which an export
  performs none of, so the refusal reinterprets no value
  (`ostrya_cli::cli::checkout_materialization_switches_refuse_composefs_in_both`);
- `--allow-noent` reaches every command line in the port and only some in the
  tool. The tool honors it when the line holds none of `-H`, `-C`, `-M`,
  `--union-add`, `--disable-cache`, `--whiteouts`,
  `--process-passthrough-whiteouts`, and `--skip-list`, and ignores it when the
  line holds any of them, refusing an absent `--subpath` at exit 1 as though the
  switch were absent; `-U`, `--union`, `--fsync`, `-v`, `--from-file`, and
  `--from-stdin` keep it. `--union-identical` needs `-H`, so the switch never
  reaches it in the tool. Neither side writes anything or creates the
  destination in either case, so the exit status is the whole of the difference.
  The port honors the switch uniformly, the split carrying no semantic rule the
  port could adopt without reinterpreting it
  (`ostrya_cli::cli::checkout_allow_noent_reach_diverges_from_the_tool`,
  `ostrya_cli::cli::checkout_skip_list_drops_allow_noent_in_the_tool`);
- the switch reaches a second refusal in the tool that it does not reach in the
  port: a `--subpath` naming a regular file whose loose content object has been
  deleted out of band. The tool exits 0 and creates no destination, where
  without the switch it exits 1 (`Opening content object <checksum>: Couldn't
  find file object '<checksum>'`); the port exits 1 either way (`error: object
  not found: File <checksum>`) and leaves behind the destination directory it
  created, empty. The same commit checked out whole keeps the refusal on both
  sides. Only an out-of-band deletion reaches this pair, so it is recorded and
  no gate is added: a repository the port writes and prunes holds every object
  its commits name;
- a union option, `--allow-noent`, `--whiteouts`,
  `--process-passthrough-whiteouts`, `--from-stdin`, `-H`, `-M`, or
  `--disable-cache` given twice is taken by the tool and refused by the port, as
  the port refuses every repeated boolean flag
  (`ostrya_cli::cli::checkout_union_options_are_mutually_exclusive`).
  `--from-file` and `--skip-list` take the last value in both;
- the `Processing tree <checksum>: ` prefix. The tool puts it in front of every
  refusal a batch pair reaches, `<checksum>` being the pair's resolved commit.
  The port reports its own message with no prefix. Both exit 1 and both leave
  the same destination state, so the wording is the whole of the difference,
  which the standing wording rule covers. The refspec refusal carries no prefix
  in either, the commit not having resolved yet;
- the path a `--from-file` open failure names. The tool writes `Error opening
  file <path>: <reason>`, where `<path>` is the value made absolute against the
  working directory and lexically normalized. The port writes `openat(<value as
  spelled>): <reason>`, which is the wording it already gives a `--skip-list`
  open failure. Both exit 1 and neither creates the destination
  (`ostrya_cli::cli::checkout_batch_refusals_match_the_tool`);
- the bound. The port reads at most 128 mebibytes of the batch stream, the batch
  file, and the skip-list file, and refuses a larger one with `Control file
  larger than 134217728 bytes`; the tool reads the whole of each. This is the
  cap `-F/--body-file` and the two `commit` control files already take;
- a third and later positional. The tool ignores every positional past the first
  two, with a batch option and without one, so `checkout REV DEST extra` writes
  `DEST` and nothing else. The port refuses a third with clap's own `error:
  unexpected argument '<value>' found` at exit 1. The difference stands on the
  plain path as well and becomes visible under a batch option, where the second
  positional is itself ignored;
- `--disable-fsync`. Both refuse it at exit 1 and neither creates the
  destination, and the words part: the tool writes `error: Unknown option
  --disable-fsync`, and the port writes clap's `error: unexpected argument
  '--disable-fsync' found`. The standing wording rule covers it, and the
  valueless spelling stays with `pull` and `pull-local`, which document it
  (`ostrya_cli::cli::checkout_fsync_policy_matches_the_tool`);
- `--fsync` given twice. The tool takes the line and reads the last occurrence,
  so `--fsync=false --fsync=true` syncs and `--fsync=true --fsync=false` does
  not; the two orders reach one exit status, so the syscall count is what states
  the rule (`ostrya_cli::cli::checkout_fsync_policy_controls_the_syscalls`). The
  port refuses the repeat with `error: the argument '--fsync <POLICY>' cannot be
  used multiple times` at exit 1 and creates no destination, whichever values
  the two occurrences carry. The port takes `commit --fsync` once as well, so
  the two commands hold one rule. The tool validates each occurrence, so a value
  it does not hold exits 1 from either position
  (`ostrya_cli::cli::checkout_fsync_policy_matches_the_tool`);
- a `[core] fsync` value the reader refuses, under `--composefs`. The port reads
  the key where the checkout path uses it, which is after the composefs export
  decision, so a composefs export never reaches the read: the port writes the
  image and exits 0 where the tool refuses the repository at exit 1, naming the
  key on standard error and writing nothing. The quotation marks the tool sets
  around the key name follow the locale, so the line is held to the key name and
  the exit status. Every other `checkout` line reaches the read and refuses such
  a repository in both
  (`ostrya_cli::cli::checkout_refuses_a_bad_configured_fsync_under_every_override`).

The sync calls a policy-on checkout makes stand outside the list above. The two
resolve the same policy from the same inputs -- the configured `[core] fsync`
narrowed by the option value, so a repository configured off syncs nothing under
`--fsync=true` -- and the calls each then makes follow from what each writes.
The tool syncs the temporary files of the uncompressed object cache it keeps in
the repository, and syncs no part of the destination. The port keeps no such
cache and syncs the files and the directories of the destination
(`cli-behavior.md`, "The fsync vocabulary", "Sync counts of a checkout").

The step the value reader stands at also sits outside the list. In both the
reader runs ahead of the repository and ahead of the revision, so a value
neither holds is reported where a bad repository path or a bad revision would
otherwise answer. The argument-count check `clap` makes stands ahead of the
port's reader, so a plain-path line that omits DESTINATION names a different
fault in each: `ostree checkout --fsync=on REV` reports the value and `ostrya
checkout --fsync=on REV` reports the missing positional. Both exit 1 and create
nothing, so the standing wording rule covers it. Under a batch option the port's
reader stands ahead of its own `error: DESTINATION must be specified`, and both
report the value (`ostrya_cli::cli::checkout_fsync_policy_matches_the_tool`).

`export` accepts `--repo`, `--no-xattrs`, `--subpath=PATH`, `--prefix=PATH`, and
`-o/--output=PATH`, and nothing is missing.

The tar stream is a transport interface, so the two implementations are held to
the member list, the member metadata, and the tree the stream extracts to, and
never to the bytes (`../en/format/tar.md`, "tar"). Over corpora `C0`, `C4`, and
`C8` in `bare-user` mode the two agree on all three under each option and under
the `--subpath` and `--prefix` pair, and `--no-xattrs` is the form whose stream
both implementations import into one commit checksum
(`ostrya_cli::cli::export_options_match_the_tool`,
`ostrya_cli::cli::export_no_xattrs_imports_to_one_commit`). Eight divergences
stand:

- the member order, and with it which path of a content-sharing group is written
  in full. The two sides part as follows:
  - The tool emits the members in the order that `../en/format/tar.md`, "tar",
    states. The port emits each entry of a directory in one name order. Neither
    `--subpath` nor `--prefix` changes either side's order, which
    `ostrya_cli::cli::export_options_match_the_tool` states by holding each
    side's member order under every option to the order that side set with no
    option at all.
  - The first member the walk reaches for a content object is the one written in
    full, so a group whose paths lie in one directory coalesces the same way in
    both, and a group spanning two directories coalesces in opposite directions:
    over a tree holding `/z.txt` and `/adir/a.txt` on one content object, the
    tool writes `z.txt` in full and `adir/a.txt` as the hardlink, and the port
    writes `adir/a.txt` in full and `z.txt` as the hardlink
    (`ostrya_cli::cli::export_hardlink_direction_parts_from_the_tool`).
    Extraction resolves a hardlink against the member it names, so the extracted
    tree is the same.
  - Not observed: the header that the tool writes for a hardlink member, which
    no test compares. In the port, the header of a hardlink member carries mtime
    0, mode 0, and owner 0:0;
- the extended attributes. The port emits one `SCHILY.xattr.<name>` record per
  stored xattr and this tool version emits none (`../en/format/tar.md`, "tar").
  `--no-xattrs` drops the port's records, so the option is what brings the two
  streams into agreement over an xattr-bearing tree, and it leaves the tool's
  stream unchanged;
- the value dialect `--subpath` takes, on the terms `checkout --subpath` already
  parts on. The tool reads each `/`-separated span of the value as a child name
  to look up, so `--subpath=/dir/`, `--subpath=.`, `--subpath=..`, and
  `--subpath=/dir/..` all name nothing and end the export at exit 1 (`error: No
  such file or directory:` and the value, with a leading slash the tool adds).
  The port reads a path, so a trailing slash names the same directory as the
  form without it. The two agree on `--subpath=/dir/..`, which the port refuses
  at exit 1. A `..` component that follows a name component names an entry no
  directory holds. A `.` component falls away, and a value that carries no name
  component names the whole tree. Of those values the tool takes `/` alone, so
  `--subpath=.`, `--subpath=..`, and `--subpath=/..` write a tree in the port
  where the tool exits 1. The two agree on the empty value, which both refuse at
  exit 1: the tool looks up `/` and the port refuses the value before the export
  starts. Both accept a leading-slash and a relative spelling of a name that
  exists;
- a `--subpath` naming a regular file or a symlink, which has no tree to walk.
  The port refuses it at exit 1 with `error: tar: subpath is not a directory:
  <path>` and writes nothing. The reference build ends on SIGABRT: it prints
  `ostree_repo_file_tree_query_child: assertion failed: (self->tree_contents)`
  on standard error and a `Bail out!` line carrying the same text on standard
  output, so the port's refusal has no counterpart;
- an empty `-o` value. The tool reads it as standard output and writes the
  stream there at exit 0; the port refuses the value at exit 1 and writes
  nothing. An empty `--prefix` value is taken by both and leaves the `./` root
  and the bare relative names;
- a repeated `--no-xattrs`. The tool takes a second occurrence of the flag and
  exports as it does for one; the port refuses it at exit 1 with `error: the
  argument '--no-xattrs' cannot be used multiple times`. The port refuses a
  repeated boolean flag throughout its CLI. The three `export` options that take
  a value each take the last occurrence, which is what the tool does for all
  four (`cli-behavior.md`, "The tar export options");
- what the destination holds after a refusal. Both implementations open the
  destination before the revision resolves, so both truncate a `-o` destination
  that already existed and keep its inode and its mode, and neither writes a tar
  member. The tool then leaves the two trailing zero blocks of the archive it
  had opened, all NUL -- 1024 bytes in a `-o` file, and 10240 on standard
  output, where those blocks are padded up to one record -- and the port leaves
  nothing. A stream that finishes carries the same difference on standard output
  alone: the tool pads standard output up to a multiple of 10240 bytes and the
  port ends it at the two zero blocks, which is what both write to a `-o`
  destination;
- the words a destination that cannot be opened is refused in. The tool reports
  `error: Failed to open '<path>'` for a path whose parent directory is absent
  and for a path naming a directory; the port reports the system's own reason
  for each. Both exit 1 and neither creates the parent.

`prune` accepts `--repo`, `--refs-only`, `--depth`, `--no-prune`,
`--delete-commit`, `--keep-younger-than=DATE`, `--static-deltas-only`,
`--retain-branch-depth=BRANCH=DEPTH`, `--only-branch=BRANCH`, and
`--commit-only`. Nothing is missing. The tool refuses `--delete-commit` together
with `--no-prune` (`error: Cannot specify both --delete-commit and --no-prune`,
exit 1, no object removed), and the port refuses the same pair in the same
words. The totals text the command writes is in `cli-behavior.md`, "CLI output
formats", `prune`.

The BRANCH of `--only-branch` and of `--retain-branch-depth` of the port also
takes `@ID:NAME`, the collection ref `refs/mirrors/ID/NAME`, as a port extension
(`../decisions.md`, "The weak refs of a prune"). `@OWN:NAME`, where `OWN` is the
`[core] collection-id` of the repository, selects `refs/heads/NAME` alone, and
no BRANCH selects a ref under `refs/mirrors/OWN/`. The port reads each
`--only-branch` value as a ref name from the ref store, so a value that no ref
has as its name gives `error: Refspec '<value>' not found` at exit 1, and the
run removes nothing. A full or an abbreviated checksum is such a value. A value
that fails the ref-name rule, for example `main^`, gives `error: Invalid refspec
<value>` at exit 1. A BRANCH of `--retain-branch-depth` selects the ref that it
names as a ref, so a value that is not a ref, for example `main^`, selects no
branch.

The port also reads the config key `[ex-ostrya] gc-weak-references`, a port
extension that the tool does not have (`ostrya-config(1)`, "EXTENSION KEYS", and
`../decisions.md`, "The weak refs of a prune"). With `--refs-only`,
`--only-branch`, `--retain-branch-depth`, or `--keep-younger-than`, each ref
that the key selects is weak. The port deletes a weak ref whose commit the walk
does not reach, and writes no line for it. Each `prune` of the port refuses at
exit 1 a malformed value, an empty value, and a list of `!` patterns alone, and
removes nothing. Without the key, the refs and the objects that `prune` keeps
are those of the tool.

A symlink under `refs/` that names a directory ends `prune --refs-only` of the
tool with exit 1. It ends each `prune` of the port with exit 1, in different
words ("P1", `refs`). The default `prune` of the tool exits 0.

The static-delta sweep of a prune removes each delta directory it selects whole,
nested directories included, and follows no symlink at the fanout, at the delta
path, or below it. An entry at the fanout or at the delta path that is not a
directory, a symlink or a regular file, stays in both, and so do the deltas
behind a symlinked fanout. A regular file directly under `deltas/` is skipped,
and the run exits 0 in both. A delta directory that holds no `superblock` is not
a delta, so it stays in both, also where its commit is the one the prune
deletes. The tool follows a symlink at `deltas` itself and removes the deltas
behind it that the sweep selects, and a dangling symlink at `deltas` holds no
delta. The port refuses each symlink at `deltas` at exit 1, and the target
stays. A full `prune` of the port fails after its object sweep. A symlink at the
`superblock` of a delta that the sweep selects also fails the port ("Global
conventions"). With `[core] fsync`, the port runs `fsync` on each fanout
directory from which the sweep removes a delta.

The port's prune also removes, on every run without `--no-prune` and without
`--static-deltas-only`, each static delta whose target commit is absent from the
store and each `state/<commit>.commitpartial` marker whose commit is absent.
These are the leftovers of a run that stopped part way through. Every prune
skips a delta name that does not decode and leaves that entry in place. The
marker sweep unlinks a symlink and a FIFO at the name of such a marker, and
keeps a directory. With `[core] fsync`, it runs `fsync` on `state/` one time
after its last unlink. This is a port behavior. The tool's handling of the two
leftovers is not observed. The tool unlinks the marker of each commit that it
deletes, before the commit object. `../en/format/object-store-layout.md`, "Prune
removal order", states the rule and the order in which the port's prune removes
a commit and its content.

Both implementations hold the repository lock for the whole of a prune, and both
take it exclusive. Measured against `ostree` 2026.1 on an archive repository
holding one commit, with a helper process holding a POSIX record lock on
`<repo>/.lock` through `fcntl.lockf`, which is the lock space the port takes;
`../en/format/object-store-layout.md`, "Repository lock and staging", records
the lock file and the lock kind the tool uses, recovered by tracing.

- `ostree prune --refs-only` blocks under a foreign exclusive lock.
- `ostree prune --refs-only` blocks under a foreign shared lock as well.
- `ostree prune --refs-only --no-prune` blocks under the same lock, so a dry run
  takes the lock too.
- With `core.lock-timeout-secs` at 2 the tool writes `error: Locking repo
  exclusive failed: Resource temporarily unavailable` and exits 1.
- With `core.locking` false the tool proceeds under a held foreign exclusive
  lock, writes nothing to standard error, and exits 0. Against the same
  repository with the key absent it writes the same standard-output lines and
  leaves the same loose objects, so the key decides the lock alone.

That the tool takes the lock exclusive rather than shared is an inference over
the first two observations: a shared acquirer blocks on an exclusive holder and
not on a shared one, and the tool blocks on both. The port takes the lock
exclusive over the whole run, a `--no-prune` dry run and a
`--static-deltas-only` run included, reads `[core] locking` and `[core]
lock-timeout-secs` as the tool does, and proceeds under a held foreign lock
where `[core] locking` is false. With `lock-timeout-secs=-1` the port waits with
no limit, as the tool does. The port uses a non-blocking retry loop, and the
tool uses a blocking request with `F_OFD_SETLKW`. At a value less than `-1`,
such as `-2`, `-3`, or `-100`, the tool does not open `.lock` and takes no lock.
It then completes while another process holds the lock. The port refuses such a
value. At a positive value the tool requests the lock with `F_OFD_SETLK` about
once each second, and the port retries every 100 ms. `0` makes one attempt in
both. Every port command that takes `.lock` or `.update.lock` reads the key by
this rule (`../en/format/object-store-layout.md`, "Repository lock and
staging"). At the timeout the port exits 1 with its own wording, `error: timed
out acquiring repository lock after <N>s`, which is the diagnostic carve-out of
"Scope of CLI compatibility" above.

Nine divergences stand at `prune`:

- the `--keep-younger-than` value dialect. The port takes `@SECONDS` and an
  absolute date and time carrying a UTC offset, and refuses the tool's
  local-time, relative, and empty forms with the tool's own `Could not parse
  '<value>'` text at exit 1, removing nothing. That is the same subset and the
  same words `commit --timestamp` carries, one date reader serving both sites,
  and the reason is the one stated there: reading the refused forms needs a
  time-zone database or a natural-language date reader, and both are the dialect
  of a C library the port does not link. The value `2023-11-15`, the value `1
  hour ago`, and an empty value each exit 0 in the tool and 1 in the port;
- the `--retain-branch-depth` depth dialect. The value splits at its first `=`
  in both, and both refuse a value carrying no `=` (`Invalid value <value>, must
  specify BRANCH=DEPTH`) and a depth holding no digits (`Invalid depth <text>`),
  in the same words at exit 1. The tool reads the depth with the
  leading-digit-run reader "Global conventions" records for its key-file values,
  so `main=0x1` and `main=0=1` read as depth 0, `main=+1`, `main= 1`, and
  `main=1 ` read as depth 1, and `main=99999999999999999999` reads as a very
  large depth. The port reads a decimal integer with an optional leading `-` and
  refuses each of those five at exit 1 with `Invalid depth <text>`, removing
  nothing;
- the words `--static-deltas-only` is refused in without `--delete-commit`. Both
  exit 1 and remove nothing; the tool's line ends with a URL naming its own
  issue tracker and the port's line ends at the sentence the two share,
  `--static-deltas-only requires --delete-commit`;
- the words `--delete-commit` refuses a commit a ref names in. The tool reports
  `Commit '<checksum>' is referenced by '<ref>'` and the port `invalid format:
  cannot delete commit <checksum>: it is the target of a ref`. Both exit 1 and
  remove nothing. `--static-deltas-only` reaches no such refusal in either: it
  keys its deltas on the commit and deletes no object, so a branch head is a
  value both accept there;
- a repeated `--refs-only`, `--commit-only`, `--no-prune`, or
  `--static-deltas-only`, which the tool takes and the port refuses. This is the
  repeated-boolean-flag class already recorded for `export --no-xattrs`. A
  repeated `--depth` and a repeated `--keep-younger-than` take the last
  occurrence in both, and `--only-branch` and `--retain-branch-depth` are
  repeatable options in both;
- the values `--delete-commit` takes. The tool reads the value as a 64-character
  checksum and uses it as the object path, so `--delete-commit= main^` reports
  `error: Deleting object main^.commit: unlinkat(ma/in^.commit): No such file or
  directory` at exit 1 and an abbreviated checksum reports the same line over
  its own text. Neither run removes an object. The port resolves the value as a
  revision, so both spellings name a commit, the run removes it and sweeps what
  it orphaned, and the run exits 0. This is the revision superset the port
  carries at every site that takes a revision, and `prune` is the one site where
  the superset removes objects: a value the tool refuses deletes here;
- the values `--only-branch` takes. The tool takes `main^`, a full checksum, and
  an abbreviated checksum, exits 0, and selects no branch, so each branch keeps
  its whole ancestry. The port reads each value as a ref name. It refuses
  `main^` with `error: Invalid refspec main^`, and a full or an abbreviated
  checksum that no ref has as its name with `error: Refspec '<value>' not
  found`. Each refusal exits 1 and removes nothing. A hex branch name, for
  example `cafe`, must select its ref also where two commits start with `cafe`,
  and there the abbreviated-checksum lookup fails. A value that resolves only as
  a revision selects no branch, so the run would do nothing for it
  (`ostrya_cli::cli::prune_only_branch_refuses_a_revision`);
- the line the port writes where the repository config sets `[core] locking`
  false. With that key set the tool takes no lock, prunes beside a held foreign
  lock, exits 0, and writes nothing to standard error. The port does the same
  work and writes one line to standard error before the run, in its own name:
  `ostrya: [core] locking is false, so this prune holds no repository lock.
  Another writer can change the repository while the prune runs.` Both exit 0.
  The key decides whether the run takes the repository lock and decides nothing
  else, so each implementation writes the two standard-output lines it writes
  with the key absent and leaves the same objects
  (`ostrya_cli::cli::prune_warns_where_locking_is_disabled` holds the port half:
  the two arms write one standard-output text and leave one object inventory).
  No matrix cell reaches the line, because no harness setup edits `config`
  (`harness.md`, "Constraints"), so every cell runs against a repository whose
  `[core] locking` holds its default of true;
- the related commits. `ostree prune --refs-only` keeps no commit that field 2
  of a kept commit names (`cli-behavior.md`, "Related commits in a prune"). The
  port keeps each commit that field 2 or the detached metadata key
  `ostrya.related` of a reached commit names, and the related commits of that
  commit in turn (`../en/format/extensions/related-commits.md`, "Related
  commits"). For each defective related value, the port writes one line
  `warning: related commits in <field> of commit <checksum>: <reason>` to
  standard error, and exits 0. The port also reads the `.commitmeta` of each
  commit that the walk reaches. It parses the file only if its bytes hold the
  key `ostrya.related` and its terminating NUL. So a file that does not hold the
  key and does not parse gives no error. A `.commitmeta` that holds the key and
  does not parse as an `a{sv}` dict fails the port's run at exit 1. A
  `.commitmeta` that is larger than the size cap of a metadata object fails the
  run in the same way, with or without the key. A failed run deletes nothing. No
  observation records how the tool treats such a file. On a repository where no
  commit names a related commit and each `.commitmeta` that holds the key
  parses, the two commands delete the same objects.

Two corners at `prune` are not settled by an observation this host can make:

- two refs naming one commit, where the two carry different bounds. The tool
  applies one of the two and drops the other, and which one it applies follows
  the enumeration and not a rule a black-box run states: over one local ref
  `alpha` and one local ref `beta` at one commit, `--only-branch=alpha
  --depth=0` cuts the shared history and `--only-branch=beta --depth=0` keeps
  it, and over one local ref and one remote ref at one commit the remote ref's
  bound decides both directions. The port applies both bounds and keeps what
  either of them reaches, which is deterministic, independent of the ref names,
  and never removes an object a ref's own bound retains. No matrix cell states
  the corner;
- the decimal separator the size in the totals line renders with. The port
  always writes `.`. Only the `C`, `C.utf8`, `en_GB.utf8`, `en_US.utf8`, and
  `POSIX` locales are installed on the conformance host, so every run of the
  tool falls back to the C separator and the two agree. Whether the tool follows
  a locale that renders a different separator is unverified here.

`-v` parts the two as well. The tool writes `OT: ` trace lines to standard error
and leaves standard output unchanged. The port writes the line `ostrya: using
repository PATH` to standard error and no `OT: ` line, as on each subcommand
that opens a repository other than `receive` and `send`.

A ref name the tool's ref enumeration skips is read by the tool's `prune
--refs-only` as unreachable, so the tool deletes a commit the port keeps. That
is the out-of-band ref name of "P1", and the pair is stated there.

One repository config key in the `[ex-ostrya]` group is a port extension with no
option and no counterpart in the tool. It parts `ostrya` from `ostree` on a
repository that sets it, and the divergence is by intent
(`../en/format/extensions/config-keys.md`, "Configuration keys of Ostrya"):

- `keep-detached-related=false` drops `ostrya.related` from each detached
  metadata dict that a transfer stores in the repository: `ostrya pull`, `ostrya
  pull-local`, `ostrya receive`, and the receive endpoint of `ostrya serve`.
  `ostrya push` to an `s3://` address reads the key from the `config` of the
  bucket. The tool's pull writes what the source holds. The commit checksum does
  not cover detached metadata, so the objects both write stay identical. A local
  write, for example `ostrya commit`, keeps the key
  (`../en/format/extensions/related-commits.md`, "The switch of the
  destination").

No harness repository sets the key (`harness.md`, "Constraints"), so every
matrix cell reads the tool's own behavior.

`fsck` accepts `--repo`, `--add-tombstones`, `-q/--quiet`, `-a/--all`,
`--delete`, `--verify-bindings`, `--verify-back-refs`, and the port extensions
`--no-mark-partial` and `--no-mark-attachments`. Nothing is missing. The phase,
finding, and summary text the command writes, the two binding checks, and the
exit statuses are in `cli-behavior.md`, "CLI output formats", `fsck`, together
with the progress line the tool writes and the port does not. A symlink under
`refs/` that names a directory ends an `fsck` run with exit 1 in both
implementations, in different words ("P1", `refs`).

The port's object walk runs to its end whatever the switches carry, so one run
reports every fault it reaches and marks every commit an absent object leaves
incomplete. A run ends early at three conditions alone, each of which stops the
port from reading what it must read next: a ref over a commit object the store
does not hold, because the phase cannot checksum a commit it cannot load; a
dirtree that is absent, because the objects beneath it cannot be named, so a run
that went on would state an object set it never had; and a `--verify-bindings`
or `--verify-back-refs` failure, because it states a fact about the ref graph
rather than about an object, marks nothing, and leaves the phase that found it
with nothing further to decide. The tool ends a run at the same three conditions
and at the first faulty object as well, unless `-a` or `--delete` carries it on.
In the tool, `-a` also carries phase 1 and phase 2 past a commit object whose
checksum does not match. It carries the object walk past such an object in the
same way.

`-a` therefore carries a meaning of the port's own. In the tool it decides where
a run ends; in the port the walk runs to its end without it, and the switch
selects one thing: whether `--add-tombstones` may act after a walk that found an
object whose bytes do not match its name. The tombstone step deletes a commit
object and writes a `.tombstone-commit`, so the port holds it to the walk the
tool holds it to.

`--delete` carries the same permission alone, because it also carries the object
walk of the tool to its end. A walk whose findings are absent content objects or
absent dirmeta objects alone needs neither switch. An absent content object or
an absent dirmeta never ends a run in either implementation. An absent dirtree
ends the run: it is one of the three conditions that end a run early. The
repository the two leave therefore agrees in every combination of `-a`,
`--delete`, and `--add-tombstones`, over a sound repository and over a faulty
one alike. `--delete` takes no such gate of its own: the objects it unlinks and
the commits it marks are the same set with `-a` and without it in both
implementations.

Twelve divergences stand at `fsck`:

- the progress line. The tool writes `fsck objects (n/total) pct%` to standard
  output: the first update, the last one, and about one more a second between
  them, so a short run writes two lines and a long run writes more, their
  numerators following the host's throughput. On a tty it draws a `[=  ]` bar
  sized to the terminal and repaints it in place with `ESC 7` and `ESC 8`. The
  port writes no progress line at all, on a tty or off one. The object count the
  line reports is `FsckReport::objects_checked`, which a library caller reads.
  The repository is unaffected, and the cited tests drop the block from both
  sides before comparing;
- the order of the findings, and the order of the commits inside one. The tool
  emits both in the iteration order of its own hash containers; the port emits
  the findings sorted by object checksum and each commit list sorted. The same
  reaches the back-reference check: where more than one commit fails it, the two
  name different commits. This is the hash-container carve-out of `CLAUDE.md`,
  "CLI compatibility is functional, not literal", and the cited tests sort both
  before comparing;
- a faulty repository run with neither `-a` nor `--delete`. The tool ends at the
  first fault its own walk order reaches, writes that one finding as its own
  `error: ` line, and writes no closing line. Where no condition ends the run
  (`cli-behavior.md`, "CLI output formats", `fsck`, "Where a run ends"), the
  port carries the walk to its end, writes every finding plain, and closes with
  `error: Repository corruption encountered`. The port's finding set and its
  `state/` markers are therefore a superset of the tool's over a repository
  holding more than one fault, and they do not follow a walk order: one
  repository gives one finding set. `-a` and `--delete` carry the tool to the
  end of the object set and the two agree again, which is the form the cited
  tests compare; a no-switch run is compared on its exit status and its object
  and `state/` inventory, and the port's own text is stated beside it;
- what `-a` selects. The tool reads it as "do not stop at the first fault",
  which decides where a run ends. The port's walk reaches its end without it, so
  the port reads it as the permission `--add-tombstones` needs to act after a
  walk that found a corrupt object. The two meanings pick out the same runs: the
  tool's walk reaches the tombstone step under `-a` and the port's step is
  released by it, so the repository agrees in both arms;
- an object whose own framing is broken. Over a content object the two part in
  wording alone -- the tool's `File header size 1476395034 exceeds size 38`
  against the port's `content header exceeds the size cap`, over one `.filez`
  whose first byte was flipped -- and the exit status and the repository agree.
  Over a metadata object they part further, because the two readers part. The
  port's GVariant reader takes normal-form input alone, so an object whose
  framing is broken is reported and left where it stands: `--delete` unlinks
  nothing and no commit is marked. The tool's reader takes data that is not in
  normal form and yields default values for the parts it cannot frame, so what
  the tool does next follows what those defaults are. Where the shifted offset
  reads as an entry, the tool refuses the object before it checksums anything
  (`error: Invalid checksum of length 5 expected 32`), exits 1, and writes
  nothing, which is the outcome the port reaches by its own path. Where the
  shifted offset reads past the object's own end, the tool sees an empty
  dirtree, checksums the object, and under `--delete` unlinks it and marks the
  commit partial, where the port keeps both. The two exit 1 either way;
- a dangling ref whose name the tool's ref enumeration skips. The tool never
  reads the name, so its run passes; the port enumerates it, loads the commit
  the ref names, and ends the run at exit 1. This is the out-of-band ref name of
  "P1" reaching a second command. A ref of that shape whose commit is present
  parts the two in neither direction;
- a positional argument. The tool accepts one and ignores it; `clap` refuses it
  with `error: unexpected argument '<value>' found` at exit 1. This is the class
  already recorded for the other commands that take no positional;
- a repeated boolean flag. The tool takes a second `-a`, `-q`, `--delete`,
  `--add-tombstones`, `--verify-bindings`, or `--verify-back-refs`; the port
  refuses it with `error: the argument '<flag>' cannot be used multiple times`
  at exit 1. This is the repeated-boolean-flag class already recorded for
  `export --no-xattrs` and the four `prune` flags;
- an attachment in field 2 that is absent, partial, or defective. The tool
  reports no finding for an entry of field 2 and exits 0 (`cli-behavior.md`,
  "CLI output formats", `fsck`, "Related commits in fsck"). The port writes one
  line for each such entry on standard error, marks the commit that names an
  absent or a partial attachment as partial unless `--no-mark-partial` or
  `--no-mark-attachments` is given, and exits 1 with `error: Repository
  corruption encountered`. A defective entry gets no marker.
  `../en/format/extensions/related-commits.md`, "Attachments in the fsck",
  states the rules. Over a repository whose attachments are complete, the two
  agree;
- a ref under `refs/mirrors/<own id>/`, where `<own id>` is the `collection-id`
  of the repository. Such a ref comes from an out-of-band change alone, because
  no writer of the port writes it. The tool prints no line for it and exits 0.
  The port prints `Ref under the own collection id, not read: refs/mirrors/<own
  id>/<name>` on standard output for each such ref, also with `-q`, and exits 0.
  The line is a divergence of the terminal output alone: the ref resolve, the
  ref listings, the summary, and the archive view of the port ignore such a ref,
  and the line names it. Both check the commit of the ref, so a missing commit
  ends both runs at exit 1. `../en/format/extensions/collection-pull.md`, "The
  pull of collection refs", states the rule;
- an object that the run cannot read, for example an object of mode 0000 under
  its owner. The tool reads it as a corrupt object (`cli-behavior.md`, "CLI
  output formats", `fsck`, "An object that the run cannot read"). With
  `--delete`, the tool deletes the object, an intact object included, and marks
  each commit that reaches it as partial. The port ends the run at the first
  read of an object that fails with a permission error (`EACCES` or `EPERM`). It
  writes `error: i/o error: objects/<xx>/<rest>: Permission denied` and exits 1,
  with each option. It deletes no object, marks no commit, and writes no
  tombstone. Both exit 1. Without `--delete`, both leave the repository
  unchanged. In the port, each read error of the operating system on the commit
  of a ref or on a dirtree, for example `EIO`, ends the run in the same way,
  with the path of the object. Another read error on a dirmeta, on a content
  object, or on a commit that no ref names is a corrupt object in the port too,
  and `--delete` deletes it.
- a skipped partial commit. The tool reads the first byte of the marker
  `state/<commit>.commitpartial`: `f` fails the run, and each other content, a
  symlink to an empty file, and a directory pass (`cli-behavior.md`, "CLI output
  formats", `fsck`, "The summary lines"). The port reads the type and the size
  of the entry with one `lstat`. Only an empty regular file is the marker of a
  pull and passes, and each other entry fails the run. The port therefore exits
  1 for a file that starts with another byte, for a symlink, and for a
  directory, and exits 0 for an empty marker of mode 0000, which ends a run of
  the tool with `Permission denied`. The port skips a commit whose marker is a
  dangling symlink, which the tool verifies, and exits 1 for a FIFO, at which
  the tool does not end. The number in `error: <N> partial commits from
  fsck-detected corruption` counts the commits with the marker of `fsck` in the
  port, and each skipped commit in the tool. The number in `<N> partial commits
  not verified` counts each skipped commit in both. The two agree on the markers
  that they write: an empty file of a pull, and a file with the byte `f` of
  `fsck` (`fsck_passes_a_commit_with_the_marker_of_a_pull` and
  `fsck_partial_markers_part_from_the_tool` in
  `crates/ostrya-cli/tests/cli.rs`).

`fsck --add-tombstones` deletes a commit object and leaves a branch ref standing
over it, so repeated runs walk a broken branch backwards one commit per run
until the ref cannot resolve. The port reproduces that: the object inventory is
the oracle and the port writes the bytes the tool writes.

`diff` accepts `--repo`, `--stats`, `--fs-diff`, `--no-xattrs`,
`--owner-uid=UID`, and `--owner-gid=GID`. Ten differences stand.

- a third positional argument. The tool accepts one and ignores it; `clap`
  refuses it with `error: unexpected argument '<value>' found` at exit 1. This
  is the class already recorded for the other commands;
- a repeated boolean flag. The tool takes a second `--stats`, `--fs-diff`, or
  `--no-xattrs`; the port refuses it with `error: the argument '<flag>' cannot
  be used multiple times` at exit 1. This is the repeated-boolean-flag class
  already recorded for `export --no-xattrs` and the four `prune` flags;
- the order of a directory side's lines. Both implementations name the entries
  in the order the directory returns them, so the two agree wherever the two
  copies of one tree are returned in one order and part where they are not. This
  is the hash-container carve-out of `CLAUDE.md`, "CLI compatibility is
  functional, not literal". A cited test that builds two copies of one tree
  sorts both sides before comparing; a cited test that reads one pair of
  directories through both implementations compares the lines as they stand,
  since the order is then the directories' own;
- the wording of a directory side's read failure. The tool writes `Error when
  getting information for file “<path>”: No such file or directory`, `Error
  opening file <path>: Permission denied`, and `Error opening directory
  '<path>': Permission denied`, each naming the lexically absolute path; the
  port writes its own sentence naming the call and the path as the command line
  spelled it. Both exit 1 and write no object;
- a path argument naming a regular file. The tool opens it as a directory and,
  where the file is the second side, reports the first child it queried, so its
  message names a path that was never given (`“<file>/<first entry of the other
  side>”: Not a directory`); where the file is the first side it names the
  argument. The port names the argument in both positions. Both exit 1;
- a `--stats` run over a repository missing a content object. The tool writes
  the three count lines and then `error: Querying object <checksum>.file: No
  such file or directory`; the port writes no line of the block,
  `Repo::diff_stats` returning the counts and the size together. Both exit 1 and
  change nothing on disk;
- `-v`. The tool writes `OT: ` trace lines to standard error and leaves standard
  output unchanged. The port's `-v` writes the line `ostrya: using repository
  PATH` to standard error and no `OT: ` line, as on each subcommand that opens a
  repository other than `receive` and `send`;
- an extended attribute whose value is zero bytes long, on a directory side. The
  tool's reader drops such an attribute and the port keeps it, so the port
  reports a modification the tool does not. Two directories differing in one
  such attribute alone report `M` in the port and nothing in the tool, and no
  ingest takes place on either side. The same rule at ingest is recorded in
  `m0-content.matrix`, row `C4`, and left undecided there;
- the rendering of a directory side's entry name that is not valid UTF-8. The
  tool writes the bytes the directory returned; the port writes U+FFFD for each
  invalid byte, `DiffEntry::path` being a `String`. Both list the entry, descend
  into it, report every other change, and exit 0;
- a symlink target that is not valid UTF-8, on a directory side. The tool reads
  every such target as one value, so two of them of one name report nothing and
  it writes two GLib criticals to standard error; the port compares the bytes,
  so two targets that differ report `M`. A valid target held against one that is
  not valid UTF-8 reports `M` in both.

`summary` accepts `--repo`, `-u/--update`, `-v/--view`, `--raw`,
`--list-metadata-keys`, `--print-metadata-key=KEY`, `-m/--add-metadata=KEY`,
`--gpg-sign=KEY-ID`, `--gpg-homedir`, `--sign=KEY-ID`, `--sign-type`, and the
port extensions `-s` (the short form of `--sign-type`), `--verify`,
`--last-modified`, `--metadata-commit-timestamp`, `--keys-file`, `--keys-dir`,
`--remote`, `--auth-group=NAME`, `-c/--client-groups`, `--x509-chain=FILE`,
`--x509-crl=FILE`, `--x509-ca-file=FILE`, `--x509-identity=IDENTITY`,
`--x509-eku=OID` ("X.509 chains" in "Port extensions"), and a positional
`KEY_ID...`. Nothing is missing. `--auth-group=NAME` reads the summary of the
auth item of the client group `NAME` with `-v`, `--raw`, `--list-metadata-keys`,
and `--print-metadata-key` (`../en/format/extensions/auth-summaries.md`,
"Summaries of auth items"). The port refuses it at exit 1 for a group that does
not exist, a group with `summary=false`, a group whose `auth` list holds more
than one item, and with `-u`, `--verify`, a signing key, or no read option. With
no client group, `NAME` is `anonymous`, the implicit group. `-c/--client-groups`
needs `-u`. With it, `-u` writes and signs the summary of each auth item,
removes the files of each item with no summary, and leaves `summary` and
`summary.sig` as they are. In a repository with a collection id it writes no
anchor commit. The port refuses `-c` with no `-u` at exit 1. The tool refuses
`--verify`, `--keys-file`, `--keys-dir`, `-s`, `-c`, and `--client-groups` with
`error: Unknown option <arg>` at exit 1, and verifies a summary signature
through a remote alone. A signing `--keys-file` of the spki engine holds PEM
`PRIVATE KEY` blocks, the form of a `sign --keys-file`, and each block adds one
signature (`../en/format/signing.md`, "Signing details"). A symlink under
`refs/` that names a directory ends `summary -u` of the tool with exit 1. The
port leaves the link out of the summary and exits 0. In a repository with a
collection id, a link at `refs/heads/ostree-metadata` makes the tool report
`Couldn't open ref 'ostree-metadata': Is a directory`, and the port reports
`error: ref not writable: ostree-metadata: names an alias`. Both exit 1 and
write no summary ("P1", `refs`). An alias of a ref at
`refs/heads/ostree-metadata` makes the tool replace the link with the anchor ref
and exit 0. The port refuses it with the same error at exit 1, and writes no ref
and no summary. The port's `summary --verify` reads the key sources of its `sign
--verify` (`cli-behavior.md`, "CLI output formats", `sign`, "The key sources of
`sign`"), with one verifier for each engine, and refuses `--sign` and
`--gpg-sign`. With `--remote`, it reads the keys of the remote alone, for the
engines that `gpg-verify-summary` and `sign-verify-summary` of the remote turn
on. It refuses an armored `<remote>.trustedkeys.gpg`, as `sign --verify
--remote` does. A `-s` with no key selects its engine, and the port then reads
the keys of the selected engines alone. With no key, no `--remote`, and no `-s`,
the port skips an engine that finds no signature, as its `sign --verify` does.
The multi-engine report reads `summary` and `summary.sig` one time, so each
engine checks the same bytes. The port refuses `--remote` in each mode other
than `--verify`, `-u` and the read options included, with `error: signature:
--remote applies to --verify alone`. It refuses `--keys-dir` in the same modes
with `error: signature: --keys-dir applies to --verify alone`. In a `--verify`
run with a KEY-ID or a `--keys-file`, it refuses `--keys-dir` with `error:
signature: a KEY-ID or a --keys-file gives the keys of the verify; it reads no
--keys-dir`. A `--verify` run refuses `--gpg-homedir` with `error: signature:
--gpg-homedir applies to signing alone`. On this command the tool binds `-v` to
`--view`, and `--verbose` has no short form. The port carries the same shape:
`summary` declares `-v/--view` and a long-only `--verbose`, and every other
subcommand, together with the top level, keeps `-v/--verbose`. `-m`, `--sign`,
and `--gpg-sign` are read with `-u` alone, and both implementations check every
one of them before the regeneration, so a refusal leaves `summary` and
`summary.sig` as they stood (`cli-behavior.md`, "CLI output formats", `summary`,
"The `-u` checks"). Eighteen differences stand.

- `-v` does not turn on the debug stream. The tool binds `-v` to `--view` and
  `--verbose` together and writes `OT: using fuse: 0` for a read-only view; the
  port binds `-v` to `--view` alone and writes nothing to standard error. `clap`
  gives one short form to one argument, so the port carries `-v/--view` as one
  flag and `--verbose` as another. Standard output is unaffected, and `ostrya
  summary --verbose` still writes the repository-resolution line the port's
  global `--verbose` writes everywhere;
- a positional argument. `summary` takes none in the tool, which accepts one and
  ignores it, writing the report as if it were absent. The port keeps the
  positional as a signing key identifier, a port extension beside
  `--sign=KEY-ID` read under the same `--sign-type`. With `-u` the positional
  keys sign after every `--sign` key. Without `-u` they sign each summary that
  stands, the root `summary` and each summary of an auth item, and signing
  precedes every reading option, so `summary --view <word>` signs where the word
  is a key and refuses at exit 1 where it is not. The tool writes the report and
  the port writes none;
- a repeated switch. The tool takes a second `-v`, `--view`, `--raw`, or
  `--list-metadata-keys` and runs the command, and takes the last occurrence of
  a repeated `--print-metadata-key`; the port refuses each with `error: the
  argument '<flag>' cannot be used multiple times` at exit 1. This is the
  repeated-flag class already recorded for `export --no-xattrs` and the four
  `prune` flags;
- the absent-summary wording. The tool reports `error: openat(summary): No such
  file or directory` and the port reports `error: opening summary: No such file
  or directory`. Both exit 1 and write nothing to standard output;
- the no-option refusal wording. The tool reports `error: No option specified;
  use -u to update summary`; the port reports `error: invalid format: nothing to
  do: pass --update, --verify, a reading option, or a signing key`, naming the
  options it carries, two of which the tool does not. Both exit 1. The refusal
  is also what `--sign`, `--gpg-sign`, or `-m` draws without `-u` and without a
  reading option, in both, before any value is read. The port reaches it before
  a positional key is read;
- the place a signing key takes among the reading options. The observation that
  settles it is `summary --sign=K --view`: both write the report and sign
  nothing, and `--sign`, `--gpg-sign`, and `-m` are inert beside every reading
  option in both. The port's extensions order the other way. A positional key or
  a `--keys-file` signs and returns before any reading option is read, so
  `summary --view --keys-file=F` writes a signature and no report. The tool
  carries neither surface;
- the entry order of the metadata dict after `-m`. With any `-m`, the tool
  stores the whole dict, its own keys included, in the order of a hash table,
  which follows the key set and not the command line: `-m b=1 -m n=2` stores
  `mode, n, b, last-modified, indexed-deltas, tombstone-commits`. The port
  stores the standard order and then the user keys in first-occurrence order.
  Rebuilding a hash-table order is the engine rule 2 forbids, and `commit
  --bootable` carries the same class of divergence ("P2", `commit`). The key set
  and every value agree, the report follows the stored order, and some key sets
  keep the standard order in the tool, where the two `summary` files agree byte
  for byte;
- the entry order of the `ostree.static-deltas` map of a summary that lists two
  or more deltas. The tool writes the entries in the order of a hash table,
  which follows the set of delta names and, for some names, the order it read
  them, and which can differ from the order of an index file over the same set.
  The order is the same over runs on one tree, and removing deltas can swap the
  order of two that stay. The port writes them in name order, the rule 2
  decision the `static-delta` entry below records for the index files. The
  entries and each digest agree. For some sets the tool's order is name order by
  chance, and the two maps then agree;
- the engine of each key, the rule `commit --sign-type` records. The tool
  applies the last `--sign-type` to each `--sign`, positional, and `--keys-file`
  key. The port gives each key the engine of the nearest `--sign-type` before
  it, and `ed25519` to a key before the first `--sign-type`. `--gpg-sign` is not
  a key of a `--sign-type`;
- a `--sign-type` with no key of its own, the rule `commit --sign-type` records.
  The port refuses it at exit 1 in each mode of `summary` other than `--verify`,
  the read options included, and keeps `summary` and `summary.sig`. It reads
  each name first, so a name that no engine carries gets the refusal of the
  name. The tool reads `--sign-type` only where a key needs an engine: `-u
  --sign-type=ed25519` with no key signs nothing and removes `summary.sig`
  (`summary/update-without-sign-drops-sig`), and `-u --sign-type=bogus` with no
  key runs (`summary/sign-type-unread-without-a-key`). A `--verify` run with no
  key takes each `--sign-type` as a selection of its engine;
- `--sign-type=gpg` names an engine the port carries and the tool build does
  not, the rule `commit --sign-type` already records. The tool's build reports
  `error: Requested signature type is not implemented` for `gpg` beside
  `--sign`, where the port reads a key after `--sign-type=gpg` under `gpg` when
  it is built with the `gpg` feature. The port looks up a `gpg` selector given
  to `--sign` or as a positional key before the regeneration, the way it looks
  up a `--gpg-sign` selector. Under `spki` both read the key before the
  regeneration: the `ostree` 2026.1 build with OpenSSL on the NixOS development
  host, and the port when it is built with the `spki` feature. A tool build
  without the features `openssl` and `sign-spki` refuses `spki` with the same
  `not implemented` line;
- `-m` in a repository with a collection id. The tool adds the caller keys to
  the metadata of the `ostree-metadata` anchor commit as well. The two bindings
  win over a caller key of the same name, a repeated caller key takes its last
  value, and the tool keeps any other caller key, `ostree.summary.mode` among
  them. With a caller key present the tool stores the anchor dict in the order
  of a hash table, even for one key: `-m k=1` stores
  `ostree.collection-binding`, `k`, `ostree.ref-binding`, and `-m b=1 -m n=2`
  stores `n`, `b`, `ostree.collection-binding`, `ostree.ref-binding`. The anchor
  checksum follows that order. The port refuses the run at exit 1 before the
  regeneration with `error: unsupported: summary metadata keys in a repository
  with a collection id`, and `summary`, `summary.sig`, and the anchor ref keep
  their state. Rule 1 decides it: carrying the keys in the port's own order
  writes an anchor with another checksum (`../en/format/summary.md`, "The
  `ostree-metadata` anchor commit");
- a 64-byte `--sign` value whose halves are not an ed25519 key pair, the class
  `commit --sign` records above. 64 zero bytes are one such value. The tool
  signs with it at exit 0. The port refuses it at exit 1 before the regeneration
  with `error: signature: ed25519 secret key: signature error: Mismatched
  Keypair detected`, and `summary` and `summary.sig` keep their state;
- an inline `spki` secret key of `--sign`, the class `commit --sign` records
  above. The decode parts as there. The tool reports `error: openssl: Failed to
  initialize spki key` where the port reports its `error: signature: spki secret
  key:` line. Both exit 1 before the regeneration, and `summary` and
  `summary.sig` keep their state;
- the summaries of the client groups. The tool reads no client group, and
  `summary -u` writes one `summary` of each local ref and each mirror ref. The
  port writes the same root `summary`, which holds each ref whatever the client
  groups. It also writes one summary for each auth item that a group with
  `summary=true` carries, `anonymous` included, under
  `extensions/ostrya/summary/`, with an `.access` file for each item
  (`../en/format/extensions/auth-summaries.md`, "Summaries of auth items").
  `ostrya serve` and `ostrya send` serve these summaries, and never the root
  `summary`. `summary -u -c` writes these summaries alone. A malformed client
  group refuses `summary -u` at exit 1 before any write, and the tool ignores
  the group. For each directory under `refs/mirrors/` whose name is not a
  collection id, the port writes one `warning:` line to standard error and
  leaves the directory out of each summary;
- field 0 in a repository whose `refs/mirrors/<own id>/` holds a ref, where
  `<own id>` is the `collection-id` of the repository. Such a ref comes from an
  out-of-band change alone, because no writer of the port writes it. The tool
  puts each ref of that directory into field 0 under its plain name, and the
  mirror ref takes the place of the ref of `refs/heads` of the same name. The
  port ignores that directory, and field 0 holds the refs of `refs/heads` alone.
  The collection map agrees, and neither holds the own id.
  `../en/format/summary.md`, "Summary -- `(a(s(taya{sv}))a{sv})`", states the
  rule;
- a write error on standard output other than a closed pipe. With standard
  output on `/dev/full`, each reading option of the tool exits 0 with nothing on
  standard error (`ostree` 2026.1, 2026-12-04). The port reports `error: i/o
  error: No space left on device (os error 28)` and exits 1. Into a pipe with no
  reader, both exit 0 with nothing on standard error (`cli-behavior.md`, "CLI
  output formats", `summary`, "Exit status");
- a `summary` file whose bytes are not a document of the summary type. Such a
  file reaches a repository only through a write that is neither
  implementation's. The tool reads it as an empty document, so `--raw` writes
  `(@a(s(taya{sv})) [], @a{sv} {})`, `-v/--view` and `--list-metadata-keys`
  write nothing, all three exit 0, and `--print-metadata-key=KEY` refuses at
  exit 1 with `error: No such metadata key '<key>'`. The port refuses the
  document itself at exit 1 with nothing on standard output, for all four
  options. A zero-length `summary` file reads the same way on each side.

The time zone a `summary -v` report renders an instant in is the divergence "P3"
records for `remote summary`, reached here by the local command: the tool
renders in the host zone with that zone's offset and the port renders in UTC.

`static-delta` accepts the subcommands `list`, `generate`, `apply-offline`,
`reindex`, `show`, `delete`, `indexes`, and `verify`. `show` and `verify` take a
delta name or the path of a superblock file, `delete` takes a delta name alone,
`list` lists the deltas under `deltas/`, and `indexes` lists the
`delta-indexes/` cache (`cli-behavior.md`, "CLI output formats",
`static-delta`). `apply-offline` takes a path, a superblock file or a directory
that holds `superblock`, and the key options of `verify`. Both implementations
fold the path as text before they open it. Each `..` removes the component
before it, so `<link>/../<dir>` names `<dir>` beside the link and
`<dir>/superblock/..` names `<dir>`. `verify` and `apply-offline` take `spki` in
a build that carries the engine, the sign-type rule this section states for
`commit --sign-type`. `reindex` takes `--to=REV`, which rewrites or removes the
index file of one target and reads REV by the rule of one half of a delta name;
the last `--to` wins. A `--keys-file` and each key-store file of the spki engine
hold PEM `PUBLIC KEY` blocks (`../en/format/signing.md`, "Signing details",
"spki"). Fifty-two differences stand on `show`, `delete`, `list`, `indexes`,
`verify`, `apply-offline`, and `reindex`.

- a superblock file over 128 MiB (134217728 bytes). The port refuses it in
  `show`, `verify`, and `apply-offline`, and a pull refuses the fetched
  superblock, with `error: i/o error: static delta file <path> exceeds the size
  ceiling` or the fetcher's size refusal. For a delta name, `show` and `verify`
  write `error: invalid format: deltas/<fanout>/<rest>/superblock is larger than
  its cap of 134217728 bytes`. The tool has no such ceiling: it writes a
  140,007,544-byte superblock with `--inline` and applies it offline at exit 0.
  Only an inline delta whose parts add up to more than 128 MiB reaches the
  ceiling. The ceiling is the bound the port holds for metadata that it reads
  whole;

- a part that fails its checksum or passes its declared size. The port refuses
  it at exit 1 after the `PartMeta<i>` line, before it decompresses a byte of
  it, with `error: invalid format: static delta part checksum mismatch` or
  `error: invalid format: static delta: a stream passed the <n> byte(s) declared
  for it`. The tool checks neither. Where the tampered part still decodes, the
  tool prints the counts of what it decodes at exit 0. A truncated xz part makes
  the tool fail with `Input buffer too small` at exit 1. Where the superblock
  states the checksum and the size of the truncated part, the port refuses it at
  exit 1 after the `PartMeta<i>` line with `error: i/o error: out of memory`.
  `apply-offline` refuses such a part with the same error at exit 1, and a pull
  fails with the same error. The xz decoder of the port gives this error for a
  stream that makes no progress. Only a write that is neither implementation's
  reaches this;

- a part the superblock carries inline. The port reads it from the metadata
  dict, in the name form and the path form. The tool reads no inline part: in
  both forms it opens `deltas/<fanout>/<rest>/<i>` in the repository and refuses
  at exit 1 after the `PartMeta<i>` line where that file is absent;

- the part files of a superblock named by path. The port reads them from the
  directory that holds the superblock file. The tool reads the repository's part
  files for the delta the superblock names, and refuses where the repository
  holds none. Over a superblock inside the repository's own `deltas/` tree the
  two read the same files;

- a superblock that does not parse. The tool prints the lines it read before the
  failure, for example `Delta:`, `Signed:`, and `From <scratch>`, and then
  `error: Invalid checksum of length 0 expected 32`. The port prints no line and
  its own `error: invalid format:` sentence. `apply-offline` over such a file
  reports the same tool line, and the port's own `error: invalid format:` or
  `error: gvariant:` sentence. Both exit 1 and write no object. Only a write
  that is neither implementation's makes such a superblock;

- an operation stream that both refuse, in a part that passes its checksum: an
  unknown opcode, a stream that ends inside an operation, an operand the port
  reads as past 64 bits, an `S` range past the data-source blob, and an `r`
  range past the blob. The port prints no `PartPayload<i>` line and refuses with
  its own `error: invalid format: static delta:` or `error: invalid varint:`
  sentence. The tool prints the line and then refuses, for example with `error:
  Unknown opcode 88 at offset 0` or `error: opcode open-splice-and-close:
  Invalid offset/length 0/100`. Both exit 1. A `w` range past the blob with no
  read source set and a `B` range past the blob are no refusal: both count the
  operation and exit 0. A publisher's own bytes alone reach this;

- an `o` whose mode index or xattr index is outside its table. The tool prints
  the `PartPayload<i>` line and then aborts on a GLib error, `Attempt to access
  item 0 in a container with only 0 items` for an empty mode table, and dies on
  `SIGABRT`. The port reads no table entry to count the operation, so it counts
  the `o` and exits 0. A publisher's own bytes alone reach this;

- a part whose xz stream states a dictionary that needs more than 128 MiB of
  decoder memory. The port refuses it at exit 1 after the `PartMeta<i>` line
  with `error: invalid format: static delta: part payload needs more than 128
  MiB of xz decoder memory`. `apply-offline` refuses such a part with the same
  error at exit 1 and writes no object, and a pull fails with the same error.
  The tool allocates what the stream states: a 234,413-byte part stating a 1.5
  GiB dictionary reports at exit 0 with 1,549 MiB of resident memory. A part the
  tool's generator or the port's writes states a 32 MiB dictionary;

- the line order of `indexes`. The tool prints the targets in the order the
  directory returns them, and the port sorts them. This is the hash-container
  carve-out of `CLAUDE.md`, "CLI compatibility is functional, not literal";

- the line order of `list`. The tool prints the delta names in the order the
  directories return them, and the port sorts them. This is the same
  hash-container carve-out;

- a `deltas/<fanout>/<rest>` name that does not decode, where `<rest>` holds a
  `superblock`. The tool lists a lenient decode at exit 0: for
  `deltas/zz/garbage` it prints a line that starts `cf381aadb6a07b`, and the
  bytes after the decoded ones change from run to run. The port refuses the
  listing at exit 1 with `error: invalid checksum:` and nothing on standard
  output. Where `<rest>` holds no `superblock`, both skip the entry. Only a
  write that is neither implementation's makes such a name;

- an index name outside the modified-base64 form: a character outside the
  alphabet, or a last character whose low bits are not zero. The tool lists a
  lenient decode, and for some such names bytes the name does not determine. The
  port skips the entry. Only a write that is neither implementation's makes such
  a name;

- the wording of an `indexes` read failure. The tool writes `error: opendirat:
  Not a directory` and `error: opendir(<fanout>): Permission denied`, and the
  port writes the library's `error: i/o error:` sentence. For a `delta-indexes`
  that is a regular file, the port writes `error: invalid format: delta-indexes
  is not a directory`. Both exit 1;

- the wording of a `list` read failure. For a `superblock` that is a symlink
  loop, the tool writes `error: fstatat(<rest>/superblock): Too many levels of
  symbolic links`. For an entry that cannot be searched, it writes `error:
  fstatat(<rest>/superblock): Permission denied`. For a `deltas` that is a
  regular file, it writes `error: opendirat: Not a directory`. The port writes
  `error: invalid format: deltas/<fanout>/<rest>/superblock passes through a
  symlink; ostrya refuses a symlink in the repository`, the library's `error:
  i/o error:` sentence with `Permission denied (os error 13)`, and `error:
  invalid format: deltas is not a directory`, and both exit 1;

- the wording of a `delete` failure other than an absent delta. The tool writes
  `error: fstatat(<path>): <reason>`, `error: open(<path>): <reason>`, and
  `error: Removing <path>: unlinkat(<name>): <reason>`, and the port writes the
  library's `error: i/o error:` sentence, or `error: invalid format:` for a file
  at `deltas` or at the fanout. Both exit 1, and both leave the entries the
  removal did not reach;

- a dangling symlink or a symlink loop at the delta path under `delete`. The
  tool follows the link: it reports `error: Can't find delta <name>` for a
  dangling link and a `Too many levels of symbolic links` error for a loop, at
  exit 1, and the link stays. The port removes the link at exit 0;

- a symlink at `deltas`, at `delta-indexes`, at a `superblock`, or at a fanout
  or a delta directory that a command names, in the cases that "Global
  conventions" lists. The port refuses it at exit 1, and the tool follows it;

- a directory or a FIFO at the `superblock` or at a part file of a delta name
  under `show`, and at the `superblock` of a delta name under `verify`. The port
  writes `error: invalid format: deltas/<fanout>/<rest>/<file> is not a regular
  file` at exit 1, where `<file>` is `superblock` or the number of the part. The
  read does not wait on a FIFO. For a path that names a directory, both write
  `error: Is a directory` at exit 1 (`cli-behavior.md`, `static-delta`, "The
  arguments");

- an extra positional argument. The tool ignores it on `show`, `delete`, `list`,
  `indexes`, and `reindex`, and `clap` refuses it with `error: unexpected
  argument '<value>' found` at exit 1. For `delete` the port removes nothing.
  For `reindex` the tool runs the pass the options select, the full pass with no
  `--to` and the pass over one target with it, and the port writes nothing. This
  is the class already recorded for `diff`;

- `reindex --to` with no value. The tool writes `error: Missing argument for
  --to`. The port writes `error: a value is required for '--to <REV>' but none
  was supplied`. This is the parser text that `commit` records for `--fsync`.
  Both exit 1;

- the entry order of an index file that lists two or more deltas. The tool
  writes the entries in the order of a hash table, which follows the set of
  delta names and, for some names, the order it read them. The port writes them
  in name order. Rebuilding a hash-table order is the engine rule 2 forbids, so
  this is a difference in the repository bytes, the class `summary -m` records.
  The entries and each digest agree, an index file of one entry is
  byte-identical, and the tool pulls with `--require-static-deltas` from a
  repository the port indexed. For some sets the tool's order is name order by
  chance, and the two files are then byte-identical;

- a directory at the index path under `reindex`, or a path component that is no
  directory. For a directory at the index path of a target with deltas the tool
  reports `error: renameat(<temp>, <index>): Is a directory`, and for a target
  with no delta `error: unlink(<index>): Is a directory`. The port reports
  `error: i/o error: Is a directory (os error 21)` in both cases. The port
  reports the same line in the full pass. For a target with no delta, a regular
  file at the fanout or at `delta-indexes`, or a symlink at the fanout to a
  regular file, makes the tool report `error: unlink(<index>): Not a directory`.
  The port reports `error: invalid format: delta-indexes/<fanout> is not a
  directory`, `error: invalid format: delta-indexes is not a directory`, and
  `error: invalid format: delta-indexes/<fanout> passes through a symlink;
  ostrya refuses a symlink in the repository`. Both exit 1 and leave no temp
  file. For a dangling symlink at the fanout, the tool exits 0, and the port
  refuses the symlink at exit 1;

- `Endianness:` for a superblock with no `ostree.endianness` key, or a byte
  other than `l` and `B`. The port prints `little` and reads the size fields as
  little-endian in all three cases. With the key absent over a delta whose sizes
  are little-endian, the tool prints `Endianness: invalid`. With the key absent
  over a delta the tool wrote under `B`, the tool prints `Endianness: big
  (heuristic)` and swaps the sizes, by a size-ratio heuristic
  (`../en/format/static-deltas.md`, "Endianness"). With the byte `x`, the tool
  prints `Endianness: invalid`. Only a write that is neither implementation's
  makes such a superblock: both generators write the key;

- the decimal separator of the size wording. The port always writes `.`. The
  tool formats through the C library's locale, and only the `C` and `C.UTF-8`
  behavior is observed on this host;

- `verify --sign-type=dummy`. The tool reads the keys and reports `Verification
  fails` with a reason, for example `no signature for 'ostree.sign.dummy' in
  static-delta superblock`. With no key source, the tool reports `error: not
  implemented`. Both exit 1. With `OSTREE_DUMMY_SIGN_ENABLED=1`, the tool
  verifies a dummy-signed delta, and only that variable lets the tool write such
  a delta. The port refuses before it reads a key, with `error: dummy signature
  type is only for ostree testing` and nothing on standard output, at exit 1;

- `apply-offline --sign-type=dummy`. The port refuses at exit 1 with the same
  line as for `verify` and writes no object. The tool applies the delta at exit
  0 with no key source, and applies an unsigned delta at exit 0 under a key.
  Over a signed delta under a key, the tool reports `error: no signature for
  'ostree.sign.dummy' in static-delta superblock` at exit 1;

- the GLib warning before the unknown-sign-type error of `apply-offline`. The
  tool writes a GLib warning block on standard error and then `error: Requested
  signature type is not implemented`. The port writes the last line alone. Both
  exit 1 with nothing on standard output and write no object;

- a part file that does not open under `apply-offline`, for example a superblock
  copied away from its parts. The tool reports `error: Opening deltapart '<i>':
  <reason>`. The port reports the library's `error: i/o error:` sentence. Both
  exit 1 and write no object;

- the detached metadata of the target under `apply-offline`. Where the
  superblock carries a copy of the detached metadata of the target
  (`../en/format/static-deltas.md`, "Superblock fields"), the tool writes the
  `.commitmeta` of the target from that copy (`cli-behavior.md`, "CLI output
  formats", `static-delta`, "`apply-offline`"). The port writes no
  `.commitmeta`. Both exit 0 and write the same objects, and neither writes a
  ref. `../roadmap.md`, "Gaps in the library", lists the work;

- the deltas `apply-offline` takes. `ostree static-delta apply-offline` refuses
  a delta whose fallback array is not empty, with `Cannot execute delta offline:
  contains nonempty http fallback entries`. To the tool, fallbacks are a pull
  mechanism. The dispatch of its `open` opcode asserts a repository of the bare
  family. So a delta that carries rollsum or bspatch objects applies offline
  into `bare`, `bare-user`, or `bare-user-only` alone. A delta of splices alone
  applies into each mode. The limits are in the applier, so they also apply to a
  delta that the tool generates. The port has neither limit. It applies rollsum
  and bspatch objects into an `archive` repository. It applies a delta with
  fallbacks where the objects that they name are already in the repository;

- the attachments of the target under `apply-offline`. The port reads field 2 of
  the target commit before it writes an object (`../en/format/static-deltas.md`,
  "Object delivery"). It refuses a defective entry, and an attachment that the
  repository does not hold complete, at exit 1 with `error: related commits in
  field 2 of commit <target>: <reason>` and nothing on standard output. It
  writes no object. The check also runs if the repository holds the target. The
  tool applies the delta with no check of field 2, also if the repository holds
  the target;

- a 32-byte `apply-offline` key that decodes to no curve point. The port refuses
  every run that carries such a key at exit 1 with the error it gives for
  `verify` and writes no object. The tool applies an unsigned delta at exit 0.
  Over a signed delta, the tool applies at exit 0 where another key verifies the
  signature, in either order of the keys. Where no key verifies it, the tool
  names each key in the failure line at exit 1 and writes no object;

- an ed25519 `verify --keys-file` line of the wrong length beside a valid line.
  A line of two or more whitespace bytes is a key of 0 bytes and counts as such
  a line. The tool loads the valid lines, prints `Verification OK` or
  `Verification fails`, and then exits 1 with the invalid-key error. The port
  refuses the run with the same error and nothing on standard output. Both
  exit 1. Where the file holds one line of two or more bytes and that line is
  not a valid key, the two agree byte for byte. Where the file holds two or more
  such lines, the tool writes a GLib warning and names the first line in an
  error that carries the `Invalid ed25519 public key:` prefix twice. The port
  names the first line with the prefix once;

- an ed25519 `--keys-file` line of 0 or 1 byte, a lone `\r` included, under
  `verify`, `sign --verify`, or `summary --verify`. The tool's `verify` and
  `sign --verify` die on `SIGSEGV` after a GLib assertion. The port skips an
  empty line and a lone `\r` line. It refuses any other 1-byte line, whitespace
  included, at exit 1 with `error: Invalid ed25519 public key: Ill-formed input:
  expected 32 bytes, got 0 bytes` and nothing on standard output;

- an ed25519 key-store line of 0 or 1 byte, under `verify`, `sign --verify`, or
  `summary --verify`. The tool's `verify` and `sign --verify` die on `SIGSEGV`
  after a GLib assertion. The port skips an empty line and a line of whitespace,
  and refuses any other 1-byte line with its strict base64 error;

- a `--keys-file` over 1 MiB (1048576 bytes), under `verify`, `sign --verify`,
  or `summary --verify`. The tool's `verify` and `sign --verify` read the whole
  file and verify with its keys. The port refuses the run at exit 1 with `error:
  signature: the key file '<path>' is over the 1048576-byte ceiling` and nothing
  on standard output. The ceiling is the one the port's key store applies to
  each of its files;

- a key-store file that cannot be read, for example a file of mode 000. The tool
  skips the file. It verifies with the other keys, and a skipped file that holds
  the only key reports `error: signature: ed25519: no keys loaded`. A skipped
  `revoked.ed25519` revokes nothing, so the tool reports `Verification OK` at
  exit 0 with a key that file revokes. The port refuses the run at exit 1 with
  `error: signature: the key file '<path>' cannot be opened: Permission denied
  (os error 13)` and nothing on standard output. The port's `sign --verify` and
  `summary --verify` refuse such a file the same way;

- an ed25519 key-store line (`--keys-dir` or the system key directories) that
  does not decode to a valid key, in the trusted or the revoked set. The tool
  skips the line with a GLib warning and verifies with the other keys. The port
  refuses the run with `error: signature: ed25519 public key must be 32 bytes,
  got <n>` and nothing on standard output. The store reader also decodes
  strictly, where the tool decodes leniently. The port's `sign --verify` and
  `summary --verify` read the store with the same reader;

- an empty `--keys-file` of the spki engine, or a file of white space only
  (space, horizontal tab, LF, form feed, and CR), under `verify`, `sign
  --verify`, or `summary --verify`. The tool refuses the run with `error:
  signature: spki: no valid keys in file '<path>'`. The port reads the file as
  no keys, so the run reports `error: signature: spki: no keys loaded` when no
  other source holds a key. An empty `verification-spki-file` of a remote is the
  same case: the tool refuses each pull with `error: Failed loading 'spki' keys
  from '<path>`, and the port adds no keys;

- an spki key-store file that the reader refuses: a file with no block, a block
  of another label, a block with no END line, or an END label that is not the
  BEGIN label. In the trusted set, the tool drops the file with no message and
  loads the other files. In `revoked.spki` and the files of `revoked.spki.d/`,
  the tool revokes no key of the file, or the keys of the blocks before the
  first error, with no message. A `revoked.spki` of base64 lines thus revokes
  nothing. The port refuses the run at exit 1 with an `error: signature:` line
  that names the file, in the trusted and the revoked set;

- a BEGIN line in an spki block. The tool reads the body lines before the inner
  BEGIN line as the block. The port refuses the file;

- an spki `PUBLIC KEY` block that does not decode: a body that is not a key DER,
  a header line, text that is not base64, or an empty body. The tool loads the
  file and fails when a verify reaches the key of that block, so the result
  depends on the order of the keys. The port refuses the file when it loads the
  keys;

- the body form of an spki `PUBLIC KEY` block. The tool reads a body of any line
  width, with blank lines, white space in a body line, characters that are not
  base64, and data after the padding. The port refuses a body line that is
  empty, or that holds a CR after it removes the one CR at the end of the line.
  The crate `pem-rfc7468` then decodes the body in the form of RFC 7468: lines
  of 64 base64 characters, the last line shorter or equal, and no headers. The
  port refuses each other body;

- the wording of the refusal of an spki key file. The tool writes `error:
  signature: spki: no valid keys in file '<path>'` for a `--keys-file` with no
  block, and `error: Unexpected label "<label>"` for a block of another label.
  The port writes `error: signature: the key file '<path>' holds no PEM PUBLIC
  KEY block` and `error: signature: the key file '<path>', line <n>: unexpected
  label "<label>"`. Both exit 1 with nothing on standard output;

- an spki positional key of `verify` that is not the base64 of a
  SubjectPublicKeyInfo DER: the base64 of a raw SEC1 point, of the full PEM
  text, or of a PKCS#8 secret key. Observed with the `ostree` 2026.1 build with
  OpenSSL on the NixOS development host (`cli-behavior.md`, "CLI output
  formats", `static-delta`, "spki inline keys"). Before a valid key, the tool
  prints `Verification OK` at exit 0. Alone, or after a valid key, it prints
  `Verification fails` and reports `error: openssl: Failed to initialize spki
  key` at exit 1. The port refuses the run at exit 1 before it reads the
  superblock, in each position of the key, with `error: signature: spki public
  key: expected SubjectPublicKeyInfo DER` and nothing on standard output. A key
  with explicit curve parameters, a key of a type or on a curve outside the set
  of the port, and an RSA key that the port refuses, are refused in each key
  source of `verify`, `generate`, and `apply-offline`, as "P2", `sign`, records.
  A line of the `--keys-file` of `generate` gives the reason after `error:
  signature: the key file '<path>', line <n>: spki secret key: `;

- `--keys-dir` naming a regular file, under `verify`, `sign --verify`, or
  `summary --verify`. The tool's `verify` and `sign --verify` report `error:
  signature: ed25519: no keys loaded`, and a later `--keys-dir` replaces the
  file. The port reports `error: signature: the key file
  '<path>/trusted.ed25519' cannot be opened: Not a directory (os error 20)`, and
  a later `--keys-dir` does not change the refusal, because the port reads each
  `--keys-dir`. Both exit 1 with nothing on standard output;

- a 32-byte `verify` key that decodes to no curve point. The port refuses every
  run that carries such a key before standard output with `error: signature:
  ed25519 public key: signature error: Cannot decompress Edwards point` at
  exit 1. Where another key verifies the signature, in either order of the keys,
  the tool prints `Verification OK` at exit 0. Where no key verifies it, the
  tool reports `Verification fails` and names each key in the failure line at
  exit 1;

- a superblock file that does not parse, given to `verify`. The tool reads the
  8-byte magic alone: a file with no magic, an empty file, and a truncated
  unsigned superblock report `no signatures in static-delta`, a truncated signed
  envelope aborts on `SIGABRT` after `Verification fails`, and a validly signed
  envelope around a payload that is not a superblock reports `Verification OK`
  at exit 0. The port parses the whole superblock and refuses each after
  `Verification fails` with its own `error: invalid format:` or `error:
  gvariant:` sentence at exit 1. Only a publisher's own bytes reach the last
  case;

- the engine of each key of `verify` and `apply-offline`. The tool applies the
  last `--sign-type` to each KEY-ID and `--keys-file` key. The port gives each
  key the engine of the nearest `--sign-type` before it, and `ed25519` to a key
  before the first `--sign-type`. It reads the last `--keys-file` of each
  engine, and verifies with one verifier for each engine. Each engine that finds
  a signature must have a valid one. An engine that finds no signature fails the
  run, except in a run with no key and no `--sign-type`, which skips it if
  another engine finds a signature (the item on the key directories below).
  `verify` prints `Verification OK` one time, or the failure line of the first
  engine that fails. The tool reads one engine;

- a `--sign-type` of `verify` and `apply-offline` with no key of its own. With a
  key on the command line, the port refuses it at exit 1 before standard output.
  `verify` with no key takes each `--sign-type` as a selection of its engine,
  and verifies with the selected engines alone. Each selected engine must have a
  valid signature. `apply-offline` refuses it also with no key and with a
  `--keys-dir`, where the tool applies an unsigned delta and, with no key
  source, a signed delta with no check. The refusal of a name comes first, so
  `apply-offline --sign-type=nosuch` keeps the line of the tool
  (`static-delta/apply-offline-sign-type-unknown`);

- the key directories of `verify` and `apply-offline`. The tool reads the last
  `--keys-dir` alone, and the system key directories `/etc/ostree` and
  `/usr/share/ostree` where no `--keys-dir` is given. The port reads the system
  key directories and then each `--keys-dir`, and a revoked key of one directory
  applies to the keys of each directory. With no key, it verifies with each
  engine that has a trusted key in them. Without a `--sign-type`, if one of
  these engines finds a signature, the port skips each engine that finds none.
  Each engine that finds a signature must have a valid one, and a run where no
  engine finds a signature fails. A delta with an spki signature alone then
  verifies and applies with a key directory that also holds an ed25519 key. A
  run that finds no engine is refused at exit 1 with `error: signature: no keys
  loaded: the key directories hold no ed25519 or spki key`, where the tool
  writes `error: signature: ed25519: no keys loaded`
  (`static-delta/verify-no-keys`). `apply-offline` with a `--keys-dir` and no
  key reads the system key directories as well;

- a `--keys-dir` beside a KEY-ID or a `--keys-file`, under `verify` and
  `apply-offline`. The tool reads no key directory in such a run, and verifies
  with the other keys (`static-delta/verify-keys-file-overrides-keys-dir`). The
  port refuses the run at exit 1 before standard output with `error: signature:
  a KEY-ID or a --keys-file gives the keys of the verify; it reads no
  --keys-dir`, and `apply-offline` writes no object.

The key-file entries under `verify` also hold for `apply-offline`, and each
refusal writes no object.

`static-delta generate` accepts `--inline`, `--set-endianness=l|B`, and
`--swap-endianness`, which take the tool's rules (`cli-behavior.md`, "CLI output
formats", `static-delta`). It also accepts the port extensions
`--x509-chain=FILE` and `--x509-crl=FILE` ("X.509 chains" in "Port extensions").
`static-delta verify` and `static-delta apply-offline` accept the port
extensions `--x509-ca-file=FILE`, `--x509-identity=IDENTITY`, and
`--x509-eku=OID` (the same section). The byte order starts from the host order,
as in the tool. Only a little-endian host is observed.

`static-delta generate` carries twenty-three differences. Two of them are open.

- an inline superblock over the 128 MiB ceiling. The port refuses at exit 1
  after the block, with one of two messages. The inline parts share the ceiling
  with the embedded commit, 33 bytes for each object, and 49 bytes for each
  fallback. The part that passes what they leave is refused with `error: invalid
  format: static delta inline parts pass the 134217728-byte superblock ceiling`.
  Where the parts fit and the framing, the detached metadata copy, or a
  signature takes the serialized superblock past the ceiling, the refusal is
  `error: invalid format: static delta superblock is <n> bytes, over the
  134217728-byte ceiling`. The port writes no file on either path, and a delta
  that an earlier run wrote at the same location stays as it was. The tool
  writes the superblock, 140,007,544 bytes for one 140 MB file, and applies it;

- the part files an earlier delta left at the repository location. The tool
  never removes a part file when it writes a delta again: a 13-part delta
  written again with `--inline` keeps `0` to `12` beside the new superblock, and
  one written again as 3 parts keeps `3` to `12`. The port removes every
  numbered part file the new superblock does not name, all of them under
  `--inline`. A reader takes the parts the superblock names, so the objects a
  delta delivers are the same. Under `--filename` and `--output-dir` neither
  removes a file;

- the `usize` of a part's meta-entry. This difference is open. The port's
  generator counts the target length of each symlink the part carries, and the
  tool's generator does not. A from-scratch part holds a 300,000-byte file, a
  6-byte file, a symlink with the 1-byte target `a`, and two metadata objects.
  For this part, the tool's generator reports `usize=300129` and the port's
  reports `usize=300130`. The objects the delta produces are the same. The
  port's application reads no `usize`, and `show` prints the value the
  superblock holds. The port's generator keeps its rule until a change to it is
  decided;

- the part boundaries. This difference is open. Both generators start a new part
  where the next object would push the payload past `--max-chunk-size`
  (`../en/format/static-deltas.md`, "Part packing"). The port decides before it
  appends the object. It adds the content size of the incoming object to the
  data-source blob and the operation stream already in the part. The operation
  bytes of that object, the mode table, the xattr table, and the tuple framing
  are outside the estimate. So a part can pass the ceiling by those bytes. The
  first object of a part goes in with no check. So a spliced object larger than
  the ceiling goes into a part of its own, and that part passes the ceiling. The
  content size is exact for the data of a spliced object and an upper bound for
  a diffed one. A diffed object whose payload comes out small thus still closes
  the part it fits in. This costs one more xz stream and one more pair of mode
  and xattr tables, and the part boundaries then differ from the tool's. The
  delta bytes differ. The objects the delta delivers are the same, because a
  meta-entry names the contents of its part;

- the diff-source pairing. The tool pairs a modified content object with the
  object at the same path in the source commit, and skips the pair where the two
  sizes differ by a large ratio (`../en/format/static-deltas.md`, "Diff-source
  pairing"). The port pairs by path alone and has no size-ratio rule. A pair the
  ratio rule skips costs the port a diff attempt whose result it discards, and
  the object then travels whole, as in the tool. The port bounds the diff
  attempt by the maximum chunk size of its chunker, so an unrelated same-path
  rewrite of a large object is spliced with no suffix sort first
  (`crates/ostrya/src/deltagen.rs`, `BSDIFF_CONTENT_LIMIT`). The pairing decides
  the size of a delta and the delta bytes. The objects that the delta delivers
  are the same. The pairing is the port's own choice, in the same sense as the
  parameters of the chunker;

- signing with a repeated `--keys-file`. This difference is in the bytes of the
  repository, and the port keeps it. The tool signs with the last `--keys-file`
  alone. The port signs with each key of every file, so the superblock bytes
  differ. A `--sign` value beside one `--keys-file` signs with both keys in both
  implementations. `sign` carries the same difference;

- the lines of an spki `--keys-file`. Observed with the `ostree` 2026.1 build
  with OpenSSL on the NixOS development host (`cli-behavior.md`, "CLI output
  formats", `static-delta`, "spki secret key files"). Both read one base64
  secret key on each line, a PKCS#8, a SEC1, or a PKCS#1 DER, with LF or CRLF
  line ends, and refuse an empty line and a line that is not base64. These lines
  and files part:

  - An empty file. The tool writes a superblock whose `ostree.sign.spki` entry
    holds no signature, at exit 0. The port refuses the run at exit 1 after the
    block with `error: signature: the key file '<path>' holds no key`, and
    writes no superblock. This difference is in the bytes of the repository.
  - A line of two base64 keys with a space between them, and a line with a space
    before or after the key. The tool signs with the first key of the line. The
    port refuses the run at exit 1 after the block with `error: signature: the
    key file '<path>', line <n> holds white space`, and writes no superblock.
  - The wording of a refused line. The tool writes `error: openssl: Failed to
    initialize spki key` and leaves part `0`. The port writes `error: signature:
    the key file '<path>', line <n> is empty` or `error: signature: the key file
    '<path>', line <n>: <reason>`, before it writes a part. Both exit 1 and
    write no superblock;

- a signing `--keys-file` that is not a regular file, or that is over 1 MiB
  (1048576 bytes), under each engine. The port reads the file as a key source of
  the library and refuses it at exit 1 after the block with `error: signature:
  the key file '<path>' is not a regular file` or `error: signature: the key
  file '<path>' is over the 1048576-byte ceiling`. It does not wait on a fifo. A
  missing file gives `error: i/o error: No such file or directory (os error 2)`.
  The tool side is not observed;

- the statistics. The tool writes seven or more lines to standard error on every
  run that reaches generation (`cli-behavior.md`, "CLI output formats",
  `static-delta`). The port writes nothing to standard error on success. The
  terminal is outside the compatibility scope;

- a size value outside whole decimal digits, and a value whose byte count is
  past `u64::MAX`. The tool reads `abc` as 0 and accepts `1.5`, `-1`, ` 3`,
  `+3`, and `3x`. `clap` refuses each with `error: invalid value` at exit 1,
  before the repository reads, and nothing is written. `clap` reads every option
  value before the port checks `--set-endianness`, so `--set-endianness=q
  --max-chunk-size=abc` gets the `clap` refusal where the tool writes `error:
  Invalid endianness 'q'`. The port reads each `--sign-type` value before
  `--set-endianness`, so an unknown `--sign-type` beside an invalid endianness
  value gets the refusal of the name. Both exit 1 and write nothing;

- `--max-chunk-size=0`. The tool writes one object in each part and exits 0. The
  port refuses at exit 1 after the block with `error: invalid format: static
  delta max chunk size must be positive`, and writes nothing;

- an extra positional argument. The tool ignores it, and `clap` refuses it with
  `error: unexpected argument '<value>' found` at exit 1. This is the class
  recorded for `show` and `diff`;

- a `--filename` PATH that is a directory, that ends in `/`, or whose last
  component is `.` or `..` after a directory. The tool writes part `0` and then
  refuses at the rename with `error: renameat(<temp>, <name>): <reason>`. The
  port refuses before it writes a file with `error: i/o error: Is a directory
  (os error 21)`. Both exit 1 after the block. The port reads the last component
  from the bytes of PATH, and it refuses a last component that is empty, `.`, or
  `..`. It refuses a PATH that names a directory, and it follows no symlink for
  this check;

- a `--filename` PATH whose name is a part file name, `0` for example. The tool
  renames the superblock over that part and exits 0, which gives a delta that
  `show` and `apply-offline` refuse. The port refuses at exit 1 after the block
  with `error: invalid format: static delta superblock file name <name> is a
  part file name`, and writes nothing;

- the wording of a missing `--filename` parent. The tool writes `error:
  opendir(<dir>): No such file or directory`, and the port writes the library's
  `error: i/o error:` sentence. Both exit 1 after the block and create nothing.
  A PATH `X/.` where `X` is absent or is not a directory takes the same outcome:
  the tool writes `error: opendir(X): <reason>`, and the port writes `error: i/o
  error: Is a directory (os error 21)`;

- a `--filename` name that is not UTF-8. The tool writes the delta under that
  name and exits 0. The port refuses at exit 1 after the block with `error:
  invalid format: static delta superblock file name <path> is not UTF-8`, and
  writes nothing;

- an empty `--filename` value. The tool prints the block and then `error:
  Invalid 'filename' parameter`. `clap` refuses it with `error: a value is
  required for '--filename <PATH>' but none was supplied` before the block. Both
  exit 1 and write nothing. Standard output differs, since the port prints no
  block;

- the wording of a source commit the repository does not hold, for example the
  default parent in a shallow repository. The tool writes `error: No such
  metadata object <hex>.commit` and leaves an empty delta directory. The port
  writes `error: object not found: Commit <hex>` and creates no directory. Both
  exit 1 after the block, and neither lists a delta;

- a bad signing key. The tool writes the parts and then refuses the key, so it
  leaves part `0` and writes no superblock. Both exit 1 after the block. For an
  ed25519 key, the error line is the same. The other results part as follows:

  - The port reads the keys before it writes a part, and it signs the superblock
    before it writes it. So a bad ed25519 or spki key writes no file.
  - At a location that holds no delta, neither lists a delta. At a location that
    holds one, both keep the earlier superblock, and the tool also rewrites the
    parts.
  - The tool does not carry the `gpg` engine. The port tests a `--sign-type=gpg`
    key only when it signs, after it writes the parts. A failure there writes no
    superblock. Outside `--inline`, the port removes the earlier superblock at
    the delta location before it writes the first part. So that superblock is
    gone too. Under `--inline` the port writes no part, so the earlier
    superblock and its parts stay;

- an inline `spki` secret key of `--sign`, the class `commit --sign` records
  ("P2", `commit`). The decode parts as there. The tool reports `error: openssl:
  Failed to initialize spki key` after its statistics lines, where the port
  reports its `error: signature: spki secret key:` line after the block. Both
  exit 1 and write no superblock;

- an unknown `--sign-type`. The tool ignores it where no key is given, and
  refuses it with `error: Requested signature type is not implemented` after the
  parts are written where a key is given. The port reads each `--sign-type`
  value as the first step of the command, after the repository resolves and
  before the block, also where no key is given. It refuses the name with the
  same line at exit 1, and writes nothing;

- the engine of each key of `generate`, the rule `commit --sign-type` records
  ("P2", `commit`). This difference is in the bytes of the repository. The tool
  applies the last `--sign-type` to each `--sign` and `--keys-file` key. The
  port gives each key the engine of the nearest `--sign-type` before it, and
  `ed25519` to a key before the first `--sign-type`. The superblock of the port
  then holds the signatures of each engine, the `--sign` keys first;

- a `--sign-type` of `generate` with no key of its own, the rule `commit
  --sign-type` records. The port refuses it at exit 1 before the block, and
  writes nothing. The tool reads `--sign-type` only where a key is given.

The port adds `--output-dir=DIR`, which writes the superblock and the parts to
DIR, `--timestamp`, `--reindex`, `--gpg-homedir`, and `-s` for `--sign-type`.
`-n` reads the repository's superblock also under `--output-dir`. The port reads
an ed25519 `--sign` key with the lenient base64 reader `commit --sign` uses.

`pull` accepts a large set already. Missing: `--cache-dir`, `--dry-run`. The
port adds `--force-copy`, `--sign-verify`, and `--sign-verify-summary`. It also
adds the valued forms `--gpg-verify[=BOOL]` and `--gpg-verify-summary[=BOOL]`,
which the tool refuses with `error: Unknown option --gpg-verify` (or the option
as written, value included) at exit 1. `pull --collection` takes a `file://`
candidate, and reads the repository at its path as `pull-local` does
(`../en/format/extensions/collection-pull.md`, "The pull of collection refs").

`pull REMOTE` of a remote at a `file://` address reads the repository at the
path as `pull-local` does, with the names, the refs, and the checks of a pull
over HTTP. The refs, the `imported` line, the summary copy of a `--mirror` pull
with no ref, and the exit status agree with the tool for each case of
`cli-behavior.md`, "Pull from a `file://` remote" and "The statistics line": a
stale summary, no summary, `branches`, no ref and no `branches`, `--mirror` with
and without a summary, an alias with and without a ref binding, `-T`, a source
in `bare`, `bare-user`, and `bare-user-only` mode, and `--require-static-deltas`
with and without a delta. The port prints the line of `pull-local` with each
count, zero included, and under `--require-static-deltas` the line of a fetch,
as the tool does. On a terminal, it writes `ESC 7`, `ESC 8`, and the padded
line, as the tool does, and draws no progress line. The port refuses
`--http-header`, `--network-retries` above 0, the low-speed options, and the
`--s3-*` options at exit 1 before it opens the repository, and writes no object
and no ref. `--subpath` imports the objects, and writes the ref and the markers,
that the tool writes for each case of `cli-behavior.md`, "The subpath over
`file://`", into `archive` and `bare-user`
(`ostrya_cli::cli::pull_subpath_from_a_file_remote_matches_the_tool`). One
dirtree that two subpath positions reach is a difference, which the `--subpath`
paragraph of this entry records. From a source with a from-scratch delta,
neither reads the delta for `--subpath` without `--require-static-deltas`: into
`bare-user`, both import the objects of the subpath, print the same `imported`
line, and keep the marker. With `--require-static-deltas`, both apply the delta
whole into `bare-user`, print the same line of a fetch, and keep the marker
(libostree 2026.1, 2026-11-30). These differences stand, with libostree 2026.1
on 2026-11-29:

- The binding checks. The port makes the checks of a pull over HTTP. The
  collection-binding check of a `CHECKSUM` operand reads the remote key
  `collection-id`, and the port makes no collection-binding check of a plain ref
  outside `--mirror`. The tool reads the `[core] collection-id` of the source
  (`cli-behavior.md`, "Ref list and mirror pulls"). So from a source with
  `[core] collection-id=org.example.Src`, `pull REMOTE free` of a commit with no
  binding writes `REMOTE:free` at exit 0 in the port. The tool exits 1 with
  `error: Commit <checksum>: Expected commit metadata to have ref binding
  information, found none` and writes no ref.
- The open of the source. The port opens the path as a repository in the strict
  open mode, as `remote refs` does. A `summary` that is a symlink gives `error:
  invalid format: summary passes through a symlink; ostrya refuses a symlink in
  the repository` at exit 1 in the port, and the tool pulls at exit 0. A
  `--mirror` pull with no ref reads `summary.sig` for the copy. The port refuses
  a `summary.sig` that is a symlink, a FIFO, or a file larger than 64 MiB, and
  writes no ref. The messages are `error: invalid format: summary.sig passes
  through a symlink; ostrya refuses a symlink in the repository`, `error:
  invalid format: summary.sig is not a regular file`, and `error: invalid
  format: summary.sig is larger than its cap of 67108864 bytes`, at exit 1. The
  tool follows a `summary.sig` symlink, pulls at exit 0, and writes the bytes of
  the link target to `summary.sig`. A FIFO at `summary.sig` blocks the tool. The
  probe stopped it after 10 seconds, and it wrote no ref and no `summary`.
  Without a summary policy, each other pull reads no `summary.sig`. A path that
  does not exist gives `error: i/o error: PATH does not exist` in the port, and
  `error: opening repo: opendir(PATH): No such file or directory` in the tool. A
  directory with no `config` gives `error: i/o error: config does not exist` in
  the port, and `error: opening repo: opendir(objects): No such file or
  directory` in the tool. Both exit 1 and write no ref.
- An alias of a commit whose `ostree.ref-binding` does not name the alias. Both
  refuse the pull at exit 1 and write no ref. The tool keeps the
  `state/<checksum>.commitpartial` marker of the commit. The port makes the
  ref-binding check before its transaction opens, and writes no marker.
- The hash of an object under the keys of the remote. The `--untrusted`
  paragraph below states it.

A ref that the summary of the remote does not list, with no summary
verification. The port reads the ref file of the remote, `refs/heads/REF`, or
`refs/mirrors/ID/REF` for `@ID:REF`, and pulls the commit that it names. This is
true over HTTP, over ssh, from a bucket repository, and over `file://`. The tool
refuses the ref at exit 1 with `error: No such branch 'REF' in repository
summary`, over HTTP and over `file://`, and writes no ref (`cli-behavior.md`,
"The refs of a `file://` pull"). Under `gpg-verify-summary` or
`sign-verify-summary`, the port reads no ref file, and refuses such a ref at
exit 1 with `error: ref not found: REF` over HTTP, over ssh, from a bucket
repository, and over `file://`. This is also true for a name of `branches` and
for `@ID:REF`. The tool refuses the ref in each case.

A `--mirror` pull with no ref makes the ref-binding check of each ref of the
summary in the port. A summary that lists the alias `test/alias` of a commit
whose `ostree.ref-binding` is `['test/main']` fails the pull at exit 1 with
`error: pull: commit <checksum>: no requested ref 'test/alias' in ref binding
metadata (test/main)`, over HTTP and over `file://`, and the port writes no ref.
The tool makes no ref-binding check for a ref of the summary in this pull, and
writes `refs/heads/test/alias` at exit 0 (`cli-behavior.md`, "Ref list and
mirror pulls"). The port reads the remote key `trust=NAME`, and the trust group
`[ex-ostrya trust "NAME"]` then checks the commits of the pull
(`ostrya-config(1)`, "REMOTE KEYS"). The tool keeps the key and ignores it
(`cli-behavior.md`, "Signature verification during a pull").

The port reads `sign-verify` and `sign-verify-summary` as the tool does
(`cli-behavior.md`, "Signature verification during a pull"). The value is a
boolean, or a key-file list of engine names. A `;` alone separates the names, a
`;` after the last name adds no name, and a name is not trimmed. The pull
refuses a name that no engine answers to before it writes an object or a ref,
for example `ed25519,ed25519`, ` ed25519`, and the empty first name of
`;ed25519`. `remote add` with two or more `--sign-verify` options writes the
engine names joined by `,`, as the tool does, so a pull of the port and a pull
of the tool both refuse the value. These differences stay:

- The refusal text. The port exits 1 with `error: unsupported: signature engine
  '<name>' is not one this build verifies with`. The tool exits 1 with `error:
  Requested signature type is not implemented`.
- `sign-verify=ed25519;dummy`. The tool has a `dummy` engine, and pulls a commit
  that the trusted ed25519 key signed at exit 0. The port has no `dummy` engine,
  and refuses the name.
- The values that were not observed against the tool. The port reads them by the
  key-file list rule. An empty value turns the check off. `;` is one empty name.
  `ed25519;;` and `ed25519;;ed25519` hold an empty name before the last `;`.
  `\;` is a `;` in a name, so `ed25519\;spki` is the one name `ed25519;spki`.
  `true ` with a trailing space is not a boolean, so it is the one name `true `.
  The pull refuses each of these values, except the empty value.

The port reads the remote key `pull-branches`, a list of ref patterns, when the
command gives no ref and no `--mirror` (`ostrya-config(1)`, "REMOTE KEYS", and
`../decisions.md`, "The refs of a pull with no ref"). The pull takes each ref of
`branches` and each ref of the summary of the remote that the list selects, a
ref of the ref list as `REF` and a ref of the collection map as `@ID:REF`, and
writes each one as a pull that names it does. A ref that both keys give is
pulled one time. A malformed value of `pull-branches` or `branches` fails the
pull at exit 1 before it connects. A remote with no summary fails the pull at
exit 1 before the first object request, also when `branches` holds refs. A list
that selects no ref fails the pull the same way when `branches` holds no ref.
The pull then writes no object and no ref. `--collection` reads neither key. The
tool does not define the key.

A pull whose local ref path names an alias parts the two. The tool replaces the
link with a ref file that names the pulled commit. The port refuses the ref with
`error: ref not writable: <ref>: names an alias` at exit 1, after it publishes
the objects. It writes no ref, the link stays, and the objects stay until a
prune. `pull-local` does the same. An alias under `refs/remotes` or
`refs/mirrors` comes from a write of the library or from an out-of-band write.
The `ostrya` command writes none.

`ostrya pull` and `ostrya pull-local` read `[core] auto-update-summary` by the
rule of `ostrya commit` ("P2", `commit`), after they print the statistics lines,
and do not read its alias `commit-update-summary`. They read the key only after
a run that creates or moves a ref under `refs/heads/` or `refs/mirrors/`. Then
they write the summaries as `ostrya commit` does, with no new `ostree-metadata`
commit, and with no `sign-summary` each write removes the old `summary.sig`, as
in the tool. After such a run, a value that is not a boolean makes both commands
exit 1, with the refs written and no summary. `pull --mirror` with no ref keeps
the `summary` and the `summary.sig` that it copies from the remote, and does not
read the key. `cli-behavior.md`, "The summary update of a pull", records the
tool. The two commands differ in these points:

- With `commit-update-summary=true` alone, `pull --mirror REMOTE REF` writes
  `summary` in the tool. The port does not read `commit-update-summary`, and
  writes none.
- A run that changes remote refs alone, `pull REMOTE REF` and `pull-local
  --remote=REMOTE SRC REF`, writes `summary` in the tool. The port writes none.
  With `auto-update-summary=yes`, the tool exits 1 and the port exits 0.
- `pull --mirror REMOTE REF` that changes no ref writes `summary` in the tool.
  The port writes none.
- `pull --mirror REMOTE` with no ref copies the remote summary in both. The tool
  then writes its own `summary` and removes the copied `summary.sig`. The port
  keeps the copy and the copied `summary.sig`. If the remote has no
  `summary.sig`, the tool removes the local `summary.sig`, and the port keeps
  it. With `auto-update-summary=yes`, the tool exits 1 and the port exits 0.
- The port signs the summary with the key groups that `sign-summary` of
  `[ex-ostrya server]` names, and also writes the summary of each auth item
  under `extensions/ostrya/summary/`, as on `commit`. The tool never signs this
  summary.
- A pull that fails writes no summary in the port, also after it wrote refs: a
  pull with `--collection` whose later candidate fails after an earlier
  candidate wrote its refs, and a `pull --mirror` with no ref whose copy of the
  summary fails after the ref write. No record observes the tool for these
  cases.
- An alias under `refs/heads/` whose target is under `refs/remotes/` is in no
  summary of the port. A pull that moves the target alone writes no summary. No
  record observes the tool for this case.

`pull` also fetches the full set of attachments of each pulled commit: the
attachments that field 2 names, and the attachments of each attachment, level by
level. It fetches each one at depth 0 and with no ref, unless the pull is
commit-only or has a subpath (`../en/format/extensions/related-commits.md`,
"Attachments in a pull from a remote"). For an attachment that the destination
holds complete, it reads field 2 from the commit object of the destination, and
fetches the attachments below it that the destination does not hold complete. A
field 2 entry with an empty name or with a checksum that is not 32 bytes fails
the pull at exit 1. At each level, an attachment that neither the repository, a
localcache repository, nor the remote holds fails the pull at exit 1. The error
names a commit that names the attachment: of the commits of the lowest level
that name it, the commit with the lowest checksum. The pull then writes no
object and no ref. The pull looks for a static delta of each attachment of a
level after the run of the level above. The `from` is the entry of the same name
in the commit that the local ref names before the pull, or, for an attachment
that an attachment of the level above names, in the `from` of the delta of that
attachment (`../en/format/extensions/related-commits.md`, "Static deltas of
attachments"). The tool fetches no attachment (`cli-behavior.md`, "Related
commits in a pull").

The port adds `--collection=ID`, the pull of the refs of the collection ID from
each remote whose `collection-id` is ID or whose `mirrored-collection-ids` holds
ID (`../en/format/extensions/collection-pull.md`, "The pull of collection
refs"). With it, each operand is a ref of the collection, `REF` or `@ID:REF`,
and the command takes no REMOTE. An operand can also be a commit operand of the
collection: `CHECKSUM`, `REF@CHECKSUM`, or `@ID:REF@CHECKSUM`. The pull asks the
candidates in the order of the config for the commit object, and takes the first
candidate that serves it. If each operand is a commit operand, the pull reads no
ref listing and no summary of a candidate (`../decisions.md`, "Commit operands
of a pull"). An operand `@C:REF` of another collection C fails the command at
exit 1 before the first request. `clap` refuses it together with `--url`,
`--mirror`, or `--disable-verify-bindings`. A collection pull always checks the
bindings of each commit. The command reads the `collection-id` key and the
`mirrored-collection-ids` key of each remote. A `collection-id` value with a
malformed escape sequence in any remote fails the command at exit 1, and a value
that breaks the collection-id rule does not. A `mirrored-collection-ids` value
that breaks a rule of that key in any remote fails the command at exit 1. With
no ref operand, a pull in which no candidate lists a ref of ID fails at exit 1
and writes nothing. A candidate at a `file://` address is a local repository. A
`file://` address with a host part, `localhost` included, with no path, or with
`%`, `?`, or `#` fails the command at exit 1 before the first request. The
command then also refuses `--http-header`, `--network-retries` above 0, and the
low-speed options at exit 1. The command selects the form of each statistics
line from the counts of all its pulls. When the pull fetched nothing and
imported objects, the statistics line has the form of `pull-local`. This is also
true when no local candidate imported an object. An example is a pull from an
HTTP candidate that takes each object of the commit, and its detached metadata
if any, from `--localcache-repo`, and requests no delta index and no delta
superblock. Such a pull runs, for example, under `--disable-static-deltas`, or
from a remote whose summary states `ostree.summary.indexed-deltas: false` and
names no delta to that commit. For a commit of 4 metadata and 3 content objects
into `archive`, from an `archive` localcache repository on the same file system,
the collection pull prints `4 metadata, 3 content objects imported; 0 bytes
content written`. For the same work, `ostrya pull REMOTE REF` prints the line of
a fetch: `0 metadata, 0 content objects fetched; 0 bytes content written`. A
pull that requests a delta index or a delta superblock counts each request as a
fetch, also when the file gets 404, so both commands then print the line of a
fetch. The first difference in the paragraph "The statistics line a pull prints
to a pipe", below, states this count. When the pull fetched objects, and the
local candidates imported objects and fetched nothing, the command prints two
lines: the line of a fetch, and then the line of `pull-local` with the counts of
the local candidates. The content written of the two lines adds up to the
content written of the pull. The counterpart in the tool is `find-remotes
--pull` ("P3").

`remote add --mirrored-collection-id=ID` is a port extension. The option can
occur more than once, and writes the ids to the key `mirrored-collection-ids` in
the order of the command line, each id one time (`ostrya-config(1)`). The
command refuses an empty value, an id that fails the collection-id rule, and the
`collection-id` of the remote, at exit 1 before it writes the config. It applies
the same rules to a `mirrored-collection-ids` value of `--set`.

The ref operands of `pull REMOTE` of the port also take `@ID:REF` as a port
extension (`../en/format/extensions/collection-pull.md`, "Collection refs from a
named remote"). One run takes plain operands and `@ID:REF` operands of more than
one collection. The port reads `@ID:REF` from the summary of the remote: from
field 0 when the summary states the collection id ID, and else from its
collection map. If the summary does not list the ref, the port reads, with no
summary verification, `refs/heads/REF` of the remote when the `[core]
collection-id` of the `config` file that the remote serves is ID, and else
`refs/mirrors/ID/REF`. When the remote serves no `config` file, or the file has
no `collection-id`, the port uses the collection id of the summary in its place.
It writes the ref to `refs/mirrors/ID/REF`, or to `refs/heads/REF` when `ID` is
the collection id of the repository. The tip commit of `@ID:REF` must hold the
`ostree.collection-binding` `ID`, and `--disable-verify-bindings` does not skip
this check. An operand `REMOTE:REF`, an operand with a `^` suffix, and an
operand that starts with `@` and is not an `@ID:REF` ref give `error: Invalid
refspec <operand>` at exit 1. The port refuses each of these operands before the
first request.

Under `--mirror`, the port writes a plain operand REF as the tool does: as
`@ID:REF` when the summary of the remote states the collection id ID, and as
`refs/heads/REF` when the remote serves no summary or a summary that states no
collection id (`cli-behavior.md`, "The pulled ref under the own collection id").
An `@ID:REF` operand keeps its collection. With no operand, the port takes each
ref of field 0 of the summary by the same rule, and each ref of the collection
map in its collection. The port takes this rule also for an ssh remote and a
bucket, which the tool does not have. These points differ from the tool:

- The tip of a plain operand that the port writes as `@ID:REF`, and of each such
  ref of the summary, must hold the `ostree.collection-binding` ID, as for an
  `@ID:REF` operand. The tool checks the binding against the `[core]
  collection-id` of the source over `file://`, and against the remote key
  `collection-id` over HTTP. Over HTTP with no such key, the tool checks no
  collection binding and writes a commit with no binding to
  `refs/mirrors/ID/REF`. The port refuses that commit with `error: pull: commit
  <checksum>: no collection binding metadata for the requested collection 'ID'`
  at exit 1, also with `--disable-verify-bindings`. The tool refuses a ref of
  the collection map over `file://` when the source has a `[core]
  collection-id`, and the port pulls it.
- The port refuses two different operands that write one ref file, for example
  `REF` and `@ID:REF` under `--mirror` from a remote whose summary states ID. It
  refuses two refs of the summary that give different texts and write one ref
  file in a pull with no operand in the same way. The error is `error: pull: the
  refs A and B write one ref <path>` at exit 1. The port makes this check after
  it reads the summary and the config of the remote, and before it reads a ref
  file or an object. It writes no ref. An operand that occurs two times counts
  one time, as in the tool. Refs of the summary that give the same text keep the
  first entry.

The keys `tls-ca-path`, `tls-client-cert-path`, and `tls-client-key-path` of a
remote name TLS files. For each address other than an ssh address and a
`file://` address, the port reads at most 1 MiB and one byte of each such file.
Under `tls-permissive=true`, the port does not read `tls-ca-path`. A file larger
than 1 MiB is refused at exit 1 before any request, and the message names the
key and the path: `error: invalid input: tls-ca-path 'PATH' is over 1 MiB`. A
file that cannot be read is refused with a message that names the key and the
path too. A relative path resolves against the repository root, or against the
remotes directory for a key of a `.conf` file. A relative path with a `..`
component, and a FIFO, a device, or a socket at the path, are refused ("Global
conventions"). The tool resolves a relative path against its working directory,
and a FIFO at the path blocks its pull. For a `file://` address, `pull`, `pull
--collection`, `remote refs`, and `remote summary` of the port read no TLS file
and no proxy key, and the TLS keys refuse nothing.

`tls-permissive=true` takes the certificate chain as the server presents it, and
keeps the host name check. The tool was measured on two terms of the key
(`cli-behavior.md`, "HTTP pull surface", "`tls-permissive`"): the host name
check stays, and `tls-ca-path` is ignored. The port follows both. It also drops
the expiry check of the chain, which was not measured: libcurl peer verification
that ignores the CA path also ignores the validity dates.
`ostree.repo-config(5)` states that with the key "any certificate will be
accepted". The port follows the measurement, so it refuses a certificate that
does not name the host of the request.

The port reads the proxy of a pull by the rules of the tool (`cli-behavior.md`,
"HTTP pull surface", "Proxy"). `remote refs` and `remote summary` read it by the
same rules. Three differences stand:

- A `no_proxy` entry that matches the origin host does not exempt the origin
  from the remote `proxy` key. In the port, a pull through the key reaches each
  origin through the proxy that the key names.
- The port checks each proxy variable that it reads for white space at the start
  or the end, when it builds the fetcher. The tool checks only the variable that
  a request uses. So the port refuses a padded variable that the request does
  not use: a padded `http_proxy` that `no_proxy` exempts, a padded `https_proxy`
  or `HTTPS_PROXY` for an `http` origin, and a padded `all_proxy` beside a clean
  `http_proxy`. A padded `ALL_PROXY` beside a clean `all_proxy` and a padded
  `HTTP_PROXY` fail the pull in neither. The message of the port names the
  variable and holds no part of the value. The tool writes `[5] Could not
  resolve proxy name`.
- The port accepts a `socks5://` and a `socks5h://` proxy URL in the remote
  `proxy` key and in each proxy variable. It refuses `socks4://` and
  `socks4a://` before any request, and the message names the URL without its
  userinfo. The tool fetches with libcurl, and libcurl accepts these SOCKS
  schemes. This fact is stated by the maintainer, not probed.

The port also pulls over ssh, which the tool does not do. The address of a pull
is `--url`, then the `pull-url` key of the remote, then its `url` key. A value
whose first five bytes are `file:`, in ASCII letters of either case, is a local
repository, and it is `file://` followed by an absolute path. A `file:` value
that does not start with `file://` is refused at exit 1 in each key: `error:
pull: remote 'NAME': the file address 'SHOWN' does not start with file://; a
local repository is file:// followed by an absolute path`. `SHOWN` is the value
without the text up to its last `@`. A value that starts with `s3://` is the
address of a bucket repository ("Bucket repositories"). A value that starts with
`ssh://`, or that holds no `://` and does not start with `file:` in ASCII
letters of either case, is an ssh address. A valid `file://` value is a local
repository: `pull` and `pull --collection` read it, and `remote refs` and
`remote summary` read its summary. Each other value goes to the fetcher as
written. For an ssh address, `pull` runs the ssh client with the remote command
`ostrya send --repo='PATH'` (`send`). `pull` has no option for the ssh command
or for the remote command: the `OSTRYA_SSH_COMMAND` environment variable, and
then the `ssh-command` key of the remote, give the ssh command, and the
`send-command` key gives the remote command. `ostrya-config(1)`, "REMOTE KEYS",
states the keys. A remote with `pull-url` and no `url` pulls in the port. The
tool fails on such a remote: `pull`, `remote list -u`, `remote show-url`,
`remote refs`, and `remote summary` each exit 1 with `error: No "url" option in
remote "NAME"`, and `remote list` exits 0. Over ssh:

- `--http-header`, `--network-retries` with a value above 0,
  `--low-speed-limit-bytes`, and `--low-speed-time-seconds` are refused at exit
  1 before the ssh client starts. The message names the option without `--`:
  `error: invalid input: http-header applies to a pull over HTTP, and 'ADDRESS'
  is an ssh address`. `ADDRESS` is the address in the `ssh://` form with no
  user. `--disable-retry-on-network-errors` is accepted, because a pull over ssh
  never sends a request again.
- The pull reads no `tls-*` key, no `contenturl` key, no `metalink` key, and no
  `proxy` key of the remote. A pull over HTTP reads neither `ssh-command` nor
  `send-command`.
- An ssh address in the `url` key is refused at exit 1, also one that is not a
  valid ssh address, for example `/srv/repo` or an empty value, and no ssh
  client starts: `error: pull: remote 'NAME': url 'SHOWN' is an ssh address;
  Ostrya reads an ssh address from pull-url alone`. `SHOWN` is the value without
  the text up to its last `@`. The tool refuses the same `url` in `pull`,
  `remote refs`, and `remote summary` with `error: Invalid URI scheme in VALUE`,
  where `VALUE` is the value, and makes no `connect` call. A scp-form `url` such
  as `h:/srv/repo` gets the same refusal from `pull`. `remote list -u` prints
  the `url` at exit 0.
- A malformed ssh address in `--url` or in `pull-url` is refused at exit 1 with
  the text of the address parser, for example `error: invalid input: address
  'ssh://HOST': an ssh:// address needs a path`.
- The statistics line has the form of the line of a pull over HTTP.

`--url` with an ssh address is a divergence. Observed with `ostree` 2026.1 on
2026-10-04, in a `bare-user` repository with the remote `origin` at
`http://127.0.0.1:1/`: `ostree pull --url=ssh://localhost/x origin main` and
`ostree pull --url=localhost:/x origin main` each write nothing to standard
output, write `error: Invalid URI scheme in VALUE` to standard error, and
exit 1. Under `strace -f -e trace=%network,execve`, neither makes a `connect`
call, and the one `execve` is that of `ostree`. The port pulls over ssh from
both values. A value with no `://` that the parser refuses, such as
`--url=/srv/repo`, is refused with `error: invalid input: address '/srv/repo':
not an address`. A scp-form value such as `--url=host:8080` is an ssh address of
the host `host` and the path `8080`, and the port starts the ssh client.

`remote add NAME ADDRESS` with an ssh address is a divergence. The port writes
the address to `pull-url` and `push-url`, after the branches, and writes no
`url`, as for an `s3://` address ("Bucket repositories"). A pull of the remote
reads the address over ssh. `remote show-url NAME` and `remote list -u` refuse
the remote at exit 1 with `error: No "url" option in remote "NAME"`, as for each
remote with no `url`. Observed with `ostree` 2026.1 on 2026-11-29, in an
`archive` repository: `ostree remote add --no-gpg-verify NAME ADDRESS` with
`/srv/repo`, `h:/srv/repo`, and `ssh://h/srv/repo` each exits 0 and writes the
section `url=ADDRESS` and `gpg-verify=false`. `ostree remote show-url NAME` then
prints the address at exit 0. The port writes `pull-url=ADDRESS`,
`push-url=ADDRESS`, and `gpg-verify=false` for each of the three.

`--network-retries=N`, `--disable-retry-on-network-errors`,
`--low-speed-limit-bytes=N`, and `--low-speed-time-seconds=N` make the requests
the tool makes, counted per object against a server that answers 503, cuts a
body, or sends a body slowly:

- a retryable failure, a 503 among them, is repeated up to the
  `--network-retries` count, 5 by default, so an object that keeps failing is
  asked for six times. A 404 is not repeated;
- a body that fails in transit is fetched again from its first byte, and each
  refetch spends one repeat of the same count. A cut connection, a peer that
  stays silent, and a transfer below the low-speed rate each fail a body in
  transit. A body the port refuses for its content, a checksum mismatch among
  them, is not fetched again;
- `--disable-retry-on-network-errors` sets the count to zero, whatever
  `--network-retries` says and in either order;
- every transfer is held to a low-speed rule. The rate is sampled once a second,
  as the bytes of the last five seconds divided by five, and a transfer whose
  rate stays at or below the limit for the time without a break fails, as a
  retryable failure. A sample above the limit starts the count again, so bursts
  whose rate stays above the limit complete, though a whole second carries no
  byte. The default is 1000 bytes per second for 30 seconds, and it applies to a
  pull that names neither option. A 0 in either option turns the rule off, and a
  negative value keeps the default of that option. `cli-behavior.md`, "CLI
  output formats", `pull`, gives the rule and the measurements.

The two low-speed values are read as a C `int` with the reader of `commit
--owner-uid`, and a value that reader refuses reports the same messages, ahead
of the repository (`cli-behavior.md`, "CLI output formats", `pull`, "The
low-speed options"). Five differences stand:

- an object that exhausts its retries. The port ends the pull at the first such
  object and drops the transfers still in flight. It writes no object and no
  ref, and it removes the commit's `state/<commit>.commitpartial` marker, if no
  other holder has the repository lock. Its staging directory goes with the
  transaction; where the removal races a write still in flight, the directory
  stays for the next transaction to reap. The tool lets the other transfers
  finish. It writes no object and no ref either, and it keeps what it fetched in
  a staging directory under `tmp/`, with the marker in place. A remote of one
  commit and six content objects, with a 503 on one object and
  `--network-retries=0`, shows this: the tool's staging directory holds the
  commit, its dirtrees and dirmeta, and every other content object;
- the timing of a repeat. The port waits 250 milliseconds before the first
  repeat, and doubles the wait up to two seconds, where the tool repeats at
  once. A refetch starts again at the first mirror. These change how long a
  failing pull takes, and no byte the pull writes;
- where the low-speed rule starts to measure a body. The tool measures one rate
  from the start of the request, the wait for the response head included. The
  port measures the head alone, with the same rule, and then measures the body
  from its first read, from zero bytes. A head that arrives late thus lowers the
  tool's rate of the body, and not the port's. A body slow enough that the tool
  abandons it can complete in the port where its head took part of the time. The
  port never abandons a transfer the tool completes for this reason;
- when the low-speed rule samples a body. The port takes a sample one second
  after the previous one, and only while a read waits for bytes: a pause of the
  consumer between two reads counts as one second, however long it is. The pull
  reads each body without a pause other than its writes to disk. The tool's
  samples fall at moments of its own. A burst that arrives within the timing
  noise of a sample can thus count in different samples of the two, and where
  that sample decides whether the rate is above the limit, the outcome can
  differ. The measured cases in `cli-behavior.md`, "CLI output formats", `pull`,
  have bursts away from the sample moments, and the port abandons each at the
  second the tool does, or completes each where the tool does;
- the message of a transfer that the low-speed rule fails. The tool writes
  `error: While fetching <url>: [28] Timeout was reached`. The port writes
  `error: i/o error: fetched body averaged below <limit> bytes per second for
  <time>` for a body. It writes `error: fetch: <url>: transfer below <limit>
  bytes per second for <time>` for a response head. Both exit 1 and write no
  ref.

`--disable-fsync` turns off every sync of the pull, and `--per-object-fsync`
syncs the file of each content object the pull stages and no metadata object, as
in the tool. `[core] fsync=false` and `--disable-fsync` each win over
`--per-object-fsync`. Neither switch changes a byte the pull writes, and
`cli-behavior.md`, "The fsync vocabulary", "Sync counts of a pull", gives the
counts. A configured `[core] fsync` or `[core] per-object-fsync` value the
reader refuses is refused at exit 1 under every state of the two switches, in
both. Three differences stand:

- syncs by default. The port syncs `refs/remotes/<remote>`, which holds the ref,
  and `refs/remotes`, where the ref write creates `refs/remotes/<remote>`. A
  later pull from the same remote syncs `refs/remotes/<remote>` alone. Under
  `--mirror` the port also syncs the temp file of the summary in `tmp/` with
  `fsync`, and the repository root. The port syncs `state/` after the create of
  each `.commitpartial` marker, and one time after the removal of the markers.
  The tool makes none of these syncs. The count over corpus `C0` is 15 in the
  port and 11 in the tool, and 16 and 11 under `--mirror`. For a pulled commit
  that carries detached metadata, the port syncs the fanout directory of the
  `.commitmeta` file after the rename into `objects/`, which the tool does not,
  and neither syncs the file itself: 16 in the port and 11 in the tool, and 17
  and 11 under `--mirror`. `--disable-fsync` turns every one of them off;
- a value given to either switch. The tool reads and discards an `=VALUE`
  suffix, so `--disable-fsync=false` disables fsync and
  `--per-object-fsync=bogus` is accepted. `clap` refuses the suffix with `error:
  unexpected value '<value>' for '<switch>' found; no more were expected` at
  exit 1, and the port writes no object and no ref. The open decision on a value
  given to a switch covers it;
- a repeated switch. The tool takes a second `--disable-fsync` or
  `--per-object-fsync`; the port refuses it with `error: the argument '<switch>'
  cannot be used multiple times` at exit 1. This is the repeated-boolean-flag
  class.

`--subpath=PATH`, repeatable, fetches the part of each commit's tree the rules
in `cli-behavior.md`, "HTTP pull surface", "The subpath option", state, and the
port leaves the same objects, the same ref, and the same zero-length
`state/<commit>.commitpartial` marker as the tool for each form: a directory, a
file, a name the tree does not hold, `/`, a trailing `/`, an empty or a `.` or
`..` component, several values, and each under `--depth`,
`--commit-metadata-only`, and `--mirror`, into `archive` and `bare-user`. A
later pull without the option completes the commit and removes the marker in
both. Into `bare-user` both apply a delta whole for a commit the destination
does not hold and keep the marker. Into `archive` both take no delta and fetch
the subpath loose. Into `bare-user` a destination whose ref names the commit it
holds partial leaves an advertised from-scratch delta alone and fetches loose,
and where the remote serves no summary both ask for that delta by name and apply
it whole. `--untrusted` changes no byte of an HTTP pull in either, and a corrupt
object fails the pull with and without it. Four differences stand:

- a relative or an empty value. The tool ends on an assertion
  (`ostree_repo_pull_with_options: assertion 'dir_to_pull[0] == '/'' failed`,
  `SIGABRT`, exit 134 from a shell) and writes nothing. The port refuses the
  value with `error: pull: subpath '<value>' is not an absolute path` at exit 1
  before the first request, and writes nothing;
- one dirtree reached at two positions, which is two directories of identical
  content. The tool walks it once, under the first walk to reach it, so what it
  fetches under the dirtree follows the order its fetches complete in: with
  `/other/x/` beside `/sub/x` it fetched the file of `x` over one server and not
  over another. Over `file://`, the tool imports no file of such a dirtree in
  the cases of `cli-behavior.md`, "The subpath over `file://`", in each order of
  the values. The port walks it under every position that reaches it, also over
  `file://`, so it fetches or imports what each value names whatever the order;
- `--http-trusted`. The tool skips the checksum check under `--mirror` into an
  `archive` destination: it stores a corrupt `.filez`, writes the ref, and exits
  0, and a later `fsck` fails. The port accepts the switch and checks every
  object all the same, so it refuses that object at exit 1 and writes no object
  and no ref. Elsewhere both refuse the object;
- a value given to `--untrusted` or `--http-trusted`, and a repeat of either.
  The tool reads and discards an `=VALUE` suffix and takes a repeat. `clap`
  refuses both at exit 1, and the port writes no object and no ref. The open
  decisions on a value given to a switch and on a repeated boolean flag cover
  it.

A `--depth` below `-1` is refused in both, by different exit paths. The tool
ends on an assertion (`ostree_repo_pull_with_options: assertion
'pull_data->maxdepth >= -1' failed`, `SIGABRT`, exit 134 from a shell). The port
refuses the value with `error: invalid input: depth <depth> is below -1` at
exit 1. Both stop before the first request, and neither writes an object or a
ref (`cli-behavior.md`, "HTTP pull surface", "Depth less than -1").

`--untrusted` over a `file://` remote changes what the tool does. The port reads
a `file://` remote, and a `file://` candidate of `pull --collection`, as a local
pull. It hashes each imported object under `--untrusted`, as `pull-local` does,
and also when the keys of the remote check the signatures of the commits or of
the summary. The tool hashes an object from a `file://` remote only under
`--untrusted`, whatever the keys of the remote. Without the switch it imports a
replaced content object, exits 0, and a later `fsck` fails (`cli-behavior.md`,
"HTTP pull surface", "Checksum verification"). With such keys and without
`--untrusted`, the port refuses that object at exit 1 and writes no ref. Under
`--require-static-deltas` into `archive` the tool refuses with `error: Can't use
static deltas in an archive repo`, and the port takes the delta, with or without
`--subpath`. This is a capability difference: the delta applier of the port
writes each object through the content writer of the transaction, which stores
the object in the form that the destination mode needs.

The tool cannot pull a signed delta. A from-scratch delta and a from-to delta
that `static-delta generate --sign` signed both fail a pull of the tool with
`error: Invalid checksum of length 0 expected 32`. The pull fails with
verification configured and with verification off (`cli-behavior.md`, "Signature
verification during a pull", "Static deltas and signatures").

The port verifies the fetched delta of a target or of a step of a chain with the
sign-api engines that the commit policy names, before it requests a part. It
applies such a delta that a trusted key signed, and refuses such a delta that
another key signed. It accepts such a delta with no signature under those
engines. The summary advertisement names the superblock, the superblock names
what the delta writes, and the pull checks the commit that the delta delivers as
it checks the target or the commit of the chain. So a delta with its signature
removed gets nothing past the checks.

The port verifies no superblock of the delta of an attachment. Field 2 of the
signed commit names the attachment by its checksum, and the superblock gives
that commit.

The port checks a commit that a delta delivers against the `.commitmeta` that
the pull fetches and stores, which is the metadata that a later verify of the
stored commit reads. The tool checks it against the copy of the detached
metadata in the superblock (`../en/format/static-deltas.md`, "Superblock
fields"). So a delta that was generated before its commit was signed again fails
a tool pull that the current `.commitmeta` satisfies. The port writes the copy
when it generates a delta, so a tool pull that verifies accepts a delta that the
port generated for a signed commit.

`--require-static-deltas` refuses where the tool refuses (`cli-behavior.md`,
"HTTP pull surface", "Delta selection in a pull"): a remote with no summary in a
pull with no operand or with an operand that is not a commit operand, and a
commit the destination does not hold for which no advertised delta can be taken,
with the tool's words behind `pull: `. The list of the commit operand
differences below states the other cases. Where the superblock of the delta
taken is absent, the tool writes the checksum of the start commit of the delta
in place of `<ref>`. For a from-scratch delta it writes `(null)`, and the port
writes the ref name in both cases. Both take a from-to delta from any commit the
destination holds complete, under a ref or not. Two differences stand:

- both delta switches together. The tool ends on an assertion (`SIGABRT`, exit
  134 from a shell) and writes nothing. `clap` refuses the pair with `error: the
  argument '--require-static-deltas' cannot be used with
  '--disable-static-deltas'` at exit 1, and the port writes nothing. The library
  keeps `disable_static_deltas` in charge where a caller sets both;
- a ref naming a commit other than the target that the destination holds
  partial, or a commit it does not hold. The tool leaves an advertised
  from-scratch delta alone and fetches loose, and the port takes the delta. Both
  land the same objects, and neither refuses.

The requirement also applies to each attachment that the port fetches and that
the destination does not hold complete. An attachment with no delta fails the
pull at exit 1 with `error: pull: Static deltas required, but none found for
<name> of <ref> to <checksum>`, where `<name>` is the name of the field 2 entry,
and the pull writes no ref (`../en/format/extensions/related-commits.md`,
"Static deltas of attachments", which also gives the rule of `<name>` and
`<ref>`). The tool fetches no attachment, so it has no such refusal.

A pull that returns an error removes the `state/<commit>.commitpartial` marker
of each commit it marked whose commit object the destination does not hold, a
marker it found in place included, and keeps the marker of a commit the
destination holds. It makes one attempt to take the repository lock exclusive
for the removal. If another process or another transaction holds the lock, the
markers stay, and a later `ostrya prune` removes them. In the tool, a pull that
fails part way leaves its zero-length marker in place.

The port requests the remote `config` in every pull, with or without a summary,
and parses the whole file as a repository config. It refuses a `config` with no
`[core]` group, with `repo_version` absent or other than `1`, with no `mode`
key, with an unknown mode, or that does not parse, and a mode that is not an
archive mode. It reads a `config` that answers 404 as an archive repository. The
tool requests `config` only after a summary arrives and reads `[core] mode`
alone: it proceeds with `repo_version` absent, `0`, `2`, and `abc`, it fails the
pull on a `config` that answers 404, and with no summary it pulls from an
archive remote whose `config` does not parse or states `mode=bare-user`
(`cli-behavior.md`, "HTTP pull surface", "The remote config"). No test covers
the port's refusal; the code is `check_remote_mode` in
`crates/ostrya/src/pull/http.rs` and `RepoConfig::from_keyfile` in
`crates/ostrya/src/config.rs`.

A 403 or a 410 for `config` stops the pull of the port at exit 1 with `error:
http status <status> for <url>/config`, and the pull writes no object and no
ref. The tool also stops at a 403 or a 410 for `config` after a summary. With no
summary, the tool requests no `config` and pulls, and the port requests `config`
and stops (`cli-behavior.md`, "Other statuses for a file of a pull"). The port
reads `[core] collection-id` and `indexed-deltas` from `config` in each pull
(`../decisions.md`, "The absent-file rule of a pull";
`ostrya::pull_http::a_403_or_410_for_config_stops_the_pull`).

A pull from a remote with no summary reads a 404, a 403, and a 410 for the ref
file `refs/heads/NAME` as an absent ref. It exits 1 with `error: ref not found:
NAME`, and writes no object and no ref. The tool stops the pull at the same
three statuses, at exit 1, with `error: While fetching <url>/refs/heads/NAME:
Server returned HTTP <status>`, and writes no object and no ref
(`cli-behavior.md`, "Other statuses for a file of a pull"). The exit status and
the repository agree, and the message differs
(`ostrya::pull_http::a_403_or_410_for_a_ref_file_is_an_absent_ref`,
`ostrya-cli::cli::remote_refs_reads_a_403_or_410_summary_as_absent`).

An HTTP status that stops a pull gives the message `error: http status <status>
for <url>` in the port. The tool gives `error: While fetching <url>: Server
returned HTTP <status>`. The two forms apply to a 403 or a 410 for `config`, to
a 403 or a 410 for a required object, for example the root dirtree of a commit,
and to a 401 for each file. The exit status is 1 in both (`cli-behavior.md`,
"Other statuses for a file of a pull";
`ostrya::pull_http::a_403_or_410_for_a_required_object_names_the_status`,
`ostrya::pull_http::a_401_for_an_optional_file_stops_the_pull`).

The port sends a request 1 time when it gets a 401, and the tool sends it 6
times (`cli-behavior.md`, "Other statuses for a file of a pull"). The fetcher of
the port repeats a request after a transport failure, a 408, a 429, and a 5xx,
and reads each other status as a final answer. The exit status and the
repository agree (`ostrya-fetch::tests::retryable_statuses_are_classified`).

The statistics line a pull prints to a pipe takes the tool's forms, words, and
counts (`cli-behavior.md`, "CLI output formats", `pull`), and
`--update-frequency=FREQUENCY` is read with the reader and the messages of the
low-speed values. The same line agrees for a loose pull into `bare-user`, a
repeat pull into `archive` that reads no body byte, a delta pull into
`bare-user`, `pull-local` between the modes the port imports, and a pull from a
`file://` remote, a repeat pull included. Six differences stand:

- a pull into `archive`, loose or by a delta. From a remote whose summary states
  `ostree.summary.indexed-deltas: true`, the tool asks for no delta index into
  `archive`, and the port asks for it and counts it in `M`. This holds also when
  the remote publishes no delta and the index gets 404. For a commit of four
  metadata objects the port prints `5 metadata` over HTTP and over ssh, where
  the tool prints `4 metadata` over HTTP (observed with `ostree` 2026.1 on
  2026-10-04). Into `bare-user` both ask for the index and count it. From a
  remote with no summary the port asks for the superblock by name into `archive`
  and counts it in the same way, where the tool asks for none. From a remote
  that publishes a delta the port takes it into `archive`, as the capability
  difference above states, and prints the delta form where the tool prints the
  loose form and a nonzero written figure;
- the delta index on a repeat pull. Into a destination other than `archive`, the
  tool asks for the delta index again for a commit it holds complete, and counts
  it: `1 metadata, 0 content objects fetched`. The port asks for no delta for a
  commit it holds complete and prints `0 metadata`;
- the body of an error answer. The tool adds the body of a 404 to `T`, and the
  port adds the bodies of successful answers alone. Against a server that
  answers 404 with an empty body the two agree;
- one pull that reaches the same objects by a loose walk and by a delta part.
  Where a delta carries one ref and the tree of a second ref pulled loose in the
  same run shares objects with it, the loose count and the written figure change
  from run to run in both. In the port the objects the walk fetches depend on
  which of its concurrent steps stores each shared object first. Over one such
  remote into `bare-user` the tool printed `7 loose fetched` in seven of eight
  runs and `8` in one, each with `0 bytes content written`, and the port printed
  `8` or `9`, with `0 bytes`, `3 bytes`, or `5 bytes`. The port keeps its own
  walk order and concurrency;
- `pull-local` from `bare-user` into `bare-user-only`. The tool hardlinks each
  object and prints `0 bytes content written`. The port writes each object
  afresh where it accepts it, as the `pull-local` paragraph below states, and
  counts its payload;
- the terminal progress line. The port pads each line to 80 bytes and does not
  read the terminal width, where the tool pads to the width counted in bytes.
  The port counts its progress totals over the units of work its own walk
  handles, so the percentages, the moments the form changes, and the moment its
  rate replaces `-/s` are its own. It always ends on the statistics line, where
  the tool at a redraw interval of a few milliseconds was seen to end on a
  progress line. `pull-local` writes no progress line in the port. The port
  writes the progress line by these rules:
  - The port writes the escape sequences and the three forms of the progress
    text that `cli-behavior.md`, "CLI output formats", `pull`, "The pull
    progress line", states.
  - The port writes `ESC 7` with its first redraw, or with the last line when
    the pull ends before the first redraw. So a pull that draws no progress line
    writes the bytes that the tool writes.
  - The rate of the port is the bytes transferred over the whole time of the
    pull. The rate reads `-/s` until one whole second passes.

`pull-local` accepts `--repo`, `--remote`, `--depth`, `--commit-metadata-only`,
`--untrusted`, `--bareuseronly-files`, `--disable-verify-bindings`,
`--disable-fsync`, `--per-object-fsync`, `--gpg-verify`, `--gpg-verify-summary`,
`--require-static-deltas`, `--disable-static-deltas`, and the port extensions
`--force-copy`, `-L/--localcache-repo`, `--sign-verify`,
`--sign-verify-summary`, `--no-gpg-verify`, `--no-gpg-verify-summary`,
`--no-sign-verify`, `--no-sign-verify-summary`, and `--trust`. `--sign-verify`
checks the commits and `--sign-verify-summary` checks the summary of the source.
Each one selects each engine of the build, as `--sign-verify` of `pull` does,
and takes no value. Each `--no-` switch turns off one verification key of the
remote that `--remote` names, and conflicts with its positive switch.
`--trust=NAME` takes the keys of the commits from the trust group `[ex-ostrya
trust "NAME"]`, and wins over the key `trust` of the remote. It needs no
`--remote`. Without `--remote`, the pull checks no summary. The port refuses
`--trust` together with `--gpg-verify` or `--sign-verify` at exit 1, and refuses
a name that names no group at exit 1 before it reads a ref or an object of the
source. The two sign switches, `--no-gpg-verify-summary`, and
`--no-sign-verify-summary` need `--remote`. `--no-gpg-verify` and
`--no-sign-verify` need `--remote` or `--trust`. `clap` refuses a sign switch or
a `--no-` switch with no such option, a sign switch with a value, and a switch
together with its `--no-` switch at exit 1. The tool refuses each of these seven
options with `error: Unknown option <option>` at exit 1. The two durability
switches follow the `pull` paragraph above. An object hardlinked from the source
is not synced, in both, so from `archive` into `archive` `--per-object-fsync`
adds no call. The same three differences stand, with `refs/heads` in place of
`refs/remotes/<remote>` and no summary: the count over corpus `C0` is 14 in the
port and 11 in the tool, and 15 and 11 for a commit that carries detached
metadata. The two syncs of `state/` for the `.commitpartial` marker are in the
count of the port. `pull-local` takes neither `--subpath` nor `--http-trusted`
in either: the tool reports `error: Unknown option <option>` at exit 1, and
`clap` refuses the option at exit 1. The library's local pull refuses a subpath
with `unsupported: a local pull takes no subpath`. A `--depth` below `-1` is
refused in both, as on `pull`: the tool ends on the same assertion (`SIGABRT`,
exit 134 from a shell), and the port refuses the value at exit 1. The port opens
the source repository and each `--localcache-repo` first, and refuses the value
before it reads a ref or an object of the source. Neither writes an object or a
ref.

A content object of a `bare-user` source that the reader cannot open, for
example an object of mode 0000 under its owner, parts the two
(`cli-behavior.md`, "A source object that pull-local cannot read"):

- Into an `archive` destination, both exit 1 and write no ref and no object. The
  tool writes `error: Opening content object O: openat: Permission denied`. The
  port writes `error: i/o error: SRC/objects/<xx>/<rest>.file: Permission
  denied`, where `SRC` is the path of the source as the command line gives it.
  The port gives the same form of line under `--force-copy` into a `bare-user`
  destination, and for a metadata object under `--untrusted`. The difference is
  in the text alone.
- Into a `bare-user` destination, the tool links the object, then opens it, and
  exits 1 with `error: Importing O.file: Opening content object O: openat:
  Permission denied`. With `--untrusted`, the port links the object, then reads
  the link, and exits 1 with the same form of line as into an `archive`
  destination. It writes no ref and no object. Without `--force-copy` and
  without `--untrusted`, the port links the object and does not open it, so the
  pull imports the commit, writes the ref, and exits 0. The object in the
  destination is the same inode, with the mode 0000. A later `fsck` of the
  destination stops at the object.

`pull-local` reads `[core] auto-update-summary` by the rule of `pull` above.
With `--remote`, a `REF` operand writes a remote ref, and an `@ID:REF` operand
writes a ref under `refs/mirrors/` or `refs/heads/`, which a summary lists.

The ref operands of `pull-local` of the port also take `@ID:REF` as a port
extension (`../en/format/extensions/collection-pull.md`, "The pull of collection
refs"). One run takes plain operands and `@ID:REF` operands of more than one
collection. The port reads `@ID:REF` from the summary of the source first: from
field 0 when the summary states the collection id ID, and else from its
collection map. If the summary does not list the ref, the port reads, with no
summary verification, `refs/heads/REF` of the source when ID is the collection
id of the source, and else `refs/mirrors/ID/REF`. The collection id of the
source is its `[core] collection-id`, else the collection id of the summary. It
writes the ref to `refs/mirrors/ID/REF`, or to `refs/heads/REF` when `ID` is the
collection id of the destination, also with `--remote`. The tip commit of
`@ID:REF` must hold the `ostree.collection-binding` `ID`, and
`--disable-verify-bindings` does not skip this check. An operand that is not a
ref `REF` or `@ID:REF`, and not a commit operand, gives `error: Invalid refspec
<operand>` at exit 1, after the port opens the source, before it reads the
summary, a ref, or an object of the source: `--remote=origin SRC 'a b'` gives
`error: Invalid refspec a b`, and `@ID:main^` gives `error: Invalid refspec
@ID:main^`. Two different operands that write one ref give `error: pull: the
refs A and B write one ref <path>` at exit 1, after the port opens the source,
before it reads a ref or an object of the source. An example is `REF` and
`@ID:REF` with no `--remote`, into a destination whose collection id is ID. The
port writes no object and no ref. An operand given two times counts one time.

`pull REMOTE` of the port takes the operands `CHECKSUM`, `REF@CHECKSUM`, and
`@ID:REF@CHECKSUM`. The tool takes the first two forms in `pull`
(`cli-behavior.md`, "Pull of a commit by its checksum"). `CHECKSUM` fetches the
commit and writes no ref, and `REF@CHECKSUM` fetches the commit and writes `REF`
to it. The pull sends no request for `refs/heads/REF`. If each operand names its
commit, the pull sends no request for `summary` or `summary.sig`.
`../decisions.md`, "Commit operands of a pull", states the rules of the port. A
malformed operand, for example `main@` or `main@` and an abbreviated checksum,
gives `error: Invalid refspec <operand>` at exit 1, and `pull` sends no request.

`pull` with commit operands differs from the tool in these points
(`cli-behavior.md`, "Pull of a commit by its checksum"). Nine differences stand:

- two operands for one ref. The tool takes the last operand for a ref and
  fetches its commit alone, so `main@<M2> main@<M1>` and `main main@<M1>` write
  M1. The port refuses two different operands that write one ref path, `main`
  beside `main@<C>` included. It gives `error: pull: the refs A and B write one
  ref PATH` at exit 1, with the operands as given, before it reads a ref file or
  an object, and writes no object and no ref;
- a malformed commit operand. The port gives `error: Invalid refspec <operand>`
  with the operand as given. The tool gives `error: Invalid rev <value>`,
  `error: Invalid ref name <value>`, or `error: Invalid character '<n>' in rev
  '<value>'`, with a part of the operand as the value. Both exit 1 and send no
  request;
- the collection binding of `REF@CHECKSUM`. The tool compares the
  `ostree.collection-binding` of the commit with the remote key `collection-id`,
  and makes no check where the remote has no such key. The port compares it with
  the `[core] collection-id` of the destination. In a destination with no
  collection id, the port refuses a commit that has a collection binding with
  `error: pull: commit <c>: collection binding metadata for a ref of a
  repository with no collection id` at exit 1. So each refuses commits that the
  other takes. In such a destination, a commit bound to a collection needs
  `@ID:REF@CHECKSUM` or `CHECKSUM`;
- the static delta of a commit operand. In a pull whose operands are all commit
  operands, from a remote that serves a summary and whose `config` does not
  state `[core] indexed-deltas=true`, the tool requests the delta index of the
  commit, and the port requests one superblock by name: the delta from the
  commit of the ref that the pull writes, else the from-scratch delta. For
  `CHECKSUM`, the port requests no delta and fetches the objects loose, also
  where the `config` states `[core] indexed-deltas=true`, and the tool requests
  a delta as for `REF@CHECKSUM`;
- `-T` (`--timestamp-check`) with a `CHECKSUM` operand. The tool sends the
  requests up to `objects/<c>.commit`, then ends on an assertion (`SIGABRT`,
  exit 134 from a shell). The port refuses the operand with `error: invalid
  input: the timestamp check against the current ref takes no commit named by
  its checksum with no ref: <c>` at exit 1, before the first request;
- the summary of a pull whose operands are all commit operands. Where the
  `config` of the remote does not state `[core] indexed-deltas=true`, the tool
  requests `summary.sig` and `summary`, and verifies the summary under
  `gpg-verify-summary` and `sign-verify-summary`. A summary that fails the
  verification fails such a pull of the tool at exit 1. The port requests no
  `summary` and no `summary.sig` in each config state, and the two summary keys
  do not apply. The commit signature checks apply in both;
- `--require-static-deltas` with commit operands alone, from a remote with no
  summary and no key `indexed-deltas` in its `config`. The tool refuses with
  `error: Fetch configured to require static deltas, but no summary deltas or
  delta index found` at exit 1, also where the remote serves the delta. For
  `REF@CHECKSUM` and `@ID:REF@CHECKSUM`, the port requests the delta by name and
  applies it. Where the remote does not serve it, the port refuses with `error:
  pull: Static deltas required, but none found for <ref> to <c>` at exit 1;
- `--require-static-deltas` with a `CHECKSUM` operand. The port refuses the
  operand with `error: pull: Static deltas required, but a commit named by its
  checksum takes none: <c>` at exit 1, before the first request, also with
  `--collection`. It takes the operand where the destination holds the commit
  complete, and with `--commit-metadata-only`. The tool requests a delta for
  `CHECKSUM` as for `REF@CHECKSUM`, and exits 0 from the shapes `A1`, `A2`, and
  `C` (`cli-behavior.md`, "Static deltas of a checksum pull");
- what a refused pull leaves in `tmp/`. A refusal of the tool by the ref
  binding, by the collection binding, or by `-T` leaves the staging directory
  `tmp/staging-<boot id>-<random>/` with the commit object of the target, and
  `state/<c>.commitpartial`. The next pull of the tool that succeeds uses the
  staging directory again. It moves that commit object into `objects/` with no
  tree, and `fsck` then reports `1 partial commits not verified`
  (`cli-behavior.md`, "Temporary files after a refused checksum pull"). A
  refusal of the port by the ref binding, by the collection binding, or by `-T`
  of `REF@CHECKSUM` comes after it fetches the commit object, and leaves no
  staging directory in `tmp/` and no marker in `state/`. The port stores no
  object of the refused commit. Its refusal of `-T` with a `CHECKSUM` operand
  comes before the first request.

`pull-local` of the port takes the operands `CHECKSUM`, `REF@CHECKSUM`, and
`@ID:REF@CHECKSUM`, and with no `--remote` also `REMOTE:REF@CHECKSUM`, which
writes `refs/remotes/REMOTE/REF`. The tool takes `CHECKSUM` in `pull-local`, and
refuses `REF@CHECKSUM` there. The port gives these results:

- `pull-local SRC REF@CHECKSUM` imports the commit at exit 0, and writes the ref
  of `REF` to it: `refs/heads/REF`, or `refs/remotes/NAME/REF` with
  `--remote=NAME`. The port reads no ref of the source for the operand. The
  ref-binding check reads `REF`. The collection binding of the commit must be
  the collection id of the destination, and a destination with no collection id
  refuses a commit with a collection binding. `../decisions.md`, "Commit
  operands of a pull", states the rules. The tool refuses the operand with
  `error: Invalid ref name REF@CHECKSUM` at exit 1, also with `--remote`.
- A malformed operand, for example `main@` or `main@` and an abbreviated
  checksum, gives `error: Invalid refspec <operand>` at exit 1. `pull-local`
  refuses the operand after it opens the source, before it reads a ref or an
  object of the source.
- With `--remote=NAME`, the port refuses `REMOTE:REF@CHECKSUM`. The text names
  the ref that the port writes, as for a plain operand: `--remote=origin SRC
  origin:main@<C>` gives `error: Invalid refspec origin:origin:main` at exit 1.
- `pull-local SRC CHECKSUM` imports the commit at exit 0 and writes no ref, also
  with `--remote=NAME`. The port makes no ref-binding check and no
  collection-binding check of the commit. The tool also writes no ref and makes
  no ref-binding check. It compares the `ostree.collection-binding` of the
  commit with the `[core] collection-id` of the source, with or without
  `--remote`. So from a source whose collection id is `org.example.Other`, the
  tool refuses `<C1>`, a commit bound to `org.example.Test`, and the port
  imports it. An abbreviated checksum is a ref name.

Each refusal writes no object and no ref.

`pull-local` reads each operand that is not a commit operand as a ref name, and
reads its commit from the summary of the source first (`../decisions.md`, "The
origin of a pull"). The tool reads the summary of the source in the same way
(`cli-behavior.md`, "The refs of a `file://` pull"). The port and the tool
differ in these points:

- `pull-local SRC origin:main` gives `error: Invalid refspec origin:main` at
  exit 1 in the port, before it reads the source, also with `--remote`. The tool
  gives `error: Invalid ref name origin:main` at exit
  1. Both write no object and no ref.
- `pull-local SRC <abbreviated checksum>` reads the ref of that name. With no
  such ref in the source, the port gives `error: ref not found: <abbreviated
  checksum>` at exit 1, and the tool gives `error: No such branch '<abbreviated
  checksum>' in repository summary` at exit 1.
- A ref that the summary of the source does not list, with no summary
  verification. The port reads the ref file of the source, and pulls the commit
  that it names at exit 0. The tool refuses the ref at exit 1 with `error: No
  such branch 'REF' in repository summary`, and writes no ref. So `pull-local
  SRC` with no ref, which takes each ref of `refs/heads`, pulls such a ref in
  the port, and the tool refuses the run. Under `--gpg-verify-summary`,
  `--sign-verify-summary`, or such a key of the remote of `--remote`, the port
  reads no ref file, and refuses such a ref at exit 1 with `error: ref not
  found: REF`.
- The port reads and parses `summary` of the source also with no summary
  verification, unless each operand is a commit operand. A `summary` that is a
  symlink, a FIFO, larger than 64 MiB, or malformed fails the pull at exit 1,
  and the port writes no object and no ref.

The two GPG switches check what the tool checks and refuse where it refuses
(`cli-behavior.md`, "Signature verification during a pull"), with the port's own
words. `--require-static-deltas` applies the delta the source's summary
advertises, with the objects, the refs, and the statistics line of the tool, and
refuses where the tool refuses (`cli-behavior.md`, "HTTP pull surface", "Static
deltas over pull-local"). With commit operands alone, `pull-local` reads no
summary. It requests the delta of each target through the delta index where the
`config` of the source states `[core] indexed-deltas=true`, and else one
superblock by name: the delta from the commit of the ref, else the from-scratch
delta. It refuses a `CHECKSUM` operand that the destination does not hold
complete, after it opens the source, before it reads a ref or an object of the
source, unless `--commit-metadata-only` is given. `--disable-static-deltas`
changes nothing, since `pull-local` reads no delta by default. Ten differences
stand:

- the verification keys of the remote. The port reads `gpg-verify`,
  `gpg-verify-summary`, `sign-verify`, `sign-verify-summary`, and `trust` of the
  `[remote "NAME"]` group that `--remote` names, as `pull` does. A name with no
  group gives no check. The tool reads none of these keys, and makes only the
  checks that its switches ask for. So over an unsigned commit, a group with
  `sign-verify=ed25519` and a trusted key, a group that leaves `gpg-verify` at
  its default, or a group with `trust=NAME` and a trust group that checks the
  commits, makes the port refuse the commit that the tool imports. The port
  writes no object and no ref;
- a value given to a GPG switch. The tool reads and discards the value, so
  `--gpg-verify=false` turns the check on. The port's `pull-local` takes both
  switches with no value, and `clap` refuses the suffix at exit 1. The port
  writes no object and no ref. The valued form stays on `pull`, where it reads
  the value;
- a delta into `archive`. The tool refuses with `error: Can't use static deltas
  in an archive repo`, and the port applies the delta, as it does over HTTP. The
  tool's `fsck` accepts what the port wrote;
- both delta switches together, as on `pull`;
- the delta index on a repeat pull, as on `pull`. Under
  `--require-static-deltas`, the tool reads the index again on a repeat pull of
  a commit that the destination holds, and prints `1 metadata`. The port reads
  no delta for a commit that the destination holds complete, and prints `0
  metadata`, as it does over HTTP;
- the parents `--depth` reaches, as a loose walk and a delta part reaching the
  same objects on `pull`. With the from-scratch delta of a commit and its parent
  at `--depth=1`, the tool printed `6 loose fetched` and the port prints `4
  loose fetched`;
- an import into a repository that seals its objects. Into a repository that
  holds `[ex-integrity] fsverity=yes`, the tool (built with `ex-fsverity`)
  hardlinks the objects of the source and seals none of them. A commit into the
  same repository is sealed. fs-verity is a property of the inode, so a seal of
  a hardlinked object also seals the copy in the source repository. The port
  links no object into a repository whose `fsverity` is not `no`. It copies each
  object and seals the copy (`../en/format/fs-verity.md`, "Write path:
  fs-verity"). A repository that is sealed in part keeps its integrity guarantee
  only for the objects that it wrote itself. The object bytes agree;
- an import from `bare-user` into `bare-user-only`. The tool hardlinks each
  content object, whatever its mode and owner. The destination then shares an
  inode whose mode and `user.ostreemeta` xattr `bare-user-only` does not
  describe, and `ostree fsck` of the destination reports the imported object
  corrupt. The port copies the payload onto a new inode with the canonical mode
  and no xattr. It refuses an object whose logical header is not in the
  canonical form of `bare-user-only` -- a non-zero uid or gid, an xattr, or a
  regular-file mode with bits outside `0755` -- because the object would get a
  name that its stored form does not hash to. What the port imports passes its
  own `fsck` and the `fsck` of the tool;
- the attachments of a commit. The port imports the full set of attachments of
  each pulled commit: the attachments that field 2 names, and the attachments of
  each attachment, level by level. It imports each one at depth 0 and with no
  ref, unless the pull is commit-only
  (`../en/format/extensions/related-commits.md`, "Attachments in a local pull").
  For an attachment that the destination holds complete, it reads field 2 from
  the commit object of the destination, and imports each attachment that field 2
  names. It reads no tree of such an attachment. A field 2 entry with an empty
  name or with a checksum that is not 32 bytes fails the pull at exit 1. At each
  level, an attachment that neither the source, a localcache repository, nor the
  destination holds fails the pull at exit 1, and so does an attachment that the
  first source that holds it marks partial. The error names the commit that
  first names the attachment. The pull then writes no object and no ref. Under
  `--require-static-deltas`, the port also looks for a delta of each attachment,
  and an attachment with no delta fails the pull at exit 1 before it writes an
  object (`../en/format/extensions/related-commits.md`, "Static deltas of
  attachments"). The tool imports no attachment (`cli-behavior.md`, "Related
  commits in a pull");
- a `--remote=REMOTE` that is not a valid remote name, such as `../x`. The port
  refuses it at exit 1 with `error: invalid input: invalid remote name: REMOTE`,
  before it reads a ref or an object of the source. It reads no keyring, and
  writes no object and no ref. The `ostree` 2026.1 tool copies the objects of
  the commit into a staging directory under `tmp/` and writes a `.commitpartial`
  marker under `state/`. It then refuses with `error: Invalid refspec
  REMOTE:REF` at exit 1. It writes no object under `objects/` and no ref, and
  leaves the staging directory and the marker. With `--gpg-verify` over a signed
  commit, the tool refuses with `error: Commit CHECKSUM: Remote "REMOTE" not
  found` at exit 1 when the config holds no section of that name. When the
  config holds a section of that name, the tool verifies the commit with
  `<repo>/REMOTE.trustedkeys.gpg`, so a name such as `../x` reads a keyring
  outside the repository. The tool then refuses the refspec.

`sign` accepts the tool option set except `-d/--delete`, and adds
`--gpg-homedir`, `--remote`, the `gpg` engine, and `--x509-chain=FILE`,
`--x509-crl=FILE`, `--x509-ca-file=FILE`, `--x509-identity=IDENTITY`, and
`--x509-eku=OID` ("X.509 chains" in "Port extensions"). The `ostree` 2026.1
build with OpenSSL on the NixOS development host carries `-s spki` in signing
and `--verify`. A tool build without the features `openssl` and `sign-spki`
refuses `-s spki` in each with `error: Requested signature type is not
implemented` at exit 1. Each key takes the engine of the nearest `-s` before it
("the engine of each key" below). Under `-s gpg` each `--keys-file` of a verify
is a keyring, and every keyring given is read; a gpg signing run refuses
`--keys-file`. A gpg verify refuses a `--keys-file` that names no regular file
at exit 1 with `File object '<path>' is not a regular file`, the refusal that
the ed25519 and spki engines give for their last `--keys-file`. Under `ed25519`
and `spki`, `--verify` reads the key sources of `static-delta verify`: the
positionals and the last `--keys-file` of the engine, the key directories, an
empty `--keys-dir` naming the working directory, and the trusted keys judged
before revocation (`cli-behavior.md`, "CLI output formats", `static-delta`, "Key
sources"). The port refuses a `--keys-dir` beside a positional or a
`--keys-file` (an item below). Over a commit either implementation signed, the
verdict and the exit status agree for the other rules where one `--keys-dir` is
given, and so do the refusals `File object '<path>' is not a regular file` and
`no valid keys in file '<path>'` of `ed25519`, byte for byte. Under `spki`, a
`--keys-file` and each key-store file hold PEM `PUBLIC KEY` blocks, the form
that the `ostree` 2026.1 build with OpenSSL on the NixOS development host reads.
The key-file entries under `static-delta` above, the spki entries included, also
hold for `sign --verify`. Under `spki`, a signing `--keys-file` holds PEM
`PRIVATE KEY` blocks, each a PKCS#8 DER, and each block adds one signature.
Twenty-nine differences stand.

- the verdict report. The exit status agrees. The two reports part as follows:
  - The tool writes one line on success, `ed25519: Signature verified
    successfully with key '<hex>'`, naming the key that verified. On failure it
    writes nothing to standard output and one `error:` line: `No valid
    signatures found` where the keys are positionals alone, over a signed commit
    and over an unsigned one. Where a keys file or a key store supplies keys,
    the line is `ed25519: commit have no signatures of my type` over a commit
    with no signature of the engine, `ed25519: no signatures found` over a
    signed commit where every trusted key of the store is revoked, and `ed25519:
    Signature couldn't be verified with: key '<hex>'; ...` over a signed commit
    where no key verifies.
  - The port writes one line for each signature: `signature <n>: good`,
    `signature <n>: no public key`, or `signature <n>: BAD`. It then writes
    `verification OK` at exit 0 or `verification FAILED` at exit 1. A commit
    with no signature of the engine gives `no signatures found` at exit 1. All
    of these lines go to standard output. The port's `summary --verify` and its
    gpg engine write the same report.
  - Under the gpg engine of the port, a line also has ` key <fingerprint>` where
    the signature names its key. It has ` (<name> <email>)` where the key has a
    user id. A user id with no address gives ` (<name>)`. A user id with an
    address alone gives ` (<<email>>)`;
- a key that is not a valid key. The tool skips a positional that does not
  decode to 32 bytes with no message, so `COMMIT AAAA P1` verifies at exit 0. It
  also ignores a keys-file line of that kind, a line of whitespace included,
  where another line verifies. The port refuses the run at exit 1 before
  verification with `error: Invalid ed25519 public key: Ill-formed input:
  expected 32 bytes, got <n> bytes` and nothing on standard output. Where no key
  verifies, both exit 1. A 64-byte secret key is a key of this kind: `--verify
  COMMIT <secret key>` alone gives `error: No valid signatures found` from the
  tool and the error above with `got 64 bytes` from the port;
- a keys-file line that is not UTF-8. The tool decodes a line of the bytes
  `\xff\xfe` followed by a valid key as that key and verifies at exit 0. The
  port decodes a line that is not UTF-8 to no byte and refuses the run with the
  invalid-key error above at exit 1;
- the time the keys file is read. The tool tries the positionals first and reads
  the last `--keys-file` only where no positional verifies, so a missing or
  empty keys file beside a verifying positional is never opened and the run
  verifies at exit 0. The port loads every key source before verification and
  refuses such a file at exit 1 with `File object '<path>' is not a regular
  file` or `no valid keys in file '<path>'`;
- a key-store line of whitespace of two or more bytes. The tool skips it with a
  GLib warning on standard error. The port skips it with no message. Both verify
  with the other keys;
- the engine of each key, the rule `commit --sign-type` records ("P2",
  `commit`). This difference is in the bytes of the repository. The tool applies
  the last `-s` to each KEY-ID and `--keys-file` key, in signing and in
  `--verify`. The port gives each key the engine of the nearest `-s` before it,
  and `ed25519` to a key before the first `-s`. So `sign COMMIT K -s spki` signs
  K with spki in the tool, and the port refuses the run (the next item). A
  signing run of the port signs in the order of the KEY-IDs and then of the keys
  of each `--keys-file`. It builds each signer before the first signature, and
  looks up each gpg key in the GnuPG home directory, so a refused key writes no
  signature. A gpg key that names no secret key gives `error: signature: No gpg
  key found with ID <key> (homedir: <dir>)`;
- a `-s/--sign-type` with no key of its own, the rule `commit --sign-type`
  records. The port refuses it at exit 1 before it reads the commit, in signing
  and in a `--verify` run with a key on the command line, and writes nothing.
  Examples are `sign COMMIT -s gpg` and `sign --verify COMMIT K -s spki`, which
  the tool reads as an spki verify of K. A `--verify` run with no key on the
  command line takes each `-s` as a selection of its engine (the item on the
  engines of a verify below);
- the engines of a `--verify` run. The tool verifies with one engine, the engine
  of the last `-s`. The port verifies with one verifier for each engine of the
  run. It prints the report of each engine, after a line with the engine name
  and a colon where the report has more than one engine. With a key on the
  command line, the engines are the engines of the keys, and each engine must
  have a valid signature. With `--remote`, each engine of the remote must have a
  valid signature. With no key and no `--remote`, the engines are the engines
  that have a trusted key in the key directories, and the gpg engine if the GPG
  system trust holds a certificate. With no `-s`, if one of these engines finds
  a signature, the port skips each engine that finds none, and prints nothing
  for it. Each engine that finds a signature must have a valid one. If no engine
  finds a signature, the port reports each engine and exits 1. On a host with
  keys of two engines, `sign --verify COMMIT` over a commit with an ed25519
  signature alone then prints the ed25519 report alone and exits 0. A `-s
  ENGINE` with no key selects its engine, and each selected engine must have a
  valid signature. A run that finds no engine is refused at exit 1 with `error:
  signature: no keys loaded: the key directories hold no ed25519 or spki key,
  and the system trust holds no gpg key` (`sign/verify-no-keys`), where the tool
  writes `error: signature: ed25519: no keys loaded`. A selected engine with no
  trusted key is refused with `error: signature: <engine>: no keys loaded`. A
  run that looks for the gpg engine reads each keyring of the GPG system trust,
  and a keyring that cannot be read refuses the run at exit 1. The GPG system
  trust is the global trusted directory, and it takes binary keyrings alone, so
  an armored keyring there also refuses the run by its path. A `-s` that selects
  the other engines does not read the GPG system trust;
- the key directories of `--verify`. The tool reads the last `--keys-dir` alone,
  and the system key directories `/etc/ostree` and `/usr/share/ostree` where no
  `--keys-dir` is given (`sign/verify-keys-dir-last-wins`). The port reads the
  system key directories and then each `--keys-dir`, and a revoked key of one
  directory applies to the keys of each directory. The port reads `--keys-dir`
  under each engine of a verify, and the gpg engine reads no key directory;
- `--remote` of `--verify`. The tool reads `--remote` only in a verify of its
  gpg engine and adds the keyrings of the remote to its global trusted set. The
  port verifies with the engines that the config of the remote turns on for its
  commits: `gpg-verify` and `sign-verify`, or the trust group that the key
  `trust` names, as a pull reads them. The keys are the keys of the remote
  alone: `<remote>.trustedkeys.gpg` in the repository, or, only when that file
  is absent, in the remotes directory of the repository, each `gpgkeypath`
  entry, and the `verification-<engine>-key` and `verification-<engine>-file`
  keys, or the keys of the trust group. The `<remote>.trustedkeys.gpg` must be a
  binary OpenPGP packet stream, and the port refuses an armored one at exit 1.
  The refusal names the repository keyring as `the keyring
  '<remote>.trustedkeys.gpg'`, and the keyring of the remotes directory as `the
  keyring '<path>' of the remotes directory`. The port reads no global GPG
  trusted directory and no system key directory for `--remote`. It refuses a
  remote with no section, a remote whose config turns on no check, and a remote
  whose config turns on the GPG check with no certificate in its keyrings. A
  `-s` with no key selects its engine. The port then reads the keys of the
  selected engines alone, and refuses an engine that the config does not turn on
  with `error: signature: remote '<remote>' turns on no <engine> check of its
  commits`. The port refuses `--remote` at exit 1 in these cases:
  - with a KEY-ID, a `--keys-file`, or an option `--x509-ca-file`,
    `--x509-identity`, or `--x509-eku`: `error: signature: --remote verifies
    with the keys of the remote; it takes no KEY-ID, no --keys-file, and no
    --x509-* option`;
  - with a `--keys-dir`: `error: signature: --remote verifies with the keys of
    the remote; it reads no --keys-dir`;
  - without `--verify`: `error: signature: --remote applies to --verify alone`;
- `--keys-dir` in a signing run, and in a `--verify` run with a KEY-ID or a
  `--keys-file`. The tool ignores `--keys-dir` in these runs
  (`sign/verify-keys-file-overrides-keys-dir`). The port refuses `--keys-dir` in
  these runs at exit 1, after the refusals of `--remote`, and writes nothing:
  - without `--verify`: `error: signature: --keys-dir applies to --verify
    alone`;
  - with a KEY-ID or a `--keys-file`: `error: signature: a KEY-ID or a
    --keys-file gives the keys of the verify; it reads no --keys-dir`. This
    refusal comes before the refusal of a gpg KEY-ID and before the port reads a
    `--keys-file`;
- a gpg KEY-ID in a `--verify` run. The tool reads no KEY-ID in a gpg verify.
  The port refuses it at exit 1 with `error: signature: a gpg verify takes its
  keyrings from --keys-file, --remote, or the system trust; it takes no KEY-ID`.
  The port refuses `--gpg-homedir` in a `--verify` run at exit 1 with `error:
  signature: --gpg-homedir applies to signing alone`, before the refusals of
  `--remote` and `--keys-dir`. In a signing run, the port refuses
  `--gpg-homedir` where no key and no `-s` names the gpg engine. The tool has no
  `--gpg-homedir` on `sign`, and refuses it in each run with `error: Unknown
  option --gpg-homedir` at exit 1;
- signing with a repeated `--keys-file`. This difference is in the bytes of the
  repository, and the port keeps it. The tool reads the last `--keys-file` when
  it signs, so `sign COMMIT --keys-file=s1 --keys-file=s2` writes one signature,
  by the key of `s2`. The port reads every file and writes one signature for
  each key, so the `.commitmeta` bytes differ. A positional secret key beside
  one `--keys-file` signs with both keys in both implementations;
- `-d/--delete`. The tool reads a `-d` KEY-ID and each line of its keys file as
  an ed25519 secret key and signs with it: `sign -d COMMIT <secret key>` exits 0
  and writes the `.commitmeta` bytes `sign COMMIT <secret key>` writes, one more
  signature, over a signed commit and over an unsigned one. It refuses a public
  key with `error: Invalid ed25519 secret key: Ill-formed input: expected 64
  bytes, got 32 bytes` at exit 1, and with no KEY-ID and no `--keys-file` it
  writes its usage text and `error: Need at least one KEY-ID to sign with`
  (`cli-behavior.md`, "CLI output formats", `sign`, "Delete mode"). Under `spki`
  it signs with a positional secret key and with a `PRIVATE KEY` block of a `-d`
  `--keys-file`. The port has no `-d/--delete`: `clap` refuses `-d` and
  `--delete` with `error: unexpected argument '<arg>' found` at exit 1, and the
  port writes nothing. No command of the port removes a signature (`gpg-sign` in
  "P3");
- a signing `--keys-file` that is not a regular file, an empty `--keys-file=`
  included. With no positional KEY-ID both refuse at exit 1 and write nothing.
  The tool writes the GLib warning `Can't open file '<path>' with keys` and
  `error: File object '<path>' is not a regular file`. The port reads a signing
  file as a key source of the library: a regular file of at most 1 MiB, with no
  wait on a fifo. It writes `error: i/o error: No such file or directory (os
  error 2)` for a missing file, `error: signature: the key file '<path>' is not
  a regular file` for a directory or a fifo, and `error: signature: the key file
  '<path>' is over the 1048576-byte ceiling` for a larger file. Beside a
  positional secret key, the tool writes the warning, signs with the positional
  key, and exits 0. The port refuses at exit 1 and writes nothing;
- an spki signing `--keys-file`. Observed with the `ostree` 2026.1 build with
  OpenSSL on the NixOS development host (`cli-behavior.md`, "CLI output
  formats", `static-delta`, "spki secret key files"). Both read PEM `PRIVATE
  KEY` blocks, ignore the text outside them, and sign once with each block.
  These files part:
  - An empty file, a file of white space only, and a file of one base64 PKCS#8
    line. The tool ends on SIGABRT, exit 134. The port refuses the run at exit 1
    with `error: signature: the key file '<path>' holds no PEM PRIVATE KEY
    block`.
  - A block that does not decode after a valid block. The tool writes the
    signature of the valid block, then reports `error: Not able to sign the
    cobject: openssl: Failed to initialize spki key` at exit 1. The port reads
    every block before the first signature. It refuses the run at exit 1 with an
    `error: signature: the key file '<path>', line <n>:` line and writes no
    signature. A block of another label gives `error: Unexpected label
    "<label>"` from the tool and the port line `unexpected label "<label>"`, and
    neither writes a signature.
  - A body with a blank line. The tool signs, and the port refuses the file. The
    body rules are those of a `PUBLIC KEY` block under `static-delta`.
  - A positional key beside a refused file. The port writes no signature, also
    for the positional key;
- an spki positional key of `--verify` that is not the base64 of a
  SubjectPublicKeyInfo DER: the base64 of a raw SEC1 point, compressed or
  uncompressed, of the full PEM text, or of a PKCS#8 secret key. Observed with
  the `ostree` 2026.1 build with OpenSSL on the NixOS development host
  (`cli-behavior.md`, "CLI output formats", `static-delta`, "spki inline keys").
  The tool skips the key with no message. Beside a valid key it verifies at exit
  0, and alone it reports `error: No valid signatures found` at exit 1. The port
  refuses the run at exit 1 before verification, with `error: signature: spki
  public key: expected SubjectPublicKeyInfo DER` and nothing on standard output;
- an inline spki secret key of a signing run, the class `commit --sign` records
  ("P2", `commit`). The decode parts as there. The tool reports `error: Not able
  to sign the cobject: openssl: Failed to initialize spki key` where the port
  reports its `error: signature: spki secret key:` line. Both exit 1 and write
  no signature;
- a signature blob that no trusted key verifies, under `-s spki`. Observed on
  2026-10-24 with the build above. Against one trusted P-256 key, the tool
  verifies at exit 0 a commit whose only spki signature is one of these blobs:
  64 random bytes, 1 random byte, a valid DER signature with one more byte after
  it, a DER `SEQUENCE` whose second integer is shorter than its length field,
  the fixed-width `r || s` form of a valid signature, and that form with one bit
  changed. 64 random bytes also verify against a P-384, an SM2, a DSA, and a
  sect163k1 key. A commit signed by an untrusted Ed25519, Ed448, RSA, RSA-PSS,
  ML-DSA, or SLH-DSA key verifies against a P-256, P-384, secp256k1, SM2, or DSA
  key. A pull from a remote that trusts a P-256 key accepts a commit whose only
  signature is 64 random bytes, and a commit signed by an untrusted Ed25519 key.
  With `sign-verify-summary=true`, the same remote accepts a `summary.sig` whose
  only signature is 64 random bytes. A well-formed DER signature with wrong `r`
  and `s` fails, and 64 random bytes fail against an Ed25519, an RSA, and an
  ML-DSA-44 key. The port accepts a blob only when a trusted key of the key type
  of the blob verifies it (`../en/format/signing.md`, "Signing details",
  "spki"). For each blob above it writes `signature 1: no public key` and
  `verification FAILED` at exit 1. The pull and the summary verify of the port
  use the same rule;
- an spki key with explicit curve parameters, a `SEQUENCE` in the place of the
  curve OID. Observed on 2026-10-24 with the build above: the tool signs with a
  P-256 key made with `ec_param_enc:explicit`, and verifies the signature with
  its public key. The port refuses such a key in each form, a public key, a
  PKCS#8 key, the `ECPrivateKey` in a PKCS#8 key, and a SEC1 key, at exit 1
  before it signs or verifies. An inline key gives `error: signature: spki
  public key: the EC key has explicit curve parameters` or `error: signature:
  spki secret key: the EC key has explicit curve parameters`. A key file and a
  key-store file give `error: signature: the key file '<path>', line <n>: the EC
  key has explicit curve parameters`, also when the other blocks of the file are
  valid. A line of the `--keys-file` of `static-delta generate` gives `error:
  signature: the key file '<path>', line <n>: spki secret key: the EC key has
  explicit curve parameters`;
- an spki key of a type or on a curve outside the set of the port. Observed on
  2026-10-24 with the build above: the tool signs and verifies with each
  signature key type of OpenSSL 3.6.4, ECDSA on 85 named curves, SM2, Ed25519,
  Ed448, RSA, RSA-PSS, DSA, ML-DSA, and SLH-DSA. The port takes ECDSA on the
  P-256 and the P-384 curves, Ed25519, RSA with the key type `rsaEncryption`,
  ML-DSA-44, ML-DSA-65, and ML-DSA-87 with absent parameters, and the 12 SLH-DSA
  sets of RFC 9909, from `id-slh-dsa-sha2-128s` to `id-slh-dsa-shake-256f`, with
  absent parameters. It refuses another key at exit 1 before it signs or
  verifies, with `error: signature: spki public key: the key type <name> is not
  supported` or `error: signature: spki public key: the curve <name> is not
  supported`, and with `spki secret key` for a secret key. `<name>` is a name
  such as `RSASSA-PSS`, `Ed448`, or `P-521`, or the dotted OID. The `ostrya`
  command carries these key types. A key file and a key-store file give the
  reason after `error: signature: the key file '<path>', line <n>: `, also when
  the other blocks of the file are valid. A line of the `--keys-file` of
  `static-delta generate` gives the reason after `error: signature: the key file
  '<path>', line <n>: spki secret key: `. The RSA keys that the port refuses
  follow;
- an RSA key with a modulus of fewer than 2048 bits or more than 16384 bits.
  Observed on 2026-10-26 with the build above and keys of OpenSSL 3.6.4
  (`cli-behavior.md`, "CLI output formats", `static-delta`, "spki RSA keys"):
  the tool signs and verifies with a 512-bit and a 1024-bit key at exit 0. With
  a 16386-bit key, the tool signs at exit 0, and its verify of the signature
  reports `error: spki: Signature couldn't be verified with: key '<hex>'` at
  exit 1. OpenSSL verifies no signature of a modulus above 16384 bits. The port
  refuses such a key, a public key and a secret key, at exit 1 before it signs
  or verifies, with the reason `the RSA modulus has <bits> bits; the engine
  takes 2048 to 16384 bits`, in the forms of the entries above;
- an RSA secret key of more than two primes. Observed on 2026-10-26 with the
  build above ("spki RSA keys"): the tool signs with a 2048-bit key of 3 primes,
  a 4096-bit key of 4 primes, and an 8192-bit key of 5 primes, and verifies each
  signature at exit 0. The port refuses such a secret key, in PKCS#8 and in
  PKCS#1 form, at exit 1 before it signs, with the reason `the RSA key has more
  than two primes`. The port takes the public key of such a key, and verifies a
  signature that the tool makes with it;
- an `rsaEncryption` public key whose parameters are not `NULL`. Observed on
  2026-10-26 with the build above ("spki RSA keys"): the tool verifies a
  signature at exit 0 with an SPKI that has no parameters field, and with an
  SPKI that has an OID in the field. The port refuses such a key at exit 1
  before it verifies, with the reason `the rsaEncryption parameters are not
  NULL`. It refuses a PKCS#8 secret key with such parameters the same way;
- an Ed25519 or an ML-DSA PKCS#8 secret key of version 2 whose public key is not
  the public key of its seed, and an SLH-DSA PKCS#8 secret key of version 2
  whose public key is not the `PK.seed || PK.root` of its `privateKey` field.
  Observed on 2026-10-26 with the build above for Ed25519 (`cli-behavior.md`,
  "CLI output formats", `static-delta`, "spki Ed25519 keys"), on 2026-12-03 for
  ML-DSA-44 ("spki ML-DSA keys"), and on 2026-12-03 for SLH-DSA-SHA2-128f ("spki
  SLH-DSA keys"): the tool signs with the `privateKey` field at exit 0, and the
  public key of this field verifies the signature. The port compares the bytes
  of the two keys, and refuses such a key at exit 1 before it signs, with the
  reason `the public key of the PKCS#8 key is not the key of its secret key`, in
  the forms of the entries above;
- an ML-DSA PKCS#8 secret key in the form `expandedKey` of RFC 9881, the
  expanded key with no seed. Observed on 2026-12-03 with the build above, with
  an ML-DSA-44 key ("spki ML-DSA keys"): the tool signs at exit 0, and the
  public key of the key verifies the signature. The port refuses such a key at
  exit 1 before it signs, with the reason `the ML-DSA private key holds no
  seed`, in the forms of the entries above;
- an ML-DSA PKCS#8 secret key whose `privateKey` field holds a form that RFC
  9881 does not define: an `OCTET STRING` of the expanded key and the public
  key, the raw 32-byte seed with no tag, or the raw expanded key with no tag.
  Observed on 2026-12-03 with the build above, with an ML-DSA-44 key ("spki
  ML-DSA keys"): the tool signs with each form at exit 0, and the public key of
  the key verifies the signature. The port refuses such a key at exit 1 before
  it signs, with the reason `the ML-DSA private key is not in a form of RFC
  9881`, in the forms of the entries above. The port gives this reason for
  content of 32 bytes or of the length of the expanded key that is not one DER
  TLV (`../en/format/signing.md`, "Signing details", "spki"). Content of these
  lengths that is one DER TLV is in no accepted form;
- an SLH-DSA PKCS#8 secret key whose stored `PK.root` is not the root of its
  seeds. Observed on 2026-12-03 with the build above, with an SLH-DSA-SHA2-128f
  key whose last byte of `PK.root` is changed ("spki SLH-DSA keys"): the tool
  signs at exit 0 and writes a signature that no key verifies. A verify with the
  public key of the seeds and a verify with the changed public key each report
  `error: spki: Signature couldn't be verified with: key '<hex>'` at exit 1. The
  port computes `PK.root` from the three seeds, and refuses such a key at exit 1
  before it signs, with the reason `the PK.root of the SLH-DSA private key is
  not the root of its seeds`, in the forms of the entries above;
- a PKCS#8 secret key with the `version` 1 (version 2) and no public key.
  Observed on 2026-10-26 with the build above, with an Ed25519 key ("spki
  Ed25519 keys"): the tool signs at exit 0, and the public key of the key
  verifies the signature. The port refuses such a key of each key type at exit 1
  before it signs. An inline key gives `error: signature: spki secret key:
  expected PKCS#8 DER, SEC1 DER, or PKCS#1 DER`. A key file gives `error:
  signature: the key file '<path>', line <n>: the PRIVATE KEY block holds no
  valid PKCS#8 key`. A PKCS#8 key with the `version` 0 and a public key is
  refused by both.

## P3 -- shell-suite surface with no matrix weight

No matrix cell needs these. The shell suite invokes them.

- `reset` -- reset a ref to an earlier commit.

- `remote add-cookie`, `delete-cookie`, and `list-cookies` -- see the cookie-jar
  note at the end of this section.

- `checksum` -- `--ignore-xattrs`.

- `find-remotes` -- `--cache-dir`, `--disable-fsync`, `--finders=FINDERS`,
  `--pull`, `--mirror`. The port does not carry the command. The port has two
  counterparts of `find-remotes --pull`: `pull --collection=ID [REF]...` ("P2",
  `pull`) does the work of the config finder, and `media import` does the work
  of the mount finder ("Port extensions", `media import`; `cli-behavior.md`,
  "`find-remotes`"). The port has no `--finders`, no LAN (Avahi) finder, and no
  command that finds the remotes and pulls nothing. `pull --collection` differs
  from the tool in these points:

  - The port reads the candidates from the config alone: the keys
    `collection-id` and `mirrored-collection-ids` of each remote.
  - The operands are refs of one collection. The tool takes `COLLECTION-ID REF`
    pairs. The port pulls the refs of more than one collection from one named
    remote with `pull REMOTE @ID:REF...`. An operand of the port can also be a
    commit operand of the collection: `CHECKSUM`, `REF@CHECKSUM`, or
    `@ID:REF@CHECKSUM`. The port takes the commit from the first candidate in
    the order of the config that serves the commit object.
  - The port prints the statistics line of a pull, and one warning line for each
    candidate that it skips. When the pull fetched objects, and the local
    candidates imported objects and fetched nothing, the port prints two
    statistics lines.
  - With no REF, the port skips each listed ref whose name fails the ref-name
    rule, for example `refs/heads/origin:main` of a candidate whose `[core]
    collection-id` is ID, and pulls the other refs of the candidate. It prints
    one warning line for each skipped ref: `warning: remote REMOTE skipped the
    ref NAME: the name fails the ref-name rule`. The `-c` listing of the tool
    skips such a ref with no warning.
  - The port has no `--mirror` for a collection pull.
  - In a repository whose `[core] collection-id` is ID, the port writes
    `refs/heads/REF`, and it does not touch `refs/mirrors/ID/`. The tool writes
    `refs/heads/REF` under `find-remotes --pull --mirror`, and
    `refs/remotes/REMOTE/REF` under `find-remotes --pull` (`cli-behavior.md`,
    "The pulled ref under the own collection id"). The port takes the own id as
    its local namespace, so each reader of the port gives the pulled commit.
    Neither the port nor the tool removes a ref.

  `media import` differs from the tool in these points:

  - The operands are `NAME`, `@ID:NAME`, the revision chains `NAME#ENTRY...` and
    `@ID:NAME#ENTRY...`, and the prefix `@ID:`, and `-c ID` puts each plain
    `NAME` in the collection `ID`. With no operand, the port imports each ref on
    the media whose collection has a matched remote. The tool takes
    `COLLECTION-ID REF` pairs.
  - The port reads the mount table of the process. It takes each mount except
    the root mount, the pseudo file systems, the network file systems, and a
    mount whose directory any user can write (mode bit `o+w`, with or without
    the sticky bit). So the port also finds media on a tmpfs whose directory has
    no bit `o+w`, on a bind mount, and outside `/run/media/`. It does not find
    media on `/tmp`, on `/dev/shm`, or on a tmpfs with the mode `1777`. The tool
    lists the mounts through GIO, and finds a ramfs under `/run/media/`.
    `--mount=PATH` of the port probes the directory PATH alone, also if any user
    can write it. The tool has no such option.
  - The port reads exactly one media repository. More than one gives exit 1 with
    the path of each, and `--mount` selects one. On one mount, the media
    repository is the first candidate whose summary lists a collection ref. The
    tool reads each mount. For each ref, it takes the first candidate of a mount
    that holds the ref, and the result with the newest commit.
  - The port also reads media whose `[core] collection-id` is the id of a ref,
    where field 0 of the summary lists the ref. The port ignores the ref
    `ostree-metadata` in field 0, because it is the anchor ref of the media
    repository. A candidate whose field 0 lists only this ref, and whose
    collection map holds no ref, is no media. The tool was not observed on such
    media.
  - The port takes a candidate in a btrfs subvolume of the mount, although the
    `st_dev` of the subvolume is not the `st_dev` of the mount. A btrfs
    subvolume is no mount point. The tool was not observed on such media.
  - When no remote has the `collection-id` ID, the matched remote of the port is
    the first remote whose `mirrored-collection-ids` holds ID. The tool needs a
    remote with the `collection-id` ID.
  - The port checks each commit with the trust of the matched remote:
    `gpg-verify`, `sign-verify`, and their keys. When that trust checks no
    commit signature, the port checks the GPG signature with the keyring of the
    remote, as the tool does. The tool ignores `sign-verify` and `gpgkeypath`,
    and the port reads both.
  - The port refuses a commit that is older than the commit of the current ref,
    and imports the other refs. The current ref is the ref that the port writes.
    When the port has no ref at that place, it is `refs/remotes/REMOTE/REF` of
    the matched remote whose `collection-id` is ID. A remote ref whose commit
    the client does not store is no current ref. Under the `[core]
    collection-id`, the port reads no ref under `refs/remotes/`. The tool moves
    the ref to the older commit at exit 0.
  - The port refuses a commit whose timestamp is not the timestamp that the
    media summary lists for its ref, and imports the other refs. The tool was
    not observed with such media.
  - The port writes `refs/mirrors/ID/REF`, or `refs/heads/REF` when ID is the
    `[core] collection-id` of the client, as `pull --collection` writes the ref.
    The tool writes `refs/remotes/REMOTE/REF` under `--pull`, and
    `refs/mirrors/ID/REF` under `--pull --mirror`.
  - Before the first pull, the port refuses an operand that matches no ref on
    the media, and an operand whose collection has no matched remote, at exit 1.
    The tool prints `(not found)` for a ref that it does not find, and pulls the
    other refs at exit 0.
  - The port pulls each ref with its own transaction. A refused ref does not
    stop the import. After the last pull, the port writes one line `error:
    @ID:NAME: TEXT` to standard error for each refused ref, then exits 1.
    Standard output carries one `@ID:NAME CHECKSUM` line for each written ref.
    The tool prints the report of the finders and `Pulled N/N refs
    successfully.`, and `error: Failed to pull some refs from the remotes: (ID,
    REF)` at exit 1.
  - No record observes `find-remotes --pull` of the tool with `[core]
    auto-update-summary`. The port writes the summaries after a run that writes
    a ref ("Port extensions", `media import`).
  - The port has no `--cache-dir` and no `--disable-fsync`.

- `create-usb` -- `--disable-fsync`, `--destination-repo=DEST`,
  `--commit=COMMIT`. The port does not carry the command. `ostrya media export`
  does its work, and writes the media layout of the tool ("Port extensions",
  `media export`; `cli-behavior.md`, "`create-usb`"). It differs from the tool
  in these points:

  - The operands are `NAME` and `@ID:NAME`, and `-c ID` puts each plain `NAME`
    in the collection `ID`. The tool takes `COLLECTION-ID REF` pairs.
  - The port reads the ref files alone. It does not read the summary of the
    source, so a ref goes onto the media at its tip, also when the summary of
    the source lists an older commit. It does not read `refs/remotes/`, so an
    `@ID:NAME` that only `refs/remotes/R/NAME` holds is not found. `ostrya pull
    R @ID:NAME` first writes `refs/mirrors/ID/NAME`.
  - The port refuses a commit whose `ostree.collection-binding` names a
    collection other than the collection of the ref, and a commit with no
    `ostree.collection-binding`, at exit 1. From a source with no collection id,
    the tool copies the first. From a source with a collection id, the tool
    copies a commit bound to that id, and refuses a commit bound to another
    collection. The port does not, so from a source with a collection id, one
    run exports the local refs and the refs of other collections.
  - Before the port creates a file, it checks and resolves each ref, reads each
    tip commit, and checks the collection binding and the ref binding of each
    tip commit. A run that fails one of these checks leaves no `MOUNT/.ostree`.
    A failure after these checks can leave a repository with objects on the
    media. Examples are a tip commit whose tree is not complete in the source,
    and a full volume. The tool creates the destination first, and a failed run
    leaves a repository with no ref.
  - The port has no `--destination-repo` and no `--disable-fsync`. It always
    writes `MOUNT/.ostree/repo`, also when the volume holds `.ostree/repos.d/`.
  - `--commit` takes a full lowercase checksum alone. The port refuses an
    abbreviated checksum, an uppercase checksum, and a ref name at exit 1. The
    tool ends on an assertion at exit 134 for an abbreviated checksum and for a
    ref name.
  - On success, standard output carries the absolute path of the media
    repository, then one `@ID:NAME CHECKSUM` line for each exported ref. The
    tool writes one `Copied N/N refs` line. Each refusal and each failure of the
    port writes one `error:` line with the text of the port.
  - Without `--commit`, an operand that occurs two times is exported one time
    and gives one line. The tool counts a duplicate pair two times.

- `gpg-sign` -- `-d/--delete`, `--gpg-homedir=HOMEDIR`. The port folds GPG
  signing into `sign --sign-type=gpg`, so this is an alias with its own option
  names. `ostree gpg-sign --delete` in 2026.1 removes a GPG signature. No
  command of the port removes a signature, so `--delete` has no counterpart in
  the port. The library keeps `Repo::delete_signatures`.

`remote` landed in Phase 17e: `add`, `delete`, `list`, `show-url`, `refs`,
`summary`, `gpg-import`, and `gpg-list-keys`, with the option set the tool
carries on each and the output formats `cli-behavior.md`, "`remote`", records.
Seventeen divergences stand:

- the tool's `remote` accepts no `--repo` of its own -- `ostree remote --repo=R
  list` reports `error: Unknown option --repo=R`, where the leading position
  (`ostree --repo=R remote list`) and the nested subcommand's own `--repo` both
  work. The port accepts `--repo` in every position, the leniency "Global
  conventions" already records;

- a nested subcommand the tool does not know reports `error: Unknown "remote"
  subcommand '<name>'` at exit 1, where the port reports clap's own
  `unrecognized subcommand` text. A missing nested subcommand agrees in both;

- `remote delete` removing the last `[remote "<name>"]` section of the document
  leaves the tool's file with one trailing blank line, where the section's
  separator was, and the port's with none. Removing a section any other section
  follows leaves the two files identical, and both documents reparse to the same
  configuration;

- a `verification-spki-key` that is not the base64 of a SubjectPublicKeyInfo
  DER: the base64 of a raw SEC1 point, of the full PEM text, or of a PKCS#8
  secret key. The `ostree` 2026.1 build with OpenSSL on the NixOS development
  host fails each pull with `error: Can't verify commit <checksum>: openssl:
  Failed to initialize spki key` (`cli-behavior.md`, "Signature verification
  during a pull", "The verification keys"). The port refuses each pull at exit 1
  before it fetches, with `error: signature: spki public key: expected
  SubjectPublicKeyInfo DER`. Both fail also when `verification-spki-file` holds
  the valid key. A key with explicit curve parameters, a key of a type or on a
  curve outside the set of the port, and an RSA key that the port refuses, in
  `verification-spki-key` or `verification-spki-file`, refuse each pull of the
  port the same way, as "P2", `sign`, records;

- `remote gpg-list-keys` reports the key fingerprint, the creation instant, and
  the user ids in the tool's own shape, and leaves out the `(revoked)` marker
  the tool prints after a revoked key's fingerprint and after each of its
  revoked user ids, and the `Advanced update URL` and `Direct update URL` lines
  the tool prints per user id: they name the key's OpenPGP Web Key Directory
  location, derived from a hash of the address, and state no repository fact. It
  also leaves out the `Subkey:` line and the `Created:` line under it that the
  tool prints for each subkey a key carries: the port reports a certificate by
  its primary key, and a subkey reaches the trusted set through the certificate
  holding it. The creation instant parts the same way the GPG signature report
  in "P1" does -- the tool renders it in the host locale and time zone and the
  port in UTC. The port writes a `Key: <fingerprint>` line, then a `Created:`
  line and one `UID:` line for each user id, each indented by two spaces. Over a
  keyring that is absent or holds no key, both print nothing at exit 0. `remote
  summary` renders its `Timestamp` and `Last-Modified` lines the same way, so a
  report compares byte for byte with `TZ=UTC` set;

- `remote gpg-import` writes a keyring that carries no Trust packet, where the
  tool's own import writes one after the primary key packet, after each user id
  packet, and after each signature packet. A Trust packet holds a GnuPG-local
  trust value and carries no part of a transferable public key: with those
  packets dropped, the tool's keyring holds the packets the port's holds, in the
  same order, measured byte for byte over a key carrying a signing subkey
  (`crates/ostrya-sign/src/gpg/verifier.rs`,
  `the_trust_packets_are_the_whole_difference`). The tool's file is the longer
  one by those packets alone, whose size varies from one to the next. Each
  implementation reads the keyring the other wrote: `ostree remote
  gpg-list-keys` and `gpg --no-default-keyring --keyring <file> --list-keys`
  both list the keys of a keyring the port wrote, and `ostrya remote
  gpg-list-keys` lists the keys of a keyring the tool wrote. The port also
  verifies a signature against a keyring carrying those packets, which
  `crates/ostrya/tests/verify_gpg_agreement.rs` states against `gpgv` over the
  same file;

- a `KEY-ID` operand of `remote gpg-import` is read as a fingerprint, a key id,
  or a user id substring, which is the dialect `gpg --export -- <selector>`
  carries. Hex digits alone name a key -- 8 digits a short key id, 16 a key id,
  and 32, 40, or 64 a fingerprint, each read over the primary key and over every
  subkey -- and so do the same digits under a lower-case `0x` prefix and a
  printed v4 fingerprint in its ten groups of four. Every other selector is a
  substring of a user id, folded over ASCII case alone. The tool resolves a
  narrower set through gpgme, and each implementation therefore takes a key the
  other does not. Over a keyring holding `Alpha <alpha@ostrya.example>`, `Umlaut
  Ärger <u@ostrya.example>`, and one more key:

  - the tool takes the key for `=Alpha <alpha@ostrya.example>` and for the
    fingerprint with a `!` suffix, and the port reports `error: signature: no
    key matching '<selector>' among the keys to import` at exit 1 for both,
    writing no keyring;
  - the port takes the key for `alpha`, for `Ärger`, and for `ÄRGER`, where the
    tool reports `error: GPG: Unable to find key "<selector>": GPGME: Invalid
    value` at exit 1 and writes no keyring; and it takes both keys for
    `ostrya.example`, where the tool reports `error: GPG: Unable to find key
    "ostrya.example": GPGME: Ambiguous name`, refusing a selector that names
    more than one key;
  - both refuse `ärger`, an upper-case `0X` before a key id or a fingerprint, a
    key id carrying a space, a fingerprint spaced in groups of two, a
    fingerprint carrying a tab, a `0x` prefix carrying a space, and a selector
    holding no character other than whitespace. Both read a hex selector as a
    key alone: over a certificate whose user id opens `DEADBEEF`, neither takes
    the key for `DEADBEEF` (`crates/ostrya-sign/src/gpg/verifier.rs`,
    `a_selector_the_key_reader_does_not_carry_names_nothing` and
    `a_user_id_selector_folds_ascii_case_alone`, hold the port against `gpg
    --export` over each of those forms);

- a certificate offered for a key the keyring already holds leaves that key as
  the keyring holds it, where the tool merges the offered user ids, signatures,
  and subkeys into it. Both report `Imported 0 GPG keys`. Over a keyring holding
  a one-user-id key, importing that key again with a second user id added leaves
  the port's keyring at the packet stream it held and grows the tool's, whose
  listing then reports both user ids where the port's reports one. An armored
  keyring keeps that packet stream and is written back in the binary form. A new
  subkey and a subkey revocation part the same way, and reach the port's keyring
  through `remote delete` and a fresh import. Two statements are the exceptions,
  a key revocation and a later key expiry, and both are recorded below.

  A key revocation is one of the two certificates both implementations carry in.
  An offered certificate holding a key revocation signature that verifies
  replaces the certificate the keyring holds for that key, and the count stays
  `Imported 0 GPG keys`. Two keys sign a revocation the port honors: the key it
  revokes, and a key a verified self-signature of that certificate designates as
  a revoker. The designated-revoker case carries two conditions of its own and
  is recorded under "A revocation another key made" below. Each implementation
  holds a commit signed with `$FPR`, a remote `origin`, and `cert1.gpg` imported
  into that remote:

      gpg --export "$FPR" > cert1.gpg
      printf 'y\n1\n\ny\n' | gpg --command-fd 0 --no-tty --yes \
        --output revoke.asc --gen-revoke "$FPR"
      gpg --import revoke.asc
      gpg --export "$FPR" > cert2.gpg
      ostrya remote gpg-import origin --keyring cert2.gpg  # Imported 0 GPG keys
      ostree remote gpg-import origin --keyring cert2.gpg  # Imported 0 GPG keys
      ostrya show --gpg-verify-remote=origin main   # BAD signature from "..."
      ostree show --gpg-verify-remote=origin main   # Key revoked

  Each implementation refuses the signature, and the two verdict lines are the
  report wording "P1" above records. `ostrya sign --verify -s gpg --remote
  origin <commit>` reports `verification FAILED` over either implementation's
  keyring.

  The bytes part where the packets do. The port writes the offered certificate
  where the held one stood and drops every Trust packet the keyring carried,
  which is the Trust-packet difference above measured over a rewrite; the tool
  merges the offered signature packets into the held certificate run and keeps
  its Trust packets. Measured over the re-export of a revoked RSA-2048 key
  carrying one user id, each keyring holds one certificate run, in the same
  packet order -- the primary key, the key revocation, the user id, the user id
  self-signature -- and the tool's file is the longer one by five Trust packets,
  52 bytes: one after the primary key, one after each of the two signatures, one
  after the user id, and one more at the end. With the Trust packets dropped the
  two files are byte-identical, and the port's keyring is the `gpg --export`
  stream of the revoked key byte for byte. Each implementation reads the keyring
  the other wrote: `ostree remote gpg-list-keys` over the port's file reports
  the key and marks it `(revoked)`, and `ostrya remote gpg-list-keys` over the
  tool's file reports the key (`crates/ostrya-sign/src/gpg/verifier.rs`,
  `a_revoked_re_export_replaces_the_held_certificate`, states the same
  comparison against the keyring GnuPG writes for the same two imports).

  A later key expiry is the other. An offered certificate that states a later
  key expiry than the held one replaces the certificate the keyring holds for
  that key, an absent expiry counting as later than any instant, and the count
  stays `Imported 0 GPG keys`. Each implementation holds a commit signed with
  `$FPR`, whose lifetime was one day and whose signature was made while the key
  was live, a remote `origin`, and `cert1.gpg` imported into that remote.
  Measured against `ostree` 2026.1 and `gpg` 2.4.9:

      gpg --quick-set-expire "$FPR" 10y
      gpg --export "$FPR" > cert2.gpg
      ostrya remote gpg-import origin --keyring cert2.gpg  # Imported 0 GPG keys
      ostree remote gpg-import origin --keyring cert2.gpg  # Imported 0 GPG keys
      ostrya show --gpg-verify-remote=origin main   # Good signature from "..."
      ostree show --gpg-verify-remote=origin main   # Good signature from "..."

  Over the same commit before that import each implementation reported `BAD
  signature from "..."`, the tool adding the `Key expired <instant>` line the
  report wording in "P1" above records. Each implementation reads the keyring
  the other wrote and reports the good signature over it
  (`crates/ostrya-cli/tests/cli.rs`,
  `remote_gpg_import_carries_a_key_expiry_extension`).

  The bytes part here as well, and by more than the Trust packets. The port
  writes the offered certificate where the held one stood, so its keyring is the
  `gpg --export` stream of the extended key byte for byte; the tool merges the
  offered packets into the held certificate run, so its file keeps the
  self-signature the earlier export carried along with its own Trust packets and
  is the longer one -- 439 bytes against 235 over an ed25519 key carrying one
  user id. Both files state the extended expiry, which is why the two reports
  agree.

  The expiry rule holds in one direction. An offered certificate stating an
  expiry no later than the held one leaves the port's keyring at the bytes it
  held, so a shortened expiry does not reach a remote's trusted set, and a held
  certificate that revokes its key takes no expiry replacement
  (`crates/ostrya-sign/src/gpg/verifier.rs`,
  `an_expiry_extension_replaces_the_held_certificate`,
  `an_earlier_expiry_leaves_the_held_certificate`, and
  `a_revoked_key_takes_no_expiry_replacement`).

  A revocation another key made carries weight where a verified self-signature
  of the revoked certificate designates that key as a revoker through signature
  subpacket 12, and the certificate of that revoker stands in the keyring under
  edit or in the offered stream. Those are the two streams the import reads, and
  it reads no other file of the host. So one import with the same `KEY-ID`
  selectors at the same clock second writes the same bytes on every host. The
  revoker is resolved among every certificate the two streams hold, whatever key
  each of them states and whether or not a `KEY-ID` selector names it: a
  selector governs what the import writes and not what the import knows.

  Two states carry such a revocation into the tool's keyring and not into the
  port's, since the tool merges the offered packets into its keyblock whether or
  not it can verify them:

  - the revoker's certificate stands in the global trusted directory or in a
    `gpgkeypath` entry rather than in either stream. The port writes nothing,
    since the import reads the two streams alone, and the tool merges the
    revocation. With the revoker's certificate in the global trusted directory,
    both then report a good signature, for reasons that part: the port's keyring
    states no revocation, and the tool holds one that no key it loads resolves.
    The remote holds a keyring in the repository, so neither implementation
    reads the global trusted directory. Over the keyring the tool's own import
    wrote, both report `Good signature from` for the same reason. With the
    revoker's certificate in a `gpgkeypath` entry of the remote, each
    implementation resolves the revoker across the two sources: over the keyring
    the tool's import wrote, the port reports `BAD signature from` and the tool
    `Key revoked`. Over the keyring each implementation's own import wrote, the
    port reports `Good signature from` and the tool `Key revoked`;
  - the revoker is absent everywhere when the re-export is offered and is
    imported after. The tool's merged packet then speaks and the port has
    written none, so the port reports `Good signature from` where the tool
    reports `Key revoked`.

  Each implementation holds a commit signed with `$K`, a remote `origin`, and a
  certificate of `$K` designating `$R` imported into that remote. Measured
  against `ostree` 2026.1 and `gpg` 2.4.9:

      gpg --desig-revoke "$K" > rev.asc     # signed with $R's secret key
      gpg --homedir merge --import k.gpg rev.asc   # exits 2, merges the packet
      gpg --homedir merge --export "$K" > revoked.gpg
      # the keyring holds $K and $R
      ostrya remote gpg-import origin --keyring revoked.gpg # Imported 0 GPG keys
      ostree remote gpg-import origin --keyring revoked.gpg # Imported 0 GPG keys
      ostrya show --gpg-verify-remote=origin main   # BAD signature from "..."
      ostree show --gpg-verify-remote=origin main   # Key revoked
      # the keyring holds $K alone, and the offered stream states $R
      cat revoked.gpg r.gpg > offered.gpg
      ostrya remote gpg-import origin --keyring offered.gpg # Imported 1 GPG key
      ostree remote gpg-import origin --keyring offered.gpg # Imported 1 GPG key
      ostrya show --gpg-verify-remote=origin main   # BAD signature from "..."
      ostree show --gpg-verify-remote=origin main   # Key revoked
      # the same offered stream with the selector naming $K alone
      ostrya remote gpg-import origin --keyring offered.gpg "$K"
      ostree remote gpg-import origin --keyring offered.gpg "$K"
      # both Imported 0 GPG keys, both keyrings hold one key and state the
      # revocation, and both report Good signature from "..."
      # $R in the global trusted directory and the keyring holding $K alone
      OSTREE_GPG_HOME=global ostrya remote gpg-import origin         --keyring revoked.gpg                       # Imported 0 GPG keys
      OSTREE_GPG_HOME=global ostree remote gpg-import origin         --keyring revoked.gpg                       # Imported 0 GPG keys
      # both report Good signature from "...", and the port's keyring is the
      # one it held while the tool's grew by the revocation packet
      cp tool/origin.trustedkeys.gpg port/origin.trustedkeys.gpg
      OSTREE_GPG_HOME=global ostrya show --gpg-verify-remote=origin main
      # Good signature from "...", as the tool over that same keyring and
      # the same global directory reports
      # with gpgkeypath=r.gpg added to [remote "origin"] of both
      ostrya show --gpg-verify-remote=origin main   # BAD signature from "..."
      ostree show --gpg-verify-remote=origin main   # Key revoked
      # the port's keyring back at the bytes its own import wrote
      ostrya show --gpg-verify-remote=origin main   # Good signature from "..."
      # $R absent everywhere, offered, then imported after
      ostrya remote gpg-import origin --keyring revoked.gpg # Imported 0 GPG keys
      ostrya remote gpg-import origin --keyring r.gpg       # Imported 1 GPG key
      ostrya show --gpg-verify-remote=origin main   # Good signature from "..."
      ostree show --gpg-verify-remote=origin main   # Key revoked

  `gpg --desig-revoke` writes the revocation, and `gpg --import` of it exits 2
  while merging the class 0x20 signature into the certificate it holds, whether
  or not the home holds the revoker's certificate
  (`crates/ostrya-cli/tests/cli.rs`,
  `remote_gpg_import_carries_a_designated_revokers_revocation` and
  `remote_gpg_import_leaves_an_unverifiable_revocation_out`).

  Every revocation is verified before it is honored. A key revocation signature
  anyone stapled onto an offered certificate leaves the keyring at the bytes it
  held: one no self-signature designates, and one a designation names whose
  signature does not verify over the certificate it stands on
  (`crates/ostrya-sign/src/gpg/verifier.rs`,
  `a_stapled_revocation_does_not_replace_the_held_certificate`,
  `a_designated_revokers_revocation_replaces_the_held_certificate`,
  `an_offered_revoker_certificate_resolves_the_revocation`, and
  `a_revocation_over_another_key_strikes_out_no_held_key`). Without that rule an
  offered keyring would be a way to strike any trusted key out of a repository,
  since the port's replacement writes the offered packets where the held run
  stood.

  A bare revocation certificate -- the single signature packet `gpg
  --gen-revoke` writes -- carries no public-key packet, so it holds no
  certificate, and both implementations refuse it: the port reports `error:
  signature: the keyring to import holds no OpenPGP certificate` and the tool
  `error: GPG: Unable to export keys: GPGME: No data`, each at exit 1 and
  neither writing a keyring. The re-export of the revoked key is the path that
  carries a revocation in.

  A keyring carrying bytes past its last framed packet takes no import. The port
  reads the keyring the remote holds with the reader a verification load uses,
  and that reader reads a keyring whole or refuses it. Every import into such a
  keyring reports `error: signature: the keyring '<name>' is not readable as an
  OpenPGP keyring` at exit 1 and leaves the file byte for byte as it stood -- a
  revoked re-export of a key it holds, a re-export stating a later expiry, and a
  certificate for a key it does not hold alike
  (`crates/ostrya-sign/src/gpg/verifier.rs`,
  `an_unframeable_keyring_takes_no_import`). Measured over a keyring the tool's
  own import wrote with one `0xff` byte appended, the tool reports `Imported 0
  GPG keys` at exit 0 and writes nothing, `ostree remote gpg-list-keys` prints
  nothing at exit 0, and `ostree show` reports `Can't check signature: public
  key not found`. Neither implementation trusts a key out of that file, and the
  two answers part in the exit status and the diagnostic: `ostrya remote
  gpg-list-keys` reports the same refusal over such a file, since it reads the
  keyring with the same reader. Where the bytes the packet walk stops at stand
  inside a later certificate run, the answers part further: the port refuses the
  whole file, and the tool reads the certificates standing ahead of that point
  and trusts them ("GPG verification differences", item 3).

  An armored keyring of the remote takes an import and a listing in the port:
  `remote gpg-import` and `remote gpg-list-keys` read the armor, and an import
  writes the keyring in the binary form. A verification refuses an armored
  keyring of the remote ("GPG verification differences", item 8). The answer of
  the tool to an armored keyring in these two commands is not observed.

  Both rules hold inside one offered stream as well: where a stream carries two
  states of one key the port keeps the first, unless a later one revokes the key
  or states a later expiry. The revoked export alone and the two exports
  concatenated in either order therefore reach one keyring, which the port's own
  test states. The tool answers the same way: over each of those three streams
  it reported `Imported 1 GPG key`, wrote three byte-identical keyrings, and
  reported the signature `Key revoked`. Each `--keyring` option of one
  invocation is one stream. The port decodes the armor of each stream by itself
  and joins the packets of the streams in order into one stream, so the two
  rules also hold over the streams of one invocation.

  A trusted set holding both certificates parts a second way -- `cert1.gpg` and
  `cert2.gpg` concatenated in one keyring, or in two files of the
  `OSTREE_GPG_HOME` directory of a remote with no keyring. The tool answers on
  which certificate it reads first. The port reads the revocation whichever one
  stands first, and reads the newest expiry statement of the two whichever one
  stands first. Those are items 6 and 7 of "GPG verification differences";

- a `gpg --export-secret-keys` stream offered to `remote gpg-import` is refused
  by the port and taken by the tool, which imports the public part of each key
  it holds and lists it afterwards. The port reads a keyring as transferable
  public keys, so such a stream holds none: it reports `error: signature: the
  keyring to import holds no OpenPGP certificate` at exit 1 and writes no
  keyring. `gpg --export` of the same keys is what a keyring for a remote holds,
  and both implementations take it;

- a certificate carrying no user id is taken by the port and refused by the
  tool. The port reads a certificate as the packets one Public-Key packet opens
  and verifies no self-signature over them, so a stream holding a Public-Key
  packet alone -- the first 53 bytes of an exported ed25519 certificate --
  reports `Imported 1 GPG key to remote "<name>"`, writes a 53-byte keyring, and
  lists the key. The tool reports `error: GPG: Unable to export keys: GPGME: No
  data` at exit 1 and writes no keyring, which is also what it answers over a
  certificate whose self-signature does not verify;

- a NAME of `remote gpg-import` or `remote gpg-list-keys` that is not a valid
  remote name, such as `../x`, when the config holds a section of that name that
  was written by hand. The tool writes the keyring of the import to
  `<repo>/../x.trustedkeys.gpg`, outside the repository: it writes a temporary
  file beside the repository and renames it. It reports `Imported 1 GPG key to
  remote "../x"` at exit 0. `remote gpg-list-keys` reads that file and lists its
  keys at exit 0. A build of the port with the `gpg` feature refuses both
  commands at exit 1 with `error: invalid input: invalid remote name: ../x`,
  before it reads or writes the keyring of the remote. `remote gpg-import` first
  reads and checks the offered keys. A build without the `gpg` feature refuses
  both commands for each name. `remote delete ../x` refuses the name in both,
  with `error: Invalid remote name ../x` at exit 1, and removes no file;

- `remote add` with `--sign-verify` and `--no-sign-verify` together. Not
  observed: the answer of the tool to the pair. The port refuses the pair with
  `error: Cannot specify both --sign-verify and --no-sign-verify` at exit 1, and
  writes nothing;

- `remote add --gpg-import=FILE` with `--if-not-exists`, when the section
  exists. Not observed: the answer of the tool. The port leaves the section in
  place and imports nothing. In each other case, both import the keys of `FILE`
  into `<repo>/<name>.trustedkeys.gpg` after they write the section, and print
  the import count in the form of `remote gpg-import`;

- `remote add` into the remotes directory of a remote that no source holds, when
  the directory holds an entry `<name>.conf` of any type: a regular file with
  another remote or with no remote, a directory, a symlink to no file, or a
  FIFO. The port refuses the add with `error: i/o error: <dir>/<name>.conf: File
  exists` at exit 1 and writes nothing, also with `--if-not-exists` and
  `--force`. The tool writes a temporary file, syncs it, and renames it over
  `<name>.conf`, so the remotes and the comments of the old file are lost. A new
  `<name>.conf` holds the same bytes in both. The port writes it through a
  temporary file and a rename, and the tool creates it in place;

- `remote add --force` of a remote of a `.conf` file that holds other groups.
  The port removes the group, writes the new group at the end of the file, and
  keeps the other groups. The tool writes the file again with the new group
  alone. In both, the remote stays in its file, and `--force` of a remote of
  `config` replaces the section in `config`;

- `remote delete` of a remote of a `.conf` file that holds another remote. The
  port removes the group and writes the file back with the other groups. The
  tool removes the whole file, so a later `remote delete` of the other remote
  reports `error: Remote "<other>" not found`. When the file then holds no
  remote group, both remove the file, and for a symlink both remove the link and
  keep the target;

- a rewrite of a `.conf` file that is a symlink, by `remote add --force` or by a
  `remote delete` that writes the file back. The port replaces the link with a
  regular file at mode `0666` with the umask applied, and does not write through
  the link: the target keeps its content and its mode. The port keeps the other
  groups of the file, as for each `.conf` file. With libostree 2026.1 on
  2026-11-16, under a umask of `0022`, `remote add --force a URL`, where
  `<dir>/ab.conf` is a symlink to a regular file at mode `0640` outside the
  directory that holds the remotes `a` and `b`, writes through the link.
  `ab.conf` stays a symlink, the target stays a regular file at mode `0640`, and
  the target then holds the new group of `a` alone, so the remote `b` is lost.
  The tool tries an open of `ab.conf` with `O_WRONLY|O_CREAT|O_EXCL`, which
  gives `EEXIST`, and with `O_NOFOLLOW`, which gives `ELOOP`. It then opens the
  link with `O_WRONLY|O_CREAT`, writes the file, and runs `fsync` on it. It
  makes no temp file, no rename, and no `fchmod`, and syncs no directory. Over
  the same layout and under the same umask, the port writes a regular file
  `ab.conf` at mode `0644` that holds the group `b` and the new group `a`, and
  the target keeps its bytes and the mode `0640`.

A rewrite of a `.conf` file that is a regular file keeps the mode of the old
file in both. The port keeps the permission bits of the old file, and the owner
of the new file is the user of the command. With libostree 2026.1 on 2026-11-16,
`remote add --force d URL`, where `<dir>/d.conf` is a regular file at mode
`0600`, writes the temp file `.goutputstream-XXXXXX` in the remotes directory
with `O_WRONLY|O_CREAT|O_EXCL` and the mode `0666`, sets the mode `0600` of the
old file with `fchmod`, and runs `fsync` on the temp file. `d.conf` keeps the
mode `0600`. The trace does not show the call that moves the temp file to
`d.conf`. The tool syncs no directory.

`remote delete` of a remote whose `<repo>/<name>.trustedkeys.gpg` is a symlink
removes the link and keeps the target with its bytes in both. With libostree
2026.1 on 2026-11-16, the tool unlinks `/etc/ostree/remotes.d/<name>.conf` and
then `<name>.trustedkeys.gpg` relative to the descriptor of the repository, and
makes no sync call. The port removes the keyring first, and then edits or
removes the `.conf` file.

On a file system that does not tell apart names that differ only in letter case
or in Unicode normalization, such as APFS by default on macOS, the keyrings of
the remotes `origin` and `Origin` are one entry. The port reads the stored name
of the entry before each keyring read, import, and removal. With the remotes
`origin` and `Origin` in `config` and the file `<repo>/origin.trustedkeys.gpg`,
`remote gpg-list-keys Origin` and a verification of `Origin` refuse the file at
exit 1 with `error: signature: the keyring 'Origin.trustedkeys.gpg' collides
with the existing entry 'origin.trustedkeys.gpg': the file system does not tell
apart names that differ only in letter case or in Unicode normalization`.
`remote gpg-import Origin` gives the same error after it reads the offered keys,
and writes no file. `remote delete Origin` removes the section of `Origin` at
exit 0, and keeps `origin.trustedkeys.gpg`. A keyring of the remotes directory
is refused in the same way, and the error names the two files with the path of
the directory. The port makes no such check on Linux. The behavior of the tool
on such a file system is not observed.

Three messages the port words for itself, each reporting a condition the tool
reports through gpgme: `remote gpg-import` with no `--keyring` and no `--stdin`
(the tool's `GPG: Unable to export keys: GPGME: No data`), a `KEY-ID` naming no
key in the source (the tool's `GPG: Unable to find key "<id>": GPGME: End of
file`), and a keyring the certificate parser does not read -- one holding no
OpenPGP packet, one cut short of a packet boundary, and a GnuPG keybox -- which
the tool reports as `GPG: Unable to export keys: GPGME: No data`. Both refuse
all three at exit 1 and write no keyring. For `remote gpg-import` with no
`--keyring` and no `--stdin`, the port writes `error: No keys to import; pass
--keyring or --stdin`.

`--cache-dir`, which the tool's `remote refs` and `remote summary` accept, is
not carried: the port fetches a summary without a cache directory of its own.

`remote refs` and `remote summary` read a remote at a `file://` address through
the file system: they read `summary.sig` and `summary` at the root of the local
repository at the path. The output, and the refusals of a source with no
summary, agree with the tool (`cli-behavior.md`, "The refs of a `file://`
pull"). The port refuses a malformed `file:` address before it opens a file: a
host part (`localhost` too), an empty path, a `file:` address with no `//`, and
`%`, `?`, or `#` in the path. Each refusal exits 1 with `error: pull: remote
'NAME': the file address 'ADDRESS' REASON; a local repository is file://
followed by an absolute path`.

The port opens the path as a repository in the strict open mode, which reads
`config`, opens `objects`, and reads no remotes directory of the source. The
tool opens only `summary.sig` and `summary` below the path, with a plain `open`
that follows a symlink. Three divergences stand. With libostree 2026.1 on
2026-11-29:

- `summary` of the source is a symlink. The tool lists the refs and exits 0. The
  port exits 1 with `error: invalid format: summary passes through a symlink;
  ostrya refuses a symlink in the repository`.
- The path is a directory that holds a `summary` file and no `config`. The tool
  lists the refs and exits 0. The port exits 1 with `error: i/o error: config
  does not exist`.
- The path does not exist. Both exit 1. The tool writes `error: Remote refs not
  available; server has no summary file` for `remote refs` and `error: Remote
  server has no summary file` for `remote summary`. The port writes `error: i/o
  error: PATH does not exist` for both.

`remote refs` and `remote summary` find the remote by the address rule of
`pull`, with no `--url`: the `pull-url` key, then the `url` key. For an ssh
address they read `summary.sig` and `summary` over ssh from `ostrya send`, with
the ssh command and the remote command of `pull`. For an `s3://` address they
read the two files from the bucket repository with signed requests, and take the
S3 options of `pull` ("Bucket repositories"). The tool reads `url` alone.
`remote summary -u` writes the summary of a bucket repository, and is a port
extension ("Bucket repositories"). The tool has no `-u` on `remote summary`.

`remote add-cookie`, `remote delete-cookie`, and `remote list-cookies` stay out.
The fetcher refuses a `Cookie` header at construction when a mirror is cleartext
`http`, unless the caller sets `FetcherOptions::allow_cleartext_credentials`.
`pull` takes `--allow-cleartext-credentials` for an `s3://` address alone, and
refuses it for each other address. `pull --collection` refuses it when a
candidate has an HTTP, an ssh, or a valid `file://` address. So no option of
`pull` sets it for an HTTP remote. Cookie-jar support needs its own design pass
against that refusal.

## The signature limit of one engine

The port reads at most 64 signature blobs under the metadata key of one engine
in one signature dict. The dict is the detached metadata of a commit,
`summary.sig`, or the signatures of a signed static delta. Only the byte strings
under the key count. A GPG blob counts as one blob, also when it holds more than
one signature packet. The GPG engine also reads at most 64 signature packets in
all blobs of one verification together ("GPG verification differences", item 5).
A command that verifies a dict with more blobs under the key of one of its
engines refuses it before any verifier of that engine runs, also when the dict
holds a valid signature. A verifier of another engine can run first. `sign
--verify`, `summary --verify`, `static-delta verify`, and `static-delta
apply-offline` with several engines verify one engine before they read the blobs
of the next engine. A pull with GPG and sign-api verification verifies the GPG
signatures before it reads the sign-api blobs. The command writes this line and
exits 1:

```text
error: signature: the signature dict holds more than 64 signatures under '<key>'
```

`<key>` is the metadata key of the engine, for example `ostree.sign.ed25519` or
`ostree.gpgsigs`. These commands refuse:

- `sign --verify`. It writes nothing to standard output.
- `summary --verify`. It writes nothing to standard output.
- `static-delta verify`. It writes `Verification fails` to standard output
  first, as for each other refusal.
- `static-delta apply-offline` with a key source. It writes no object.
- `show` and `log`, over the `ostree.gpgsigs` blobs of a commit.
- `pull` and `pull-local`, when they verify a commit, a summary, or a static
  delta. A pull writes no object and no ref.

`remote fsck` with a remote name gives the refusal as a finding of the
`summary.sig` of the bucket. The detail of the finding is the refusal alone. The
command writes this line to standard error:

```text
summary summary.sig: the signature dict holds more than 64 signatures under '<key>'
```

It then writes `error: Bucket repository corruption encountered` and exits 1.

The receive endpoint of `receive` and `serve` gives `signature-required` for the
trust check of a rule and for the search for the signature of a server key. The
session writes no object and no ref. The search for the signature of a server
key reads the dict of the commit with no server signature of the session. So a
client dict of 64 blobs under the key of an engine gets the signature of each
server key of that engine.

The commands that sign do not apply the limit. `sign` appends a 65th signature,
and each verification of the commit then refuses it.

`ostree` 2026.1 reads each blob. On 2026-11-25, a commit held 65 ed25519 blobs:
64 signatures of keys that the run does not trust, and the signature of the
trusted key last. `ostree sign --verify --sign-type=ed25519 COMMIT KEY` reported
`ed25519: Signature verified successfully with key '<hex>'` at exit 0. A `pull`
of the tool from a `file://` remote with `sign-verify=true` imported the commit
at exit 0. `cli-behavior.md`, `sign`, "The verify report", records the probe.
`docs/decisions.md`, "The signature limit of one engine", states the reason for
the limit.

## GPG verification differences

The port verifies a GPG signature in the process, under its own trust and
validity policy. The rustdoc of `GpgVerifier` and of the module
`gpg::verifier::verify` in `crates/ostrya-sign` states each rule of the policy,
and the `gpgv` 2.4.9 behavior that the rule reproduces.
`crates/ostrya/tests/verify_gpg_agreement.rs` compares the port with `gpgv` over
a fixture matrix, and declares each difference that its fixtures reach.

Eight differences from GnuPG 2.4.9 stand. None of them is a fact of the
repository. Each one can make a verdict of the port part from the verdict of the
tool, in `show`, in a `pull` that verifies, and in the keyring reads of `remote
gpg-import` and `remote gpg-list-keys`.

1. The digest policy. The port refuses MD5 and accepts SHA-1, which are the
   answers of `gpgv` 2.4.9 at its defaults. The port set is fixed. The GnuPG set
   is configurable and changes between versions. `gpg --verify
   --allow-weak-digest-algos <sig> <data>` reports `GOODSIG` over an MD5 data
   signature that the port refuses. `gpgv --weak-digest SHA1 --keyring <ring>
   <sig> <data>` reports `ERRSIG ... 5` over a SHA-1 data signature that the
   port accepts.

2. The GnuPG keybox. The port refuses a keyring file or a keyring blob that
   carries the `KBXf` magic at byte offset 8, and the message names the path or
   the blob. `gpgv --keyring <homedir>/pubring.kbx <sig> <data>` reads the
   keybox and reports `GOODSIG`. A file of a `gpgkeypath` entry is the
   exception: the port skips a keybox with no armor there, with no message, and
   trusts no key of it. `ostree` 2026.1 also trusts no key of a keybox that a
   `gpgkeypath` entry names: `show --gpg-verify-remote=<remote>` reports `Can't
   check signature: public key not found`, and a pull refuses the commit. The
   port refuses a keybox by its path in the global trusted directory and as a
   `<remote>.trustedkeys.gpg` keyring. `ostree` 2026.1 reads a keybox that is
   the repository keyring, and a keybox that is first in `readdir` order in the
   global trusted directory. A keybox after another global file stops the read
   of the tool, as text does (item 3).

3. A keyring that the parser refuses. The port refuses the whole file if the
   parser refuses the keyring, or if the packet stream of the keyring does not
   frame to its end. A command that reads the file exits non-zero, and the
   message names the keyring. No key of the file gets into the trusted set. A
   file of a `gpgkeypath` entry is the exception: if the file holds no bytes
   `-----BEGIN PGP` and its packet stream does not frame to its end, the port
   skips the whole file with no message, and no key of the file gets into the
   trusted set. The port refuses by its path a file of a `gpgkeypath` entry
   whose packet stream frames to its end and that the parser refuses. In a
   `gpgkeypath` directory that also holds the keyring of the key, `ostree`
   2026.1 reads a file of the three bytes `c6 01 04` with no message: `show
   --gpg-verify-remote=<remote>` reports `Good signature from "..."`, and
   `pull-local --remote=<remote> --gpg-verify` imports the commit. The port
   refuses the file by its path in both commands. The tools read such a keyring
   up to the packet at which they stop, and what they trust then depends on the
   position of that packet:

   - A keyring holds one intact certificate and then 40 bytes of a second
     certificate. `ostree show --gpg-verify-remote=<remote> <ref>` reports
     `Can't check signature: public key not found` and exits 0. `gpgv --keyring
     <keyring> <sig> <data>` reports `keyring_get_keyblock: read error: Invalid
     packet`, `keydb_search failed: Invalid keyring`, `ERRSIG ... 9`, and
     `NO_PUBKEY`, and exits 2. Neither tool trusts the intact certificate.
   - A keyring holds one intact certificate and then a second certificate whose
     primary key packet is followed by a Trust packet with an indeterminate
     length. Over a signature of the first certificate, `gpgv` reports `GOODSIG`
     at exit 0. Over a signature of the second certificate, it reports `[don't
     know]: indeterminate length for invalid packet type 12`, `keydb_search
     failed: Invalid packet`, `ERRSIG`, and `NO_PUBKEY` at exit 2. `gpg
     --list-keys` over the file lists the first key alone. `ostree show
     --gpg-verify-remote=<remote> <ref>` reports `Good signature from "..."` for
     the first certificate and `Can't check signature: public key not found` for
     the second.

   The global trusted directory and the `<remote>.trustedkeys.gpg` keyrings have
   no skip. The port refuses by its path each file there that is not a whole
   binary packet stream: text, a keyring followed by text, and text followed by
   a keyring are examples. A remote with such a file refuses each commit in the
   port, and a pull exits 1. `ostree` 2026.1 reads the files of the global
   trusted directory as one stream in `readdir` order, and stops at the first
   bytes that do not frame, with no message. It then trusts no key of the
   keyblock just before those bytes, of a later global file, or of a
   `gpgkeypath` entry. A repository keyring that does not frame loses its keys
   after the same rule, and the `gpgkeypath` keys too. Where the tool still
   trusts the key of a signature, a pull of the tool imports the commit and a
   pull of the port refuses it. `cli-behavior.md`, "Signature verification
   during a pull", "The verification keys", states the observed cases.

4. The digest of an Ed25519 key. An Ed25519 key or an EdDSA-legacy key with a
   digest of less than 256 bits verifies nothing in the port. So a SHA-1 or a
   SHA-224 data signature of such a key gives the fields of a signature that
   does not verify. The `pgp` crate requires a digest of at least 256 bits for
   this verification (0.20.0, `src/crypto/ed25519.rs`, `MIN_HASH_LEN_BITS`).
   `gpg --digest-algo SHA1 --detach-sign --local-user <ed25519 key>` writes such
   a signature, and `gpgv --keyring <ring> <sig> <data>` reports `GOODSIG` over
   it.

5. The input limits. The port refuses, by name, a stored signature blob over 1
   MiB, the stored blobs of one verification with more than 64 signature packets
   together, and a keyring over 4 MiB or with more than 256 certificates. `gpgv`
   reads an input of each of these four shapes and reports on it. The port
   counts the signature packets of all blobs before it verifies a signature, and
   it refuses more with `the signature blobs hold more than 64 signature
   packets`. The port also refuses more than 64 blobs under `ostree.gpgsigs`
   ("The signature limit of one engine"). The port also refuses a file of a
   `gpgkeypath` entry over these two keyring limits. In a `gpgkeypath`
   directory, `ostree` 2026.1 reads a file of 5 MiB that holds blank lines and
   then the armored keyring, and trusts the key. The port reads at most 4 MiB of
   key input from the `-k` files of `remote gpg-import` together, from its
   standard input, and from the file of `remote add --gpg-import`. It refuses
   more with `error: signature: the keyring to import is over the 4194304-byte
   ceiling` at exit 1, before the import takes a lock or writes a keyring.
   `remote add` writes the section of the remote before it reads the file. The
   limit of the `ostree` tool on this input is not observed.

6. A revocation in a second certificate of a key. The trusted set can hold
   several certificates for one key. The port reads each of them for a
   revocation, so a revocation in any one of them refuses the signature. `gpgv`
   and the tool read the first certificate that their keyrings hold for the key:

   - A keyring holds an export of a key with no revocation, and then a revoked
     export of the same key. `gpgv --keyring <keyring> <sig> <data>` reports
     `GOODSIG`, and `ostree show <ref>` reports `Good signature from "..."`.
     With the two exports in the opposite order, each tool reports the
     revocation.
   - Two keyring files of the `OSTREE_GPG_HOME` directory hold the two exports,
     and the remote has no keyring of its own. The tool answers on the file that
     `readdir` gives first, and the names have no effect. `a.gpg` with no
     revocation created before `z.gpg` with the revoked export, and `z.gpg` with
     no revocation created before `a.gpg` with the revoked export, give `Good
     signature from "..."` in `ostree show --gpg-verify-remote=<remote> <ref>`.
     The two opposite creation orders give `Key revoked`. The probe host lists
     the files of a btrfs directory in the order of their creation.

   The port refuses the signature in each of these orders. A remote with a
   keyring of its own reads no file of the `OSTREE_GPG_HOME` directory, in the
   port and in the tool.

7. The key expiry of two exports of one certificate. The two exports can state
   two key expiries, and the port takes the newest statement of the two. `gpgv
   --keyring` over a file that holds both exports answers on their load order:

   - An export whose expiry is in the past, and then an export that removes the
     expiry: `gpgv` reports `EXPKEYSIG`, and the port reports a good signature.
     Here the port accepts where `gpgv` refuses.
   - The two exports in the opposite order: both report a good signature.

   `gpg --import` of the two exports merges them into one keyblock, and the
   merged keyring answers on the newest statement, as the port does. `gpgv
   --keyring` over the merged keyring gives the same verdict for each import
   order. Three pairs of exports of one certificate were measured: a one-day
   expiry extended to ten years, the same expiry removed, and an expiry in the
   past given to a key that stated no expiry. The merged keyring and the port
   agree on all three pairs. `gpgv` over the two exports concatenated answers on
   the export that is first.

8. Armor that the port does not decode. The port reads a keyring as armored only
   if its first character that is not white space starts the line `-----BEGIN
   PGP`. The port reads a keyring with other text before the armor as a binary
   packet stream, which does not frame to its end. So the port refuses such a
   keyring (item 3). The port refuses by its path a file of a `gpgkeypath` entry
   that holds the bytes `-----BEGIN PGP`, if one of these conditions applies:

   - Bytes other than white space come before the first armor line, or bytes
     come before `-----BEGIN PGP` on its line. A line of text and a UTF-8 byte
     order mark are examples.
   - The armor does not decode: the file is not valid UTF-8, or a block holds
     text that is not valid base64, also after a valid block.
   - The decoded bytes are not a keyring that the parser reads whole.

   `ostree` 2026.1 reads the armor of such a file, and a revocation in it
   refuses the commit. A `gpgkeypath` directory holds the export of the key in
   `a.gpg` and the armored export of the revoked key in `b.asc`. With a line of
   text before the armor, an armor header line `Comment:` that holds a byte that
   is not valid UTF-8, or a block that is not valid base64 after the armor,
   `pull-local --remote=<remote> --gpg-verify` of the tool reports `Key revoked`
   at exit 1. With a line of text before the armor, `show
   --gpg-verify-remote=<remote>` of the tool reports `Key revoked`. A skip of
   `b.asc` would make the port trust the revoked key, so the port refuses the
   file by its path. With a UTF-8 byte order mark before the armor, or with two
   blank lines and two spaces before the armor line, the tool imports the commit
   at exit 0, and the port refuses the file by its path. With the export of the
   key after a line of text and no `a.gpg`, the tool trusts the key: `show
   --gpg-verify-remote=<remote>` reports `Good signature from "..."`, and a pull
   imports the commit. The port refuses the file by its path, and a pull of the
   port refuses the commit.

   The global trusted directory and the `<remote>.trustedkeys.gpg` keyrings take
   binary keyrings alone in the port. The port refuses an armored file there by
   its path (`show/gpg-verify-remote-global-armored`). `ostree` 2026.1 trusts no
   key of an armored file there. An armored repository keyring also loses the
   `gpgkeypath` keys, and an armored global file stops the read of the global
   stream as text does (item 3). So a remote whose key is armored in one of
   these sources refuses the commit in both, with different texts: `show
   --gpg-verify-remote=<remote>` of the tool reports `Can't check signature:
   public key not found` at exit 0, and the port exits 1 after the commit
   report. `sign --verify -s gpg` with no key reads the global trusted
   directory, and the port refuses an armored file there by its path too. The
   tool has no gpg engine in `sign`.

## Port extensions

The tool has no push, no pull over ssh, no server, and no bucket repository.
`receive`, `push`, `push-tree`, `serve`, `send`, `composefs-image`, `remote
init`, `remote fsck`, and `remote prune` are commands of the port alone, so no
matrix cell compares them with the tool. `media export` does the work of
`create-usb`, and `media import` does the work of `find-remotes --pull` with the
mount finder, each with operands and output of its own ("P3", `create-usb` and
`find-remotes`). `pull`, `remote refs`, and `remote summary` also read a remote
over ssh, for an ssh address in the `pull-url` key or in `--url` of `pull`
(`pull`), and a bucket repository in an S3 bucket, for an `s3://` address in the
same places ("Bucket repositories"). The receiving repository stays a normal
repository: the tool reads it, checks it with `ostree fsck`, and pulls from it
with `ostree pull-local`. The tool pulls from `serve` with `ostree pull`.

### X.509 chains

```text
ostrya commit ... [--x509-chain=FILE]... [--x509-crl=FILE]...
ostrya sign ... [--x509-chain=FILE]... [--x509-crl=FILE]...
ostrya summary ... [--x509-chain=FILE]... [--x509-crl=FILE]...
ostrya remote summary -u ... [--x509-chain=FILE]... [--x509-crl=FILE]...
ostrya static-delta generate ... [--x509-chain=FILE]... [--x509-crl=FILE]...
```

The two options attach X.509 certificate chains and CRLs to the spki signatures
of a run (`../en/format/extensions/x509-chains.md`, "X.509 chains"). The tool
has no such option, so no matrix cell compares them with the tool.

- `--x509-chain=FILE` names a file of the PEM `CERTIFICATE` blocks of one chain,
  the leaf first. `--x509-crl=FILE` names a file of PEM `X509 CRL` blocks. Each
  option can occur more than once, and takes no engine from its position among
  the `--sign-type` options.
- Each spki signature of the run carries the chain of its key and each CRL of
  the run, by the append rule of `../en/format/extensions/x509-chains.md`. A
  signature of another engine carries none.
- The key of the leaf certificate of each chain is the key of an spki secret key
  of the run. Otherwise the port refuses the run at exit 1 with `error:
  signature: --x509-chain FILE: the key of the first certificate is not the key
  of an spki secret key of this run`, and writes nothing: `commit` writes no
  object and moves no ref, `sign` leaves the `.commitmeta`, `summary` leaves
  `summary` and `summary.sig`, `remote summary -u` sends no request, and
  `static-delta generate` writes no superblock.
- A run with `--x509-crl` and no spki secret key is refused at exit 1 with
  `error: signature: --x509-crl applies to a run with an spki secret key`.
- The run keeps the first of two equal chains and the first of two byte-equal
  CRLs. A run with more than 16 different chains or 16 different CRLs is refused
  at exit 1 with `error: signature: --x509-chain FILE: the run holds more than
  16 different chains`, or the same text for `--x509-crl FILE` and CRLs. `FILE`
  is the file that passes the limit.
- `sign` and `commit` check the append rule for all signatures of the run
  against the dict that the signatures append to, before the first write. The
  dict is the stored `.commitmeta`, or the dict of
  `--add-detached-metadata-string` in a `commit`. A run whose chains or CRLs,
  with those of the dict, come to more than 16 is refused at exit 1 with `error:
  invalid format: detached-metadata value 'ostrya.x509.chains' would hold N
  elements, more than 16`, or the same text for `ostrya.x509.crls`. `sign` then
  leaves the `.commitmeta`, and `commit` writes no object and moves no ref.
- `sign --verify`, `summary --verify`, and a `summary` run with no `-u` and no
  key refuse the two options at exit 1 with `error: signature: --x509-chain and
  --x509-crl apply to a signing run alone`. `summary KEY-ID` without `-u` signs
  the summary and takes them.
- `commit` reads the files after it stages the tree, and before it publishes the
  objects. Each other command reads them before its first write.
- A chain file is a regular file of at most 1 MiB, with at most 8 certificates
  of at most 64 KiB each. A CRL file is a regular file of at most 1.5 MiB, with
  at most 16 CRLs of at most 1 MiB each. The port refuses each block with
  another label, a body that is not one strict DER certificate or CRL, and a
  leaf key of a key type that the spki engine does not have. Each message names
  the file as `--x509-chain FILE` or `--x509-crl FILE`.
- A build of `ostrya-cli` without the feature `spki` refuses the two options in
  each run, `sign --verify`, `summary --verify`, and the read modes of `summary`
  too, at exit 1 with `error: unsupported: --x509-chain and --x509-crl require
  building ostrya-cli with the 'spki' feature`.

Observed behavior with `ostree` 2026.1: each of `commit`, `sign`, `summary -u`,
`static-delta generate`, and `remote summary` refuses `--x509-chain=FILE` and
`--x509-crl=FILE` at exit 1. It writes the usage text and `error: Unknown option
--x509-chain=FILE` to standard error, and writes no object and no ref
(`cli-behavior.md`, "X.509 chains of the port").

A key group of type `spki` takes `certificate-chain-file` and `crl-file`
(`ostrya-config(1)`, "Signing key keys"). The tool reads no key group.

```text
ostrya sign --verify ... [--x509-ca-file=FILE]... [--x509-identity=IDENTITY]... [--x509-eku=OID]
ostrya summary --verify ... [--x509-ca-file=FILE]... [--x509-identity=IDENTITY]... [--x509-eku=OID]
ostrya static-delta verify ... [--x509-ca-file=FILE]... [--x509-identity=IDENTITY]... [--x509-eku=OID]
ostrya static-delta apply-offline ... [--x509-ca-file=FILE]... [--x509-identity=IDENTITY]... [--x509-eku=OID]
```

The three options check the chains of the spki signatures against X.509 anchors,
with the meaning of the remote keys `verification-spki-ca-file`,
`verification-spki-identity`, and `verification-spki-eku`
(`../en/format/extensions/x509-chains.md`, "The path check"). `static-delta
apply-offline` takes the admission check, and the three other commands take the
existing check. The tool has no such option, so no matrix cell compares them
with the tool.

- `--x509-ca-file=FILE` is a key of the spki engine. It takes its engine from
  the nearest `--sign-type` before it, and it is the key of its own that a
  `--sign-type=spki` needs. A `--x509-ca-file` before the first `--sign-type`,
  or after a `--sign-type` other than `spki`, is refused at exit 1 with `error:
  signature: --x509-ca-file is a key of the spki engine; it follows
  --sign-type=spki`. It puts the run in the mode of a KEY-ID: the run reads no
  key directory and refuses a `--keys-dir`. It needs `--x509-identity`, and is
  refused without it with `error: signature: --x509-ca-file needs
  --x509-identity: an anchor needs an identity`. FILE is a regular file of at
  most 1 MiB, with PEM `CERTIFICATE` blocks of the key types of the spki engine,
  and a message names it as `--x509-ca-file FILE`.
- In a run with no key, `--x509-identity` makes the run read `trusted.x509` and
  the files of `trusted.x509.d/` in `/etc/ostree`, `/usr/share/ostree`, and each
  `--keys-dir`. The spki engine is then found if it has a raw key or an anchor.
  A run whose directories hold no anchor is refused at exit 1 with `error:
  signature: --x509-identity needs an anchor: no key directory holds a
  trusted.x509 anchor`. In a run with a key and no `--x509-ca-file`, the text
  ends with `a run with a key reads the anchors of --x509-ca-file alone, and it
  has none`. Without `--x509-identity`, the run reads no anchor.
- `--x509-eku` with no `--x509-ca-file` and no `--x509-identity` is refused at
  exit 1 with `error: signature: --x509-eku needs an anchor source:
  --x509-ca-file or --x509-identity`.
- In a run with no key, a run with `--sign-type` values that do not select
  `spki` refuses `--x509-identity` and `--x509-eku` at exit 1 with `error:
  signature: --x509-identity and --x509-eku are options of the spki engine; no
  --sign-type selects spki`. The run reads no key directory before the refusal.
- In `static-delta apply-offline`, `--x509-identity` and `--x509-ca-file` each
  count as a key source. A signed superblock must then verify. An unsigned
  superblock applies with no check, as with each other key source.
- `sign` with no `--verify`, and `summary` with no `--verify`, refuse the three
  options at exit 1 with `error: signature: --x509-ca-file, --x509-identity, and
  --x509-eku apply to a verify run alone`. `--remote` refuses them with the text
  of `--remote` above.
- A build of `ostrya-cli` without the feature `spki` refuses the three options
  at exit 1 with `error: unsupported: --x509-ca-file, --x509-identity, and
  --x509-eku require building ostrya-cli with the 'spki' feature`.
- The reports: `sign --verify` and `summary --verify` write the detail of a
  signature whose chain fails on the line after `signature N: no public key`,
  with two leading spaces. `static-delta verify` and `apply-offline` add the
  details of at most 4 signatures to the failure line, after `: `, joined by `;
  `, and the failure line names each anchor as `anchor "SUBJECT"` after the raw
  keys. The verify commands write each warning of the existing check to standard
  error as `warning: TEXT`.
- A CRL can only make a check fail, so each run with an anchor reads the CRLs of
  these sources, in keyed mode too: the payload, the X.509 CRL cache of the
  repository, and `crl.x509` and the files of `crl.x509.d/` in `/etc/ostree` and
  `/usr/share/ostree`. A run with no key also reads `crl.x509` and `crl.x509.d/`
  in each `--keys-dir`. A run with the spki engine reads the cache, also with
  `--remote`, and a remote reads the system CRLs ("The trust of a remote" of
  `../en/format/extensions/x509-chains.md`). A run reads only the cache
  directories of the candidate CRL signers of its verifiers and of the chains of
  the signature ("The CRL cache" of `../en/format/extensions/x509-chains.md`).
  `../en/format/extensions/x509-chains.md`, "Revocation", states the selection
  of the CRLs.
- A CRL file of a key directory with a CRL that the port does not use is refused
  at exit 1 with `error: signature: the CRL file 'PATH': x509 CRL N: REASON`.
- A revoked serial gives `signature N: BAD` in `sign --verify` and `summary
  --verify`, with the detail `certificate "SUBJECT" is revoked by the CRL of
  "ISSUER"` on the next line. The verify commands write each CRL warning of the
  verify to standard error as `warning: TEXT`, one time, after the warnings of
  the signatures: a CRL of the payload or of a context dict that the port does
  not use, and two CRLs of one issuer with one number and different bytes.
- `static-delta apply-offline` reads the CRLs as best-effort: it ignores a
  passed `nextUpdate`, and passes a certificate with no CRL. It writes the CRLs
  that the check selects to the CRL cache of the repository, also when the check
  refuses the delta, before it exits 1.
- `remote fsck` of a bucket repository reads the CRL cache of the local
  repository for the check of `summary.sig`, and writes nothing to it.

### Revision chains

```text
ostrya rev-parse [--repo=PATH] 'REV#ENTRY[#ENTRY]...'...
ostrya show|cat|ls|log|checkout|export|sign|diff ... 'REV#ENTRY[#ENTRY]...'
mount.ostrya 'REPO:REV#ENTRY[#ENTRY]...' DIR
ostrya pull [--repo=PATH] [--commit-metadata-only] REMOTE 'HEAD#ENTRY[#ENTRY]...'...
ostrya pull-local [--repo=PATH] [--commit-metadata-only] SRC 'HEAD#ENTRY[#ENTRY]...'...
ostrya pull [--repo=PATH] [--commit-metadata-only] --collection=ID 'HEAD#ENTRY[#ENTRY]...'...
ostrya media import [--repo=PATH] [--mount=PATH] [-c ID] 'REF#ENTRY[#ENTRY]...'...
```

A revision chain is a revision, then one or more entries, with `#` before each
entry (`../en/format/object-store-layout.md`, "Revision syntax"). Each entry
selects the commit of the attachment of that name in field 2 of the commit
before it. The tool has no revision chain, so no matrix cell compares it with
the tool.

- Each operand that the port resolves with `Repo::resolve_rev` takes a revision
  chain: the operands of `rev-parse`, `show`, `cat`, `ls`, `log`, `checkout`
  with its record streams, `export`, `sign`, and `diff`, `prune
  --delete-commit`, the revisions of `static-delta generate`, `pull
  --timestamp-check-from-rev`, `composefs-image --add`, `commit --parent`,
  `--inherit-relateds`, `--base`, and `--tree=ref=`, the PREFIX of
  `refs --create` without `-A`, `push --onto` REF, and the REV of
  `mount.ostrya`. A commit before the final commit can be partial. Each command
  applies its own rules to the final commit.
- `rev-parse` prints one commit for each operand, so `rev-parse A 'A#x'
  'A#x#y'` prints the path.
- `diff REV` with one operand resolves REV to a commit C, and compares the
  parent of C with C. An operand that starts with `/` or `./` keeps the rule of
  the tool, and the port appends `^` to it.
- The SRC of a refspec of `push` and `send` takes no revision chain. A SRC with
  `#` fails at exit 1 with `error: Invalid refspec SRC`.
- `commit -b` refuses a branch with `#` at exit 1 with `error: Invalid refspec
  BRANCH`, and writes no object and no ref. `refs --create` refuses a NEWREF
  with `#` at exit 1 with `error: Invalid refspec NEWREF`, before it resolves
  NEWREF, also with `--force`, `-A`, and `-c`. The checks of the PREFIX count
  come first. The line of `refs --create` names NEWREF without its trailing `^`
  characters, and the tool gives the same lines. The line of `commit -b` names
  BRANCH as given, with its trailing `^` characters: `commit -b
  'main#x^'` reports `error: Invalid refspec main#x^`, and the tool reports
  `error: Invalid refspec main#x`. This is a recorded divergence.
- `pull REMOTE 'HEAD#ENTRY...'` takes a revision chain operand. HEAD is REF,
  @ID:REF, CHECKSUM, REF@CHECKSUM, or @ID:REF@CHECKSUM. The pull fetches the
  `.commitmeta` and the commit object of each commit of the path. It sends the
  two requests of a commit after the base together, so the server can get them
  in either order. The base commit gets the checks of a ref, and the pull writes
  the ref of HEAD at the base commit. Each commit of the path that the
  repository does not hold complete gets a `.commitpartial` marker. With
  `--commit-metadata-only`, the pull fetches no other object, and each marker
  stays. Without it, the pull then fetches the tree of the final commit, and the
  full set of attachments of the final commit by the rules of an attachment. The
  final commit takes the static delta from the final commit of the same entries
  below the commit of the local ref of HEAD before the pull, or from another
  commit that the repository holds complete, and never the delta from scratch.
  Its attachments pair below that old final commit. The base and each commit
  before the final commit take no static delta. With `--require-static-deltas`,
  a final commit with no delta fails the pull at exit 1 with
  `error: pull: Static deltas required, but none found for
  OPERAND to CHECKSUM`, and the pull writes no ref. A delta from scratch to the
  final commit counts as a delta only if the repository holds the old final
  commit complete, and the final commit then comes as loose objects. The final
  commit and its attachments lose their markers, and the base and each commit
  before the final commit keep them. A commit that the repository holds complete
  before the pull stays complete. A commit of the path that another operand
  takes complete becomes complete under the rules of that operand: a target of
  an operand with no entry gets the checks of a ref and can come by a static
  delta, and a recursive attachment of a complete commit can come by the static
  delta of an attachment. The pinned forms `REF@CHECKSUM#ENTRY...` and
  `CHECKSUM#ENTRY...` complete an earlier discovery with no read of the ref of
  the remote. REF beside `REF#ENTRY` takes the base commit complete. The output
  of the pull is the statistics line of a pull.
  `rev-parse 'REMOTE:REF#ENTRY...'` prints the path after the pull. Operands
  with one HEAD text share the base commit.
- The port refuses a revision chain operand of `pull` before the first request,
  at exit 1: with a `--depth` other than 0, and with `--subpath`. An empty
  entry, a doubled `#`, and a `^` after an entry give `error: invalid revision
  chain: OPERAND: REASON`. A HEAD that the pull grammar refuses gives `error:
  Invalid refspec OPERAND`.
- `pull-local SRC 'HEAD#ENTRY...'`, and `pull` from a remote at a `file://`
  address, take a revision chain operand by the rules of `pull`. The HEAD of
  `pull-local` also takes `REMOTE:NAME@CHECKSUM`. The pull reads the commit
  object of each step from the repository or from the source, and hashes each
  one that it reads from the source, also without `--untrusted`. The source can
  hold the base commit and each commit between partial. Without
  `--commit-metadata-only`, a source that holds the final commit partial fails
  the pull at exit 1 with the partial reason of an attachment, which names the
  commit before the final commit and the entry, unless the repository holds the
  final commit complete. `pull-local --depth=1` of a revision chain gives
  `error: invalid input: a pull of the revision chain
  OPERAND takes the depth 0 alone, and the depth is 1` at exit 1, after the open
  of the source and before the read of a ref or an object of the source. The
  output of the pull is the statistics line of a local pull.
- `pull --collection=ID 'HEAD#ENTRY...'` takes the HEAD forms of a collection
  operand: `REF`, `@ID:REF`, `REF@CHECKSUM`, `@ID:REF@CHECKSUM`, and `CHECKSUM`.
  The pull selects the candidate of HEAD as for an operand with no entry, and
  takes the path, the final commit, and its attachments from that candidate
  alone. A path commit that the candidate does not hold fails the pull at exit
  1, and the pull asks no other candidate. The pull writes the collection ref of
  HEAD at the base commit, and `rev-parse '@ID:REF#ENTRY...'` prints the final
  commit after the pull. The output of the pull is the output of a collection
  pull. A HEAD that fails the ref-name rule gives
  `error: Invalid refspec OPERAND`. A HEAD that a ref listing request cannot
  hold alone gives `error: invalid input: the ref name
  'REF' is too long for a ref listing request of the collection 'ID'`, which
  names the ref of HEAD.
- `media import 'REF#ENTRY...'` takes a revision chain operand whose REF is
  `NAME` or `@ID:NAME`. The command pulls the path, the final commit, and its
  attachments from the media repository, by the rules of `pull-local`, and
  writes the collection ref of REF at the base commit. "`media import`" below
  states the rules.
- For an error of a revision chain, the port prints the `Display` text of the
  library error after `error: `. Examples: `error: invalid revision chain:
  main#x^: the entry x^ has ^ after it, and an entry takes no ^`, and `error:
  revision chain main#nope: commit CHECKSUM has no attachment nope; its
  attachments are NAMES`. A base ref that names no ref gives `error: Refspec
  'NAME' not found`, and a `^` of the base past a root commit gives `error:
  Commit CHECKSUM has no parent`, in the words of the tool.

Observed behavior with `ostree` 2026.1: the tool refuses each revision that
holds `#` at exit 1 with `error: Invalid refspec REV` and writes nothing to
standard output. REV is the revision without its trailing `^` characters. The
observed revisions are `main#x`, `main#`, `absent#x`, `main^#x`, `#x`,
`ma:x:y#z`, `main#x^`, and `main#x^^` at `rev-parse`, and `main#x` at `show` and
at `diff` with one operand. `main#x^` and `main#x^^` each give `error:
Invalid refspec main#x`. The tool also refuses `refs --create=main#x main`, with
and without `--force` and `-A`, `refs --create=new#x main`, `refs -c
--create=org.example.Fresh:x#y main`, `refs --create='main#x^' main`, with and
without `-A` and `-c`, `commit -b main#x`, and `commit -b 'main#x^'` with
`error: Invalid refspec NEWREF` or `error: Invalid refspec main#x` at exit 1.
NEWREF is the name without its trailing `^` characters. The commit writes no
object. `refs --create=new#x` with no PREFIX reports `error:
You must specify a revision when creating a new ref` first. Where the port
resolves a revision chain, it exits 0 or prints the error text of the library,
and the tool prints `error: Invalid refspec REV`. This is a recorded divergence.

Observed behavior with `ostree` 2026.1 for `pull`, with a remote added with
`--no-gpg-verify`, over HTTP and from a `file://` address: the tool refuses each
operand that holds `#` at exit 1, before its first request, and writes no
object, no ref, and no marker. The HTTP server got no request. `pull origin
'main#x'`, `pull --commit-metadata-only origin 'main#x'`, `pull --depth=1
origin 'main#x'`, `pull origin 'main#'`, `pull origin 'main#x^'`, and `pull
origin 'CHECKSUM#x'` give `error: Invalid ref name OPERAND`, with the whole
operand. `pull origin 'main@CHECKSUM#x'` gives `error: Invalid rev CHECKSUM`,
with the checksum and without `#x`. `pull origin '@ID:main#x'` from a remote
with the collection id ID gives `error: Invalid rev ID:main#x`. Where the port
takes a revision chain operand, it exits 0 and fetches the commit objects of the
path, and without `--commit-metadata-only` also the final commit complete. Where
it refuses the operand, it prints the error text of the library. The tool
refuses the operand with `error:
Invalid ref name OPERAND` or `error: Invalid rev ...`. This is a recorded
divergence.

Observed behavior with `ostree` 2026.1 for `pull-local`, from an archive
repository that holds `main` into an empty archive repository: the tool refuses
each operand that holds `#` at exit 1 with `error: Invalid ref name OPERAND`,
with the whole operand, and writes nothing to standard output and no object, no
ref, and no marker. The observed operands are `main#x`, `main#`, `CHECKSUM#x`,
and `main@CHECKSUM#x`. Where the port takes a revision chain operand, it exits 0
and imports the commit objects of the path, and without `--commit-metadata-only`
also the final commit complete. This is a recorded divergence.

### `receive`

```text
ostrya receive [--repo=PATH] [--client=NAME]
ostrya receive [--repo=PATH] --one-way [--allow-remote=REMOTE]...
               [--allow-collection=ID]... [--trust=NAME]
               [--allow-privileged] [--disable-verify-bindings]
               [--stop-at-commit] [--input=FILE]
```

- The `receive` feature of `ostrya-cli` builds the command. It is in the default
  set.
- The command runs one push session over standard input and standard output. At
  start it reads and checks the client groups, the server group, the trust
  groups, and the key groups of the repository config (`ostrya-config(1)`,
  "CLIENT AND SERVER GROUPS"). It builds each trust group and each key group. A
  bad group ends the command with `error: MESSAGE` at exit 1, before it reads
  its input.
- The client name is `--client`, else the value of `LOGNAME`, which sshd sets
  from the password entry of the user. An empty `LOGNAME` counts as absent. With
  no name, the command writes `error: receive needs a client name: give
  --client, or set LOGNAME` and exits 1 before it opens the repository. A name
  that an `ssh:` item cannot hold, for example a name with white space at its
  start, ends the command with `error: MESSAGE` at exit 1 at the same step. The
  message shows the name in escaped form, so a name with a line feed gives one
  line.
- Each ref of `Hello` names its own namespace: `NAME` is a local ref, and
  `@ID:NAME` is a ref of the collection `ID`, under `refs/mirrors/ID/`. The
  collection id of the repository names the local refs, so `@ID:NAME` of that id
  is the local ref `NAME`. One session reads and writes local refs and the refs
  of more than one collection. The session takes the policy of the client group
  that carries `ssh:NAME`, with the allow items and the deny items of the
  namespace of each ref. With no such group, the `Hello` gets `ref-denied`, and
  the command exits 1. The session uses no `anonymous` item and no `net:` item.
  `../en/format/extensions/serve-endpoints.md`, "Authentication of the receive
  endpoint", states the rules.
- The session checks the bindings of each new commit against the namespace of
  its ref (`../en/format/extensions/push-session.md`, "Commit and CommitReply",
  check 7). With `disable-verify-bindings=true` in the client group, the session
  skips the check of `ostree.ref-binding` (`ostrya-config(1)`, "Client keys").
  The check of `ostree.collection-binding` stays on.
- `--client` is safe only under a forced `command=` in `authorized_keys`,
  because a user with a shell can give any name.
- The command takes no `--policy`, and the option parser refuses it at exit 1.
- Standard output carries the frames of the session alone. The command writes
  one `warning: STEP: MESSAGE` line to standard error for each warning of the
  session, and `error: MESSAGE` on failure. It writes nothing else, also under
  `-v`.
- It exits 0 after a committed session, also with warnings, and 1 otherwise.
- `--one-way` reads one one-way stream
  (`../en/format/extensions/one-way-stream.md`, "The one-way stream") from
  standard input, or from the file of `--input`, through `Repo::receive_stream`,
  or `Repo::receive_stream_to_commit` with `--stop-at-commit`. `ostrya send
  --one-way` writes the stream. The command runs no session and writes nothing
  to standard output. It reads no client group, no server group, no key group,
  and no `LOGNAME`, so it runs with neither `--client` nor `LOGNAME`. It reads
  the trust group of `--trust` alone. `--one-way` conflicts with `--client`.
  `--allow-remote`, `--allow-collection`, `--trust`, `--allow-privileged`,
  `--disable-verify-bindings`, `--stop-at-commit`, and `--input` each need
  `--one-way`. The option parser refuses each of these cases at exit 1.
- The repository must exist: `ostrya init` makes it. A `bare` repository refuses
  the stream with `mode-refused` unless the process runs as root. The command
  accepts a repository whose config sets `[core] locking=false`. Unless the
  config sets `locking=false`, the command holds the repository lock as shared
  from `Hello` to the end. With `locking=false`, it holds no repository lock.
  The commit takes the update lock, which ignores `[core] locking`. The command
  adds no server signature. It does not read `[core] auto-update-summary` and
  writes no summary, also when the key is true.
- The command builds one `StreamPolicy`. The default rule of the policy takes a
  fast-forward update of a plain ref. Each `--allow-remote=REMOTE` adds the
  pattern rule `REMOTE:**` with the same rule, and `--allow-remote='*'` adds
  `*:**`. A remote ref that no value covers gets `ref-denied`. The option parser
  checks `REMOTE` with the remote-name rule of `remote add`, and `*` also
  passes, before the repository opens. A value that the rule refuses gets the
  usage error `error: invalid value 'REMOTE' for '--allow-remote <REMOTE>'` with
  the rule, and exit 1.
- Each `--allow-collection=ID` adds the pattern rule `@ID:**` with the rule of a
  plain ref. `ID` is one literal collection id, so no value names each
  collection. A ref `@ID:NAME` of a collection other than the collection id of
  the repository takes no default rule, and a ref that no value covers gets
  `ref-denied`. A ref `@ID:NAME` of the collection id of the repository is a
  local ref, and takes the rule of a plain ref. A value that is the collection
  id of the repository adds a rule that matches the local refs, with the rule of
  a plain ref. The option parser checks `ID` with the collection-id rule before
  the repository opens, and a value that the rule refuses gets a usage error and
  exit 1.
- `--disable-verify-bindings` sets the flag of `StreamPolicy` that skips the
  check of `ostree.ref-binding`. A commit whose collection binding does not name
  the namespace of its ref still gets `binding-mismatch`, and so does a commit
  with no collection binding on a ref of a collection other than the collection
  id of the repository. In a repository with no collection id, the receive does
  not check the collection binding of a plain ref and of a remote ref. Without
  `--one-way`, the key `disable-verify-bindings` of the client group applies.
- `--trust=NAME` puts the keys of `[ex-ostrya trust "NAME"]`, from
  `TrustedKeys::from_trust_group`, on the default rule and on each rule of
  `--allow-remote` and of `--allow-collection`. Each commit that is the new
  value of a ref must pass the keys, and a commit with no signature gets
  `signature-required`. A commit with more than 64 blobs under the key of an
  engine of the keys also gets `signature-required` ("The signature limit of one
  engine"). An attachment that field 2 of the commit names gets no verification
  of its own, because the signature of the commit covers field 2. A name with no
  group gets `error: invalid input: the config has no [ex-ostrya trust "NAME"]
  group`, and a bad group gets `error: MESSAGE`. Each refusal comes before the
  command opens its input, and the command exits 1.
- A trust group of `--trust` with an X.509 trust (`ostrya-config(1)`, "Trust
  keys") checks the chain of each commit at the system clock, with the anchors
  of its `verification-spki-ca-file` alone, and follows its
  `verification-spki-revocation`. A commit whose chain fails gets one line
  `error: signature-required: MESSAGE`, where the message names the certificate
  and the system time. The command writes the CRLs that the check uses to the
  CRL cache of the repository, also for a stream that it refuses.
- `--allow-privileged` sets `StreamPolicy::allow_privileged`. Without it, a
  `bare` repository refuses a setuid or setgid mode bit and the
  `security.capability` and `security.selinux` extended attributes with
  `mode-refused`. In the other modes, the option changes nothing.
- The stream carries no parent commit, so the history check of an update stops
  at the first commit that neither the stream nor the repository holds. If the
  repository holds commit A on a ref, and the stream sets the ref to C, a child
  of B, a child of A, the update gets `non-fast-forward`, and the ref does not
  change. A stream of the commit that the ref holds passes and changes nothing.
  The stream deletes no ref.
- Without `--stop-at-commit`, the command commits at the end of its input, and a
  byte after the `Commit` frame gets `protocol`. With it, the command runs the
  commit checks at the `Commit` frame and checks no byte after the frame. The
  reader of standard input can read bytes after the frame, and a later reader of
  the channel does not get them. The command has no time limit. On a channel
  that gives no end of input, it waits and keeps the shared lock, if it holds
  the lock. An input that ends before `Commit` gets `error: i/o error:
  unexpected end of file`. On a virtio-serial port, a receive that starts before
  the host side of the port connects can get this end of input at once.
- `--input=FILE` opens FILE with `std::fs::File::open`, after the trust group
  and before the transaction. FILE is a regular file, a character device, or a
  FIFO, and the open of a FIFO waits for a writer. The option opens no socket. A
  FILE that does not open gets `error: FILE: REASON` and exit 1, and the
  repository does not change. The command reads FILE through the reader of the
  runtime with no other buffer.
- For each warning of the report, the command writes one `warning: STEP:
  MESSAGE` line to standard error. When the command refuses the options, it
  writes the usage error of `receive` to standard error and exits 1. If no
  source gives a repository, the command writes its usage text and `error:
  Command requires a --repo argument` to standard error and exits 1. Each other
  failure writes one `error: MESSAGE` line to standard error and exits 1, with
  the wire code first for a refusal of the stream, for example `error:
  ref-denied: MESSAGE`. A failure before the transaction commit changes nothing.
  The command exits 0 after a committed stream, also with warnings, and writes
  nothing else, also under `-v`.
- `crates/ostrya/tests/one_way.rs` holds the tests of the library calls, and
  `crates/ostrya-cli/tests/cli.rs` holds the tests of `--one-way`. The test of
  `--allow-privileged` runs only as root. A CI step runs the tests of an input
  that stays open under the smol backend, because the step "Test" selects the
  tokio backend.

### `push`

```text
ostrya push [--repo=PATH] REMOTE SRC[:DST]...
            [--collection=ID] [--tag=NAME|@ID:NAME]...
            [--disable-verify-bindings]
            [--depth=N] [--force] [--compress[=LEVEL]]
            [--ssh-command=CMD] [--receive-command=CMD]
            [--push-token-file=FILE] [--push-user=NAME]
            [--tls-client-cert-path=FILE] [--tls-client-key-path=FILE]
            [--tls-ca-path=FILE] [--allow-cleartext-credentials]
ostrya push [--repo=PATH] REMOTE|s3://BUCKET[/PREFIX] SRC[:DST]...
            [--collection=ID] [--disable-verify-bindings]
            [--depth=N] [--force] [--break-lock]
            [--s3-region=REGION] [--s3-endpoint=URL]
            [--s3-addressing=path|virtual] [--s3-profile=PROFILE]
            [--allow-cleartext-credentials]
ostrya push [--repo=PATH] REMOTE REF --onto=NAME|@ID:NAME
            [--collection=ID] [--tag=NAME|@ID:NAME]... [--bind-ref=NAME]...
            [--orphan] [--timestamp=TIME] [--compress[=LEVEL]]
            [the transport options of the first form]
```

- The `push` feature of `ostrya-cli` builds the command. It is in the default
  set.

- `REMOTE` is a remote of the repository config with a push address, an ssh
  address, an `http://` or `https://` address, or an `s3://` address. To an ssh
  address the push runs the ssh client with the remote command `ostrya receive
  --repo='PATH'`. To an HTTP address the push sends its requests to the receive
  endpoint of `serve`. To an `s3://` address the push writes a bucket repository
  ("Bucket repositories").

- Each refspec is `SRC[:DST]`. `SRC` is a revision of the local repository.
  `DST` is the ref of the server, `NAME` or `@ID:NAME`, and it defaults to the
  text of `SRC` when `SRC` is a ref. `:DST` deletes the ref `DST` of the server.
  `DST` is the last ref of the refspec: if the field before the last `:` starts
  with `@`, `DST` is `@ID:NAME`, else `DST` is the text after the last `:`. A
  refspec with no `@` thus splits at its last `:`. Examples:

  - `main` sends `main` to `main`;
  - `origin:main` sends the revision `origin` to `main`;
  - `R:main:dst` sends `R:main` to `dst`;
  - `@X:a` sends `@X:a` to `@X:a`;
  - `main:@X:a` sends `main` to `@X:a`;
  - `R:main:@X:a` sends `R:main` to `@X:a`;
  - `@X:a:b` sends `@X:a` to `b`;
  - `@X:a:@Y:b` sends `@X:a` to `@Y:b`;
  - `@X:main^:b` sends the parent of `@X:main` to `b`;
  - `:@X:a` deletes `@X:a`;
  - `a:@X` names the `DST` `@X`, which the ref-name rule refuses.

  `send --one-way` and the push to a bucket repository split a refspec with the
  same parser. `../decisions.md`, "The ref syntax", states the grammar.

- A `DST` that is neither `NAME` nor `@ID:NAME` under the ref-name rule, which
  includes a `DST` that holds `^`, and a plain `DST` of 64 lowercase hex
  characters after a `SRC`, which a revision reads as a commit checksum, are
  refused with `error: Invalid refspec DST` at exit 1. The refusal comes after
  `REMOTE` resolves and before the ssh client starts or the first HTTP request.
  A delete `:DST` of a `DST` of 64 lowercase hex characters passes, and the
  server removes the ref where the client group has `r` and `d` on it.

- A `DST` `@OWN:NAME` after a `SRC`, where `OWN` is the collection id of the
  server or of the bucket and `NAME` is 64 lowercase hex characters, is refused
  with `error: Invalid refspec @OWN:NAME` at exit 1. The destination keeps the
  ref at `refs/heads/NAME`. The push refuses it after the server reports its
  collection id, or after it reads the `config` of the bucket, and before it
  sends an object. A `--tag=@OWN:NAME` of that form gets the same refusal at the
  same step.

- The command checks its operands after the repository opens. With no `REMOTE`
  it writes the usage text and `error: REMOTE must be specified`. With no
  refspec it writes the usage text and `error: REFSPEC must be specified`. Both
  exit 1. No ssh client starts, and no HTTP request is sent. A remote whose
  section has the key `push-branches` is the exception to the second refusal,
  when the command has no `--onto`.

- With no refspec, the command reads the key `push-branches` of the section of
  `REMOTE`, a port extension (`ostrya-config(1)`, "REMOTE KEYS", and
  `../decisions.md`, "The refs of a push with no refspec"). It lists each local
  ref and each ref under `refs/mirrors/ID/`. For each ref that the list selects,
  it sends the commit that the listing read to the ref of the same name on the
  server. The listing reads only the ref files that the list selects. With
  `--collection=ID`, it keeps only the selected local refs and the selected refs
  of `refs/mirrors/ID/`, and drops each other selected ref with no message. A
  file under `refs/heads` whose name ostrya does not write is outside this rule:
  the push reads its refspec text as the command line does. A selected local ref
  `NAME` and a selected ref `@ID:NAME` then name one destination, and the push
  refuses them with `error: invalid input: the destination '@ID:NAME' is named
  twice` at exit 1 before the ssh client starts. With no match, also when the
  filter of `--collection` keeps no ref, it writes `no ref matches [remote
  "NAME"] push-branches` to standard error and nothing to standard output, exits
  0, and starts no ssh client. Before that line, it makes each refusal of the
  next item and of `--depth` that reads no file, with the error and the exit
  status of a push of a refspec. A malformed value fails at exit 1 before the
  push connects. With the key in use, the command refuses `--tag` with `error:
  --tag needs a refspec, and [remote "NAME"] push-branches gives none` at exit
  1, with no usage text. The refusal comes after the checks of `--collection`
  and of the S3 options, before the command lists the refs, before the push
  reads the shared AWS files, and before the ssh client starts or the first HTTP
  request. It does not depend on the local refs.

- The push then resolves `REMOTE` and makes the transport ready, before it reads
  `--depth` and the refspecs. It refuses an option of the other transport and a
  bad HTTP option. It reads the token file of an HTTP push, and the TLS files of
  an `https://` push. So `push --push-user=bob https://HOST/ nosuchref` fails
  with the refusal of `--push-user`, and does not name the refspec. When
  `push-branches` selects no ref, the push makes the refusals of this step that
  read no file. These are the refusals of the resolution up to the first file
  read, the refusal of an empty ssh command or receive command, the refusals of
  the HTTP client of an HTTP push before its TLS setup, and the refusal of a
  malformed `s3://` address. The HTTP client refuses a push address that is not
  one valid mirror URL and a proxy URL that it cannot use, from the key `proxy`
  or from the proxy variables of the environment. Then it makes the refusal of
  `--depth`. It reads no token file, no TLS file, no shared AWS file, and no
  trust store, and exits 0 if no value is refused.

- Each `DST` and each tag names its namespace on the server: a plain `NAME` is a
  local ref of the server, and `@ID:NAME` is a ref of the collection `ID`. The
  server writes the refs of its own collection id under `refs/heads/`, and the
  refs of each other collection under `refs/mirrors/ID/`. One push can write
  local refs and the refs of more than one collection. The bindings of a source
  commit select no namespace. To write a commit bound to `X` to a server with
  another collection id, the user writes `main:@X:main`, or `@X:main` when the
  source is the collection ref `@X:main` of the local repository.

- `--collection=ID` adds `@ID:` to each plain `DST` and to each plain tag. An
  `@ID:` `DST` or tag stays, and a `DST` or a tag `@Y:NAME`, with `Y` other than
  `ID`, is refused at exit 1. A `DST` that defaults from a `SRC` `@Y:NAME` is
  such a `DST`. An `ID` that fails the collection-id rule or is longer than 255
  bytes is refused with `error: Invalid collection ID ID` at exit 1. Each of
  these refusals comes before the ssh client starts and before the first HTTP
  request. With no refspec, the option keeps the refs of `push-branches` that go
  to `ID`, and drops the other refs.

- The push reads the `ostree.collection-binding` of each source commit before
  the ssh client starts and before the first HTTP request. A binding that fails
  the collection-id rule or is longer than 255 bytes is refused with `error:
  invalid input: ...` at exit 1. A commit bound to `Y` for a `DST` or a tag
  `@X:NAME`, with `Y` other than `X`, is refused with `error: binding-mismatch:
  ...` at exit 1, at the same step. After the server reports its collection id,
  and before the push sends an object, these get `error: binding-mismatch: ...`:

  - a commit bound to `X` for a plain `DST`, unless `X` is the collection id of
    the server;
  - a commit with no collection binding for a `DST` or a tag `@X:NAME`, unless
    `X` is the collection id of the server.

- The `ostree.ref-binding` list of the commit of each `DST` must hold the name
  part of the `DST`: `stable` for `@X:stable`. A commit with no
  `ostree.ref-binding` passes, and a commit with an empty list is refused. A
  failure gets `error: binding-mismatch: ...` at exit 1, before the ssh client
  starts and before the first HTTP request.

- `--disable-verify-bindings` skips the checks of `ostree.ref-binding` on the
  client, for each `DST` and each tag. The server then applies the key
  `disable-verify-bindings` of the client group (`ostrya-config(1)`, "Client
  keys"), and without the key it refuses such a commit with `error:
  binding-mismatch: ...`. The option does not skip a check of the collection
  binding. A ref that the push writes with the option fails a pull without
  `--disable-verify-bindings`.

- Two refspecs or tags with one `DST` text are refused before the ssh client
  starts. `main` and `@OWN:main`, where `OWN` is the collection id of the
  server, name one ref, and the server refuses such a push with `error:
  protocol: ...` before the push sends an object.

- `--tag=NAME` or `--tag=@ID:NAME` creates the ref on the server at the source
  commit. The option can repeat. The refspecs that are not deletes must give one
  commit, and its `ostree.ref-binding` must hold the name part of the tag,
  unless `--disable-verify-bindings` is given. Without the option, a commit with
  no `ostree.ref-binding` is refused for a tag. A tag passes the rules of a
  `DST`: it is `NAME` or `@ID:NAME`, a remote ref `REMOTE:NAME` is refused, and
  a plain tag is not 64 lowercase hex characters. A tag is not a `DST`, and is
  named once. Each of these refusals comes before the ssh client starts and
  before the first HTTP request. A tag is an update that expects no ref, also
  under `--force`. So a tag that exists gets `error: ref-mismatch: ...` after
  the server reports its refs, and before the push sends an object. The client
  group of the push needs `t` or `w` on the tag in its namespace.

- `--onto=BRANCH` makes a server commit
  (`../en/format/extensions/push-session.md`, "Server commit"). The push sends
  the objects of the tree of the local commit of `REF` that the server does not
  hold. The server then makes a new commit over the tree, moves `BRANCH` to it,
  and creates each `--tag` at it, in one transaction. The parent is the commit
  of `BRANCH` on the server, or none when the server does not hold `BRANCH`. The
  new commit takes the subject, the body, the metadata, the field 2 entries, and
  the timestamp of the local commit. The push drops the local
  `ostree.ref-binding` and `ostree.collection-binding`, and the server writes
  the bindings of the namespace of `BRANCH`. The push does not check the
  bindings of the local commit. The push sends no parent, and no commit object
  and no detached metadata of the local commit, so the server signs the new
  commit with the keys of the client group. The push sends the full set of
  attachments of the local commit, at depth 0 and with no ref. For each
  attachment that the server does not hold, it sends the commit object, the
  objects of its tree, and its detached metadata. It sends no supplement.

- Under `--onto`:

  - The command takes exactly one `REF`, a revision of the local repository, and
    does not split it at `:`. A second operand is refused with `error: --onto
    takes one REF, and N were given` at exit 1, before `REMOTE` resolves.
  - `--onto` with `--depth` or with `--force` is refused by the option parser at
    exit 1. `--bind-ref`, `--orphan`, and `--timestamp` without `--onto` are
    refused in the same way.
  - `BRANCH` is `NAME` or `@ID:NAME`.
  - `--tag=NAME` or `--tag=@ID:NAME` creates the ref at the new commit, and the
    server binds the name part of the tag. A tag equal to `BRANCH` is refused
    with `error: invalid input: ...`. A tag that exists gets `error:
    ref-mismatch: ...` before the push sends an object.
  - `--bind-ref=NAME` binds `NAME` and creates no ref. It can repeat. `NAME` is
    a plain name: it passes the ref-name rule and holds no `:`.
  - `--orphan` makes a commit with no parent. On a `BRANCH` that exists, the
    server refuses it with `error: non-fast-forward: ...` unless the client
    group has `c` and `d` on `BRANCH`.
  - `--timestamp=TIME` takes the value forms of `commit --timestamp`. Without
    it, the new commit takes the timestamp of the local commit.
  - `--collection=ID` adds `@ID:` to a plain `BRANCH` and to each plain tag, as
    for a push of commits. It keeps an `@ID:` operand, refuses an `@Y:` operand
    with `Y` other than `ID`, and does not change `--bind-ref`. So `--onto a
    --tag b --bind-ref c --collection X` is `--onto @X:a --tag @X:b --bind-ref
    c`. The bindings of the local commit do not select the namespace.
  - `BRANCH` and each tag are in one namespace, after the server maps the refs
    of its collection id to the local refs. `--onto main --tag @OWN:t` is
    accepted, where `OWN` is the collection id of the server. Refs of two
    namespaces, for example `--onto main --tag @X:t` where `X` is not the
    collection id of the server, are refused after the server reports its refs,
    and before the push sends an object.
  - `--disable-verify-bindings` does not change a push with `--onto`. The server
    writes the bindings of the new commit, so no ref-binding check applies.
  - A `BRANCH` or a tag that is neither `NAME` nor `@ID:NAME` under the ref-name
    rule, or a plain one that is 64 lowercase hex characters, is refused with
    `error: Invalid refspec NAME` after `REMOTE` resolves and before the ssh
    client starts or the first HTTP request. So is a bound name that the
    ref-name rule refuses or that holds `:`.
  - A local commit that the repository marks partial is refused with `error:
    invalid input: ...` at the same step. At the same step, the push refuses
    with `error: related commits in field 2 ...`: a field 2 entry of the local
    commit or of an attachment with an empty name or with a checksum that is not
    32 bytes, two field 2 entries of the local commit with one name or out of
    order by name, and an attachment of the full set that the local repository
    does not hold or marks partial.
  - A `BRANCH` or a tag `@OWN:NAME`, where `OWN` is the collection id of the
    server and `NAME` is 64 lowercase hex characters, is refused with `error:
    invalid input: branch '@OWN:NAME' is 64 hex characters, which a revision
    reads as a commit checksum`, or `tag` for a tag, after the server reports
    its refs and before the push sends an object.
  - After the server reports its refs, the push checks the `Commit` frame of the
    server commit and the longest reply, which names `BRANCH` and each tag,
    against the frame limit of the server, 1 MiB for an ostrya server. A longer
    frame is refused with `error: limit-exceeded: ...` before the push sends an
    object.
  - The client group needs `c` on `BRANCH`, and `t` or `w` on each tag, each in
    its namespace. A server whose receive hooks take no server commit refuses
    the push, and the push fails with `error: ref-denied: ...`.

- `--depth=N` sends `N` parents of each source commit, and `-1` the whole chain.
  Without it, the push sends the chain back to the commit of the ref on the
  server. When the server does not hold the ref, or the local chain does not
  hold the commit of the ref on the server, the push then sends the source
  commit alone. `--depth=-1` sends the whole local chain. A value below `-1` is
  refused before the ssh client starts and before the first HTTP request.

- The push also sends the full set of attachments of each offered commit: each
  attachment that field 2 of the commit names, and each attachment that field 2
  of such an attachment names, at each depth. It sends each at depth 0 and with
  no ref (`../en/format/extensions/related-commits.md`, "Attachments in a
  push"). It sends no supplement. It refuses at exit 1 a field 2 entry with an
  empty name or with a checksum that is not 32 bytes, in a source commit, in
  each attachment of the full set, and in each parent that the push walks: `N`
  parents with `--depth=N`, and the whole local chain with `--depth=-1` or
  without `--depth`. It also refuses an attachment of the full set that the
  local repository does not hold or marks partial, also below an attachment that
  the server holds. Each of these refusals comes before the ssh client starts,
  before the first HTTP request, and before the first request to a bucket.
  Without `--depth`, the push checks the attachments of the history commits
  after the server reports its refs, or under the writer lock of a bucket. A
  refusal there comes before the push sends an object.

- `--force` sends each update with any expected state, and asks the server to
  allow an update that is not a fast-forward. The server refuses such an update
  unless the client group of the push has `w` and `d` on the ref
  (`ostrya-config(1)`, "Access modes and patterns").

- `--compress` sends content objects deflated at level 6, and `--compress=LEVEL`
  at `LEVEL`, 1 to 9. The value needs the `=` form. Without the option, the push
  sends them raw. An `archive` repository sends each stored content object as it
  is, at the zlib level the repository wrote it with, whatever `LEVEL` is.

- `--ssh-command=CMD` is the ssh command, split at ASCII whitespace. It wins
  over the `OSTRYA_SSH_COMMAND` environment variable, and that wins over the
  `ssh-command` key of the remote. `--receive-command=CMD` is the remote
  command, and it wins over the `receive-command` key of the remote.

- `--push-token-file=FILE` names the file whose first line is the token of an
  HTTP push. `--push-user=NAME` sends the token as the password of a Basic
  credential with that name. Without it, the push sends a bearer token.
  `--tls-ca-path=FILE` names the CA certificates that verify the server, in
  place of the trust store of the host. `--tls-client-cert-path=FILE` and
  `--tls-client-key-path=FILE` name a client certificate and its key, and the
  two come together. The key must need no passphrase. Each of these options wins
  over the key of the remote with the same name. A relative path is relative to
  the current directory, and `~` is not expanded. `ostrya-config(1)`, "REMOTE
  KEYS", states the keys. `../en/format/extensions/credential-files.md`, "The
  push token file of a client", states the grammar of the token file.

- A token to an `http://` address is refused before any request. With
  `--allow-cleartext-credentials`, the push sends it. Use the switch for a
  server on a loopback address or behind a proxy that terminates TLS.

- An option of the other transport is refused at exit 1 before the ssh client
  starts and before any request: an HTTP option with an ssh address, and
  `--ssh-command` or `--receive-command` with an HTTP address. The message names
  the option without `--`. Where a remote key backs the option, this is the name
  of the key. The message shows an ssh address in the `ssh://` form, with no
  user. Example: `error: invalid input: tls-ca-path applies to an HTTP address,
  and 'ssh://HOST/PATH' is an ssh address`. The keys of a remote apply to the
  transport of its push address alone, and the push ignores the other keys.
  `tls-permissive=true` on a remote with an `https://` push address is refused
  at exit 1 before any request. With an `http://` push address, the push uses no
  TLS. It ignores `tls-permissive`, and it reads no file that `tls-ca-path`,
  `tls-client-cert-path`, `tls-client-key-path`, or their options name.

- For an `http://` or `https://` push address, the push reads the `proxy` key of
  the remote. An empty or absent key gives the proxy environment variables, and
  a push to an address reads them too. A `proxy` value with white space at its
  start or its end is refused at exit 1 before any request: `error: unsupported:
  remote 'NAME': the proxy key has white space at the start or the end of its
  value`.

- On success the command writes one line for each ref to standard output, in the
  order of the refspecs and then of the tags, and exits 0. A line holds the
  `DST` name as the push sent it, for example `@X:main`, the old state, and the
  new state, separated by one space. A commit is its full 64-character checksum:

  - `main (new) C1` -- the server did not hold the ref;
  - `main C1 C2` -- the ref moved from `C1` to `C2`;
  - `main C2 (unchanged)` -- the ref was at `C2` already;
  - `main C2 (deleted)` -- the push deleted the ref;
  - `main (absent) (unchanged)` -- a delete of a ref that the server does not
    hold.

  With `--onto`, the command writes the checksum of the new commit as one line,
  and nothing else.

- Under `-v` the command writes one statistics line to standard error: the
  objects offered, needed, and sent, the bytes sent, and the elapsed time.

- While the push runs, the command draws a progress bar on standard error when
  standard error is a terminal and `TERM` is set and is not `dumb`. Standard
  output carries the ref lines, so the bar goes to standard error. The bar shows
  nothing until the `Have` rounds start, so a prompt of the ssh client stays
  readable. It then shows a spinner with `Negotiating`, and a bar of the content
  bytes with `SENT/NEEDED objects`, the bytes, the rate, and the time left while
  the objects go. The content bytes are the payload bytes of the file objects
  before compression, or the stored bytes of the `.filez` files that an
  `archive` repository sends as they are. When the total is 0 the bar shows the
  bytes and the rate alone. The bar draws at most 20 frames a second, so its
  last frame can show less than 100%.

- The command clears the bar when it sends `Commit`, and draws nothing after
  that. A line that the server writes on standard error at the commit, for
  example `error: non-fast-forward: ...` or a `warning: summary-build ...` line,
  starts on a clean line. The command also clears the bar before it writes a ref
  line, the statistics line, or an error line.

- On a pipe, a file, or a dumb terminal the command writes no byte of the bar,
  and the push asks for no byte total, so it reads no object metadata for the
  bar. Standard error then carries the statistics line and the error line alone.
  The tool has no `push` command, so the bar is no conformance item.

- Known gaps of the bar:

  - The ssh client writes the standard error of the server on the same terminal.
    A line that the server writes while the objects go can show in the middle of
    the bar, and the next frame of the bar draws over the end of that line.
  - Ctrl-C, another signal that stops the process, or a panic leaves the last
    frame of the bar on the terminal.

- On failure the command writes `error: MESSAGE` to standard error and nothing
  to standard output, and exits 1. A refusal of the server gives its wire code
  first, for example `error: non-fast-forward: ...` or `error: delete-denied:
  ...`. No ref changes. After an unknown outcome of the commit, the refs of the
  server may have changed. A repeat push is safe, because each ref update is a
  compare-and-swap.

- When the command cannot write a ref line to standard output, it writes `error:
  MESSAGE` to standard error and exits 1. The refs of the server have changed at
  that point.

### Bucket repositories

```text
ostrya remote init [--repo=PATH] NAME|s3://BUCKET[/PREFIX]
                   [--collection-id=ID] [--zlib-level=LEVEL] [--break-lock]
                   [the S3 options] [--allow-cleartext-credentials]
ostrya remote fsck [--repo=PATH] NAME|s3://BUCKET[/PREFIX]
                   [--delete [--break-lock]] [-q|--quiet]
                   [the S3 options] [--allow-cleartext-credentials]
ostrya remote prune [--repo=PATH] NAME|s3://BUCKET[/PREFIX]
                    [--refs-only] [--depth=DEPTH] [--keep-younger-than=DATE]
                    [--no-prune] [--break-lock]
                    [the S3 options] [--allow-cleartext-credentials]
ostrya remote summary -u [--repo=PATH] NAME|s3://BUCKET[/PREFIX]
                      [--gpg-sign=KEY-ID] [--gpg-homedir=DIR]
                      [--sign=KEY-ID] [-s|--sign-type=NAME]
                      [--keys-file=PATH] [--x509-chain=FILE]
                      [--x509-crl=FILE] [--break-lock]
                      [--last-modified=SECONDS]
                      [the S3 options] [--allow-cleartext-credentials]
```

A bucket repository is a repository in `archive` form in an S3 bucket, at the
address `s3://BUCKET[/PREFIX]` (`../en/format/extensions/s3-bucket.md`, "The S3
bucket repository"). The tool has no such repository, so no matrix cell compares
these commands with the tool. The `s3` feature of `ostrya-cli` builds the S3
options, `--break-lock`, `remote init`, `remote fsck`, `remote prune`, and
`remote summary -u`. It is in the default set.

The S3 options are `--s3-region=REGION`, `--s3-endpoint=URL`,
`--s3-addressing=path|virtual`, and `--s3-profile=PROFILE`. `push`, `push-tree`,
`pull`, `remote refs`, `remote summary`, `remote init`, `remote fsck`, and
`remote prune` take them. Each one wins over the remote key of the same name,
then the environment, then the profile in the shared AWS config file, then the
default (`ostrya-config(1)`, "REMOTE KEYS"). A profile that `--s3-profile` or
`s3-profile` names skips the key pair, the region, and the endpoint of the
environment. The option parser refuses an `--s3-addressing` value other than
`path` and `virtual`. An `http://` S3 endpoint needs
`--allow-cleartext-credentials`, because the signature of each request is a
credential: `error: invalid input: the S3 endpoint 'URL' is http://, so the
signature of each request would travel in cleartext: use https, or set
allow-cleartext-credentials`.

- `remote init` writes the `config` of a new bucket repository, with
  `collection-id=ID` for `--collection-id=ID`, and with the group `[archive]`
  and `zlib-level=LEVEL` for `--zlib-level=LEVEL`. The option parser refuses a
  `LEVEL` outside 1 to 9 before any request. A push builds each `.filez` at that
  level, and at level 6 with no `[archive]` group. With an address, the command
  opens no repository. With a remote name, the address is the `push-url` key
  when it holds an `s3://` address, else the `pull-url` key when it holds one.
  The command never reads `url`, and refuses each other remote with `error:
  invalid input: remote 'NAME' holds no s3:// address in push-url or pull-url`.
  It refuses an address that is not `s3://`, a collection id that fails the
  collection-id rule before any request, and a bucket repository that holds a
  `config`, which stays as it is. It writes nothing to standard output.
- `remote fsck` checks a bucket repository
  (`../en/format/extensions/s3-bucket.md`, "The fsck of a bucket repository").
  It takes the address of its operand as `remote init` does, with no repository
  for an address. Unless `-q` is given, it first writes `Listed N objects`,
  `Checked C commits and O objects, B bytes`, and `N objects not reached by a
  commit` to standard output, then `N partial commits` when the count is not
  zero. It writes one line for each finding to standard error, sorted by key and
  then by kind: `KIND KEY: DETAIL`, then `; in commits C1, C2` when the finding
  names commits. A note starts with `note: `. An attachment in field 2 of a
  commit that is absent, partial, or defective gives an `attachment` error on
  the key of that commit, with the reason of the finding of `fsck` as its detail
  (`../en/format/extensions/related-commits.md`, "Attachments in the fsck"). A
  report with an error ends with `error: Bucket repository corruption
  encountered` and exit status 1. Else the command writes `fsck of the bucket
  repository ADDRESS: no errors found` and exits 0. Notes alone give exit
  status 0. A ref key under `refs/mirrors/ID/` of the collection id of the
  bucket gives a `ref` note, and the command reads no such ref file. A failed
  write to standard output, for example on a full device, gives `error: i/o
  error: ...` and exit status 1. With a remote name, the command verifies the
  signature of the summary with the summary keys of the remote,
  `gpg-verify-summary` and `sign-verify-summary`. A remote with `trust=NAME`
  keeps this check. The command checks the trust group and the keys beside
  `trust` as a pull does, and reads no key of the group. With an address, it
  verifies no signature, and no option changes this.
- `remote fsck --delete` takes the writer lock, writes the marker
  `state/<checksum>.commitpartial` of each commit that reaches a missing or a
  bad object of a tree, deletes the marker of each commit whose tree is whole,
  and deletes each bad object. It checks the attachments against the state after
  the repair: an attachment whose marker the repair deletes is not partial, an
  attachment that gets a marker is partial, an attachment whose commit object
  the repair deletes is absent, and a commit whose own object the repair deletes
  gets no check. It writes and deletes no key for an `attachment` error. It
  writes `Marking commit as partial: COMMIT (REF, ...)`, `Deleted the
  partial-commit marker of commit COMMIT`, `Deleted KEY`, and `Deleted the
  commit object of a ref: COMMIT (REF, ...)` lines to standard output. A bucket
  repository with no valid `config` refuses the repair: the run writes a
  `config` line and changes nothing. The option parser refuses `--break-lock`
  without `--delete`. A push of a ref whose commit has a marker uploads the
  missing objects and removes the marker. A repair that fails after its first
  change writes the report with the changes that completed, then `error: the
  repair of the bucket repository ADDRESS is incomplete: REASON; run the fsck
  with delete again before a push`, and exits 1.
- `remote prune` deletes the objects of a bucket repository that no root reaches
  (`../en/format/extensions/s3-bucket.md`, "The prune of a bucket repository").
  It takes the address of its operand as `remote init` does, with no repository
  for an address. `--refs-only`, `--depth`, `--keep-younger-than`, and
  `--no-prune` have the meaning and the values of `prune`, and the command
  refuses a `--keep-younger-than` value that `prune` refuses, with the same
  message, before any request. The option parser refuses the other options of
  `prune`. The commit of each ref is a root, also of a ref under
  `refs/mirrors/ID/` of the collection id of the bucket, and the command deletes
  no ref. The commits that the summary names are roots with no parent. The
  attachments in field 2 of each reached commit, also of a commit of the
  summary, are roots, as in `prune`, and the command reads no supplement. For
  each defective field 2 entry, the command writes one `warning: related commits
  in field 2 of commit CHECKSUM: REASON` line to standard error before the lines
  on standard output. The command writes the lines of `prune` to standard
  output: `Total objects: N`, then `Deleted N objects, SIZE freed`, `Would
  delete: N objects, freeing SIZE` with `--no-prune`, or `No unreachable
  objects`. Then, for each count that is not zero, it writes `Deleted N static
  deltas`, `Deleted N partial-commit markers`, and `Aborted N incomplete
  multipart uploads`, or with `--no-prune` `Would delete N static deltas`,
  `Would delete N partial-commit markers`, and `Would abort N incomplete
  multipart uploads`. It exits 0. The command takes the writer lock, also with
  `--no-prune`, writes no summary, and refuses a bucket repository whose
  `config` sets `[core] tombstone-commits=true`. The option parser refuses
  `--break-lock` with `--no-prune`. A commit or a dirtree whose bytes do not
  match its name fails the command before its first delete.
- `remote summary -u` writes the summary of a bucket repository
  (`../en/format/extensions/s3-bucket.md`, "The summary of a bucket
  repository"). It takes the address of its operand as `remote init` does, with
  no repository for an address. The summary holds the refs of `refs/heads/` in
  field 0 and the refs of each `refs/mirrors/ID/` in the collection map, and
  names each static delta with a superblock. The command skips each key under
  `refs/mirrors/ID/` of the collection id of the bucket, and reads no such ref
  file. With the same `--last-modified`, its `summary` holds the bytes that
  `ostrya summary -u` writes in a copy of the bucket repository with no
  collection id. With the same ed25519 keys, `summary.sig` holds the same bytes
  too. The command takes the writer lock, writes `summary` and then, with a key,
  `summary.sig`, writes nothing to standard output, and exits 0. The signing
  options are those of `ostrya summary -u`: each `--gpg-sign` key, each `--sign`
  key, and each `--keys-file` key signs, in this order. Each `--sign` and
  `--keys-file` key takes the engine of the nearest `-s`/`--sign-type` before
  it, and `ed25519` if no `-s` comes before it. The command refuses a `-s` with
  no key of its own, and gives the other refusals of `ostrya summary -u`. Two of
  these refusals name the options of `remote summary -u`: `--keys-file` under
  the gpg engine gives `error: signature: gpg signing takes --gpg-sign and
  --sign KEY-ID arguments; --keys-file serves the other engines`, and an ed25519
  key file with no key gives `error: signature: no signing key given; pass
  --sign or --keys-file`. An spki `--keys-file` holds PEM `PRIVATE KEY` blocks,
  the form of a `sign --keys-file`, and each block adds one signature. The
  command takes `--x509-chain` and `--x509-crl` ("X.509 chains"). It reads each
  key file, each chain file, and each CRL file before the first request. The
  option parser refuses each signing option and `--break-lock` without `-u`, and
  refuses `-u` with `--raw`, `--list-metadata-keys`, and `--print-metadata-key`.
  A bucket repository that holds a `summary.sig` refuses an update with no key:
  `error: invalid input: the bucket repository ADDRESS holds a summary.sig, and
  an update of its summary with no summary signer would leave a summary that no
  signature covers; give a summary signer`. The command refuses a ref whose
  commit the bucket does not hold, a key under `refs/` that is no ref key, and a
  ref name that is a directory of another ref name, before it changes the
  bucket. With a key, a write of `summary.sig` that fails after the write of
  `summary` gives ``error: the summary update of the bucket repository ADDRESS
  wrote summary, and the write of summary.sig failed: REASON; summary.sig can be
  absent or not cover the new summary, so a pull that verifies the summary can
  refuse it; run `ostrya remote summary -u` again with the same summary
  signers``, and exits 1. With a key, a write of `summary` with an unknown
  outcome gives ``error: the summary update of the bucket repository ADDRESS
  failed to write summary with an unknown outcome: REASON; summary.sig can be
  absent or not cover the summary of the bucket, so a pull that verifies the
  summary can refuse it; run `ostrya remote summary -u` again with the same
  summary signers``, and exits 1. The command tries to remove its writer lock
  before either error, and a run again with the same keys writes a matching
  pair. The command does not carry these options of `ostrya summary`:
  `-m`/`--add-metadata`, `-c`/`--client-groups`, `--metadata-commit-timestamp`,
  `--keys-dir`, and the positional KEY-ID.
- `push` to an `s3://` address, or to a remote whose push address is one, writes
  the objects that the bucket does not hold, then the ref files, under the
  writer lock of the bucket repository. It writes no summary, and a summary of
  the bucket stays as it is until `remote summary -u` writes it. The bucket
  repository needs a `config`, else `error: invalid input: the bucket repository
  ADDRESS has no config; init it first`. Each `DST` names its namespace with the
  `config` of the bucket in the role of the server: a plain `NAME`, and
  `@ID:NAME` of the collection id of the bucket, give `refs/heads/NAME`, and
  `@ID:NAME` of each other collection gives `refs/mirrors/ID/NAME`. One push can
  write refs of more than one namespace. `--collection=ID` adds `@ID:` to each
  plain `DST`, with the rules of a push over a session. The push checks the
  bindings of each ref as a server does (`../en/format/extensions/s3-bucket.md`,
  "The push to a bucket repository"). A bucket has no client group, so
  `--disable-verify-bindings` alone skips the check of `ostree.ref-binding`. The
  push refuses `--tag`, `--compress`, `--onto`, a delete refspec, `:@ID:NAME`
  included, `--push-token-file`, `--push-user`, the keys `push-token-file` and
  `push-user`, and the ssh options. It reads the environment and the shared AWS
  files before it refuses `--compress`, and before it refuses `--tag` with a
  refspec on the command line. It sends no request for either refusal. When
  `push-branches` gives the refs, the push refuses `--tag` before it reads the
  shared AWS files. When `push-branches` selects no ref, the push refuses
  `--compress`, the token options, the ssh options, and a malformed `s3://`
  address before the exit, and reads no shared AWS file and no key pair. The
  HTTP client of the bucket refuses a proxy URL after the read of the shared AWS
  files, so a push with no match does not refuse it. The ref lines and the exit
  status are those of a push over a session. The push uploads the stored
  `.filez` of an `archive` repository as it is, and builds the `.filez` of each
  other mode at the `[archive] zlib-level` of the `config` of the bucket. With
  `[ex-ostrya] keep-detached-related=false` in the `config` of the bucket, the
  push drops `ostrya.related` from each `.commitmeta` that it uploads. A value
  that is not a boolean refuses the push before it uploads an object or a ref
  file. The refusal changes nothing in the bucket but the probe key of the
  writer lock.
- `push-tree` to an `s3://` address, or to a remote whose push address is one,
  makes the commit on the client and writes it to the bucket repository
  (`push-tree`).
- `--break-lock` of `push`, `push-tree`, `remote init`, `remote fsck --delete`,
  `remote prune`, and `remote summary -u` removes the writer lock of another
  writer, then takes a new lock. After a command that succeeds, the holder of
  the removed lock goes to standard error in one line: `warning: removed the
  writer lock of HOLDER`. `remote summary -u` also writes this line before the
  error of a summary and a `summary.sig` that can fail to match. Without the
  option, a locked bucket repository refuses the command with `error: the bucket
  repository ADDRESS is locked: another writer holds the writer lock: HOLDER`.
  `--break-lock` of `push` conflicts with `--onto`, and `--break-lock` of
  `remote prune` conflicts with `--no-prune`.
- `push` and `push-tree` refuse `--break-lock` and each S3 option for an HTTP or
  an ssh destination, before the remote resolves: `error: OPTION applies to an
  s3:// address, and the push address of 'REMOTE' is not one`. `REMOTE` is the
  operand without its userinfo. The destination of a remote name is its
  `push-url`, else its `url`.
- `pull`, `remote refs`, and `remote summary` take the S3 options and
  `--allow-cleartext-credentials`, and refuse each of them when the pull address
  is an HTTP, an ssh, or a valid `file://` address: `error: OPTION applies to an
  s3:// address, and the pull address of remote 'NAME' is not one`. The pull
  address is `--url`, else `pull-url`, else `url`. A pull address that the
  resolver refuses, for example `s3://` in `url` or a remote that the config
  does not describe, gives the refusal of the resolver, also with these options.
  `pull --collection` refuses each S3 option: `error: OPTION applies to one
  remote, and a pull with --collection takes the S3 settings of each candidate
  from the config`. It refuses `--allow-cleartext-credentials` when the pull
  address of a candidate is an HTTP, an ssh, or a valid `file://` address:
  `error: --allow-cleartext-credentials applies to an s3:// address, and the
  pull address of remote 'NAME' is not one`. `NAME` is the first such candidate
  in the config. A candidate whose pull address the resolver refuses gives the
  refusal of the resolver, also with this option, and the pull sends no request.
- `pull --collection` reads the refs of a candidate at an `s3://` address from
  the summary of its bucket repository alone, and sends it no ref listing
  request. A candidate with no summary is skipped with a warning
  (`../en/format/extensions/collection-pull.md`, "The pull of collection refs").
- With no summary verification, a pull of a named ref reads the ref file of the
  bucket when the summary does not list the ref, so a bucket repository with no
  summary serves `pull REMOTE REF`. Under the summary verification, the pull
  reads no ref file, and refuses a ref that the summary does not list at exit 1
  with `error: ref not found: REF`. `remote refs`, `remote summary`, a pull with
  `--mirror` and no ref, a pull that verifies the signature of the summary, and
  `pull --collection` need a summary, and a push writes none: `remote summary
  -u` writes it. A pull of a ref that the summary lists takes the commit of the
  summary. So after a push moves that ref, the pull takes the old commit until
  `remote summary -u` writes the summary again.
- `s3://` in the key `url` is refused by `pull`, `remote refs`, `remote
  summary`, and `push`: the tool also reads `url`, and it reads no `s3://`
  address.
- `remote add NAME s3://BUCKET[/PREFIX]` writes the address to `pull-url` and
  `push-url`, after the branches, and writes no `url`. It does not check the
  address, also in a build without the feature `s3`. `--set` writes the S3 keys.
  A pull or a push refuses a bad address or a bad key when it uses the remote.
  `remote show-url` and `remote list -u` refuse such a remote with `error: No
  "url" option in remote "NAME"`, as for each remote with no `url`. `remote add`
  writes an ssh address to the same keys ("P2", `pull`).
- A push to a bucket repository shows no progress bar while it lists the bucket
  and walks the commits. The bar starts with the uploads.
- A build without the feature `s3` has no S3 option, no `--break-lock`, no
  `--allow-cleartext-credentials` on `pull`, `remote refs`, and `remote
  summary`, and no `remote init`, `remote fsck`, `remote prune`, and `remote
  summary -u`. It refuses an `s3://` address with `error: unsupported: the pull
  address 'ADDRESS' is an s3:// address, and this build of ostrya has no S3
  support: turn on the feature s3 of ostrya`, and with the same text for a push
  address.

### `push-tree`

```text
ostrya push-tree [--repo=PATH] REMOTE DIR --onto=NAME|@ID:NAME
                 [--tag=NAME|@ID:NAME]... [--bind-ref=NAME]... [--orphan]
                 [--collection=ID]
                 [-s SUBJECT] [-m BODY] [--body-file=FILE]
                 [--add-metadata-string=KEY=VALUE]... [--add-metadata=KEY=VALUE]...
                 [--timestamp=TIME]
                 [--owner-uid=UID] [--owner-gid=GID] [--canonical-permissions]
                 [--consume] [--compress[=LEVEL]]
                 [--ssh-command=CMD] [--receive-command=CMD]
                 [--push-token-file=FILE] [--push-user=NAME]
                 [--tls-client-cert-path=FILE] [--tls-client-key-path=FILE]
                 [--tls-ca-path=FILE] [--allow-cleartext-credentials]
                 [--s3-region=REGION] [--s3-endpoint=URL]
                 [--s3-addressing=path|virtual] [--s3-profile=PROFILE]
                 [--break-lock]
```

- The `push` feature of `ostrya-cli` builds the command. It is in the default
  set. The feature `s3` adds the S3 options and `--break-lock`.
- The command walks the directory `DIR` and sends the objects of its tree that
  the server does not hold. The server then makes one commit over the tree,
  moves `BRANCH` to it, and creates each `--tag` at it, in one transaction
  (`../en/format/extensions/push-tree-commit.md`, "The commit of `push-tree`").
  The parent is the commit of `BRANCH` on the server, or none when the server
  does not hold `BRANCH`. The server writes the bindings and signs the commit
  with the keys of the client group.
- The option names and value forms of the commit options are those of `commit`.
- The command reads `--owner-uid` and `--owner-gid` first, as `commit` does. It
  refuses a bad value before every other check.
- The command then checks its operands, before it opens a repository. With no
  `REMOTE` it writes the usage text and `error: REMOTE must be specified`. With
  no `DIR` it writes the usage text and `error: DIR must be specified`. With no
  `--onto` it writes the usage text and `error: A branch must be specified with
  --onto`. Each exits 1. No ssh client starts, and no HTTP request is sent.
- The command then reads the metadata options and the timestamp, in this order.
  It refuses a bad value before it opens a repository.
- The timestamp is `--timestamp`, else the `SOURCE_DATE_EPOCH` environment
  variable. A `SOURCE_DATE_EPOCH` that is not a count of seconds is refused with
  `error: SOURCE_DATE_EPOCH is not a Unix timestamp: ...` at exit 1. With
  neither, the push sends no timestamp, and the server takes its own clock. A
  push to a bucket repository then takes the clock of the host.
- The command then refuses `--break-lock` and the `--s3-*` options for a push
  address that is not an `s3://` address, as `push` does: `error: OPTION applies
  to an s3:// address, and the push address of 'REMOTE' is not one`. A build
  without the feature `s3` refuses an `s3://` address in the resolve, with the
  message of the feature.
- The command then resolves `REMOTE` and makes the transport ready, or builds
  the client of the bucket repository. It refuses an option of the other
  transport and a bad HTTP option. It reads the token file of an HTTP push, and
  the TLS files of an `https://` push.
- The command then reads `--body-file`. So a refusal of the remote or of its
  options reads no body file.
- Each of these refusals comes before the walk. No ssh client starts, and no
  HTTP request is sent.
- `REMOTE` is an ssh address, an `http://` or `https://` address, an
  `s3://BUCKET[/PREFIX]` address, or a remote name that the config of the local
  repository holds with a push address. The command reads the local repository
  for a remote name alone, from `--repo`, then the current directory, then
  `OSTREE_REPO`, then `/ostree/repo`. For an address the command opens no
  repository, and it ignores `--repo`.
- `BRANCH` and each `--tag` are `NAME` or `@ID:NAME`. The command refuses each
  other form, for example a remote ref `REMOTE:NAME`, a name that the ref-name
  rule refuses, which includes a name that holds `^`, a tag equal to `BRANCH`,
  and a tag given twice. It refuses a name of 64 lowercase hex characters with
  the wording of `commit`, before it reads the metadata options. The other names
  are refused after `--body-file` is read, and before the walk. A name that is
  neither `NAME` nor `@ID:NAME` nor `REMOTE:NAME` under the ref-name rule, which
  includes a name that holds `^`, is refused with `error: Invalid refspec NAME`.
  A remote ref is refused with `error: invalid input: ...`. A `BRANCH` or a tag
  `@OWN:NAME`, where `OWN` is the collection id of the server and `NAME` is 64
  lowercase hex characters, is refused with `error: invalid input: branch
  '@OWN:NAME' is 64 hex characters, which a revision reads as a commit
  checksum`, or `tag` for a tag, after the server reports its refs and before
  the push sends an object.
- `--bind-ref=NAME` binds `NAME` and creates no ref. It can repeat. `NAME` is a
  plain name: it passes the ref-name rule and holds no `:`.
- `--orphan` makes a commit with no parent. On a `BRANCH` that exists, the
  server refuses it with `error: non-fast-forward: ...` unless the client group
  has `c` and `d` on `BRANCH`.
- A plain `BRANCH` and a plain tag are local refs of the server, and `@ID:NAME`
  is a ref of the collection `ID`. `--collection=ID` adds `@ID:` to a plain
  `BRANCH` and to each plain tag, and does not change `--bind-ref`. It keeps an
  `@ID:` operand, and refuses an `@Y:` operand with `Y` other than `ID` before
  the walk. An `ID` that fails the collection-id rule or is longer than 255
  bytes is refused before the walk.
- `BRANCH` and each tag are in one namespace, after the server maps the refs of
  its collection id to the local refs. `--onto main --tag @OWN:t` is accepted,
  where `OWN` is the collection id of the server. Refs of two namespaces are
  refused after the server reports its refs, and before the push sends an
  object. The command refuses refs of two collections `@X:` and `@Y:` before the
  ssh client starts and before the first request.
- The metadata dict holds every `--add-metadata-string` entry, then every
  `--add-metadata` entry, then the binding keys that the server writes.
  `ostree.ref-binding` holds the name part of `BRANCH` and of each `--tag`,
  without `@ID:`, and each `--bind-ref`, sorted. `ostree.collection-binding`
  holds the id of the namespace of `BRANCH`: `ID` for `@ID:NAME`, and the
  collection id of the server for a local ref. A server with no collection id
  writes no `ostree.collection-binding` for a local ref. An empty key is
  refused. The keys `ostree.ref-binding` and `ostree.collection-binding` are
  refused, because the server writes them.
- `--owner-uid`, `--owner-gid`, and `--canonical-permissions` have the meaning
  they have in `commit`, and they apply to the root directory too.
  `--canonical-permissions` beside a non-zero owner id is refused with the
  wording of `commit`.
- After the server reports its refs, a tag that exists gets `error:
  ref-mismatch: ...`. A `--add-metadata` value that a commit cannot hold gets
  `error: invalid input: ...`. In a commit, a value can hold two levels of
  containers fewer than a variant, so an array nested to 126 levels is refused.
  A `Commit` frame or a longest reply over the frame limit of the server gets
  `error: limit-exceeded: ...`. The reply names `BRANCH` and each tag. Each
  refusal comes before the push sends an object.
- The client group needs `c` on `BRANCH`, and `t` or `w` on each tag, each in
  its namespace. A server whose receive hooks take no server commit refuses the
  push, and the push fails with `error: ref-denied: ...`.
- `--compress`, `--ssh-command`, `--receive-command`, and the HTTP options have
  the meaning they have in `push`.
- On success the command writes the checksum of the new commit as one line to
  standard output and exits 0. Under `-v` it writes the statistics line of
  `push` to standard error.
- `--consume` removes `DIR` after the server answers that the commit and the
  refs are written, or after the push to a bucket repository writes the ref
  file, and after the command writes the commit to standard output. The removal
  removes `DIR` with all entries in it. When the last component of `DIR` is `.`,
  for example `.`, `./`, or `a/.`, it removes the contents and keeps the
  directory, as the paragraph on `--consume` of `commit` in "P2 -- options
  missing from commands that exist" states. An absolute path to the working
  directory removes the directory. A removal that fails writes `error: DIR:
  unlinkat(NAME): REASON` to standard error, and the command exits 1. The commit
  and the refs stay. If `DIR` names a symbolic link, the command keeps it,
  writes the error, and exits 1 after the push. A push that fails keeps `DIR`.
  When the outcome of the server commit is unknown, or when a push to a bucket
  repository fails at the write of the ref file or at a later step, the error
  line is followed by `warning: DIR: kept, because the push can have written the
  refs` (`a_tree_push_with_consume_removes_dir`,
  `a_refused_tree_push_with_consume_keeps_dir`,
  `a_walk_error_with_consume_keeps_dir`,
  `a_tree_push_with_consume_keeps_a_directory_spelled_dot`,
  `a_tree_push_with_consume_keeps_a_symlink_to_dir`, and
  `a_failed_removal_after_a_tree_push_prints_the_commit_and_exits_one` in
  `crates/ostrya-cli/tests/push_ssh.rs`;
  `push_tree_over_http_with_consume_removes_dir` and
  `a_lost_commit_response_with_consume_keeps_dir_and_says_so` in
  `crates/ostrya-cli/tests/push_http.rs`;
  `push_tree_with_consume_to_an_s3_address_removes_the_directory`,
  `push_tree_with_consume_and_a_tag_to_an_s3_address_keeps_the_directory`,
  `push_tree_with_consume_keeps_the_directory_when_an_upload_fails`, and
  `push_tree_with_consume_keeps_the_directory_when_the_lock_release_fails` in
  `crates/ostrya-cli/tests/s3.rs`).
- To an `s3://` destination, the command writes the bucket repository that
  `remote init` created, through `BucketRepo::push_tree`
  (`../en/format/extensions/s3-bucket.md`, "The tree push to a bucket
  repository"). The push makes the commit on the client, with the rules of the
  server commit and the `config` of the bucket in the role of the server:
  - The parent is the commit of `BRANCH` in the bucket. `--orphan` makes a
    commit with no parent, and on a `BRANCH` that exists it replaces the commit
    of `BRANCH` with no check.
  - `BRANCH` names its namespace as a `DST` of `push` does: a plain `NAME`, and
    `@ID:NAME` of the collection id of the bucket, write `refs/heads/NAME`, and
    `@ID:NAME` of each other collection writes `refs/mirrors/ID/NAME`.
    `--collection=ID` adds `@ID:` to a plain `BRANCH`.
    `ostree.collection-binding` holds the collection id of the namespace.
  - `--tag` is refused with `error: invalid input: a push to an s3:// address
    creates no tag, and the push names tags`, before any request. `BRANCH`
    `ostree-metadata` in `refs/heads/` of a bucket with a collection id is
    refused with `error: ref-denied: ...`. A `BRANCH` `@OWN:NAME`, where `OWN`
    is the collection id of the bucket and `NAME` is 64 lowercase hex
    characters, is refused with `error: invalid input: branch '@OWN:NAME' is 64
    hex characters, which a revision reads as a commit checksum` before an
    upload.
  - The push uploads each `.filez` at `--compress=LEVEL`, else at the `[archive]
    zlib-level` of the bucket, else at level 6.
  - `--break-lock` removes the writer lock of another writer, and writes
    `warning: removed the writer lock of HOLDER` to standard error after a push
    that succeeds.
  - `--allow-cleartext-credentials` permits an `http://` S3 server, as for
    `push`.
  - The push signs no commit and writes no summary. A file that changes after
    the hash pass fails the push, and no ref changes.
- While the push runs, the command draws the progress bar of `push` on standard
  error, with the same rules and the same known gaps. The bar shows nothing
  during the walk and the hash pass.
- On failure the command writes `error: MESSAGE` to standard error and nothing
  to standard output, and exits 1. A refusal of the server gives its wire code
  first, for example `error: mode-refused: ...`. A removal of `--consume` that
  fails is the one failure after the commit is written to standard output.
- The commit checksum equals the checksum of `ostree commit --no-xattrs -b
  BRANCH` over the same tree with the same options and the same parent. Each
  `--tag` and each `--bind-ref` is one `--bind-ref` of the tool, and `--orphan`
  is `--parent=none`. Each test that compares the two runs the tool with the
  same `SOURCE_DATE_EPOCH`, in `crates/ostrya-cli/tests/push_ssh.rs`.

### `serve`

```text
ostrya serve [--repo=PATH] [--listen=ADDR:PORT]...
             [--tls-cert=FILE] [--tls-key=FILE] [--tls-client-ca=FILE]
             [--trusted-proxy=CIDR]... [--trusted-proxy-header=HEADER]
             [--trusted-proxy-client-cert=HEADER]
             [--proxy-protocol[=BOOL]]
             [--allow-cleartext-credentials[=BOOL]]
             [--session-timeout=SECONDS] [--max-sessions=N]
             [--parallel-uploads=N] [--body-timeout=SECONDS]
```

- The `serve` feature of `ostrya-cli` builds the command. It is in the default
  set, and it needs neither the `receive` feature nor the `push` feature.
- The command serves the repository over HTTP as an archive repository, for
  pull, in every mode the port reads. The served `config` is
  `[core]\nrepo_version=1\nmode=archive-z2\n`, followed by `collection-id=ID\n`
  when the repository config sets it. In an `archive` repository,
  `indexed-deltas=VALUE\n` comes next when the repository config sets it. In a
  mode other than `archive` each `.filez` object is built on request at
  `[archive] zlib-level`, and `deltas/` and `delta-indexes/` are not served. A
  path the server refuses and a path it does not find both get 404.
  `../en/format/extensions/serve-endpoints.md`, "The archive view", states the
  rules. Each content object of a `bare-user-private` repository has the inode
  mode 0400, so the server must run as the owner of the content objects or as
  root. An error of the view, for example an object that the server cannot open,
  gets 500 with an empty body. For each such request, the command writes one
  line to standard error: `error: METHOD PATH: the read failed, and the server
  answers 500: ERROR`.
- The command also answers `GET /_ostrya/refs/v1?pattern=P&collection=C`. The
  body is the ref listing, a summary GVariant built for each request, of the
  refs that the entries of the query select. Each entry is a ref pattern with an
  optional leading `!`. A `pattern` entry selects local refs, and no `pattern`
  pair takes all local refs. A `collection` entry selects the collection refs
  under `refs/mirrors/` by `ID/NAME`, and the listing holds them in
  `ostree.summary.collection-map`. With no `collection` pair, the listing holds
  no collection ref. A bad pair of the query, a query of more than 256 pairs, an
  entry of more than 256 parts or 4096 bytes, and an entry that is not a ref
  pattern get 400, and a method other than `GET` gets 405 with `Allow: GET`. The
  command holds at most 4 listings at the same time. A request over this limit
  gets 503 with `Retry-After: 1`. For each directory under `refs/mirrors/` whose
  name is not a collection id, a listing writes one `warning:` line to standard
  error, one time in each run. A listing whose build fails gets 500, and the
  command writes one `error:` line for the request, as for an error of the view.
  `../en/format/extensions/ref-listing.md`, "The ref listing", states the rules.
- The command always runs the receive endpoint of a push. The client groups of
  the config give the push rights.
- The command takes its settings from `[ex-ostrya server]` (`ostrya-config(1)`,
  "Server keys"). Each option of the command has the name of a key, and the
  option replaces the key. A `--listen` option replaces the whole `listen` list.
  The command has no option for `sign-summary`, because `ostrya receive` reads
  it too. A path in `tls-cert`, `tls-key`, or `tls-client-ca` follows "Paths in
  keys" in `../en/format/extensions/config-keys.md`: a relative path is relative
  to the repository root, and a relative path with a `..` component is refused.
  A relative path in an option is relative to the current directory: the command
  makes each `--tls-*` option absolute before the library reads it, a `..`
  component stays in the path, and the command does not refuse the option. A bad
  key value ends the command at exit 1, also when an option replaces the key.
- `--trusted-proxy` takes a network, `ADDR/LEN` or a bare `ADDR`, once for each
  network, and the options replace the whole `trusted-proxy` key. A network with
  host bits set is refused at exit 1. `--trusted-proxy-header` takes
  `forwarded`, `x-forwarded-for`, or `x-real-ip`, in lowercase, and each needs
  the other, from a key or from an option. `--trusted-proxy-client-cert` takes a
  header name, an HTTP token, and needs `tls-client-ca` and `trusted-proxy`.
  `--proxy-protocol` reads a PROXY protocol header at the start of each
  connection, and `--proxy-protocol=false` does not, also when the key is
  `true`. No option removes a set `trusted-proxy`, `trusted-proxy-header`, or
  `trusted-proxy-client-cert` key. A start check that fails ends the command
  with `error: invalid format: MESSAGE` at exit 1, for example `trusted-proxy is
  set, and the server has no trusted-proxy-header`.
  `../en/format/extensions/serve-endpoints.md`, "Authentication of the receive
  endpoint", states the PROXY header, the walk of the hops, the scheme `https`
  of a trusted proxy, and the forms of a forwarded certificate.
- The server identifies the client of each request by the auth items of the
  client groups: a bearer token, a Basic credential, a client certificate, the
  client address, or `anonymous`. This applies to the reads of the archive view
  and of the ref listing too. A read that identifies no item gets 401 or 403
  with an empty body. A ref under `refs/heads/` or `refs/mirrors/ID/` is served
  when the group of the item has `r` on its name, and the ref listing holds
  these refs alone. No file under `refs/mirrors/<own id>/` is served.
  `refs/remotes/` and `extensions/ostrya/` get 404. `summary` and `summary.sig`
  are the files of the summary of the identified item, which `summary -u`
  writes. An item with no summary gets 404. A summary whose `.access` file does
  not hold the access digest of the current client groups gets 404, and the
  command writes one `error:` line that names the item, one time for each item
  in each run. A 200 and a 404 of the two paths carry `Cache-Control: private`.
  The command never serves the root `summary`, so it serves no `summary` that
  the tool writes. `../en/format/extensions/serve-endpoints.md`, "Read access",
  and `../en/format/extensions/auth-summaries.md`, "Summaries of auth items",
  state the rules. The tool has no such rights. A `session` request takes the
  policy of the client group that carries the item, with the items of the
  namespace of each ref of its `Hello`. An item with no group gets 403 with
  `unauthorized` and the message `no client group carries the item of the
  request`. A group that opens no push session in any namespace gets 403 with
  `unauthorized` and the message `client group 'NAME' opens no push session`.
  With no client group in the config, the implicit group `anonymous` reads each
  ref and opens no push session, so each push gets 403.
  `../en/format/extensions/serve-endpoints.md`, "Authentication of the receive
  endpoint", states the order of the steps and the owner key of a session.
- With `tls-client-ca`, a client certificate that the CA signed can match a
  `tls:*`, `tls:NAME`, or `tls-sha256:HEX` item.
- Without `allow-cleartext-credentials`, a request with a bearer or Basic
  credential over plain HTTP gets 403, also when a group has the `anonymous`
  item. `allow-cleartext-credentials=true` and `--allow-cleartext-credentials`
  take such a credential. Use them for a server on a loopback address, or behind
  a proxy that terminates TLS and is not in `trusted-proxy`. A trusted proxy
  that reports the scheme `https` needs neither.
  `--allow-cleartext-credentials=false` refuses such a credential, also when the
  key is `true`. The rule applies to a read of the archive view too.
- A refusal of the receive endpoint that comes before the request body is read,
  as a 401, a 403, a 404, or a 405, reads and drops up to 1 MiB of the body
  within the session timeout, from `session-timeout` or `--session-timeout`, or
  5 seconds, whichever is shorter, and then answers. On HTTP/1.1 a body that did
  not reach its end gets `Connection: close`.
- At start, before it binds a listener, the command reads and checks the client
  groups, the server group, the trust groups, and the key groups of the
  repository config (`ostrya-config(1)`, "CLIENT AND SERVER GROUPS"). The start
  checks take each TLS file from its option, else from its key. A bad group, or
  a key group whose key the command cannot read, ends the command with `error:
  MESSAGE` at exit 1. The command reads the groups and the repository settings
  of the endpoint once, and a change applies at the next start. The command
  takes no `--policy`, `--push-credentials`, `--allow-anonymous-push`,
  `--read-only`, or `--client-ca`, and the option parser refuses each at exit 1.
- `--session-timeout` takes a positive number of seconds, and the default
  is 300. A push session with no request in progress for that time is aborted,
  and so is a push session with a request body that delivers no byte for that
  time. A value of 0 is refused at exit 1.
- `--max-sessions` takes a positive number, and the default is 16. A request
  that opens a session past it gets 503. A `session` request whose `Hello` fails
  its checks gets 422 also when the sessions are at the limit, because the
  checks run before a slot is taken.
- `--parallel-uploads` takes a number from 1 to 31, and the default is 4.
  `HelloReply` announces it, and a push session runs that many object streams at
  the same time. Over HTTP/2 the receive window of a stream is 2 MiB, and the
  window of a connection is 2 MiB times this value. Another value is refused at
  exit 1.
- For each push session that commits, the command writes one `warning: STEP:
  MESSAGE` line to standard error for each warning of the session, as `ostrya
  receive` does. `reply-not-delivered` states that the connection did not take
  the `CommitReply` response.
- The paths, the methods, the status codes, and the order of the authentication
  checks of the receive endpoint are in
  `../en/format/extensions/serve-endpoints.md`, "The receive endpoint" and
  "Authentication of the receive endpoint".
- `--listen` takes an IP address and a port. Give it once for each address. The
  default is `127.0.0.1:8080`, and port 0 lets the kernel choose a port. A host
  name is refused.
- `tls-cert` and `tls-key` serve HTTPS. Each needs the other, from a key or from
  an option. ALPN selects HTTP/2 or HTTP/1.1, and plain HTTP serves HTTP/1.1. An
  encrypted key is refused: the command has no option for a passphrase.
- `tls-client-ca` needs `tls-cert` or `trusted-proxy-client-cert`, from a key or
  from an option. A client that presents a certificate in the TLS handshake must
  present one the CA signed. A client that presents none completes the
  handshake, and the other auth items identify it. The CA also verifies the
  certificate that a trusted proxy forwards, also on a plain HTTP listener.
- `--body-timeout` takes a positive number of seconds, and the default is 60. A
  connection ends when a response waits longer than that time for the client to
  take its next bytes. An HTTP/2 client that does not answer a ping within that
  time also loses its connection. A value of 0 is refused at exit 1.
- A `HEAD` gets the status and the `Content-Length` of a `GET`, and no body. For
  a `.filez` built on request it reads no xattr and no byte of the object.
- The command reads each TLS file once at start, up to 1 MiB. The read follows a
  symlink, and does not wait for the writer of a FIFO. A file it cannot read, a
  file that is not a regular file, a larger file, or TLS material that gives no
  server configuration ends the command with `error: MESSAGE` at exit 1. The
  message names the key and the path: `KEY 'PATH': ERROR`, `KEY 'PATH' is not a
  regular file`, or `KEY 'PATH' is over 1 MiB`. `KEY` is `tls-cert`, `tls-key`,
  or `tls-client-ca`, also for an option, and the path of an option is absolute.
- When every listener is bound, the command writes one line for each to standard
  output, `http://ADDR:PORT/` or `https://ADDR:PORT/`, in the order of the
  addresses, and serves until the process ends. Standard output carries these
  lines alone, and warnings and errors go to standard error. SIGINT and SIGTERM
  end the process with the default action. A push session that did not start its
  commit does not commit, and the next transaction of the repository removes its
  staging directory. The commit of a push session writes its refs one by one, so
  a commit that runs when the process ends can stop after it wrote some of its
  refs and before it wrote the others.
- `ostree pull` from the command, over HTTP and HTTPS, from a repository in each
  mode the port reads, with a summary, passes `ostree fsck` on the pulled
  repository, in `crates/ostrya-cli/tests/serve.rs`. The served summary states
  `archive-z2` in `ostree.summary.mode` in each mode, `bare-user-shared` and
  `bare-user-private` included.
- In a `bare-user` repository with a static delta, `ostrya summary --view` of
  the root summary names the delta. The served summary names no delta. A
  `bare-user` client of the tool pulls the objects loose, and
  `--require-static-deltas` fails the pull with `error: Fetch configured to
  require static deltas, but no summary deltas or delta index found`, in
  `crates/ostrya-cli/tests/serve.rs`.
- When the group of `anonymous` has `summary=false`, the command serves no
  summary, so `ostree pull` requests `refs/heads/NAME`. A pull of a ref that the
  group of `anonymous` reads succeeds and passes `ostree fsck`. A ref that the
  group does not read gets 404, and the tool 2026.1 exits 1 with `error: While
  fetching URL/refs/heads/NAME: Server returned HTTP 404`, in
  `crates/ostrya-cli/tests/serve.rs`.
- `ostree remote refs` and `ostree pull` read the summary of the `anonymous`
  item of a group with a deny item. The summary lists the refs that the group
  reads, the pull passes `ostree fsck`, and a pull of a denied ref exits 1. Over
  HTTPS with `tls-client-cert-path` and `tls-client-key-path` on the remote, the
  tool reads the summary of a `tls:NAME` item and pulls through it. A client
  with no certificate gets 401 for the summary, and its pull exits 1. Both pulls
  are in `crates/ostrya-cli/tests/serve.rs`.
- In a repository with a collection id, `ostrya summary -u` and `ostree summary
  -u` give the same collection map. Field 0 of the tool also holds the mirror
  refs of the own id, and field 0 of the port holds the refs of `refs/heads`
  alone, as "P2", `summary`, records. Both are in
  `crates/ostrya-cli/tests/serve.rs`.

### `send`

```text
ostrya send [--repo=PATH] [--client=NAME]
ostrya send [--repo=PATH] --one-way [--remote=REMOTE] [--compress[=LEVEL]]
            [--disable-verify-bindings] SRC[:DST]...
```

- The `send` feature of `ostrya-cli` builds the command. It is in the default
  set. `Repo::send` takes no feature of `ostrya`, so the command builds without
  `receive`, `push`, and `serve`. `--one-way` also needs the `push` feature,
  which is in the default set. A build without `push` refuses `--one-way`,
  `--remote`, `--compress`, `--disable-verify-bindings`, and a refspec as
  unknown arguments.

- The client name is `--client`, else the value of `LOGNAME`, as for `receive`.
  With no name, the command writes `error: send needs a client name: give
  --client, or set LOGNAME` and exits 1 before it opens the repository. A name
  that an `ssh:` item cannot hold gets the error line of `receive` and exit 1.
  The session serves the refs that the client group of `ssh:NAME` reads, as
  `serve` serves them to that item
  (`../en/format/extensions/serve-endpoints.md`, "Read access"). In a repository
  with client groups, a name that no group carries gets `error: no client group
  carries the item ssh:NAME` and exit 1 before the command reads its input. In a
  repository with no client group, the session takes the item `anonymous`, so it
  serves each local ref, each mirror ref, and the summary. At start, the command
  reads and checks the client groups and the server group. It reads no key of a
  trust group or a key group, and a bad group ends it with `error: MESSAGE` at
  exit 1. `--client` is safe only under a forced `command=` in
  `authorized_keys`, because a user with a shell can give any name.

- The command serves one pull session over standard input and standard output,
  through `Repo::send_with`. An ssh pull runs it on the remote side. It answers
  each `Get` path as the archive view of `serve` answers a `GET` of that path. A
  path that the view refuses, and a path that the client cannot read, get the
  reply of a path that is not found.

- Without `--one-way`, the command takes no lock and writes no file in the
  repository. An account with read access to the repository serves an `archive`
  or `bare-user-shared` repository, because each object has the inode mode 0644.
  A `bare-user` or `bare-user-only` repository needs an account with read
  permission on each content object. The logical mode of a file sets the inode
  mode of its object, so a file with the logical mode 0600 has an object with
  the inode mode 0600. Each content object of a `bare-user-private` repository
  has the inode mode 0400, so the account must be the owner of each content
  object or have privilege. A `bare` repository needs an account that can read
  every object and its extended attributes. A file that the account cannot read
  ends the session with `internal`.

- Standard output carries the frames of the session alone. The command writes
  `error: MESSAGE` to standard error on failure. For each directory under
  `refs/mirrors/` whose name is not a collection id, a `ListRefs` with the key
  `collections` writes one `warning:` line to standard error, one time in each
  session. When the summary of the item does not match the client groups,
  `summary` and `summary.sig` get the reply of a path that is not found, and the
  command writes one `error:` line that names the item, one time in each
  session. The command writes nothing else to standard error, also under `-v`.

- It exits 0 when standard input ends at a frame boundary, an empty input
  included. It exits 1 after an `Error` frame and after a failed write.

- The input is read through a read-ahead ring of 256 KiB and a buffer of 64 KiB.
  Under the smol backend, standard output goes through a write pipe of 8 MiB,
  and a flush waits until each byte reached the descriptor. So the command
  flushes only when its input buffer holds no complete `Get` frame, and after
  `Error`. The output buffer is 64 KiB, and each chunk of a body holds 64 KiB
  less 4 bytes. With the reader of one body, a session holds about 9 MiB under
  the smol backend. A `Get` frame at the limit adds about 2 MiB, because the
  frame body and the decoded path are in memory at the same time.

- The command installs no signal handler. It holds no transaction, so its end
  leaves no staging directory.

- An `authorized_keys` entry restricts an ssh key to pull from one repository:

  ```text
  restrict,command="ostrya send --repo=/srv/repo" ssh-ed25519 AAAA...
  ```

  sshd runs the forced command and ignores the command of the client. So a key
  forced to `ostrya send` pulls and cannot push, and a key forced to `ostrya
  receive` pushes and cannot pull. A user that pulls and pushes holds two keys.

- `crates/ostrya/tests/send.rs` and `crates/ostrya-cli/tests/send.rs` hold the
  tests of the pull session.

- `--one-way` writes the commits of the refspecs to standard output as one
  one-way stream (`../en/format/extensions/one-way-stream.md`, "The one-way
  stream"), through `Repo::export_updates` and `Repo::export_stream`. The
  command serves no session and does not read standard input. It reads no client
  group and no `LOGNAME`, so it runs with neither `--client` nor `LOGNAME`.
  `--one-way` conflicts with `--client`. `--remote`, `--compress`,
  `--disable-verify-bindings`, and a refspec each need `--one-way`. The option
  parser refuses each of these cases at exit 1.

- With `--one-way` and no refspec, the command writes the usage text and `error:
  REFSPEC must be specified`, and exits 1 before it opens the repository.

- A refspec is `SRC[:DST]` with the rules of `push`: the refspec grammar, so a
  `DST` can be `@ID:NAME`, a `DST` that defaults to a `SRC` that is a ref, a
  checksum `SRC` or a `SRC` with a `^` suffix that needs a `DST`, the ref-name
  rule on `DST`, and a `DST` that two refspecs name. The command refuses a
  delete, `:@ID:NAME` included, with `error: invalid input: a one-way stream
  deletes no ref, and the refspec ':DST' is a delete` before it resolves a
  `SRC`. A `SRC` that resolves to no commit gets `error: ref not found: SRC`. A
  `DST` of 64 lowercase hex characters after a `SRC` gets `error: Invalid
  refspec DST`. Without `--remote`, the reason is that a revision reads such a
  name as a commit checksum. With `--remote`, the command refuses it by the
  refspec rule of `push`. If the commit of a `SRC` has an `ostree.ref-binding`
  list that does not hold the name part of `DST`, an empty list included, the
  command writes `error: binding-mismatch: commit CHECKSUM is bound to the refs
  [...], which do not hold 'DST'`. `ostrya commit -b BRANCH` binds the commit to
  `BRANCH`, so `main^:old` gets this refusal for such a commit.
  `--disable-verify-bindings` skips this check. A receive without its own
  `--disable-verify-bindings` refuses such a stream with `binding-mismatch`.

- For a `DST` `@X:NAME`, the command refuses a commit with no
  `ostree.collection-binding` and a commit bound to `Y`, with `Y` other than
  `X`, with `error: binding-mismatch: ...`, also with
  `--disable-verify-bindings`. The command does not know the collection id of
  the receiver, so it refuses a commit with no binding for each `@X:` `DST`,
  also when `X` is the collection id of the receiver. It does not check the
  collection binding of the commit of a plain `DST`, and the receiver checks it.

- Each refusal of the refspecs and of the bindings comes before the command
  writes a byte, and the command exits 1.

- `--remote=REMOTE` prefixes each `DST` with `REMOTE:`, so the receiver writes
  the remote ref `REMOTE:DST`. A remote ref has no collection, so `--remote`
  refuses an `@ID:` `DST` at exit 1. The option parser checks `REMOTE` with the
  remote-name rule of `remote add` before the repository opens. A name that the
  rule refuses gets the usage error `error: invalid value 'REMOTE' for '--remote
  <REMOTE>'` with the rule, and exit 1. A name that passes the remote-name rule
  and that the ref-name rule refuses as a remote of a ref, such as a symbol that
  `char::is_alphanumeric` accepts, gets `error: Invalid refspec REMOTE:DST` and
  exit 1.

- `--compress` sends content objects deflated at level 6, and `--compress=LEVEL`
  at `LEVEL`, 1 to 9, as for `push`. Without the option, the stream carries them
  raw. An `archive` repository sends each stored content object as it is.

- Each update of the `Commit` frame expects any state of its ref, so the
  receiver applies its own rules to the state of the ref. The stream carries
  each commit of a refspec, the objects of its tree, its detached metadata, and
  the full set of its attachments with no ref update: each attachment that field
  2 names, and each attachment of such an attachment, at each depth. It carries
  no parent commit. The command does no negotiation, so it sends each object.

- The command holds the repository lock as shared while it writes the stream.
  Standard output carries the stream alone. A failure before the first byte
  writes nothing to standard output. A failure after the first byte ends the
  stream with `Abort`, and a receiver changes nothing. When the command refuses
  the options, it writes the usage error of `send` to standard error and
  exits 1. A refusal of the option parser starts with the `error:` line and ends
  with `For more information, try '--help'.`. With no refspec, the command
  writes the usage text before the `error:` line. A failure after the command
  reads the options writes one `error: MESSAGE` line to standard error and
  exits 1. On success, the command exits 0 and writes nothing to standard error,
  also under `-v`.

- `crates/ostrya/src/push_repo/refspec.rs` and `crates/ostrya/tests/one_way.rs`
  hold the tests of the library calls, and `crates/ostrya-cli/tests/cli.rs`
  holds the tests of `--one-way`.

### `composefs-image`

```text
ostrya composefs-image [--repo=PATH] --add=REV
```

- The command takes no feature. `--add` is required. Without it, the option
  parser writes the usage text and the error, and the command exits 1.
- `--add` writes the image commit of the commit and names it as the supplement
  `composefs` of the commit
  (`../en/format/extensions/composefs-image-commit.md`, "The composefs image
  commit"). The command refuses a commit that names an image commit as the
  attachment `composefs`, with `error: invalid input: commit CHECKSUM names its
  composefs image commit IMAGE as an attachment; a supplement is not written` at
  exit 1. It then refuses a commit that carries no `ostree.composefs.digest.v0`,
  with `error: invalid input: commit CHECKSUM carries no
  ostree.composefs.digest.v0; a supplement is not written (commit
  --generate-composefs-metadata or --generate-composefs writes a commit that
  carries the key)` at exit 1: the lookup refuses a supplement of such a commit.
  If the supplement `composefs` names an image commit that passes the checks of
  the lookup, the command writes nothing. Else it builds the image of the tree,
  writes the image commit, and sets the supplement to it. This replaces an entry
  that names another image commit, an image commit that the repository does not
  hold or holds partial, or an image commit whose tree has a defect. The command
  does not write again an object that the repository already holds. If the entry
  names the image commit that the build gives, and the object of its `/root.cfs`
  is changed on disk, the command writes the same entry and exits 0, and the
  changed object stays. A changed object is a defect that `fsck` reports. If the
  digest of the built image is not the value of `ostree.composefs.digest.v0`,
  the command writes one `error:` line that names both digests and exits 1. With
  `[ex-integrity] fsverity=yes`, the command also checks the fs-verity seal of
  `/root.cfs`. If the supplement names an image commit whose `/root.cfs` has no
  seal, the command hashes the file. If the digest is the value of the key, the
  build gives the same object, so the command writes one `error:` line and
  exits 1. Else it replaces the entry. After the build, the command writes one
  `error:` line and exits 1 if the repository holds the `/root.cfs` of the built
  image commit with no seal, also a changed object. Such an object can come from
  a write before the repository set `fsverity=yes`. A refusal writes no object
  and no supplement. If the repository held the image commit partial, the
  command removes its partial marker. The command works in each repository mode,
  `archive` included. In `archive` mode, the seal checks do not apply. A partial
  commit is not refused, and the build fails if an object of its tree is absent.
  On success the command writes nothing.
- No transfer copies a supplement. A pull with the default config copies the
  `.commitmeta` with the supplement `composefs` and not the image commit, so a
  lookup of the image fails on the absent image commit until `--add` runs again.
  With `keep-detached-related=false`, the pull drops the supplement.
- `commit --generate-composefs` writes the image commit of the tree in the
  transaction of the commit and names it as the attachment `composefs` in
  field 2. The option turns on `--generate-composefs-metadata`, and the key is
  the digest of `/root.cfs`. The tool refuses `--generate-composefs` as an
  unknown option. The attachment makes the commit different from the commit of
  `--generate-composefs-metadata` alone, so the commit of the tool with
  `--generate-composefs-metadata` matches only the commit of the port with
  `--generate-composefs-metadata`. Each transfer that carries attachments
  carries the image commit, and the tool reads it as a usual commit. The option
  works in each repository mode, `archive` included.
- `commit --generate-composefs` refuses `--related=composefs=CHECKSUM`,
  `--replace-related=composefs=CHECKSUM`, and `--drop-related=composefs` before
  it takes the repository lock, with one `error:` line at exit 1, no object, and
  no ref. The image commit replaces an attachment `composefs` that
  `--inherit-relateds` copies. The command refuses an image commit that the
  repository holds partial at the check of the attachment, with the reason
  `which is partial`, and writes no object and no ref.
- With `commit --generate-composefs`:
  - `--skip-if-unchanged` gives the parent when the tree is equal and the
    attachments of the parent are equal, the image commit included. If the tree
    is equal, the command builds the image before the compare. A parent with no
    attachment `composefs`, or with this name as a supplement alone, gives a new
    commit. A skip writes no object, also when the repository holds the image
    commit partial or does not hold it;
  - the counts of `--table-output` include the objects of the image commit;
  - a sign option signs the commit alone, and the image commit has no signature;
  - `--generate-sizes` writes the `ostree.sizes` that the command writes with
    `--generate-composefs-metadata` alone, also with `--base` and with more than
    one `--tree`. The objects of the image commit add no entry.
- `commit --generate-composefs-metadata --related=composefs=CHECKSUM` writes the
  attachment of the caller and makes no check of its image commit against the
  key. The lookup does not compare the key with an attachment either.
- `crates/ostrya/tests/composefs_commit.rs` and `crates/ostrya-cli/tests/cli.rs`
  hold the tests.

### The OCI config of a commit

```text
ostrya commit ... --oci-config=FILE
```

- The option is in a build with the feature `oci`, which is a default feature of
  `ostrya-cli`. A build without the feature refuses the option with `error:
  unexpected argument '--oci-config' found` at exit 1, and its help does not
  name the option. The tool refuses it with `error: Unknown option
  --oci-config=FILE` at exit 1.
- The command writes the text of FILE as the OCI config commit in the
  transaction of the commit, and names that commit as the attachment
  `oci/config` in field 2 (`../en/format/extensions/oci-config-commit.md`, "The
  OCI config commit"). The option works in each repository mode. In a `bare`
  repository that does not hold the file object, the write needs root. Another
  user gets `error: i/o error: Operation not permitted (os error 1)` at exit 1,
  after the read of the tree, with no object and no ref.
- The command reads FILE one time, and at most 1,048,577 bytes of it. The read
  comes after the checks of the attachment options that need no repository lock,
  and before the body file, the editor, and the lock. The command refuses an
  empty NAME and an attachment that is absent or partial under the lock, thus
  after the read. FILE can be a pipe, for example `/dev/stdin`. `-` is the name
  of a file.
- The command refuses these values at exit 1, before it takes the repository
  lock:
  - a FILE that it cannot open or read, with `error: --oci-config FILE: REASON`,
    where `REASON` is the text of the system, for example `No such file or
    directory`;
  - a text that is not a valid configuration, with `error: --oci-config FILE:
    invalid OCI config: REASON`. A text of more than 1 MiB gives the reason
    `the size is more than 1048576 bytes`;
  - the name `oci/config` in `--related`, `--replace-related`, or
    `--drop-related`, with `error: --oci-config writes the attachment
    oci/config; OPTION cannot name it`. The command does not open FILE then;
  - a second `--oci-config`, with the error of the option parser.
- The OCI config commit replaces an attachment `oci/config` that
  `--inherit-relateds` copies. Without `--oci-config`, `oci/config` is an
  ordinary attachment.
- The command refuses an OCI config commit that the repository holds partial at
  the check of the attachment, with the reason `which is partial`, and writes no
  object and no ref.
- `--skip-if-unchanged` gives the parent when the tree is equal and the
  attachments of the parent are equal, the OCI config commit included. A skip
  writes no object, also when the repository holds the OCI config commit partial
  or does not hold it.
- With `--generate-composefs`, the command writes the two attachments, and each
  one follows its own rules.
- The counts of `--table-output` include the objects of the OCI config commit: 3
  metadata objects and 1 content object.
- A sign option signs the commit alone, and the OCI config commit has no
  signature.
- `--generate-sizes` writes the `ostree.sizes` that the command writes without
  `--oci-config`. The objects of the OCI config commit add no entry.
- `crates/ostrya/tests/oci_commit.rs` and `crates/ostrya-cli/tests/cli.rs` hold
  the tests.

### `media export`

```text
ostrya media export [--repo=PATH] [--commit=CHECKSUM] MOUNT [-c|--collection ID] REF...
```

- The command takes no feature. It writes the media repository
  `MOUNT/.ostree/repo` in the layout of `ostree create-usb`
  (`../en/format/extensions/removable-media.md`, "Removable media"), and `ostree
  find-remotes --pull` reads it. "P3", `create-usb`, records the differences
  from the tool.
- The operand forms:
  - `NAME` is the local ref `refs/heads/NAME`. It goes onto the media as
    `@OWN:NAME`, where `OWN` is the `[core] collection-id` of the repository. A
    repository with no collection id refuses it.
  - `@ID:NAME` is the collection ref `(ID, NAME)`: `refs/heads/NAME` when `ID`
    is the collection id of the repository, and else `refs/mirrors/ID/NAME`.
  - `-c ID` makes each plain `NAME` the operand `@ID:NAME`. The command refuses
    an operand `@C:NAME` with `C` other than `ID`, and accepts `@ID:NAME`.
  - The command refuses `REMOTE:NAME`, and `NAME` with `@OWN:NAME` in one run.
  - Without `--commit`, an operand that occurs two times is exported one time.
    One run takes the refs of more than one collection.
- `--commit=CHECKSUM` sets the one REF to the commit, also to a commit older
  than the commit of the ref on the media. The repository must hold the commit,
  and the ref need not exist. The command refuses the option with more than one
  REF.
- On success, the first line of standard output is the absolute path of the
  media repository, also for a relative MOUNT. One line `@ID:NAME CHECKSUM`
  follows for each exported ref, in the order of the operands.
- The command exits 0 on success. Each refusal and each failure writes one
  `error:` line to standard error and nothing to standard output, and the
  command exits 1. For a missing operand and a `--commit` value that is not a
  full lowercase checksum, the line is the usage error of the option parser.
- Before the command creates a file, it checks and resolves each REF, reads each
  tip commit, and checks the collection binding and the ref binding of each tip
  commit. It also refuses a MOUNT whose `.ostree/repo` is the repository, also
  through a symlink. This is a rule of the port. A usage error and a failure of
  these checks create no `MOUNT/.ostree` and change no file. A failure after
  these checks can leave a repository with objects on the media. Examples are a
  tip commit whose tree is not complete in the source, and a full volume.
- `crates/ostrya/tests/media_export.rs` and `crates/ostrya-cli/tests/cli.rs`
  hold the tests.

### `media import`

```text
ostrya media import [--repo=PATH] [--mount=PATH] [-c|--collection ID] [REF...]
ostrya media import [--repo=PATH] [--mount=PATH] [-c|--collection ID] 'REF#ENTRY[#ENTRY]...'...
```

- The command takes no feature. It pulls collection refs from a media repository
  in the layout of `ostree create-usb`
  (`../en/format/extensions/removable-media.md`, "Removable media"). It reads
  the media of `media export` and the media of `ostree create-usb`. "P3",
  `find-remotes`, records the differences from the tool.
- Without `--mount`, the command reads the mount table of the process.
  `--mount=PATH` probes the directory PATH alone, and PATH need not be a mount
  point. On macOS the command reads no mount table, so without `--mount` it
  fails at exit 1 with `error: no media repository found`. On each mount, the
  command probes each entry of `.ostree/repos.d/`, then `.ostree/repo`,
  `ostree/repo`, and `var/lib/flatpak/repo`. The media repository of a mount is
  the first candidate whose summary lists a collection ref. The command skips a
  candidate on another file system than the mount, a candidate that it cannot
  read, and the client repository. It needs exactly one media repository.
- The operand forms:
  - `NAME` is the ref `@OWN:NAME` on the media, where `OWN` is the `[core]
    collection-id` of the repository. A repository with no collection id refuses
    it.
  - `@ID:NAME` is the ref `NAME` of the collection `ID` on the media.
  - `@ID:` is a `PREFIX`, as the `PREFIX` `@ID:` of `refs` ("P1", `refs`). It
    names each ref of `ID` on the media.
  - `-c ID` makes each plain `NAME` the operand `@ID:NAME`. The command refuses
    an operand `@C:NAME` or `@C:` with `C` other than `ID`, and accepts
    `@ID:NAME` and `@ID:`. With no REF, `-c ID` names each ref of `ID` on the
    media.
  - With no REF and no `-c`, the command imports each ref on the media whose
    collection has a matched remote.
  - `NAME#ENTRY...` and `@ID:NAME#ENTRY...` are revision chains ("Revision
    chains" above). The command splits the operand at its first `#`, and reads
    the text before it as `NAME` or `@ID:NAME` by the rules above, `-c ID`
    included. So a `NAME` of hex characters, such as `a`, is a ref name, and
    `rev-parse` reads the same text as an abbreviated checksum. The command
    refuses a `^` before the first `#`, `REMOTE:NAME#ENTRY`, and `@ID:#ENTRY`
    with `error: Invalid refspec OPERAND`. An empty entry, a doubled `#`, and a
    `^` after an entry give `error: invalid revision chain: OPERAND: REASON`.
  - The command refuses `REMOTE:NAME`, and `NAME` with `@OWN:NAME` in one run,
    also when the two operands have entries. An operand that occurs two times is
    imported one time. One run takes the refs of more than one collection.
  - The revision chains of one ref are one ref of the import, with one pull and
    one output line. `NAME` beside `NAME#ENTRY`, and `@ID:` beside
    `@ID:NAME#ENTRY`, import the commit of the ref complete.
- The matched remote of the collection `ID` is the first remote, in the byte
  order of the names, whose `collection-id` is `ID`. If no remote has that
  `collection-id`, it is the first remote whose `mirrored-collection-ids` holds
  `ID`. The trust of the matched remote checks each commit of `ID`. If that
  trust checks no commit signature, the command checks the GPG signature of each
  commit with the keyring of the remote. A build without the feature `gpg`
  refuses each such ref that the command pulls.
- The command writes `refs/mirrors/ID/NAME`, or `refs/heads/NAME` when `ID` is
  the `[core] collection-id` of the repository. The current ref is the ref at
  that place. A directory at that place, or a path to that place through a file,
  fails the read of the current ref. If the repository has no ref at that place,
  and the `collection-id` of the matched remote `R` is `ID`, the current ref is
  `refs/remotes/R/NAME`. A remote ref whose commit the repository does not store
  is no current ref. Under the `[core] collection-id`, the command reads no ref
  under `refs/remotes/`. A read of the current ref that fails refuses the ref.
- The command pulls each ref at depth 0, with its own transaction, and reads no
  static delta. It refuses a commit that is older than the commit of the current
  ref, and a commit whose timestamp is not the timestamp that the media summary
  lists for the ref. If the command pulls a ref whose current ref is the ref at
  the place that the command writes, and the repository does not store the
  commit of the current ref, the command refuses the ref.
- For a revision chain operand, the base commit is the commit of the ref on the
  media, and it gets each check of a ref. The pull copies the commit object and
  the `.commitmeta` of each commit of the path, and then the final commit
  complete with its full set of attachments. The media repository must hold the
  final commit complete, unless the repository holds it complete. The base
  commit and each commit before the final commit keep their
  `state/COMMIT.commitpartial` markers, unless the repository holds them
  complete or another operand of the run imports the ref complete. The command
  checks no signature of a commit after the base. The pull writes the ref at the
  base commit, and `rev-parse '@ID:NAME#ENTRY...'` prints the final commit after
  the pull. A later import of `NAME` or `@ID:NAME` completes the commit of the
  ref and removes the markers. A media repository that does not hold a commit of
  the path, and an entry that names no attachment, refuse the ref.
- A ref is unchanged, and the command does not pull it, when the current ref
  holds the commit of the media and the repository holds each of these commits
  with no `state/COMMIT.commitpartial` marker: the commit of the media for a ref
  that the command imports complete, and the final commit of the path for each
  revision chain operand of the ref. For a revision chain operand, the command
  reads the path in the repository from the commit of the media. If one operand
  of a ref is not satisfied, the one pull of the ref runs with each operand of
  the ref. The command writes no ref for an unchanged ref. When the current ref
  of an unchanged ref is `refs/remotes/R/NAME`, the repository has no ref
  `@ID:NAME`, and `rev-parse 'R:NAME#ENTRY...'` prints the final commit.
- Before the first pull, the command checks each REF, finds the media
  repository, finds each REF on the media, and finds the matched remote of each
  collection. A failure writes one `error:` line to standard error and changes
  no ref, and the command exits 1. When the command finds no media repository,
  one line `PATH: REASON` follows the `error:` line for each candidate that it
  skipped.
- Standard output carries one line `@ID:NAME CHECKSUM` for each pulled ref, in
  the order of the import. CHECKSUM is the commit of the ref, also for a
  revision chain operand. An unchanged ref is not written and prints no line. A
  refused ref does not stop the import. After the last pull, the command writes
  one line `error: @ID:NAME: TEXT` to standard error for each refused ref, then
  exits
  1. A run that writes no ref and refuses no ref exits 0 with no output.
- After the last pull, if the command wrote a ref, it reads `[core]
  auto-update-summary`, as `ostrya commit` does ("P2", `commit`). If the key is
  true, the command writes the root summary and each summary of an item again,
  after the output lines and the `error:` lines of the refused refs. The key
  groups of `sign-summary` of `[ex-ostrya server]` sign them, the GPG keys
  first. With no `sign-summary`, each write removes the old `summary.sig`. The
  command writes no new `ostree-metadata` commit. Each written ref is under
  `refs/heads/` or `refs/mirrors/ID/`, so each written ref counts. A run that
  writes no ref does not read the key. A run that refuses a ref and writes
  another ref writes the summaries, and then exits 1. After a run that writes a
  ref, a value that is not a boolean, or a failed write, prints one `error:`
  line after the lines of the refused refs, and the command exits 1. The refs
  stay.
- A refused ref writes no summary, also after its pull wrote the ref: a pull can
  fail after its transaction wrote the ref, for example when the removal of a
  `state/COMMIT.commitpartial` marker fails. If the run writes no other ref, the
  command writes no summary.
- `crates/ostrya/tests/media_import.rs`,
  `crates/ostrya/tests/media_import_rev_chain.rs`, and
  `crates/ostrya-cli/tests/cli.rs` hold the tests.

### ssh access with `authorized_keys`

An `authorized_keys` entry restricts an ssh key to push into one repository:

```text
restrict,command="ostrya receive --repo=/srv/repo" ssh-ed25519 AAAA...
```

- sshd runs the forced command and ignores the command of the client. The
  `ostrya receive --repo='PATH'` of the client reaches the server only in the
  `SSH_ORIGINAL_COMMAND` environment variable. So the key pushes into the forced
  repository, whatever path the address holds.
- Give an absolute path to `--repo`. The client groups that must hold against
  the pusher are in a repository config that the pusher cannot write.
- sshd runs the `command=` string through the login shell of the user, with
  `-c`. The shell and its startup files must write nothing to standard output,
  because standard output carries the frames of the session.

## Differences on macOS

The port builds and runs on macOS 15.4 or later. Each entry below states a
behavior of the port on macOS that differs from the port on Linux. The behavior
of the tool on macOS is not observed for any entry, so no matrix cell compares
it.

- fs-verity. macOS has no fs-verity. With `[ex-integrity] fsverity=yes`, the
  store of the first new object that the repository stores as a regular file
  fails at exit 1 with `error: unsupported: fsverity required but could not be
  enabled: macOS has no fs-verity`. The store fails before it writes the object,
  and the command writes no loose object. The store of an object that the
  repository holds succeeds. With `fsverity=maybe`, the port writes no seal and
  makes no probe (`../en/format/fs-verity.md`).
- `checkout --process-passthrough-whiteouts`. macOS has no overlayfs whiteout
  device. The port refuses the option at exit 1 with `error: unsupported:
  process_passthrough_whiteouts: macOS has no overlayfs whiteout device`, before
  it touches the destination.
- Name collisions. APFS by default does not tell apart names that differ only in
  letter case or in Unicode normalization. The port refuses a new name that
  differs from an existing entry only in this way:
  - A ref write and a ref removal fail with `error: ref not writable: <name>:
    collides with the existing entry <path>: the file system does not tell
    apart names that differ only in letter case or in Unicode normalization`. A
    transaction checks each ref before its first ref write, so a collision
    writes no ref (`../en/format/object-store-layout.md`, "Ref name
    validation").
  - A checkout with `--union`, `--union-add`, or `--union-identical` refuses a
    destination entry whose name collides with an existing entry. The message
    starts with `checkout:` and names the path. It also names the existing entry
    when the read of the directory finds it.
  - A write of a file of the remotes directory refuses a collision with an
    `i/o error` of the kind `AlreadyExists`.
  - The keyring of a remote, `<repo>/<name>.trustedkeys.gpg`, gets the same
    check ("P3", the paragraph on the keyrings of the remotes `origin` and
    `Origin`).
- A removal by a folded name. The removal of the ref `foo` with the ref `Foo`
  through the library of the port fails with the collision error above.
  `ostrya refs --delete foo` selects the refs that start with `foo` byte for
  byte. On APFS it finds no ref, removes nothing, and exits 0.
- A read by a folded name. A read makes no check of the stored name. With the
  ref `Foo` on APFS, `ostrya rev-parse foo` and `ostrya log foo` read the commit
  of `Foo` at exit 0. `ostrya refs --create=foo REV` fails at exit 1 with
  `error: --create specified but ref foo already exists`.
- `com.apple.provenance` in a `bare` repository. The kernel adds this xattr to
  each new file and keeps its own value, so a `bare` repository cannot store a
  recorded value. The port refuses each content object that records the name,
  before it writes a file for the object. `pull`, `pull-local`, `static-delta
  apply-offline`, and `commit --tree=tar=` fail at exit 1 with `error:
  unsupported: <object>: the header records the xattr com.apple.provenance,
  which the kernel sets on each file; a bare repository cannot store this
  xattr`. The `bsdtar` command of macOS writes the xattr into an archive for
  each file that carries it. A one-way `receive`, from `--input` or from
  standard input, fails at exit 1 with `error: mode-refused: content object
  <checksum>: the header records the xattr com.apple.provenance, which the
  kernel sets on each file; a bare repository cannot store this xattr` and
  writes no wire error. A push to a `bare` repository through a `receive`
  session or through `serve` fails, and the client gets the wire error
  `mode-refused`. `serve` answers with the status 422. The key
  `allow-privileged` does not change this refusal. `media import` refuses the
  ref with the line `error: <ref>: unsupported: ...`, continues with the next
  ref, and exits 1 after the other refs. The other modes store the name in the
  header of the object and accept it.
- `com.apple.provenance` in a checkout. A checkout with no `-U` does not apply a
  recorded value of the name. Each entry keeps the value of the kernel, and the
  checkout succeeds. On Linux, a checkout with no `-U` applies a recorded value
  of the name with `fsetxattr`, as it applies each other xattr. The kernel
  refuses the name, so the checkout fails at exit 1 at the first entry that
  records the name. The behavior of the tool is not observed.
- Static deltas. The names of the delta directories and of the delta index files
  hold the checksum in lowercase hex (`../en/format/object-store-layout.md`,
  "Static delta directories").

## Global conventions

Observed by running the tool (2026.1).

- `--repo=PATH` is accepted both before and after the subcommand, but the
  leading (pre-subcommand) position accepts only the `=`-joined form: `ostree
  --repo=R refs` works, `ostree --repo R refs` fails with `error: Unknown option
  --repo`. The subcommand (trailing) position accepts both `--repo=R` and
  `--repo R`. When a leading and a trailing `--repo` are both given, the
  subcommand-position value wins: `ostree --repo=r1 refs --repo=r2` resolves
  `r2`. The port is more lenient here: it accepts both forms in both positions,
  which is a superset of the tool's syntax, not a divergence any matrix cell
  exercises.

- With no `--repo`, the tool resolves the repository in this order. The records
  of the order come from `ostree` 2026.1, observed on 2026-11-12 in a `bwrap`
  sandbox.

  1. The current directory, when it opens as a repository. It comes first also
     when `OSTREE_REPO` names an empty directory or a different, valid
     repository.
  2. `OSTREE_REPO`, when it is set and not empty. A value that does not open
     ends the chain: with `OSTREE_REPO` set to an empty directory and to an
     absent path, the tool reports `error: Command requires a --repo argument`
     at exit 1, also when `/ostree/repo` is a valid repository. An empty
     `OSTREE_REPO` counts as unset, and the tool resolves `/ostree/repo`.
  3. The compiled-in path `/ostree/repo`, when the current directory does not
     open and `OSTREE_REPO` is not set or is empty. A current directory whose
     `config` has no `[core]` group goes on to this source. A repository in the
     current directory at mode 000 goes on to this source too. An `/ostree/repo`
     that is an empty directory or whose `config` has no `[core]` group gives no
     repository, and so does an `/ostree` with no `repo`.

  If no source gives a repository, the tool prints the subcommand's usage text
  to standard error, followed by `error: Command requires a --repo argument`,
  and exits 1. A current directory whose `config` has a `[core]` section with an
  unparseable `mode` value is a special case: the tool treats that directory as
  the intended repository and reports the specific open failure (see below).

- The third source is a path the tool compiles in, and its help text states the
  chain: `--repo=PATH   Path to OSTree repository (defaults to current directory
  or /sysroot/ostree/repo)`, with `OSTREE_REPO` sitting between the two paths
  that line names. The observed third source is `/ostree/repo`, and the help
  text names `/sysroot/ostree/repo`. With `/ostree` absent and
  `/sysroot/ostree/repo` present, a repo-less `remote list` reports `error:
  Command requires a --repo argument` at exit 1 (`cli-behavior.md`, `remote`,
  "The remotes directory"). On an ostree host, `/ostree` leads to
  `/sysroot/ostree`, so the two paths name one repository. A repo-less tool
  invocation on an ostree-managed host therefore resolves the system repository,
  and a writing subcommand acts on it. The port resolves the same chain, with
  these divergences:

  - The port tries `/ostree/repo` when it cannot find an entry named `config` in
    the current directory, that is, when a stat of the entry fails. The stat
    fails when the entry is absent, and when the current directory is at
    mode 000. For a repository in the current directory at mode 000, the port
    thus goes on to `/ostree/repo`, as the tool does. The stat does not follow a
    symlink, so it finds a dangling symlink. A current directory with a `config`
    entry that the stat finds and that does not open ends the chain with `error:
    Command requires a --repo argument`. The tool goes on to `/ostree/repo` when
    that `config` has no `[core]` group.
  - The port passes over each source that does not open. With no other source,
    it reports `error: Command requires a --repo argument` at exit 1. For some
    open failures of a source, the tool reports `error: opening repo: <reason>`
    at exit 1. One is an unparseable `mode` value in the current directory (see
    above). The others were observed with `ostree` 2026.1 on 2026-11-12: an
    unparseable `mode` value in `OSTREE_REPO` or in `/ostree/repo` (`opening
    repo: Invalid mode 'bogus' in repository configuration`), an `OSTREE_REPO`
    path or an `/ostree/repo` at mode 000 (`opening repo: opendir(<path>):
    Permission denied`), and a system repository whose remotes directory fails
    the open (see the bullet on the remotes directory below).

- `init` uses this same precedence. With no explicit `--repo`, the tool takes a
  source of the chain that opens as a repository, as if that path were the
  `--repo` value. A chain that gives no repository ends in the `Command requires
  a --repo argument` form, the same as each other subcommand. `init` creates a
  new repository only at an explicit `--repo`, and never at a path that the
  chain resolves. Observed on 2026-11-12 with `ostree` 2026.1: with no `--repo`,
  `ostree init` reports `error: Command requires a --repo argument` at exit 1
  and writes nothing with `/ostree` absent, with an empty `/ostree`, with
  `OSTREE_REPO` set to an empty directory or to an absent path, and with
  `/ostree/repo` a writable empty directory. With `/ostree/repo` a valid
  repository and `OSTREE_REPO` set to an empty directory, it reports the same
  error. With `/ostree/repo` an archive repository whose `config` has a
  `collection-id`, `ostree init --mode=bare` and `ostree init
  --collection-id=org.example.T` exit 0, and the `config` does not change. A
  quirk of the chain: `init` on an existing repository through the chain crashes
  with `error: Key file does not have key "collection-id" in group "core"` when
  the `config` of that repository has no `collection-id` key. The same `init`
  through an explicit `--repo` on the same repository exits 0 and keeps
  `config`. Through `/ostree/repo`, `ostree init --mode=bare` gives this error
  at exit 1, and the `config` does not change, so the tool reads `/ostree/repo`
  for `init`. The port resolves the same chain, with this divergence:

  - The port refuses a path that holds an entry `config` of any type, through
    the chain and through an explicit `--repo`. It prints `error: repository
    exists: PATH` and exits 1, and it writes nothing. PATH is the path as `init`
    got it: `.` for the current directory, the value of `OSTREE_REPO`,
    `/ostree/repo`, or the `--repo` value. The tool exits 0 and keeps `config`.
    Each source of the chain is a repository that opens, so `init` with no
    `--repo` refuses that repository or reports `error: Command requires a
    --repo argument`, and it never writes into `/ostree/repo`. A directory that
    has entries and no `config` takes a new repository. The port refuses a
    repository with no `collection-id` in the same way, so it does not reproduce
    the crash of the tool.

- When `--repo` is given explicitly (either position) and fails to open, the
  tool reports `error: opening repo: <reason>` (no usage text) and exits 1.
  Confirmed for a missing path (`opening repo: opendir(...): No such file or
  directory`) and for a rejected mode value (`opening repo: Invalid mode
  '<mode>' in repository configuration`). The tool gives the same form for some
  open failures of a source of the chain (see the third-source bullet above).
  The port gives this form for an explicit `--repo` alone.

- A typed `[core]` value is read more strictly by the port than by the tool, so
  a set of malformed values opens under the tool and is refused by the port. The
  tool's key-file reader takes the leading run of decimal digits from an integer
  value and ignores the rest, and reads no value at all where there is no
  leading digit, in which case the key's default applies with no diagnostic.
  `[archive] zlib-level` is the exception: a value with no leading digit reads
  as 0, which the tool clamps to 1, so a commit after `config set
  archive.zlib-level abc` writes the `.filez` bytes of level 1. The boolean
  reader of the tool ignores a run of trailing space, tab, or form feed before
  it matches the four literals (`../en/format/object-store-layout.md`, "Config
  file (`<repo>/config`, GKeyFile / INI)"). So `ostree` opens a repository
  holding `lock-timeout-secs=bogus`, `lock-timeout-secs=+101`,
  `tmp-expiry-secs=bogus`, `min-free-space-percent=bogus`,
  `min-free-space-percent=101x` (read as 101), or `fsync=true `, and `ostrya`
  refuses each of them at exit 1, naming the group, the key, and the value.
  Three reasons hold the refusal:

  - The tolerance belongs to the dialect of the C key-file library the tool
    links and the port does not. Reproducing it means hand-rolling that dialect,
    which `CLAUDE.md`, "CLI compatibility is functional, not literal", rule 2,
    refuses.
  - The value the tool proceeds with has no oracle. A non-integer
    `lock-timeout-secs` or `tmp-expiry-secs` changes no byte the tool writes, so
    which value it fell back to cannot be recovered by observation, and picking
    one would be reinterpretation. Rule 1 of that same section refuses it and
    requires the port to exit non-zero having written nothing, which is what it
    does.
  - The tolerance differs by type. The boolean reader ignores a trailing form
    feed and refuses a trailing vertical tab; the integer reader accepts both;
    `min-free-space-size` refuses a trailing space or tab outright. A partial
    imitation would agree with the tool on some values and not others.

  Neither implementation writes a value of this shape as part of its own work.
  The port refuses such a value at `config set`, so a repository reaches it in
  the port only by a hand edit. The tool writes some of them at `config set`
  ("P1", the paragraphs on `config set` and `config unset`). On such a
  repository the write commands part as above: the tool proceeds and the port
  refuses. Both agree on every value in the format's own vocabulary, and both
  refuse a `[core] fsync`, `locking`, or `per-object-fsync` value that is not
  one of the four boolean literals and a `min-free-space-size` the size grammar
  does not hold.

- The step a `[core]` value refusal is reported at differs, in the other
  direction. The tool reads these keys when it opens the repository, so its
  refusal precedes every check a subcommand makes and reaches every subcommand:
  `ostree refs` over a repository holding `fsync=bogus` exits 1. The port reads
  each key where it is used, so a subcommand that never reads a key runs to
  completion whatever that key holds, whether the subcommand writes or not:
  `ostrya refs` over that repository lists the refs at exit 0, and `ostrya
  checkout` over a repository holding `locking=bogus`, `per-object-fsync=bogus`,
  or a `min-free-space-size` the size grammar does not hold checks the tree out
  at exit 0, where the tool refuses each of those three at exit 1. The reach of
  the port's refusal is therefore per key and per subcommand, and the list of
  the keys a subcommand reads is the list of the values it can refuse. Within
  `commit` the port reads the whole `[core]` set the transaction needs in one
  place, after the `--statoverride` and `--skip-list` files and after the branch
  check of `-b` and `--orphan`, and before `--parent`, the metadata options, the
  editor, and the repository lock. One fault on a `commit` line parts the two
  nowhere, since both refuse it and exit 1. Two faults report the tool's config
  refusal and the port's earlier check, so `commit --statoverride=no-such-file`
  against a repository holding `fsync=bogus` names the config from the tool and
  the file from the port. Both exit 1 with no object and no ref written. Within
  `checkout` the port reads `[core] fsync` alone, and it reads it after the
  composefs export decision, which applies no durability policy, and ahead of
  the first checkout. A record stream carrying no pair reaches the read and
  refuses such a value too. A `--composefs` line reaches it nowhere, so the port
  exports the image at exit 0 where the tool refuses the repository, which
  "checkout" above records as a divergence. Within `prune` the port reads
  `[core] locking` first, in the `prune` handler, for the line it writes where
  that key is false. The library reads `[core] locking` a second time, together
  with `[core] lock-timeout-secs`, as it takes the repository lock, and it reads
  `[core] tombstone-commits` and `[core] fsync` inside the run. All of them come
  after every option refusal and after the revision `--delete-commit` names, so
  a line the port refuses on its options refuses the same way whatever those
  values hold. The timeout is read even where `locking` is false, so a malformed
  `lock-timeout-secs` refuses a prune on a repository that takes no lock. A
  `--static-deltas-only` run returns before the last two, so it refuses neither
  of them.

- The port reads at most 1048576 bytes of `config`. It refuses a larger file at
  the open of a repository, at each later read, and at a write, with `config is
  larger than its cap of 1048576 bytes`. The tool reads a `config` of any size.
  The cap bounds the memory of a read of `config` (`../../CLAUDE.md`, "Working
  conventions").

- Each path inside a repository resolves in the port by one rule
  (`../decisions.md`, "The resolve rule of a repository path"), so the port
  gives one set of error texts for these paths. A text names the path relative
  to the repository root, or the path as the caller gives it:

  - An absent entry gives `i/o error: <path> does not exist`. The error is
    `Error::Io` of kind `NotFound`, with no raw errno. `ostrya
    --repo=/nonexistent-xyz refs` exits 1 with `error: opening repo: i/o error:
    /nonexistent-xyz does not exist`, and `ostrya --repo=/proc/self refs` exits
    1 with `error: opening repo: i/o error: config does not exist`.
  - An entry that the rule refuses gives `Error::InvalidFormat` with one of
    these texts: `invalid format: <path> passes through a symlink; ostrya
    refuses a symlink in the repository`, `invalid format: <path> resolves
    outside the repository`, `invalid format: <path> is not a directory`,
    `invalid format: <path> is not a regular file`, or `invalid format: <path>
    is larger than its cap of <N> bytes`.
  - A directory at the path of a ref gives `Error::NotARef` with the text `not a
    ref: <name>: is not a regular file`. `rev-parse` of the name exits 1 with
    this text.
  - An absent object gives `Error::ObjectNotFound`. A file of a static delta
    that is larger than its cap gives `Error::InvalidFormat`.

  The tool gives the text of the system call that failed. Examples are `error:
  opening repo: opendir(<path>): No such file or directory` for an absent
  repository with `--repo`, and `openat(config)` and `opendir(objects)` in the
  text of `ostree init` (the items above and below). The wording of a diagnostic
  is outside the scope of compatibility ("Scope of CLI compatibility").

- A symlink at `objects` or at `config` fails the command in the port, in each
  open mode. The open of a repository fails with `invalid format: objects passes
  through a symlink; ostrya refuses a symlink in the repository`, or the same
  text for `config`. With `--repo`, the command prints `error: opening repo:`
  and this text, and exits 1. With no `--repo`, the resolution passes over such
  a repository, as it passes over each repository that does not open. The tool
  follows each symlink. With libostree 2026.4 on 2026-11-13, against a
  repository with an absolute symlink at `objects` or at `config`, `refs`,
  `rev-parse`, `ls`, `fsck`, `commit`, `checkout -U`, `pull-local
  --commit-metadata-only`, `summary -u`, `prune --refs-only`, `config set`, and
  `config get` exit 0 with the output of a repository with no symlink. `ostree
  config set` replaces a symlink at `config` with a regular file, and the target
  keeps its old content. The port follows a symlink in the path of the root, as
  the tool does. In a directory with no `config`, `ostrya init` refuses a
  symlink or an entry that is not a directory at `objects`, `tmp`, `tmp/cache`,
  `refs`, `refs/heads`, `refs/remotes`, `refs/mirrors`, `state`, and
  `extensions`. It then writes no `config` and exits 1. With libostree 2026.4 on
  2026-11-14, `ostree init --mode=archive` gives these results in such a
  directory. With a symlink at `objects` to an empty directory, it exits 1 with
  `error: opening repo: openat(config): No such file or directory` and writes no
  `config`. With a dangling symlink at `objects`, it writes `config` and exits 1
  with `error: opening repo: opendir(objects): No such file or directory`. With
  a symlink at `tmp`, `tmp/cache`, `refs`, `refs/heads`, `state`, or
  `extensions`, it exits 0, keeps the symlink, and makes the directories below
  `tmp` and `refs` in the target. With a regular file at `state`, it exits 0 and
  keeps the file. A symlink at `objects/<xx>` fails each read of an object below
  it in the port, in each open mode, with `invalid format: objects/<xx>/<name>
  passes through a symlink; ostrya refuses a symlink in the repository`. The
  listing of the objects, the device and inode cache of `commit
  --link-checkout-speedup`, and the resolve of an abbreviated checksum fail with
  `invalid format: objects/<xx> passes through a symlink; ostrya refuses a
  symlink in the repository`. These reads also fail at an entry `objects/<xx>`
  that is not a directory, with `is not a directory` in place of the symlink
  text. With libostree 2026.4 on 2026-11-13, against a repository with an
  absolute symlink at the fan-out directory of its commit, `refs`, `rev-parse`,
  `ls`, `fsck`, `commit`, `checkout -U`, `pull-local --commit-metadata-only`,
  `summary -u`, `prune --refs-only`, `config set`, and `config get` exit 0 with
  the output of a repository with no symlink. The tool writes the new objects
  through the symlink. The port refuses the same symlink at each write below
  `objects/<xx>`, in `commit`, `pull-local`, and `static-delta apply`. The check
  of the presence of an object before its write fails with `invalid format:
  objects/<xx>/<name> passes through a symlink; ostrya refuses a symlink in the
  repository`. The publish of a transaction fails with `invalid format:
  objects/<xx> passes through a symlink; ostrya refuses a symlink in the
  repository`. `sign` and `fsck --add-tombstones` read the commit object below
  `objects/<xx>` before they write its `.commitmeta` or its `.tombstone-commit`.
  They fail at that read with `invalid format: objects/<xx>/<name> passes
  through a symlink; ostrya refuses a symlink in the repository`, where `<name>`
  is the commit object. `prune` fails at the listing of the objects, with or
  without tombstones, with the `objects/<xx>` text of the listing above. The
  library call `Repo::write_commit_detached_metadata` reads no object first, and
  fails at its write with `invalid format: objects/<xx> passes through a
  symlink; ostrya refuses a symlink in the repository`. An entry `objects/<xx>`
  that is not a directory fails these steps with `is not a directory` in place
  of the symlink text. The target of the symlink gets no file. `pull-local`
  refuses a symlink at `objects/<xx>` and at the path of an object of the source
  repository, in each open mode of the source, at the link and at the copy of
  the object. A symlink gives `invalid format: objects/<xx>/<name> passes
  through a symlink; ostrya refuses a symlink in the repository`. A FIFO, or
  another entry that is not a regular file where the source mode stores one,
  gives `invalid format: objects/<xx>/<name> is not a regular file`, and the
  copy does not wait for a writer. A symlink at the path of a metadata object,
  at a `.filez` object of an `archive` repository, or at a `.file` object of a
  `bare-user` repository fails each read of the object in the port, in each open
  mode, with `invalid format: objects/<xx>/<name> passes through a symlink;
  ostrya refuses a symlink in the repository`. In the `bare` and
  `bare-user-only` modes, the port reads a symlink at the path of a `.file`
  object as a symlink content object: it reads the target with `readlinkat` and
  does not follow it. A check of the checksum of that object, as `fsck` makes
  it, finds a mismatch. A FIFO at the path of an object fails each read in the
  port with `invalid format: objects/<xx>/<name> is not a
  regular file`, and the read does not wait for a writer. With libostree 2026.4
  on 2026-11-14, against repositories in the modes `archive`, `bare-user`, and
  `bare`, with an absolute symlink or a FIFO at the path of an object, the tool
  gives these results for `ls`, `ls -R`, `cat`, `fsck`, `checkout`, `checkout
  -U` (`bare-user` alone), `pull-local` into a new repository of the same mode,
  and `log`:

  - A symlink at a `.commit` or `.dirtree` object, in each mode: the tool
    follows the symlink, and each command exits 0.
  - A symlink at a `.filez` object: the tool follows the symlink, and each
    command exits 0.
  - A symlink at a `.file` object of `bare-user`: each command except `log`
    exits 1 with `Opening content object <checksum>: fgetxattr(user.ostreemeta):
    Bad file descriptor`. `log` exits 0.
  - A symlink at a `.file` object of `bare`: the tool reads the symlink as a
    symlink content object. `ls`, `ls -R`, `checkout`, and `pull-local` exit 0.
    `cat` exits 1 with `No such file or directory`. `fsck` exits 1 with
    `Corrupted file object; checksum expected=...`. `log` exits 0.
  - A FIFO at a `.filez` object: `ls`, `ls -R`, `cat`, `fsck`, and `checkout` do
    not end, and a timeout of 10 seconds stops them. `pull-local` and `log`
    exit 0.
  - A FIFO at a `.file` object of `bare-user` or `bare`: each command except
    `log` exits 1 with `Opening content object <checksum>: Not a regular file or
    symlink`. `log` exits 0.
  - A FIFO at a `.dirtree` object, in each mode: each command except `log` does
    not end. `log` exits 0.

  A symlink at `state` fails the read of the state of a commit in the port, with
  `invalid format: state/<checksum>.commitpartial passes through a symlink;
  ostrya refuses a symlink in the repository`. Each load of a commit reads its
  state, so `log`, `show`, `ls`, and the other commands that load a commit fail.
  With libostree 2026.4 on 2026-11-13, against a repository with an absolute
  symlink at `state`, the commands of the first list above exit 0, and
  `pull-local --commit-metadata-only` writes `state/<checksum>.commitpartial`
  through the symlink. A symlink at `state`, or an entry there that is not a
  directory, also fails each write and each removal of a marker in the port.
  `pull` and `pull-local` fail at the write of the first marker, before they
  stage an object of that commit, with `invalid format: state passes through a
  symlink; ostrya refuses a symlink in the repository` or `invalid format: state
  is not a directory`. `fsck` fails at the read of the first commit state,
  before it writes a marker. `prune` fails with the same text after its walk and
  before it removes a ref or an object, and a `--no-prune` run fails in the same
  way. The removal of the markers after a receive gives one warning with the
  text. A pull and `fsck` make `state` if it is absent. With libostree 2026.4 on
  2026-11-16, against a repository with an absolute symlink at `state` to a
  directory outside the repository, `fsck` writes the marker in the target of
  the symlink and exits 0. The port does not follow a symlink at the name of a
  marker and does not open a FIFO there. A pull and `fsck` keep each entry of
  any type at the name of a marker, and write nothing into it. The removal of a
  marker by a pull, a receive, and `prune` unlinks a symlink and a FIFO, and the
  target of a symlink stays. A directory at the name of a marker fails a pull
  with `Is a directory`, gives a warning in a receive, and stays in a prune.
  With libostree 2026.4 on 2026-11-16, `fsck` of the tool skips a commit whose
  marker opens for read, also through a symlink, so it writes over no marker. A
  dangling symlink at the name of the marker makes its `O_CREAT|O_EXCL` create
  fail with `EEXIST`, and the tool writes nothing and reports no error. A
  symlink at `tmp` or at `tmp/cache`, or an entry that is not a directory there,
  fails the begin of each transaction in the port, for example in `commit` and
  `pull-local`, with `invalid format: tmp passes through a symlink; ostrya
  refuses a symlink in the repository` or the same text for `tmp/cache`. A
  transaction makes `tmp` and `tmp/cache` if they are absent. With libostree
  2026.4 on 2026-11-13, against a repository with an absolute symlink at `tmp`,
  the commands of the first list above exit 0. A symlink at `tmp` or at
  `tmp/cache`, or an entry there that is not a directory, also fails each write
  of a `.commitmeta` outside a transaction and each write of a
  `.tombstone-commit` in the port. Examples are `sign`, `fsck --add-tombstones`,
  and `prune` with tombstones. The error is `invalid format: tmp passes through
  a symlink; ostrya refuses a symlink in the repository`, the same text for
  `tmp/cache`, or `invalid format: tmp is not a directory`. Each such write
  makes `tmp` and `tmp/cache` if they are absent. With libostree 2026.1 on
  2026-11-14, `ostree sign` with an absolute symlink at `tmp` exits 0 and writes
  the `.commitmeta`, in `bare-user` and in `archive`. Its temp file is in
  `objects/<xx>`, and it writes no file in the target of the symlink. With
  libostree 2026.4 on 2026-11-14, `ostree prune --delete-commit` with
  `core.tombstone-commits=true` and the same symlink exits 0 and writes the
  `.tombstone-commit`. Its temp file is in the target of the symlink. A target
  on another file system was not observed. A symlink at `tmp` or at `tmp/cache`,
  or an entry there that is not a directory, also fails each write of `config`,
  `summary`, `summary.sig`, a keyring of a remote, and a file under
  `extensions/ostrya/summary/` in the port, because each such write makes its
  temp file in `tmp/`. Examples are `summary -u`, `summary` with a positional
  key or `--keys-file`, a `--mirror` pull of each ref, `config set`, `remote
  add`, `remote delete`, and `remote gpg-import`. The error is the error of the
  writes above. Each such write makes `tmp` and `tmp/cache` if they are absent.
  The write of a marker by `fsck` also makes its temp file in `tmp/`, so it
  fails and makes the directories in the same way. With libostree 2026.4 on
  2026-11-13, against a repository with an absolute symlink at `tmp`,
  `summary -u` and `config set` exit 0. The port removes a staging directory and
  an aged directory of `tmp` with no entry into a mount. A mount point in such a
  tree stops the removal of that tree, and the mount point and its content stay.
  The reap of `tmp/` below states the divergence.

- A symlink at `refs` or at `refs/heads` fails the port, in each open mode. A
  read of a ref below it fails with `invalid format: <path> passes through a
  symlink; ostrya refuses a symlink in the repository`, where `<path>` is the
  path of the ref. A listing of `refs/heads` fails with the same text for `refs`
  or `refs/heads`. Examples are `refs`, `rev-parse`, `summary -u`, `fsck`,
  `prune --refs-only`, and `commit`, which reads its branch first. A ref write
  of the library below the symlink fails with `ref not writable: <name>: passes
  through an alias`. With libostree 2026.4 on 2026-11-13, against a repository
  with an absolute symlink at `refs` or at `refs/heads`, `refs`, `rev-parse`,
  `ls`, `fsck`, `commit`, `checkout -U`, `pull-local --commit-metadata-only`,
  `summary -u`, `prune --refs-only`, `config set`, and `config get` exit 0 with
  the output of a repository with no symlink. The tool writes the new ref
  through the symlink. A symlink at `refs/remotes/R` or at `refs/mirrors/ID`
  also fails the port, in each open mode, with the same text for the path of the
  ref or of the directory. The port writes nothing in the target of the symlink.
  With an absolute symlink at `refs/remotes/origin`, `refs`, `refs origin:`,
  `refs --list`, `rev-parse origin:main`, `fsck`, `prune --refs-only`, `refs
  --create=origin:new`, and `pull-local --commit-metadata-only` of `origin:main`
  exit 1. `summary -u` exits 0, because a summary lists no remote ref. With an
  absolute symlink at `refs/mirrors/ID`, `refs -c`, `rev-parse @ID:main`,
  `summary -u`, `fsck`, `prune --refs-only`, `refs --create=@ID:new`, and
  `pull-local --commit-metadata-only` of `@ID:main` exit 1. `refs -c
  --create=ID:new` exits 1 with `error: ref not writable: @ID:new: passes
  through an alias`. `refs` with no `-c` lists the local refs and exits 0. With
  libostree 2026.4 on 2026-11-16, against a repository with an absolute symlink
  at `refs/remotes/origin` that holds `main`, `refs` lists `test/main`, `refs
  origin:` lists `origin:main`, `refs --list` lists `test/main` alone, and
  `rev-parse origin:main` gives the commit, at exit 0. `summary -u`, `fsck`, and
  `prune --refs-only --depth=0` exit 0, and the prune deletes no object. `refs
  --create=origin:new` exits 0 and writes the new ref through the symlink.
  Against a repository with the collection id `org.example.Own` and an absolute
  symlink at `refs/mirrors/org.example.C` that holds `main`, `refs -c` lists
  `(org.example.Own, test/main)` alone, and does not list the mirror ref
  `(org.example.C, main)`. `summary -u`, `fsck`, and `prune --refs-only
  --depth=0` exit 0, and the prune deletes no object. `refs -c
  --create=org.example.C:new` exits 0 and writes the new ref through the
  symlink. `ostree pull-local` takes no `REMOTE:NAME` form and no `ID:NAME`
  form, so the probe gives no result for it.
  `../en/format/object-store-layout.md`, "Ref files", states the read of the
  port.

- An alias in `refs/` that breaks the alias rule of
  `../en/format/object-store-layout.md`, "Ref files", names no ref in the port.
  The rule refuses an absolute body, also one into `refs/`, and a body that
  resolves outside `refs/`. `refs`, `summary -u`, `fsck`, `prune`, and the other
  ref listings leave such an alias out, and `rev-parse` of its name exits 1 with
  `error: not a ref: <name>: is an alias whose target is not a relative path
  inside refs/`. So such an alias names no prune root and no fsck root, and
  `prune` can delete a commit that only such an alias names. `refs -A` lists the
  link. With libostree 2026.4 on 2026-11-13, the tool follows each of these four
  aliases in `refs/heads`: `absin -> <repo>/refs/heads/test/main`, `absout ->
  /var/tmp/p1probe/outside-ref`, `relroot -> ../../inrepo-ref`, and `relout ->
  ../../../outside-ref`. `refs` lists the four names, and `rev-parse` and `ls`
  resolve each name to the commit, at exit 0. `refs -A` prints an absolute body
  unchanged, and a relative body with no leading `../` components. `summary -u`
  writes each name as a ref of the summary, with the commit of its target.
  `pull-local` of each name exits 1 with the binding check of the commit,
  `Commit has no requested ref ‘<name>’ in ref binding metadata (‘test/main’)`.
  `refs --delete absout` removes the symlink and keeps its target.

- An alias whose target is an alias names no ref in the port, and the port
  writes no such alias. `refs -A --create=al2 al1`, where `al1` is an alias,
  exits 1 with `error: ref not writable: al2: targets an alias` and writes
  nothing. `Repo::set_ref_alias_immediate` and `UpdateGuard::set_ref_alias`
  refuse the same alias. An alias to an alias that a write from outside the port
  makes, and an alias to itself, are not in `refs`, in the summary of `summary
  -u`, and in the roots of `prune` and `fsck`. `rev-parse` of the name exits 1
  with `error: not a ref: <name>: is an alias to an alias`, and `refs -A` lists
  the link. With libostree 2026.4 on 2026-11-15, the tool gives these results:

  - `refs -A --create=al2 al1` exits 0 and writes `al2 -> al1`.
  - With `al1 -> test/main` and `al2 -> al1`, `refs` and `refs --list` list
    `al1`, `al2`, and `test/main`. `rev-parse al2` and `ls al2 /` resolve the
    chain to the commit of `test/main`, at exit 0. `summary -u` exits 0, and the
    summary lists `al1`, `al2`, and `test/main`, each with that commit.
    `pull-local` of `al2` exits 1 with `Commit has no requested ref ‘al2’ in ref
    binding metadata (‘test/main’)`, as for `al1`. `prune --refs-only` exits 0
    and removes nothing.
  - With `self -> self`, `refs`, `summary -u`, and `prune --refs-only` exit 1
    with `error: Listing refs: openat(self): Too many levels of symbolic links`,
    and `rev-parse self` exits 1 with `error: openat(refs/heads/self): Too many
    levels of symbolic links`. `refs -A` exits 0 and prints `self -> self`.

- The port reads 4096 bytes of a ref file at most. A larger ref file fails each
  read of it, and each listing that reads it, with `invalid format: <path> is
  larger than its cap of 4096 bytes` at exit 1. Examples are `rev-parse`,
  `refs`, `summary -u`, `fsck`, and `prune --refs-only`. A ref file of exactly
  4096 bytes reads. The cap bounds the memory of the read of a ref
  (`../../CLAUDE.md`, "Working conventions"). With libostree 2026.4 on
  2026-11-15, the tool reads a ref file of each size up to 16 MiB in reads of
  4096 bytes to the end of the file, and drops the white space at the end. So a
  ref file of 4097 bytes, or of 8192 bytes, that holds the 65-byte line and then
  newlines or spaces gives the commit in `rev-parse`, `refs`, `summary -u`,
  `fsck`, and `prune --refs-only`, at exit 0. A character other than white space
  after the line, also after byte 4096, makes `rev-parse` exit 1 with `error:
  Invalid rev <content>`, and `summary -u` and `fsck` exit 1 with an error that
  holds the whole content. `refs` lists the name and exits 0, and `prune
  --refs-only` exits 0 and reads no root from that ref.

- The port follows no symlink in `deltas/` and in `delta-indexes/`
  (`../en/format/object-store-layout.md`, "Static delta directories"). Each case
  below fails the port at exit 1 with `invalid format: <path> passes through a
  symlink; ostrya refuses a symlink in the repository`, where `<path>` is
  relative to the repository root:

  - A symlink at `deltas` or at `delta-indexes`, also a dangling one. This fails
    `static-delta list`, `reindex`, `reindex --to`, `indexes`, `generate`,
    `generate -n`, `delete`, `show` and `verify` of a delta name, `summary -u`,
    and the sweep of the deltas in `prune`. A full `prune` fails after its
    object sweep.
  - A symlink at the `superblock` of a delta, also a dangling one or a loop.
    This fails `list`, `reindex`, `summary -u`, the sweep of `prune`, `show` and
    `verify` of the name, and `generate -n`. It fails `reindex --to` only for a
    delta to the target of the call.
  - A symlink at the fanout directory that a command names: `delete`,
    `generate`, `generate -n`, and `show` and `verify` of the name. `reindex
    --to` fails for a symlink at the fanout directory of its index file.
  - A symlink at the delta directory that a command names: `generate`, `generate
    -n`, and `show` and `verify` of the name.
  - A symlink at a fanout directory of `delta-indexes/` in a full `reindex`. The
    port unlinks no file behind it.

  A file at `deltas` fails with `invalid format: deltas is not a directory`. The
  listings of the deltas and of the index files skip a symlink at a fanout
  directory or at a delta directory, as the tool does. `delete` removes a
  symlink at the delta path as the link, also a dangling one or a loop, keeps
  its target, and exits 0. `generate` replaces a symlink at `superblock` with a
  regular file and exits 0, as the tool does. The tool follows a symlink at
  `deltas`, and at the `superblock` and the fanout of a delta that a command
  names (`cli-behavior.md`, `static-delta`, "Delta selection" and `delete`). For
  a dangling symlink or a loop at the delta path, `delete` of the tool exits 1
  and keeps the link. These facts come from the tool, ostree 2026.4, on
  2026-11-15:

  - With a symlink at the fanout of a delta, `list` prints `(No static deltas)`.
    `show` exits 0 and `verify` reads the superblock, each through the link.
    `generate` writes the new part and superblock behind the link, and the link
    stays. `delete` removes the delta behind the link and keeps the link.
    `reindex --to` exits 0 and removes the index file of the target, because its
    scan finds no delta.
  - With a symlink to a regular file at `superblock`, `list` lists the delta,
    and `show` and `verify` read through the link. `generate` replaces the link
    with a regular file with `renameat`, and the target of the link does not
    change. `reindex --to` keeps the index file. `delete` unlinks the link,
    keeps its target, and removes the delta directory.
  - With a dangling symlink at `superblock`, `list` prints `(No static deltas)`.
    `show` exits 1 with `error: openat(deltas/<fanout>/<rest>/superblock): No
    such file or directory`. `verify` prints `Verification fails` and the same
    error at exit 1. `generate` replaces the link with a regular file, and
    writes nothing at the target of the link. `reindex --to` removes the index
    file, and the fanout stays empty. `delete` removes the delta directory with
    the link.
  - With a symlink at a fanout directory of `delta-indexes/`, to a directory
    that holds the index file of a delta and an index file of no delta,
    `indexes` prints `(No static deltas indexes)`. A full `reindex` exits 0. It
    reads the index file behind the link, writes nothing because the content is
    equal, and unlinks no file behind the link. In a fanout that is a directory,
    `reindex` unlinks each index file of no delta.

- The port opens `.lock`, `.update.lock`, and each staging lock file
  `tmp/staging-<boot-id>-XXXXXX-lock` with no follow. A symlink, a FIFO, a
  socket, a device, or a directory at `.lock` or at `.update.lock` fails the
  command at exit 1, and the entry stays. The error is `invalid format: <name>
  passes through a symlink; ostrya refuses a symlink in the repository` for a
  symlink, and `invalid format: <name> is not a regular file` for each other
  type. A FIFO, a socket, or a device that the process cannot open for write
  gives the I/O error `Permission denied` in place of `is not a regular file`,
  because the kernel checks the write access before the type. `<name>` is
  `.lock` or `.update.lock`. Under `[core] locking=false` the port does not open
  `.lock`, so an entry there does not fail a command.
  `../en/format/object-store-layout.md`, "Repository lock and staging", states
  the open. The test `commit_refuses_a_symlink_at_the_repository_lock` in
  `crates/ostrya-cli/tests/cli.rs` pins the error of `commit`. With libostree
  2026.4 on 2026-11-15, `commit` and `prune --refs-only` open `.lock` with one
  `openat` with `O_RDWR|O_CREAT|O_CLOEXEC` and the mode `0660`, with no
  `O_NOFOLLOW`, no `O_NONBLOCK`, and no `O_EXCL`. They lock it with
  `F_OFD_SETLK`. The results for each entry at `.lock` are:

  - A symlink to an outside regular file: the tool follows it, locks the target,
    and exits 0. The target keeps its bytes and its mtime.
  - A dangling symlink: the tool follows it, creates the target as an empty file
    with the mode `0660` reduced by the umask, locks it, and exits 0.
  - A FIFO: the open does not wait, the lock succeeds, and the tool exits 0. The
    FIFO stays.
  - A directory: the tool exits 1 with `error: Opening lock file <repo>/.lock
    failed: Is a directory`.
  - A socket: the tool exits 1 with `error: Opening lock file <repo>/.lock
    failed: No such device or address`.

  The tool opens a staging lock file with
  `O_RDWR|O_CREAT|O_NOCTTY|O_NOFOLLOW|O_CLOEXEC` and the mode `0600`, and locks
  it with `F_OFD_SETLK` and `F_WRLCK`. The tool never opens `.update.lock`.

- The global option `--remotes-config-dir=PATH` and the key `[ex-ostrya]
  remotes-config-dir` are port extensions. The tool has no such option and
  ignores the key. The `ostrya` command selects the remotes directory of a
  repository in this order: the option, the key, `/etc/ostree/remotes.d` when
  the repository is the system repository, and no remotes directory. The system
  repository is the directory of `/ostree/repo`, by device and inode, so a
  symlink to it and a bind mount of it also match. This is the rule of the tool
  (`cli-behavior.md`, `remote`, "The remotes directory"), so with no option and
  no key the port and the tool read one remotes directory. A relative PATH is
  relative to the current directory: the command makes it absolute before the
  open. A relative value of the key is relative to the repository directory, and
  the port refuses a relative value with a `..` component at each open. An
  absolute value with a `..` component opens. `ostrya init
  --remotes-config-dir=PATH` writes the key with the absolute form of PATH. The
  port refuses an empty PATH at exit 1 when it parses the command line. The
  option has no environment variable.

- `--remotes-config-dir` applies to the repository of the command alone. The
  source repository of `pull-local` and each `--localcache-repo` of `pull` and
  `pull-local` open with the key alone, with no option and no
  `/etc/ostree/remotes.d` default.

- `remote add` writes into the remotes directory when the value in effect of
  `[core] add-remotes-config-dir` is `true`. The default of the key is `false`.
  When `config` does not set the key, the port takes `true` for the system
  repository opened with no `--remotes-config-dir`, so `remote add` on
  `/ostree/repo` writes into `/etc/ostree/remotes.d`, as the tool does. With
  `--remotes-config-dir`, or with the key `[ex-ostrya] remotes-config-dir` on a
  repository that is not the system repository, `remote add` writes into
  `config` unless `config` sets `add-remotes-config-dir=true`. The tool reads
  neither the option nor the key, and writes the remote into `config` of each
  repository other than the system repository.

- At each open of a repository, the port reads the `.conf` files of its remotes
  directory. The port reads at most 1048576 bytes of each file, and refuses a
  larger file at the open. The tool reads a larger file: a file of 2,204,430
  bytes opens. The port refuses a file whose name or content is not valid UTF-8
  at the open. The tool opens a repository with a value that is not valid UTF-8,
  and fails only a command that reads that value. It skips a group whose name is
  not valid UTF-8 with no message.

- With no `--repo`, a current directory, an `OSTREE_REPO` path, or
  `/ostree/repo` whose open fails on its remotes directory does not open. The
  resolution then passes over it with no message, as it passes over a directory
  whose `config` does not parse. Examples are an empty `[ex-ostrya]
  remotes-config-dir`, a `.conf` file that is not a valid key file, and a remote
  name in two sources. With an explicit `--repo`, the command reports the error
  of the open. The rule also applies to `/etc/ostree/remotes.d` when the source
  is the system repository: `/ostree/repo`, or a current directory or an
  `OSTREE_REPO` path that is the system repository. If that directory fails the
  open, the resolution passes over the system repository, and with no other
  source the command reports `error: Command requires a --repo argument` at
  exit 1. With an explicit `--repo`, the tool reports the error of the open
  (`cli-behavior.md`, `remote`, "The remotes directory"). With no `--repo`, the
  tool also reports the error of the open. Observed on 2026-11-12 with `ostree`
  2026.1 and a `.conf` file in `/etc/ostree/remotes.d` that is not a valid key
  file: `remote list` reports `error: opening repo: Reloading remotes: Failed to
  parse /etc/ostree/remotes.d/a.conf:` and the reason at exit 1, with
  `/ostree/repo` as the third source, with the current directory at
  `/ostree/repo`, and with `OSTREE_REPO=/ostree/repo`. `ostree init` with no
  `--repo` reports the same error.

- A relative path of a key that names a file resolves against the repository
  root in the port, and against the remotes directory for a key of a `.conf`
  file. The keys are `gpgkeypath`, `verification-ENGINE-file`,
  `verification-spki-ca-file`, `verification-spki-intermediates-file`,
  `verification-spki-crl-file`, `tls-ca-path`, `tls-client-cert-path`,
  `tls-client-key-path`, and `push-token-file` of a remote, `gpgkeypath`,
  `verification-ENGINE-file`, `verification-spki-ca-file`,
  `verification-spki-intermediates-file`, and `verification-spki-crl-file` of a
  trust group, and `secret-key-file`, `certificate-chain-file`, and `crl-file`
  of a key group. The port refuses a relative path with a `..` component at the
  read of the key, with ``invalid format: [GROUP] KEY VALUE has a `..`
  component, which a relative path in a config cannot have``. It opens an
  absolute path with a `..` component. It opens each file with `O_NONBLOCK`, and
  a FIFO, a device, or a socket at the path fails the read with `is not a
  regular file` in the message. The read does not wait for a writer. A member of
  a `gpgkeypath` directory that the listing gives as a FIFO, a socket, a device,
  a symlink, or a directory is skipped with no open, as in the tool. The tool
  resolves a relative path of the TLS keys, of `gpgkeypath`, and of
  `verification-ed25519-file` against its working directory, and accepts a `..`
  component. A FIFO at a TLS path or at a `gpgkeypath` file entry blocks the
  pull of the tool, and with a writer the tool reads the keyring of `gpgkeypath`
  from the FIFO. A FIFO at `verification-ed25519-file` fails the pull of the
  tool at once (`cli-behavior.md`, "HTTP pull surface", "Paths of the remote
  keys"). The tool reads no `push-token-file`, no key of a key group, and no
  remotes directory that a repository names. The options `--push-token-file`,
  `--tls-ca-path`, `--tls-client-cert-path`, and `--tls-client-key-path` of
  `ostrya push` and `ostrya push-tree` are relative to the current directory:
  the command makes each one absolute before the library reads it, and a `..`
  component stays in the path.

- Every subcommand that opens a transaction reaps `tmp/`, in the port and in the
  tool. Both skip `cache`, and both remove an entry that is not a staging entry
  once its mtime is older than `tmp-expiry-secs`: a directory as a whole tree
  judged by its own mtime, and a symlink as the link itself.
  `../en/format/object-store-layout.md`, "Old entries in `tmp/`", states the
  tool's rule and the port's rule. `commit` over the same aged `tmp/` leaves the
  same entries on both sides (`commit_reaps_aged_tmp_entries_as_the_tool_does`
  in `crates/ostrya-cli/tests/cli.rs`). No matrix cell states the comparison,
  because `tmp/` carries no published state and the oracles read `objects/` and
  the refs tree. Six divergences stand:

  - The port exempts a `staging-*-lock` file from the age test, and it removes a
    staging directory with no lock file only once its age exceeds
    `tmp-expiry-secs`. The tool unlinks a held lock file that is older than
    `tmp-expiry-secs`, and the next transaction then removes the lockless
    staging directory at any age. The tool's rule removes the staging directory
    of a live transaction that runs longer than `tmp-expiry-secs`, and it can
    remove a directory that another process creates before its lock exists.
  - The port reaps at the start of a transaction, and the tool reaps at the end
    of each transaction, on a commit and on an abort. A run that opens one
    transaction therefore reaps before it writes in the port and after it writes
    in the tool. A repository handle of the port reaps at its first transaction
    start, and again at a later start when `min(tmp-expiry-secs, 300)` seconds
    have passed since its last reap. With `tmp-expiry-secs` of 0 or less, each
    start reaps. A process that runs many transactions on one handle, for
    example `ostrya serve`, therefore reaps less often than the tool.
  - The tool reuses a staging directory of the current boot whose lock it can
    take. The port creates a new staging directory for each transaction and
    reuses none. "P2", in the signing divergences, records what each leaves in
    `tmp/` after a run.
  - The port opens the lock file of a `staging-*` directory with no follow, and
    never creates it in the reap. A symlink, a FIFO, a socket, a device, or a
    directory at the lock name keeps the directory and the lock entry at any
    age, and the transaction begins. With libostree 2026.4 on 2026-11-15,
    `commit` over a staging directory of the current boot, new or two days old,
    gives these results:
    - A symlink to an outside regular file at the lock name: the tool exits 1
      with `error: Too many levels of symbolic links`, after the warning `Failed
      to auto-cleanup OSTree transaction: tmpdir cleanup: Cleaning up txn dir
      <name>: Too many levels of symbolic links`. The directory and the symlink
      stay, and the target keeps its bytes.
    - A FIFO at the lock name: the tool locks the FIFO, uses the directory for
      the commit, and then removes the directory, its old content, and the FIFO.
      It exits 0.
    - A directory at the lock name: the tool uses the directory `<name>-lock` as
      a staging directory with the lock file `<name>-lock-lock`, and then
      removes both. The directory `<name>` and its content stay. It exits 0.
  - The removal of a tree in the port does not go into a mount. A mount point in
    a staging directory or in an aged directory stops the removal of that tree,
    and the mount point and its content stay. The tool was not observed with a
    mount below `tmp/`.
  - The port skips an entry of `tmp/` whose name is not valid UTF-8, at any age.
    With libostree 2026.4 on 2026-11-15, `commit` removes an aged regular file
    and an aged directory with the name `\xffold`, as it removes an aged entry
    with an ASCII name. It keeps a regular file with the name `\xffnew` that is
    not aged. A directory with such a name that is not aged was not observed.

- The port creates the temp file of a ref write in `tmp/`, with the name
  `.ostrya-tmp-<pid>-XXXXXX`, and the tool creates it in the directory that
  holds the ref. The port syncs that file with `fsync`, and the tool with
  `fdatasync`. The sync of a ref write therefore reaches a file under `tmp/` in
  the port and a file under `refs/` in the tool
  (`commit_fsync_policy_controls_the_syscalls` in
  `crates/ostrya-cli/tests/cli.rs`). The port also creates the temp symlink of
  an alias write in `tmp/`, with the same name form. It writes each
  `.commitmeta` it does not stage, and each `.tombstone-commit`, through a named
  temp file `tmp/.ostrya-tmp-<pid>-XXXXXX`, and moves it over the target with
  one `renameat`. No published byte differs.

- The port creates the temp file of `summary`, `summary.sig`, and each file of
  an item summary in `tmp/`, with the name `.ostrya-tmp-<pid>-XXXXXX`. It runs
  `fsync` on each temp file, moves it to its name with one `renameat`, and runs
  `fsync` on the directory that holds the files after the last move. `summary
  -u` and `pull --mirror` write the files in this way
  (`summary_update_syncs_each_file_with_fsync` and
  `pull_mirror_disable_fsync_syncs_nothing` in
  `crates/ostrya-cli/tests/cli.rs`). In `summary -u`, the port writes and syncs
  the temp files first, then removes `summary.sig`, and then moves the files.
  The tool does these steps in another way. The observations below come from
  `strace` of the tool, libostree 2026.4, on 2026-11-15. No published byte
  differs.

  - `ostree summary -u`, with and without `--gpg-sign`, makes the staging
    directory `tmp/summary-XXXXXX`. For each file, it makes an `O_TMPFILE` file
    in that directory and runs `fdatasync` on it. It links the file at
    `tmp.XXXXXX` through `/proc/self/fd` and renames it to `summary` or
    `summary.sig` in the staging directory. Then it renames `summary` and then
    `summary.sig` into the repository root, and removes the staging directory.
    It runs `fsync` on no directory. Without a signature, it removes
    `summary.sig` from the root after the move of `summary`.
  - `ostree pull --mirror` makes an `O_TMPFILE` file in the repository root for
    `summary` and then for `summary.sig`. It links each file at `tmp.XXXXXX` in
    the root and renames it to its name. It runs no sync on these files. It runs
    one `syncfs` on the root after the move of `summary.sig`. It sets the mtime
    of each file to the `Last-Modified` time of the remote.

- The port creates the temp file of each part, `superblock`, and index file of
  the repository location in `tmp/`, with the name `.ostrya-tmp-<pid>-XXXXXX`.
  It sets the mode of the file, moves it to its name with one `renameat`, and,
  with `[core] fsync`, runs `fsync` on the file before the move and on the
  directory that holds it after the move. It also runs `fsync`, with `[core]
  fsync`, on the parent of each directory that it makes under `deltas/` and
  `delta-indexes/`, and on each directory from which it removes a delta file or
  an index file (`../en/format/object-store-layout.md`, "Static delta
  directories"). The tool writes these files in another way. The observations
  below come from `strace` of the tool, ostree 2026.4, on 2026-11-15, with no
  `[core] fsync` key in the config. No published byte differs.

  - `static-delta generate` takes no lock. It makes `deltas`, the fanout, and
    the delta directory with `mkdirat` and the mode 0775. For each part and then
    for the superblock, it opens an `O_TMPFILE` file with the mode 0600 in the
    delta directory, writes it, sets the mode 0644, links it at `tmp.XXXXXX` in
    the delta directory through `/proc/self/fd`, and renames it to its name. It
    runs no `fdatasync`, no `fsync`, and no `syncfs`, on a file or on a
    directory. Over an existing delta, it unlinks no old file. A `generate` that
    fails on an absent source commit leaves an empty delta directory. The
    scratch files of the diff are `O_TMPFILE` files in `/var/tmp`.
  - `static-delta reindex` takes the repository lock shared. It makes
    `delta-indexes` and each fanout with `mkdirat` and the mode 0775. For each
    index file, it opens an `O_TMPFILE` file in the fanout, writes it, sets the
    mode 0644, links it at `tmp.XXXXXX` in the fanout through `/proc/self/fd`,
    and renames it to its name. It runs `fdatasync` on the temp file only when a
    file with the name of the index file exists. It writes no file for an index
    file whose content does not change. It unlinks the index file of a target
    with no delta, and keeps the empty fanout. It runs `fsync` on no directory
    and runs no `syncfs`.

- The port syncs a `.commitmeta` that it does not stage, and a
  `.tombstone-commit`, by `[core] fsync`. With fsync on, it runs `fsync` on the
  temp file before the move, and on `objects/<xx>` after the move. When the
  write makes `objects/<xx>`, it also runs `fsync` on `objects/`. With
  `fsync=false`, it makes no sync call (`sign_syncs_the_commitmeta_with_fsync`
  in `crates/ostrya-cli/tests/cli.rs`). The tool syncs these files by another
  rule. The observations below come from `strace` of the tool on 2026-11-14,
  with the default config and with `core.fsync=false`, which gave the same
  calls.

  - `ostree sign` (libostree 2026.1, `bare-user` and `archive`) makes an
    `O_TMPFILE` file in `objects/<xx>`. It links the file at
    `objects/<xx>/tmp.XXXXXX` through `/proc/self/fd` and renames it over the
    `.commitmeta`. It runs `fdatasync` on the temp file when a `.commitmeta`
    exists, and no sync call when none exists. It runs `fsync` on no directory.
  - `ostree prune --delete-commit` and `ostree fsck --add-tombstones` (libostree
    2026.4, `bare-user`) make an `O_TMPFILE` file in `tmp/` and link it at the
    `.tombstone-commit` name through `/proc/self/fd`, with no rename. They make
    no sync call. When a `.tombstone-commit` exists, `prune` writes no file, and
    the existing file keeps its content and its mode. The port replaces the
    existing file with the 78-byte marker at `0644`.

- The port syncs the `.commitpartial` markers, and the directories of the
  removals of `prune` and of `fsck --delete`, by `[core] fsync` or by the
  `fsync` switch of the transaction of a pull. `--disable-fsync` and `[core]
  fsync=false` turn each of these syncs off
  (`../en/format/object-store-layout.md`, "Commit-state markers" and "Prune
  removal order").

  - `pull` and `pull-local` run `fsync` on `state/` after the create of each
    marker. The marker of a pull is empty, and the port syncs no content of it.
  - `fsck` writes the byte `f` of each marker to a named temp file in `tmp/`,
    runs `fsync` on the file, and moves it to the name of the marker, so a write
    that fails leaves no empty marker. It runs `fsync` on `state/` one time
    after the markers of the commits that miss an object, and one time after the
    markers of the commits with a broken attachment
    (`fsck_delete_syncs_state_and_the_fanout_with_fsync` in
    `crates/ostrya-cli/tests/cli.rs`).
  - `pull`, `pull-local`, and a receive run `fsync` on `state/` one time after
    the removal of their markers. Over corpus `C0`, a pull of one commit
    therefore makes two more sync calls in the port
    (`pull_fsync_switches_control_the_syscalls` and
    `pull_local_fsync_switches_control_the_syscalls` in
    `crates/ostrya-cli/tests/cli.rs`).
  - `prune` runs `fsync` one time on each `objects/<xx>` from which the content
    phase removed an object, at the end of that phase, and one time on `state/`
    after the leftover sweep unlinks a marker.
  - `fsck --delete` runs `fsync` on `objects/<xx>` after the unlink of each
    object. It writes the markers of the run before it unlinks the objects.
    `fsck --add-tombstones` runs `fsync` on `objects/<xx>` after the unlink of
    each commit that it deletes. On macOS with fsync on, it runs `fsync` one
    time on each `objects/<xx>` in which it unlinked a commit
    (`../en/format/object-store-layout.md`, "Prune removal order"). The
    observations below come from `strace` of the tool, libostree 2026.4, on
    2026-11-16.
  - `fsck` creates the marker with `openat(repo,
    "state/<checksum>.commitpartial",
    O_WRONLY|O_CREAT|O_EXCL|O_NOCTTY|O_CLOEXEC, 0644)` and writes the byte `f`.
    It makes no `state/` and runs no `fsync`, `fdatasync`, or `syncfs` on the
    marker, on `state/`, or on the root.
  - `fsck --delete` unlinks the corrupt object with `unlinkat(objects,
    "<xx>/<name>")` first, and then creates and writes the marker. It syncs no
    `objects/<xx>` and no `state/`.
  - `prune --refs-only` with no `[core] fsync` key runs no `fsync`, `fdatasync`,
    `syncfs`, or `sync_file_range`. For each commit that it deletes, it unlinks
    `state/<checksum>.commitpartial` with `unlinkat(repo, ...)`, which gives
    `ENOENT` for an absent marker, then the `.commitmeta`, and then the commit
    object.

- The port syncs each write of the remotes directory by `[core] fsync`. With
  fsync on, a write of a `.conf` file runs `fsync` on the temp file
  `<dir>/.ostrya-tmp-<pid>-XXXXXX` before the move, and on the remotes directory
  after the move. A removal of a `.conf` file runs `fsync` on the remotes
  directory after the unlink. The create of an absent remotes directory runs
  `fsync` on the parent of each directory that it makes. The port runs no
  `fdatasync` on these files. With `fsync=false`, it makes no sync call
  (`remote_add_into_the_remotes_dir_syncs_with_fsync` in
  `crates/ostrya-cli/tests/cli.rs`). The observations below come from `strace`
  of the tool, libostree 2026.1, on 2026-11-16, with the default config.

  - `remote add --force` of a remote of a regular `.conf` file runs `fsync` on
    the temp file, and syncs no directory.
  - `remote add --force` of a remote of a `.conf` file that is a symlink runs
    `fsync` on the target that it writes through the link, and syncs no
    directory.
  - `remote add` into an absent `/etc/ostree/remotes.d` makes `/etc/ostree` and
    `/etc/ostree/remotes.d` with `mkdir` and the mode `0777`, and creates the
    new `.conf` file in place with `O_CREAT|O_EXCL` and the mode `0666`. It runs
    no `fsync`, no `fdatasync`, and no `syncfs`.
  - `remote delete` unlinks the `.conf` file and the keyring of the repository,
    and makes no sync call.

- `init --mode=<mode>` rejects a mode it does not recognize with `error: Invalid
  mode '<mode>' in repository configuration` and exits 1, before writing
  anything to the target directory. Confirmed for an unknown string and for
  `bare-user-shared` and `bare-user-private`, the port's own extensions, which
  the tool does not accept as an `--mode` value at all (`--help` documents
  `bare`, `bare-user`, `bare-user-only`, `archive`; `archive-z2` and
  `bare-split-xattrs` are also accepted though undocumented in `--help`).

- The port refuses the mode `bare-split-xattrs`, and the tool accepts it. This
  is a divergence. `init --mode=bare-split-xattrs` refuses the value with
  `error: Invalid mode 'bare-split-xattrs' in repository configuration`, exits
  1, and writes nothing. A command on a repository whose `config` sets `[core]
  mode=bare-split-xattrs` refuses the repository when it opens it, with `error:
  opening repo: invalid format: unknown repository mode 'bare-split-xattrs'`,
  and exits 1. A local pull from such a source (`pull-local`, or `pull` of a
  `file://` remote) refuses it with `error: invalid format: unknown repository
  mode 'bare-split-xattrs'` and exits 1. Each open of the library refuses the
  same `config` (`ostrya_cli::cli::init_refuses_the_mode_bare_split_xattrs`,
  `ostrya_cli::cli::a_command_refuses_a_repository_of_the_mode_bare_split_xattrs`,
  `ostrya::repo::each_open_refuses_the_mode_bare_split_xattrs`).

- A subcommand that takes a nested subcommand (`static-delta`) reports a missing
  one with its own usage text and `error: No command specified`, exit 1, the
  same shape a bare `ostree` gets. That check comes before the repository check:
  `ostree static-delta --repo=<missing path>` reports the missing subcommand,
  not `opening repo`. The port matches this order and this text, for every
  combination of the global options.

- Options are not abbreviated. `--rep=PATH` fails with `error: Unknown option
  --rep=PATH`.

- Every subcommand accepts `-v/--verbose` and `--version`.

- An error goes to standard error with an `error: ` prefix, and the exit status
  is 1. Confirmed for a repository whose mode the tool rejects, and for a
  command-line syntax error (`error: Unknown option --rep=PATH`).

- A pipe with no reader on standard output. Observed with `ostree` 2026.1 on
  2026-12-04:

  - The reading options of `summary` and `remote summary`, the options
    `--list-metadata-keys`, `--print-metadata-key`,
    `--list-detached-metadata-keys`, and `--print-detached-metadata-key` of
    `show`, and `ls`, `refs`, `log`, `rev-parse`, and `show` with no metadata
    key option: the tool drops each write after the reader closes the pipe,
    writes nothing to standard error, and exits 0.
  - `cat` and `export`: the tool exits 1. `cat` writes `error: Error writing to
    file descriptor: Broken pipe`, and `export` writes `error: Write error`. The
    port also exits 1, with `error: i/o error: Broken pipe (os error 32)`.

  The port drops the writes and exits 0 in the reading options of `summary` and
  `remote summary`, and in the four metadata key options of `show`. `ls`,
  `refs`, `log`, `rev-parse`, and `show` with no metadata key option end with a
  panic at exit 101 in the port (`../roadmap.md`, "Gaps in the commands").

- `ostree --version` prints a multi-line block: a `libostree:` header, a
  `Version:` line, and a `Features:` list naming the C build's own options
  (`gpgme`, `selinux`, `libcurl`, and so on). The port's `--version` prints one
  line, `ostrya <version>`, and does not replicate the tool's block: the feature
  list names libostree's C build options, which the port does not share, so
  matching it byte for byte would not carry meaning.

- For every subcommand with a required positional (`checkout`, `export`, `diff`,
  `sign`, `pull`, `pull-local`), the tool checks for a resolvable repository
  before it checks that the positional was given: omitting both reports `error:
  Command requires a --repo argument`, the same as omitting only the repository.
  The port matches this order for `export`, `diff`, `sign`, `pull`, and
  `pull-local`: each subcommand's positional is optional at the argument-parsing
  layer and is checked only after the repository resolves, printing the tool's
  own message (`error: A COMMIT argument is required` for `export`; `error: REV
  must be specified` for `diff`; `error: Need a COMMIT to sign or verify` for
  `sign`; `error: REMOTE must be specified` for `pull`; `error: DESTINATION must
  be specified` for `pull-local` -- the tool's own message names DESTINATION
  there even though the missing positional is SRC_REPO, an observed quirk in the
  tool, not a transcription error here). `checkout` is deliberately left
  unfixed: its second positional, DESTINATION, is not simply required in the
  tool -- given a COMMIT but no DESTINATION and a resolvable repository, the
  tool succeeds and checks the commit out into a directory it names after the
  COMMIT argument in the current directory, rather than erroring. Reproducing
  that needs its own black-box observation and design pass (does the tool use
  the given revision string verbatim, or its resolved checksum; how is a ref
  name with slashes handled), so `checkout` reports clap's own missing-argument
  error at the argument-parsing layer, ahead of the repository check.

## Output formats

`cli-behavior.md`, "CLI output formats", records the output format, the error
text, and the exit status of each command that it lists. Its subsection "The
GVariant text form" records the text form that the reading commands share. The
cells of `m10-cli-behavior.matrix` compare the output of the port with the
output of the tool. This file records each difference in output at its command.

## Open work

`../roadmap.md`, "Commands of the ostree command that Ostrya does not carry",
lists the commands of "P3" that the port does not carry. An option that the port
does not carry by decision is not in a `Missing:` list. The text of its command
states it as a difference, as it states `remote add-cookie` and `remote refs
--cache-dir`.
