# Object store layout {#format-object-store-layout}

```
<repo>/
  config                          GKeyFile INI, repo root
  .lock                           repository lock file (advisory)
  .update.lock                    Ostrya-only update lock file (lazy)
  objects/<c0c1>/<c2..c63>.<ext>[z]   loose objects
  refs/heads/<ref>                local refs (ref may contain '/')
  refs/remotes/<remote>/<ref>     remote refs
  refs/mirrors/<collection>/<ref> collection refs (<collection>/ lazy)
  state/<checksum>.commitpartial  incomplete-commit markers
  tmp/                            staging (staging-<bootid>-XXXXXX + -lock), cache/
  tmp/.ostrya-tmp-<pid>-XXXXXX    Ostrya temp entry of a ref, an alias, a .commitmeta, a .tombstone-commit,
                                  config, summary, summary.sig, a keyring, a file of the summary of an item,
                                  a file of a static delta, a delta index file, or a commit-state marker
                                  of fsck
  tmp/cache/summaries/            summary cache
  extensions/                     reserved, created empty
  deltas/                         static deltas (lazy)
  delta-indexes/                  delta indexes (lazy)
  uncompressed-objects-cache/     archive checkout cache (lazy)
  summary                         (lazy)
  summary.sig                     (lazy)
```

Outside `bare-user-shared` mode, a create makes the root, `objects/`, `tmp/`,
`tmp/cache/`, `refs/`, `refs/heads/`, `refs/remotes/`, `refs/mirrors/`,
`state/`, and `extensions/`. It requests the mode 0775, and the umask reduces
this mode. The tool requests the same mode (libostree 2026.4, umask 0000, 0022,
and 0077). `config` gets 0644 at each umask.

The path of a loose object is `objects/<first 2 hex>/<remaining 62
hex>.<typestr>`, with the `z` suffix that [Repository modes and on-disk
storage](modes.md) states. The checksum must be exactly 64 hex characters.

Ostrya reads each loose object with one `openat2` relative to `objects/`, with
`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK`, in each open mode.
One `statx` on the open file then refuses each entry that is not a regular file,
with the message `<path> is not a regular file`. The open of a FIFO does not
wait for a writer. On macOS Ostrya uses other calls in place of `openat2` and
`statx` ([Opens, renames, removals, and syncs on
macOS](object-store-layout.md "Opens, renames, removals, and syncs on macOS")).
Three accesses of a `.file` object start in a different way:

- In the `bare-user-only` mode, a load of the object metadata starts with an
  `openat2` with `O_PATH` and `O_NOFOLLOW`, and one `statx` on that descriptor.
  For a symlink object, a second `openat2` of this type opens the symlink to
  read its target. Ostrya opens a regular file only to read its content or its
  fs-verity digest. It opens an entry of another type as a regular file, and
  that open refuses the entry.
- In the `bare` mode, and in the other loads in the `bare-user-only` mode, the
  `openat2` of a symlink object fails with `ELOOP`. Ostrya then opens the
  symlink with `O_PATH` and `O_NOFOLLOW` to read its target, and opens it again
  in the same way to get its status.
- An access that reads only the status of a `.file` object, and not its content,
  starts in one of two ways. These accesses start with an `openat2` with
  `O_PATH` and `O_NOFOLLOW`, and one `statx` on that descriptor: the count of
  the content bytes of a push, the compare of the device, the inode, and the
  mode in `checkout --union-identical`, the size read of `diff --stats`, the
  size read of a local pull in its source repository or a localcache repository,
  the size read of a fallback object when Ostrya makes a static delta, and the
  size and presence reads of a `prune --no-prune` run. A prune that removes
  objects, and the device and inode cache of a commit with
  `--link-checkout-speedup`, open `objects/<xx>` and then use one `statx` with
  `AT_SYMLINK_NOFOLLOW` on the name of the object. Each of these accesses gets
  the status of an entry of each type, except the count of a push. The count
  applies in the `bare` and `bare-user-only` modes, and in the `archive` mode
  when the push sends the stored `.filez`. In the `bare` and `bare-user-only`
  modes, it counts a symlink as 0 bytes. It opens an entry of another type as a
  regular file, and that open refuses the entry.

A symlink at `objects/<xx>`, or at the path of an object that the repository
mode stores as a regular file, fails the read with the message `<path> passes
through a symlink; ostrya refuses a symlink in the repository`. `<path>` is
relative to the repository root. In the `bare` and `bare-user-only` modes, a
symlink at the path of a `.file` object is a symlink content object. Ostrya
reads its target with `readlinkat` and does not follow it. A target of more than
4095 bytes fails the read.

The check of the presence of an object is one `openat2` of the object path with
`O_PATH` and `O_NOFOLLOW`. An entry of each type at the object path is present,
also a symlink. An absent `objects/<xx>` gives no object. A listing of
`objects/` reads each entry whose name is two hexadecimal characters as a
fan-out directory. A symlink there, or an entry that is not a directory, fails
these operations:

- the listing of the objects;
- the device and inode cache of a commit with `--link-checkout-speedup`;
- the resolve of an abbreviated checksum.

Ostrya writes each object relative to `objects/` by the same rule. A symlink at
`objects/<xx>`, or an entry there that is not a directory, fails the check of
the presence of an object before a write. The message is `objects/<xx>/<leaf>
passes through a symlink; ostrya refuses a symlink in the repository` or
`objects/<xx>/<leaf> is not a directory`.

The publish of a transaction moves each staged object into `objects/<xx>/` with
`renameat2` and `RENAME_NOREPLACE`. Where the file system refuses the flag, a
`linkat` puts the object in place, and an `unlinkat` then removes the staged
name. When the open of `objects/<xx>` for the move gives `ENOENT`, the publish
makes the directory and moves the object one more time. A symlink or an entry
that is not a directory at `objects/<xx>` fails the move with the message
`objects/<xx> passes through a symlink; ostrya refuses a symlink in the
repository` or `objects/<xx> is not a directory`. If `objects/` already holds
the object at the move, that object stays. This also applies when another writer
put it there after the check of the presence.

The object writes of a transaction thus need `renameat2` with `RENAME_NOREPLACE`
or `linkat` on the file system of the repository. The publish into
`objects/<xx>/` uses one of the two, and so does the move of a named temp file
or a temp symlink to its staging name ([Durability and
staging](write-path.md "Durability and staging")). On a file system with no
`RENAME_NOREPLACE` and no hard links, each object write fails with the errno of
the `linkat`.

Ostrya reads at most 134217728 bytes of a metadata object (`MAX_METADATA_SIZE`).
A larger object fails the read with the message `<path> is larger than its cap
of 134217728 bytes`, at the open and during a streamed read. A `bare-user`
symlink object holds its target and one NUL byte as content. Ostrya reads at
most 65536 bytes of this content, and a larger content fails the read with the
message `<path> is larger than its cap of 65536 bytes`.

## Opens, renames, removals, and syncs on macOS

The other sections of this chapter name the system calls of Ostrya on Linux. On
macOS, Ostrya uses these calls in their place:

- An open below a directory, which is one `openat2` with `RESOLVE_BENEATH` and
  `RESOLVE_NO_SYMLINKS` on Linux, is one `openat` with `O_NOFOLLOW_ANY` and
  `O_RESOLVE_BENEATH`. A symlink at a component gives `ELOOP`. A path that
  leaves the directory gives `EXDEV` from macOS 26.0, and `EACCES` on macOS 15.4
  to 15.6. From macOS 26.0 the kernel gives `ENOTCAPABLE`, and Ostrya gives it
  as `EXDEV`. Ostrya gives each other errno as it is. The errno on macOS 15.7 is
  not checked.
- The status of an open file, which is one `statx` on Linux, is one `fstat`.
- macOS has no `O_PATH`. Where Linux opens an entry with `O_PATH` and
  `O_NOFOLLOW`, Ostrya opens the parent directory of the entry and reads the
  status of the entry with one `fstatat` with `AT_SYMLINK_NOFOLLOW`.
- An open that refuses a mount point, which adds `RESOLVE_NO_XDEV` on Linux,
  compares the `st_dev` of the opened entry with the device of the directory. A
  different device gives `EXDEV`.
- A move that keeps an existing entry, which is `renameat2` with
  `RENAME_NOREPLACE` on Linux, is `renameatx_np` with `RENAME_EXCL`. A file
  system with no `RENAME_EXCL`, such as exFAT, gives `ENOTSUP`. Ostrya then puts
  the entry in place with `linkat`, as on a Linux file system that refuses
  `RENAME_NOREPLACE`.
- macOS has no `O_TMPFILE`, so each temp file that Linux opens with `O_TMPFILE`
  has a name `.ostrya-tmp-<pid>-XXXXXX`.
- A removal of a directory tree reads each directory again until a read finds no
  entry to remove. On macOS, `readdir` can skip an entry while the reader
  unlinks entries of the same directory.
- A flush of the drive cache, where Linux runs `syncfs`, is one `fcntl` with
  `F_FULLFSYNC` ([Durability and staging](write-path.md "Durability and
  staging")).
- A check of a stored name reads the name that the volume stores for an entry
  with one `getattrlistat` ([Ref name validation](object-store-layout.md "Ref
  name validation")). A check of the components of an open directory path is one
  `F_GETPATH` on the directory. If `F_GETPATH` fails, for a path longer than
  1024 bytes, each component costs one `getattrlistat`. An entry that is not a
  directory and that has a different stored name adds one read of its parent
  directory. An error of `getattrlistat` other than `ENOENT` also adds one read
  of the parent directory.

## Ref files

A ref file holds 64 lowercase hex characters and a single `\n` (65 bytes). Each
ref is an individual loose file, and the format has no packed-refs mechanism.
The refspec `remote:ref` maps to `refs/remotes/remote/ref`, and a bare `ref`
maps to `refs/heads/ref`. A NULL rev deletes the ref. An alias is a relative
symlink.

Ostrya reads each ref path with one `openat2` relative to the repository root,
with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK`. So the open of
a FIFO does not wait for a writer. One `statx` on the open file then checks the
type.

A symlink at a directory above the ref fails the read with the message `<path>
passes through a symlink; ostrya refuses a symlink in the repository`, where
`<path>` is the path of the ref. This includes a symlink at `refs`,
`refs/heads`, `refs/remotes/R`, and `refs/mirrors/ID`.

A listing of `refs/heads`, `refs/remotes`, or `refs/mirrors` fails in the same
way when `refs` or the listed directory is a symlink. A listing that opens
`refs/remotes/R` or `refs/mirrors/ID` by its name fails by the same rule. If an
entry directly in `refs/remotes` or `refs/mirrors` is a symlink, a listing of
that directory also fails. The message is `refs/remotes/R passes through a
symlink; ostrya refuses a symlink in the repository` or the same message for
`refs/mirrors/ID`. This applies to each listing of these directories: the ref
listings, `refs`, the summary, prune, and fsck. So when a ref is below such a
symlink, a prune and an fsck fail, and the prune deletes nothing.

Below that level, a listing reads a symlink entry as an alias, and never goes
into it. A prefix of a listing whose path passes through a symlink fails with
the message `<path> passes through a symlink; ostrya refuses a symlink in the
repository`. There `<path>` is the path of the prefix below the repository.

A ref file holds 4096 bytes at most. A larger file fails the read with the
message `<path> is larger than its cap of 4096 bytes`, in a resolve, in a
listing, and in the check of a ref write.

A read of one ref name, for example `rev-parse` or `Repo::resolve_ref_tip`,
gives no ref for an absent entry and for a path through a ref file. A directory,
a FIFO, a socket, or a device file at the path fails the read with `not a ref:
NAME: is not a regular file`. The read opens the path first, also at a FIFO, and
checks the type after the open. When the permissions refuse the open of a ref
file or of an alias target, the read fails with the error of the open.

A ref listing reads the type of each entry before the open, and it does not open
a FIFO, a socket, or a device file. So the listing leaves out such an entry also
when the permissions refuse its open.

An alias is a symlink in `refs/`. Ostrya reads the body of the link with
`readlinkat`, and never follows the link through the file system. The body
resolves against the directory of the alias by name. The alias rule:

- The body is a relative path. It resolves to a path below `refs/`. A `..` that
  leaves `refs/`, an empty component, and a component that starts with `.` break
  the rule.
- No component of the target path is a symlink.
- The target is a regular file. Ostrya reads the type of the target with an
  `lstat` before its open, so no read opens a FIFO, a socket, or a device
  through an alias.
- The target is not an alias. An alias to itself is an alias to an alias.

An alias whose target is absent, or whose target path passes through a ref file,
names no ref. An alias that breaks the rule also names no ref. The ref listings,
`refs`, the summary, the archive view, prune, and fsck leave it out. A read of
its name fails with `not a ref: NAME: REASON`. The reasons are:

- `is an alias whose target is not a relative path inside refs/`;
- `is an alias whose target passes through a symlink`;
- `is an alias to an entry that is not a regular file`;
- `is an alias to an alias`.

So an alias to a path outside the repository or outside `refs/` names no prune
root and no fsck root. A prune can delete a commit that only such an alias
names. Only a write from outside Ostrya makes such an alias.

An alias write (`Repo::set_ref_alias_immediate`, `UpdateGuard::set_ref_alias`,
`refs -A --create`) reads the type of the target with one `lstat` under the
update lock. It refuses an alias whose target is an alias, or is the alias
itself, with `Error::RefNotWritable`, reason `targets an alias`. A symlink above
the target gives the reason `passes through an alias`. An absent target is
allowed. The check reads the new alias alone. An alias write over a ref file
that other aliases name makes these aliases name an alias. These aliases then
name no ref.

A remote ref `refs/remotes/R/REF` belongs to the collection that the
`collection-id` of the remote `R` names. Ostrya lists it under that id in the
collection ref listing and in `refs -c` alone, and never under the `[core]
collection-id` of the repository. The `@ID:REF` resolve,
`Repo::list_collection_refs_in`, the summary, and the pulls do not take a ref
under `refs/remotes` as a ref of a collection.

Both implementations write the 64 lowercase hex characters, and Ostrya reads a
ref file in either case. Only an out-of-band write puts other content in a ref
file.

When the tool writes a ref at the path of an alias, it replaces the alias
symlink with a regular ref file. The alias target stays unchanged. The tool
renames a new temp file over the ref name, and the rename replaces the symlink
at that name. Example: `refs/heads/foo` is a relative symlink to the sibling
`bar`. A commit onto `foo`, or `ostree refs --create --force` on it, makes
`refs/heads/foo` a 65-byte regular file that holds the new checksum.
`refs/heads/bar` keeps its old checksum. The tool writes a ref below an alias to
a directory through the link.

Ostrya refuses a ref write or a ref removal at the path of an alias with
`Error::RefNotWritable`, reason `names an alias`, and changes no ref. It refuses
a ref write, a ref removal, or an alias write below a symlink with the reason
`passes through an alias`. A symlink at each directory from `refs/` down counts.

## Ref name validation

A ref name is one or more `/`-separated components. A component is not empty and
does not begin with `-` or `.`. It holds only ASCII alphanumerics, `-`, `.`,
`_`, and the non-ASCII characters that this section states. One optional `:`
separates a remote name from the ref name, and a second `:` is invalid. The
remote is one component and follows the rule of a component.

The tool accepts `a-b`, `a.b`, `a_b`, `a..b`, `a.`, `0ab`, and `té`, and the
remotes of `é:main`, `o.:main`, and `_o:main`. It refuses these names with
`error: Invalid refspec <name>` and exit 1:

- a component that holds a space or one of ``! " # $ % & ' ( ) * + , ; < = > ? @
  [ \ ] ^ ` { | } ~``;
- a component that starts with `-`, `.`, `~`, or `+`: `-a`, `.a`, `~a`, `+a`;
- an empty component (`a//b`, `/a`, `a/`), and a second `:` (`a:b:c`);
- the remotes of `o r:main`, `o*:main`, `-o:main`, `.o:main`, `o~:main`, and
  `a/b:x`.

Ostrya applies the same rule to the remote and to the name part of every ref
name and refspec. It refuses an empty name and a name part with a `:`.

The collection id rule is the rule of the tool. A collection id is two or more
elements separated by `.`. Each element starts with an ASCII letter or `_`, and
continues with ASCII letters, ASCII digits, or `_`. The ref store takes a
collection id that passes this rule and is at most 255 bytes. The id is one name
under `refs/mirrors/`, and a file system takes a name of 255 bytes at most. A
write or a read of a collection ref with another id fails with `InvalidRefspec`,
which holds `@<id>:<name>`, and writes nothing.

A directory under `refs/mirrors/` whose name fails the collection id rule stays
in the repository. Prune and the ref writers of Ostrya do not change it. `ostrya
refs --delete -c` refuses a ref under it. Only a manual removal, for example
with `rm`, removes it.

For non-ASCII characters, the tool accepts letters, numbers, nonspacing
combining marks (Unicode category Mn), and non-ASCII connector punctuation
(category Pc). It refuses controls, spaces, format characters, symbols, other
punctuation, private use characters, `U+FFFD`, and emoji. It also refuses
spacing combining marks (category Mc), enclosing marks (category Me), circled
and enclosed letters, and characters that its Unicode tables do not hold.
`U+00E9`, `U+00B5`, `U+02D0`, `U+4E2D`, `U+00B2`, `U+2160`, `U+0660`, `U+00AA`,
`U+00BA`, and `U+00BC` are accepted. `U+0080`, `U+0085`, `U+00A0`, `U+00AD`,
`U+00D7`, `U+2013`, `U+200B`, `U+20AC`, `U+FEFF`, `U+E000`, `U+1F600`, and
`U+FFFD` are refused.

Ostrya accepts a non-ASCII character if `char::is_alphanumeric` is true for it,
except for 571 of these characters. The 571 characters are spacing combining
marks, circled and enclosed letters, and letters outside the Unicode tables of
the tool. Ostrya refuses each other non-ASCII character. Ostrya reads a name as
UTF-8. Both implementations refuse an argument that is not valid UTF-8 with exit
1 and write no ref. Ostrya refuses it when it decodes the arguments.

Both implementations report a refused name as `error: Invalid refspec <refspec>`
and exit 1. This applies at each site that takes a name: a revision, a NEWREF,
and the `-b` branch of a commit. The message holds the refspec as given, with
its `<remote>:` or `<collection-id>:` prefix, and without a trailing run of `^`.
So `rev-parse a/../b^` and `rev-parse a/../b` report the same line. At the
target of `refs -A --create`, an existence check comes before the rule. There a
refused name is reported as a name that no ref holds.

A name that passes the rule also names a path below `refs/`. An implementation
opens that path where it resolves or writes the name:

- `rev-parse <name>`;
- `cat <name> PATH`;
- the positional revision of `refs --create`;
- `refs --create=<name>`;
- `refs -A --create=<name>`.

If the path runs through a ref file, both implementations exit 1 and write no
ref. Ostrya reports `error: i/o error: Not a directory (os error 20)` at each
site. If the name names a directory under `refs/`, Ostrya refuses it at each
site with `error: i/o error: Is a directory (os error 21)` and writes nothing.

`refs --delete` leaves an empty directory behind in both implementations when it
removes the last ref of a directory.

Two names that differ only in letter case, or only in Unicode normalization, are
two refs, and each one passes the rule. A file system that does not tell apart
such names, such as APFS by default on macOS, keeps them in one entry. On such a
file system Ostrya refuses a write or a removal of a ref or an alias if a
directory on the path of the name, or the ref entry itself, exists with a stored
name that differs from the component of the name. The error is `ref not
writable: <name>: collides with the existing entry <path>: the file system does
not tell apart names that differ only in letter case or in Unicode
normalization`, where `<path>` is the existing entry relative to the repository.
A write writes no ref and makes no directory below that entry. A removal makes
the check only if the lookup of the ref finds an entry, and then removes no
file. The removal of an absent ref removes nothing and gives no error, also if a
directory on its path has a stored name that differs. The other checks of the
path come first. For example, with the ref `Foo`, `commit -b foo/bar` gives
`passes through a file`, `refs --create=Foo/x` gives
`refs/heads/Foo is not a directory`, and an alias at `foo` gives `names an
alias`. A removal of the ref `foo` through the Ostrya library, with the ref
`Foo`, gives the same error. `ostrya refs --delete foo` selects the refs that
start with `foo` byte for byte, so it finds no ref and removes nothing.

A read makes no check of the stored name. On such a file system, a read by a
name that differs from the stored name only in letter case or in Unicode
normalization reads the stored ref. With the ref `Foo` on APFS, `rev-parse foo`
prints the commit of `Foo`, and `refs --create=foo` fails with `--create
specified but ref foo already exists`.

On such a file system Ostrya checks the names of each ref of a transaction
before it writes or removes the first ref. A ref that collides with an existing
entry thus fails the transaction, and the transaction changes no ref. A
transaction can remove the ref `Foo` and then write the ref `foo`. The check
reads the refs as they are before the transaction, and does not compare the refs
of one transaction with each other. Thus the write or the removal of a ref can
find an entry that an earlier ref of the transaction wrote, for example the ref
`foo` after the ref `Foo`. That write or removal then fails, and the refs that
the transaction wrote or removed before that ref stay.

The trusted keyring of a remote, `<remote>.trustedkeys.gpg` at the repository
root, gets the same check of its stored name on such a file system. The keyrings
of the remotes `origin` and `Origin` are one entry there. A read and an import
of the keyring of `Origin` refuse the file `origin.trustedkeys.gpg`, and a
removal of that keyring removes nothing. [GPG](signing.md "GPG") gives the
rules.

A file system that stores each name in one Unicode normalization, such as HFS+,
stores a composed name in the decomposed form. On such a file system Ostrya
compares the stored name of each directory and ref entry that a write makes with
the component of the name. A different name makes Ostrya remove the new entry
and refuse the write with `ref not writable: <name>: is stored as <path>:
the file system stores the name in another form, so the write removes the new
entry`. For example, on HFS+ a write of a ref whose name is the composed
character U+AC00 fails, and a write of a ref whose name is its decomposed form
U+1100 U+1161 succeeds. Ostrya makes this check at the write of each ref, so the
refs that a transaction wrote before the refused ref stay. On Linux Ostrya makes
neither check.

## Revision syntax

A revision names a commit in six ways:

- a 64-character lowercase hex checksum;
- an abbreviated checksum ([Abbreviated
  checksums](object-store-layout.md "Abbreviated checksums"));
- a refspec;
- a collection ref `@ID:NAME`, which is an Ostrya extension;
- one of these four, followed by one or more `^` characters;
- a revision chain: one of these five, followed by one or more entries, each
  with `#` before it. The revision chain is an Ostrya extension.

Ostrya reads `@ID:NAME` as the ref `NAME` of the collection `ID`:
`refs/mirrors/ID/NAME`, or `refs/heads/NAME` when `ID` is the `[core]
collection-id` of the repository. So `@ID:NAME` and `NAME` name the same ref in
a repository whose collection id is `ID`. The text after `@` splits at its first
`:`. `ID` follows the collection id rule, and `NAME` follows the ref-name rule
([Ref name validation](object-store-layout.md "Ref name validation")). The
ref-name rule refuses `@`, so no refspec starts with `@`. Thus the form gives a
new meaning to no refspec. An error of Ostrya names a collection ref as
`@ID:NAME`.

Each `^` steps one generation back along the `parent` field of the commit. A
walk past a root commit reports `error: Commit <checksum> has no parent` and
exits 1.

A revision chain splits at its first `#`. The part before it is the base, a
revision of the other five forms. Each later `#` starts one more entry. Each
entry is the name of an attachment in field 2 of the commit before it ([Related
commits](extensions/related-commits.md)), and selects the commit of that
attachment. The name of the attachment must be equal to the entry, byte for
byte. An entry follows the ref-name rule, so Ostrya refuses an empty entry and
an entry with `^` after it. If no attachment, or more than one attachment, of a
commit has the name of the entry, the resolution fails. The commits before the
final commit can be partial. The ref-name rule refuses `#`, so no refspec holds
`#`, and the form gives a new meaning to no refspec. The `ostree` command
reports `error: Invalid refspec <rev>` for each revision that holds `#`. The
line names the revision without its trailing `^` characters, so `ostree
rev-parse 'main#x^'` reports `error: Invalid refspec main#x`. A pull operand of
Ostrya also takes entries: a ref, a collection ref, or a commit operand, then
entries with `#` before each. A pull with `--commit-metadata-only` fetches the
commit objects of the path alone, and a pull without it also fetches the final
commit complete ([ostrya-pull(1)](../man/ostrya-pull.1.md)).

`~N` and `^N` are not revision syntax. `ostree rev-parse test/main~1` and
`test/main^2` each report `error: Invalid refspec <rev>`. The ref-name rule
refuses `~` and `^` inside a name, so Ostrya reads the whole revision as a
refspec and reports the same line. This applies at `rev-parse`, at `cat`, and at
the positional of `refs --create`. A checksum with either suffix takes the same
path, because the name holds more than 64 characters. Both implementations exit
1 and write nothing.

The case of the 64 characters is part of the rule. A name is a checksum in
lowercase hex alone, and one uppercase character makes it a ref name. So both
implementations report `error: Refspec '<rev>' not found` for `rev-parse
<UPPER>`, `cat <UPPER> PATH`, `checkout <UPPER> DEST`, and `rev-parse <UPPER>^`,
where the same 64 characters in lowercase resolve. A name that holds one
uppercase character reads as the all-uppercase name does. The positional
revision of `refs --create` reports the same not-found line, so `refs
--create=fresh <UPPER>` writes nothing. Three sites of `refs` apply the case
rule in their own way:

- The existence check of `refs --create=NEWREF` resolves NEWREF. A NEWREF of 64
  lowercase hex characters is a checksum and reports `error: --create specified
  but ref <NEWREF> already exists`, whether or not the store holds that commit.
  A NEWREF that prefixes a commit reports the same line. An uppercase NEWREF is
  a free ref name, and the write lands at `refs/heads/<NEWREF>`. A revision of
  that name then resolves through the ref file. `refs -A --create` records an
  alias to it, and `refs --delete` guards it under the name that the alias body
  holds.
- `refs -A --create` takes a ref name. A lowercase 64-character target reports
  `error: Cannot create alias to non-existent ref: <rev>`, and a hex prefix
  reports `error: Cannot create alias to non-existent ref: <prefix>`.
- A `PREFIX` argument is matched and not resolved, so neither case of a
  64-character name matches a ref there.

A revision resolves whether or not the store holds the commit that it names. An
absent commit is reported where the commit is read: at `cat`, `checkout`, and
`export`. A revision with a `^` suffix also reads it, because the walk loads the
base commit. Both implementations exit 1 and write nothing there.

These sites take a checksum, do not read the commit, and accept an absent one at
exit 0:

- `rev-parse <checksum>` prints it.
- The positional revision of `refs --create` writes a ref file that holds it.
- `commit --parent=<checksum>` writes a commit that names it.

So a ref that points at an absent commit can come from either CLI. A revision
read through that ref fails at the same sites as the checksum. The tool reports
`error: No such metadata object <checksum>.commit`, and Ostrya reports `error:
object not found: Commit <checksum>`.

## Abbreviated checksums

An abbreviated checksum is a run of one to 63 lowercase hex characters. It names
the one commit object whose checksum starts with it. Both implementations
resolve it by one rule:

- The match set holds commit objects alone. A prefix that only a dirtree, a
  dirmeta, or a file object carries matches nothing and takes the refspec path.
  Such an object does not stop a commit with the same prefix from resolving.
- If exactly one commit matches, the prefix resolves to it, at each length from
  one character to 63.
- If more than one commit matches, the prefix reports `error: Refspec <prefix>
  not unique` at exit 1, with the prefix unquoted. The failure stands at each
  site that takes the revision, `commit -b` included. A following `^` reports
  the same line, because nothing resolved to walk back from.
- The scan comes before the ref store. A ref name that prefixes a commit
  resolves to that commit, and the target of the ref is not read. The ambiguous
  case also stops at the scan.
- A prefix that no commit carries goes to the ref store. So a hex name is an
  ordinary ref name while no commit begins with it. `refs --create=dddd <rev>`
  writes such a ref, and `rev-parse dddd` reads it back.
- One uppercase character makes the name a refspec, so `rev-parse
  <UPPER-PREFIX>` reports the not-found line.

The rule starts at one character. Ostrya refuses the empty name in every
repository with `error: Invalid refspec `.

## Branch names no revision reaches

`commit -b` refuses a branch name of 64 lowercase hex characters with `error:
Rev name '<name>' looks like a checksum`, and names the branch as given. Each
site that takes a revision reads a ref of that shape as a checksum, so no
revision reaches the commit behind it. The guard refuses this one shape. A name
one character shorter or longer is written. A name of that length with a
character outside the hex class, in uppercase, or with a single uppercase
character is written too.

The refusal runs at the ref write, so a fault before it is reported first. An
unresolvable `--parent` and a tree path that does not open each end the
invocation, in the words of each implementation. `--orphan` keeps the refusal in
both implementations, because `-b` also writes the ref under it.

Both implementations write a branch whose name prefixes a commit, and no
revision reaches that ref. The guard does not cover this shape, because what a
hex name hides depends on the commits that the store holds at that time. A guard
for this shape must refuse a name that is free now, because the next commit can
hide it. The implicit parent of `commit -b BRANCH` is what BRANCH resolves to as
a revision. So each commit onto such a branch takes the prefixed commit as its
parent.

A branch name that ends in `^` is the second hidden shape. Resolution reads the
suffix as ancestry, so no revision reaches the commit that a ref of that name
holds. The ref-name rule refuses every name that holds a `^`. Both
implementations refuse `a^b` as a ref name, whatever the store holds, and report
`error: Invalid refspec a^b`.

Ostrya refuses a branch name that ends in `^` with `error: Invalid refspec
<name>`, the message it gives that shape at `refs --create`. It refuses at the
ref write, after it reads the tree. So a tree error, such as a path that does
not open, can come first. A branch name that the rule refuses is not read as the
implicit parent. Ostrya thus refuses the name after it writes the commit, and it
aborts the transaction.

A push guards the checksum shape at each site where it writes a commit to a
target ref:

- `push` refuses a `DST` of that shape after a `SRC` with `error: Invalid
  refspec <name>` before the transport starts. `push --onto` refuses a branch or
  a `--tag` of that shape with the same error.
- `push-tree` refuses a branch of `--onto` or a `--tag` of that shape with
  `error: Rev name '<name>' looks like a checksum`.
- `send --one-way` refuses a `DST` of that shape after a `SRC` with `error:
  Invalid refspec <name>`, also with `--remote`, before it writes a byte.
- `commit --tag` refuses a tag of that shape with `error: Rev name '<name>'
  looks like a checksum` before it takes the repository lock.
- In the library, `Repo::push`, `Repo::push_onto`, `Repo::export_stream`, and
  `push_tree` refuse the name before they send a byte.
- Each push to a server or to a bucket repository maps each ref that it writes
  to the collection id of the destination, then refuses a local name of that
  shape. So it also refuses `@OWN:<name>`, where `OWN` is the collection id of
  the destination, because the destination keeps that ref at
  `refs/heads/<name>`. A push over a session reads `OWN` from `HelloReply` and
  refuses the ref before it offers an object. `push` gives `error: Invalid
  refspec @OWN:<name>`. `push --onto` and `push-tree` give `error: invalid
  input: branch '@OWN:<name>' is 64 hex characters, which a revision reads as a
  commit checksum`, or `tag` for a tag. A push to a bucket repository reads
  `OWN` from the `config` of the bucket and refuses the ref before its first
  upload, with the same errors.
- The server of a push session or of a one-way stream refuses an update that
  writes a commit to such a ref at `Commit` ([Commit and
  CommitReply](extensions/push-session.md "Commit and CommitReply")). It refuses
  a server commit whose branch or tag has that shape with `invalid-ref`.

`Hello` names the refs of a session and does not tell a write from a delete, so
the server does not check the shape at `Hello`. The client passes a push delete
(`:<name>`) of a ref of that shape. Check 1 of [Commit and
CommitReply](extensions/push-session.md "Commit and CommitReply") states the
server side.

A remote ref `REMOTE:<name>` and a collection ref `@ID:<name>` are not 64
characters, so a revision reads each as a ref. The guard of a push site does not
apply to a remote ref, or to a collection ref of an id other than the collection
id of the destination. A `send --one-way` stream and `Repo::export_stream` do
not know the collection id of the receiver, so they take each collection ref.
The receiver refuses `@OWN:<name>` at `Commit`. Ref reads, local ref deletes,
pull, and prune do not apply the guard.

A ref of either hidden shape can arrive in these ways:

- a direct ref write of the library: `Transaction::set_ref`,
  `Transaction::set_ref_expecting`, and `Repo::set_ref_immediate` write both
  shapes;
- a pull of every ref of a source that holds a ref of the checksum shape, which
  Ostrya copies;
- an out-of-band write into `refs/`.

Over a ref of the checksum shape, the tool lists the ref and its `fsck`
validates it. Its `prune --refs-only` reads the commit of the ref as reachable
and keeps it. Ostrya enumerates a ref of either shape.

## Ref durability

The tool writes a ref in one sequence for `refs --create` and for the ref write
of a commit. It creates a temp file in the directory that holds the ref, runs
`fdatasync` on it, and runs `renameat` over the ref name. It syncs no directory.
This includes the parent of the ref, `refs/heads`, and the repository root.
`fsync=false` removes the `fdatasync` and keeps the rename. An alias write
(`refs -A --create`) runs `symlinkat` into `<repo>/tmp` and `renameat` over the
ref name, with no sync. `refs --delete` runs `unlinkat` alone.

Ostrya creates the temp file of a ref write, and the symlink of an alias write,
in `<repo>/tmp`, with the name `.ostrya-tmp-<pid>-XXXXXX`. Each of these writes,
also a ref write at the commit of a transaction, uses the `tmp/` that the
repository handle opened at its first write. If `<repo>/tmp` is absent, the
handle creates it.

Ostrya sets the mode `0644` of the temp file of a ref write, and then runs
`fsync` on it, so the sync covers the mode. It opens the directory that holds
the ref with no symlink followed, and renames the temp entry over the ref name
relative to that directory. So the rename never goes through a symlink. Then it
runs `fsync` on the directory that holds the ref. A ref removal does not use
`tmp/`. It unlinks the ref relative to the directory that holds it, and Ostrya
runs the same directory `fsync` after it.

A ref listing reads every entry under `refs/`, so Ostrya keeps no temp entry
there. If `<repo>/tmp` is on a different filesystem from the ref, the rename
fails with `EXDEV`. The write then fails, Ostrya removes the temp entry, and the
ref stays unchanged.

A ref name with a `/` can make the write create directories. A `mkdirat` records
a name in the directory where it is called, so for a created
`refs/heads/deep/nest` the directory to sync is `refs/heads/deep`. Ostrya
creates the directories from the top down. When it creates a directory, it runs
`fsync` at once on the directory that holds it. After the rename, it runs
`fsync` on the directory that holds the ref. If `refs/` is absent, the write
creates it with `heads`, `remotes`, and `mirrors`, and syncs the repository root
and `refs/`. A file or a symlink at a component of the path fails the write.

A crash part way through can leave an empty directory below `refs/`. It never
leaves a directory entry that names a directory whose own entry is not recorded,
and it loses no ref and changes no ref. The write does not sync a directory that
it found in place, unless that directory holds an entry that the write created.
The name of a directory found in place is already durable.

A write whose parent directories all exist, such as a single-component local
ref, creates no directory. The first ref of a remote creates
`refs/remotes/<remote>`, and the first ref of a collection creates
`refs/mirrors/<collection>`. A ref write runs one directory sync plus one for
each directory that it created.

A transaction that writes several refs renames every ref file first. Then,
before its commit returns, it runs `fsync` once on each directory that gained or
lost a ref name, deepest first. So two refs in one directory share one sync.
Each directory that a ref write creates gets the sync of its parent at once, so
two new directories under one parent sync that parent two times. Each ref file
gets `fsync` before its rename. The objects and the detached metadata that the
refs name are durable before the first rename. So the order guarantee is the
same as for one ref.

On macOS a plain `fsync` leaves the data in the drive cache ([Durability and
staging](write-path.md "Durability and staging")). With fsync on, Ostrya runs
one full fsync (`F_FULLFSYNC`) after the last directory sync of each of these
operations: a ref write, a ref removal, an alias write, an alias removal, the
release of an update guard, and the removal of weak refs by a prune. A
transaction that puts an object in `objects/` or writes detached metadata also
runs one full fsync before its first ref rename. An object that is already in
`objects/` gets no full fsync before that rename ([Durability and
staging](write-path.md "Durability and staging")). A crash before the full fsync
can keep the new ref name while the content of the ref file is not yet on the
media.

`fsync=false` makes all of these syncs no-ops. The syscall sequence carries no
byte-exact requirement, and the ref bytes are identical either way.

## Repository lock and staging

The tool opens `<repo>/.lock` with `O_RDWR|O_CREAT` and mode `0660`. It takes an
`fcntl` OFD lock on the file: shared (`F_RDLCK`) for the duration of a commit,
and exclusive (`F_WRLCK`) for destructive maintenance. It releases the lock
(`F_UNLCK`) at the end. In Ostrya, a prune takes the lock exclusive, and a pull
that failed takes it exclusive, with one attempt, for the removal of its markers
([Commit-state markers](object-store-layout.md "Commit-state markers")).

A transaction stages objects in `tmp/staging-<bootid>-XXXXXX` (mode `0775`).
`<bootid>` is `/proc/sys/kernel/random/boot_id` verbatim, with its dashes.
`XXXXXX` is a six-character `mkdtemp` suffix. The transaction holds an exclusive
OFD lock on a sibling file `tmp/staging-<bootid>-XXXXXX-lock` (mode `0600`)
while it uses the staging directory. So a later transaction can tell a live
staging directory from one that a dead transaction left.

Ostrya requests the same names and modes. In `bare-user-shared` it then sets the
modes that [bare-user-shared mode](extensions/bare-user-shared.md) states. These
locks are advisory and cross-process, and the checksums and the object bytes do
not depend on them.

macOS has no `/proc/sys/kernel/random/boot_id`. On macOS, Ostrya names the
staging directory `tmp/staging-XXXXXX` and its lock file
`tmp/staging-XXXXXX-lock`. The reap of Ostrya does not read the boot id on any
platform.

Ostrya takes a classic `fcntl` record lock (`F_SETLK`) on `.lock` and on the
staging lock sibling, in the same kinds. Record locks and OFD locks share one
lock space, so Ostrya and the tool exclude each other on one repository. This
was verified in both directions: each side held its lock while the other side
tried to take the lock. A record lock belongs to the process, so Ostrya keeps
one descriptor for each lock file in a process.

Ostrya opens `.lock`, `.update.lock`, and each staging lock file in two steps:

1. It creates the file with one `openat2` with `O_CREAT|O_EXCL|O_NOFOLLOW` and
   the mode of the file. An entry at the name, also a symlink, makes the create
   give `EEXIST`.
2. It opens the existing entry with one `openat2` with
   `O_RDWR|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY` and `RESOLVE_NO_SYMLINKS`, and reads
   the file type with one `statx` on the descriptor.

If the entry is gone before step 2, Ostrya runs the two steps one more time. A
symlink, a FIFO, a socket, a device, or a directory at the name fails the lock,
and the entry stays. With `O_NONBLOCK`, the open of a FIFO does not wait for a
writer. The open of an existing file needs write access to it, also for a shared
lock. Under `[core] locking=false` Ostrya does not open `.lock`.

`[core] lock-timeout-secs` sets the limit of the wait for `.lock`. Ostrya reads
the value in this way:

- a positive value: it retries a non-blocking request every 100 ms, and fails at
  the timeout;
- `0`: it makes one attempt;
- `-1`: it retries with no deadline, and it never makes a blocking lock request;
- a value less than `-1`: it refuses the value, because it does not run a
  repository write with no lock.

Ostrya removes its staging directory and the lock sibling on every path out of a
transaction, the refusals included. So a run that exits non-zero leaves `tmp/`
with no `staging-` entry. A transaction that commits, aborts, or drops removes
the pair itself. Immediately before the exit, a process that ends without
unwinding removes the pair of every transaction that it still holds.

A repository handle of Ostrya opens `tmp/` at its first use and keeps it. The
open makes `tmp/` and `tmp/cache/` if they are absent. Each clone of the handle
uses the same `tmp/`. These writes of the handle make their temp files there:

- each ref write and each alias write, also the ref writes at the commit of a
  transaction;
- a `.commitmeta` and a `.tombstone-commit` outside a transaction;
- the seal probe of `fsverity=maybe`.

If another process removes `tmp/`, these writes of the handle fail, and the
caller opens the repository again. Ostrya itself does not remove `tmp/`. Each
transaction begin makes `tmp/` and `tmp/cache/` again if they are absent, and
opens `tmp/` for the transaction.

## The update lock

The file `<repo>/.update.lock` holds the update lock of Ostrya. Ostrya takes an
exclusive `fcntl` record lock on it, after it takes the repository lock shared.
Under `[core] locking=false` it takes the update lock alone, because the update
lock ignores that key. The lock serializes every write of Ostrya to these files:

- refs and ref aliases;
- `config` and the remote keyrings;
- `summary` and `summary.sig`;
- the files under `extensions/ostrya/summary/` ([Summaries of auth
  items](extensions/auth-summaries.md));
- `.commitmeta` files.

The writers are an update guard (`Repo::begin_update`), each writer outside a
transaction, and the step of a transaction commit that writes detached metadata
and refs. A prune takes no update lock. It deletes weak refs and `.commitmeta`
files under the repository lock exclusive, which it holds if `[core] locking` is
true.

A transaction commit outside a receive publishes its objects before it takes the
lock. A receive takes the lock before its transaction commit ([Locks and on-disk
state of a
receive](extensions/push-session.md "Locks and on-disk state of a receive")). A
transaction that writes no ref and no detached metadata takes no lock. So two
Ostrya processes that sign one commit at the same time keep both signatures.
Ostrya creates the file on the first acquire with the rules of `.lock`, and
never unlinks it. A file that already exists keeps its mode. The tool never
opens this file, so the lock excludes Ostrya processes alone.

## Commit-state markers

A commit-state marker is the file `state/<checksum>.commitpartial`. A present
marker makes the commit `Partial`, and a reader of the commit state tests only
that the marker is present. `fsck` also reads the type and the size of the
marker. The marker is local state and does not enter any checksum.

- `fsck` writes the marker as a single byte `0x66` when it finds a commit that
  misses a referenced object. `ostrya fsck` also writes it for a commit with an
  absent or a partial attachment.
- A pull writes the marker zero-length, and removes it when the objects of the
  commit are published. `pull-local --commit-metadata-only` keeps the
  zero-length marker, and a later full pull removes it.
- A pull with `--subpath` keeps the zero-length marker of each commit that it
  reaches, because it fetched part of the tree. A later pull of the commit
  without `--subpath` removes the marker.
- A pull of a revision chain keeps the zero-length marker of the base commit and
  of each commit before the last commit of the path, because it fetched the
  commit object alone. A pull that takes such a commit complete removes the
  marker.
- A pull writes no marker for a commit that the repository holds complete. A
  pull from a remote reads the state of the commit again just before the write,
  because another pull can complete the commit at the same time.
- A pull does not write over a marker that is present. A pull over a commit that
  `fsck` marked keeps the one-byte state. A pull of Ostrya that completes the
  commit removes this marker too.

`fsck` skips each commit that has a marker, and counts it. An empty regular file
is the marker of a pull, also of a pull that was interrupted, and `ostrya fsck`
then exits 0 if it finds no error. Each other entry at the name of a marker
counts as the marker of `fsck`: a file with one byte or more, a symlink, a FIFO,
or a directory. `ostrya fsck` then exits 1. The read is one `lstat`, which
follows no symlink at the name and opens no entry.

When a pull of Ostrya returns an error, it removes the marker of each commit
that it marked and whose commit object the repository does not hold. This
includes a marker that it found in place. Two pulls that mark one commit share
its marker, and a pull in flight needs the marker of a commit that it did not
publish yet. So the removal has these rules:

- After its transaction ends, the pull makes one attempt to take the repository
  lock exclusive, and does not wait. It holds the lock for the removal.
- If another holder has the lock, for example the transaction of another pull,
  or if the attempt fails, each marker stays. The marker of an absent commit has
  no effect, and a later prune removes it ([Prune removal
  order](object-store-layout.md "Prune removal order")).
- If `[core] locking` is false, the pull removes the markers with no lock. It
  can then remove the marker of a concurrent pull.

A pull of the tool that fails part way leaves its zero-length marker.

Ostrya writes and removes each marker relative to a handle of `state/`. The open
of `state/` follows no symlink. A symlink or an entry that is not a directory at
`state` fails the operation with an `InvalidFormat` error:

- A pull fails at the write of its first marker, before it stages an object of
  that commit.
- `fsck` fails at the check of the first commit state, before it writes a
  marker.
- A prune fails after its walk and before it removes a ref or an object. A
  `--no-prune` run fails in the same way.
- The removal of the markers after a receive gives one warning.

A writer that finds no `state/` makes it. A pull of Ostrya creates a marker with
`O_CREAT|O_EXCL|O_NOFOLLOW` and the mode 0644, which the umask reduces. In a
`bare-user-shared` repository, Ostrya forces the mode 0644 on a marker that it
creates.

`fsck` of Ostrya writes the byte `0x66` into the temporary file
`tmp/.ostrya-tmp-<pid>-XXXXXX` and sets the mode 0644 with `fchmod`, so the
umask does not reduce the mode. It then moves the file to the name of the marker
with a rename that replaces no entry. So the marker of `fsck` is in place with
its byte or is absent, and a write that fails leaves no empty marker. The write
needs no `/proc`. A `tmp/` that is a symlink or not a directory fails it with an
`InvalidFormat` error, and `fsck` makes a `tmp/` that is absent.

An entry of any type at the name of a marker stays as it is. A symlink at the
name is such an entry, so no writer writes through it, and no writer opens a
FIFO at the name. A pull then keeps the entry and reads the commit as partial.
`fsck` writes nothing into an entry that is present.

Each removal of a marker is one `unlinkat` in `state/`. It unlinks a symlink and
keeps its target. A directory at the name of a marker gives `EISDIR`:

- a pull fails with it;
- a receive gives a warning;
- the leftover sweep of a prune keeps the directory.

Ostrya syncs the markers under `[core] fsync`, or under the `fsync` switch of
the transaction of a pull. With `fsync`, a pull syncs `state/` after the create
of each marker. `fsck` syncs the temporary file of each marker before the move.
It syncs `state/` one time after the markers of the commits that miss an object,
and one time after the markers of the commits with an absent or a partial
attachment. A pull and a receive sync `state/` one time after the removal of
their markers, if they removed an entry. The leftover sweep of a prune does the
same. With no `fsync`, no writer syncs a marker or `state/`.

A local pull creates every marker before its first stage. A pull from a remote
creates the marker of a commit in the step that fetches that commit. Each marker
exists before the transaction commits. So the `syncfs` at the start of
publication makes the marker durable before the first object rename, also with
no `fsync`. The removal is the last operation of the pull. With no `fsync`, no
barrier follows it, so a crash immediately after a successful pull can restore
the marker of a complete commit.

`fsck --delete` writes the markers of the commits that reach an absent or a
faulty object before it unlinks the faulty objects. With `fsync`, each of these
markers is durable before the first unlink.

The tool writes a marker with no `O_NOFOLLOW`. As observed, `fsck` of the tool
writes the marker with `openat(repo, "state/<checksum>.commitpartial",
O_WRONLY|O_CREAT|O_EXCL|O_NOCTTY|O_CLOEXEC, 0644)` and then writes the byte `f`.
It makes no `state/`.

If `state` is a symlink to a directory outside the repository, the tool writes
the marker in the target of the symlink and gives no error. A dangling symlink
at the name of the marker makes the create fail with `EEXIST`: the tool writes
nothing and reports no error. The tool skips a commit whose marker opens for
read, also through a symlink, so it never writes over a marker. `fsck --delete`
of the tool unlinks the object first, and then writes the marker.

The tool `pull-local` runs these syscalls in this order:

1. `openat(state/<checksum>.commitpartial, O_WRONLY|O_CREAT|O_EXCL, 0644)`;
2. a `syncfs` of the repository;
3. the object renames into `objects/`;
4. an `fsync` of each touched fanout and of `objects/`;
5. the ref write;
6. the `unlinkat` of the marker, as its last syscall.

The tool `fsck` runs no `fsync`, `fdatasync`, or `syncfs` in a run that writes a
marker, also with `--delete`: it syncs no `objects/<xx>`, no `state/`, and not
the root.

## Old entries in `tmp/`

The tool reaps `tmp/` at the end of each transaction, after it removes its own
staging directory, on a commit and on an abort. `commit`, `reset`, `pull-local`,
`summary -u` over a repository with a collection id, and `static-delta
apply-offline` reap. `prune`, `fsck`, `summary -u` over a repository with no
collection id, `refs`, `checkout`, and `static-delta generate` do not. The reap
reads the top level of `tmp/` and runs `lstat` on each entry:

- It skips `cache` by name, and touches nothing below it, at any age.
- For a directory whose name starts with `staging-`, it opens `<name>-lock` with
  `O_RDWR|O_CREAT` and tries an exclusive OFD lock. If it gets the lock, it
  removes the directory tree and the lock file at any age. So the reap removes a
  staging directory with no lock file at any age. If another process holds the
  lock, the directory stays at any age. An `flock` hold does not protect it.
- It removes each other entry, a `staging-*-lock` file and a `staging-*` entry
  that is not a directory included, when its age is more than `tmp-expiry-secs`.

The age is the current time minus `st_mtime`. An old atime does not remove an
entry, and a new ctime does not keep it. The reap removes a directory as a whole
tree, and only its own mtime counts. So an old directory with a new child is
removed, and a new directory with old children stays. The reap removes each
other entry, a fifo and a symlink included, with one `unlinkat`, so the target
of a symlink stays.

The age test counts whole seconds. At `tmp-expiry-secs=0` an entry created in
the current second stays, and an entry one second old or more is removed. At
`tmp-expiry-secs=5` an entry up to five seconds old stays, and an entry six
seconds old is removed.

At the start of a transaction, the tool also reuses a staging directory of the
current boot whose lock it can take. It sets the times of that directory with
`utimensat`. The age test unlinks a held lock file that is older than
`tmp-expiry-secs`. The next transaction then takes that staging directory, which
now has no lock file, for its own.

Ostrya reaps `tmp/` at the start of a transaction. A repository handle reaps at
its first transaction start, and again at a later start when
`min(tmp-expiry-secs, 300)` seconds have passed since its last reap. All clones
of a handle share one schedule. With `tmp-expiry-secs` of 0 or less, each
transaction start reaps.

The reap of Ostrya uses the same top-level read as the tool:

- It skips `cache`.
- It applies three rules of the tool to each entry that is not a `staging-*`
  directory or a `staging-*-lock` file:
  - the age test;
  - the removal of a directory as a whole tree;
  - the removal of a symlink as the link.
- It does not apply the age test to a staging lock file. The lock of a
  transaction that lives longer than `tmp-expiry-secs` is still held.
- It removes a `staging-*` directory when it can take its lock. It opens the
  lock file with the open of step 2 in [Repository lock and
  staging](object-store-layout.md "Repository lock and staging"), and never
  creates it. A symlink, a FIFO, a socket, a device, or a directory at the lock
  name keeps the staging directory and the lock entry.
- It removes a staging directory with no lock file only when its age is more
  than `tmp-expiry-secs`. Another process can be between the directory create
  and the lock create.
- It skips each entry whose name is not UTF-8, at any age.

The reap of Ostrya follows no symlink. The `lstat` of an entry does not follow
it, and a listing types an entry of unknown type with no follow. The removal of
a tree unlinks each symlink as the link. Each open of the removal of a tree uses
`RESOLVE_NO_XDEV`, so the removal does not go into a mount. A mount point below
a removed directory stops the removal of that tree. The mount point, its
content, and the entries that the removal did not get to stay.

Each transaction creates a new staging directory, and Ostrya reuses none.

Ostrya writes a ref, an alias, a `.commitmeta`, a `.tombstone-commit`, a file of
a static delta, and a delta index file through the temp entries `.ostrya-tmp-*`.
These entries get the age test like each other entry. With a very small or
negative `tmp-expiry-secs`, the reap of another transaction can unlink such an
entry before its rename. The write then fails with `ENOENT`, and the ref, the
object, or the delta file stays unchanged.

## Prune removal order

The prune of Ostrya removes what it dooms in the order below. Thus a run that
stops part way through leaves no commit object whose tree it started to remove.
A pull reads a commit with no `.commitpartial` marker as complete, so such a
commit is damage that no reader reports.

1. The commit phase. For each doomed commit, Ostrya writes the tombstone where
   the run writes tombstones, unlinks the commit object, and then unlinks its
   `.commitmeta`. Then it unlinks each `.commitmeta` whose commit is absent.
2. The barrier. If `[core] fsync` is true, Ostrya syncs each `objects/` fanout
   directory in which the commit phase removed an entry, one time for each
   directory. If `[core] fsync` is false, a crash gives no guarantee of the
   order in which the removals reach the disk.
3. The content phase. Ostrya removes each other doomed object, in any order. If
   `[core] fsync` is true, it then syncs each `objects/` fanout directory in
   which the content phase removed an entry, one time for each directory.
4. The leftover sweep. See below. If `[core] fsync` is true, the sweep syncs
   `state/` one time after the last unlink of a marker, if it unlinked one.

The commit goes before its `.commitmeta`. A `.commitmeta` with no commit is
unreachable, and the next prune removes it. The reverse order leaves a commit
with no signatures.

A `--delete-commit` run removes the named commit in the order of the commit
phase. It syncs the fanout directory of the commit before the other phases
start.

On macOS, with `[core] fsync` true, a run that writes tombstones takes the
doomed commits in checksum order. It opens each fanout directory one time, and
through that handle stats each commit of the directory and writes its tombstone,
with `fsync` on the file and no sync of the fanout directory. Then it runs
`fsync` one time on each fanout directory that got a tombstone, and one full
fsync (`F_FULLFSYNC`). Each tombstone is thus durable before the first unlink of
a commit. Then the run opens each fanout directory one more time, and unlinks
its commits and their `.commitmeta` files. The barrier also ends with one full
fsync, and so does the removal of the named commit of a `--delete-commit` run.
`fsck --add-tombstones` also takes the commits in checksum order. It opens each
fanout directory one time, and through that handle writes the tombstone of each
commit of the directory, with `fsync` on the file. Then it runs `fsync` one time
on the directory. After the last directory it runs one full fsync. Then it opens
each fanout directory one more time, unlinks its commits through that handle,
and runs `fsync` one time on the directory if it unlinked a commit. If the
unlinks complete with success and the run unlinked a commit, it runs one more
full fsync after the last unlink. The unlinks are thus durable when the command
exits with success. On Linux the run writes the tombstone and unlinks the commit
for each commit in turn.

No phase before the leftover sweep removes a `state/<commit>.commitpartial`
marker. The commit can already be partial. If a crash makes the unlink of the
marker durable and not the unlink of the commit, a partial commit looks
complete.

The order changes no count. Ostrya reads the size of each doomed object before
its unlink and counts the object one time. A `.commitmeta` that the commit phase
removes with its commit is in no count. An object that is absent when Ostrya
reads its size is in no count. A `--no-prune` run goes through the same phases,
removes nothing, and reports the counts of a run that removes the objects.

A run that stops part way through leaves two kinds of entries that no later walk
finds: the static deltas of the commits it removed, and the markers of these
commits. Each run with no `--no-prune` and no `--static-deltas-only` removes
them after the content phase:

- each static delta whose target commit is absent from the store. A delta whose
  source commit is absent and whose target commit is present stays. A delta name
  that does not decode names no commit, and its entry stays.
- each `state/<commit>.commitpartial` marker whose commit is absent from the
  store. The sweep lists `state/` one time. It unlinks a symlink at the name of
  such a marker and keeps its target, and it unlinks a FIFO. A directory, a name
  that is not UTF-8, and a name that is not a marker name in lowercase hex stay.

Each prune, a `--no-prune` run included, opens `state/` after the walk and
before its first removal, the removal of a weak ref included. The leftover sweep
reads `state/` through this handle. A symlink or an entry that is not a
directory at `state` fails the run before it removes anything. A repository with
no `state/` has no marker to remove. Each unlink of an object follows no symlink
at `objects/<xx>`. Such a symlink fails the run with an `InvalidFormat` error.

The prune of a bucket repository deletes its keys in the same order ([The prune
of a bucket
repository](extensions/s3-bucket.md "The prune of a bucket repository")).

A `--static-deltas-only` run removes the deltas of the commit it names and
nothing more. It removes no marker, and it keeps a delta name that does not
decode.

The leftover sweep depends on the repository lock. Each pull writes its marker
inside its transaction, which holds the lock shared until the commit is
published. The prune holds the lock exclusive. Thus no pull is between the write
of a marker and the store of its commit while the sweep runs. `fsck` writes a
marker with no lock, but only for a commit that it read from the store. If
`[core] locking` is false, a prune can remove the marker of a concurrent pull,
as a pull that failed can. It can also remove the static delta of a commit that
another writer stores after the prune lists the store.

The leftover sweep is a behavior of Ostrya. The behavior of the tool for a
static delta whose target commit is absent, and for a marker whose commit is
absent, is not observed. As observed, the prune of the tool unlinks the marker
of each commit that it deletes, with `unlinkat(repo,
"state/<checksum>.commitpartial")`, and then the `.commitmeta` and the commit
object. The tool gets `ENOENT` for an absent marker. A `--refs-only` prune of
the tool with `[core] fsync` unset runs no `fsync`, `fdatasync`, `syncfs`, or
`sync_file_range`.

## Static delta directories

Static delta directories use a fanout of the modified-base64 checksum (see
[Checksum computation](checksums.md)). A from-scratch delta is at
`deltas/<to_b64[0:2]>/<to_b64[2:]>/<target>`, and a from->to delta at
`deltas/<from_b64[0:2]>/<from_b64[2:]>-<to_b64>/<target>`. The targets are
`superblock` and one numeric part file per part, `0`, `1`, ..., and nothing
else. This holds for a from-scratch delta, a from->to delta, a four-part delta
(`--max-chunk-size=0.1`), and a delta with a fallback object
(`--min-fallback-size=1`). A fallback object adds no file here ([Object
delivery](static-deltas.md "Object delivery")).

Modified base64 holds upper and lower case letters. A file system that does not
tell apart names that differ only in letter case, such as APFS by default on
macOS, keeps two fanout names such as `Ab` and `aB` in one directory. On macOS,
Ostrya thus stores the deltas of each repository in the hex layout. Each name in
it holds the 64 lowercase hex characters of a checksum. A from-scratch delta is
at `deltas/<to_hex[0:2]>/<to_hex[2:]>/<target>`, and a from->to delta at
`deltas/<from_hex[0:2]>/<from_hex[2:]>-<to_hex>/<target>`. The targets are the
same. The index files take the same layout ([Static delta index
files](object-store-layout.md "Static delta index files")).

Ostrya on macOS reads and writes the hex layout alone. It reads the name of a
delta directory of the base64 layout as each other name that does not decode to
a checksum:

- If such a directory holds a `superblock`, `static-delta list`, the update of
  the summary, and `static-delta reindex` fail.
- The prune skips such a directory, and the directory stays.
- The list of the index files skips each index file of the base64 layout.
- `static-delta reindex` removes each index file that it did not write, so it
  removes each index file of the base64 layout.

A fanout directory in another letter case, such as `E4/` of a base64 delta,
takes the hex entries of the fanout `e4`, because the volume finds `E4/` for
`e4`. Ostrya on macOS reads a fanout name in another letter case as its
lowercase form. The name of an entry in a fanout directory decodes only in
lowercase hex.

Ostrya on each other system reads and writes the base64 layout alone, and so
does the `ostree` tool. A repository that is copied between macOS and another
system keeps the delta layout of the system that wrote it.

The hex layout changes no other byte. The summary and each index file name a
delta by the hex of its commits on each system. A superblock keys its inline
parts and the detached metadata of its target by the base64 directory of the
delta ([Superblock fields](static-deltas.md "Superblock fields")). A client
requests the files of a delta by the base64 path on each system:

- `ostrya serve` on macOS reads a request for `deltas/<fanout>/<rest>/<target>`
  or `delta-indexes/<fanout>/<rest>.index` in base64 from the file at the hex
  path. A request path below `deltas/` or `delta-indexes/` that does not decode
  to the base64 path of a delta file gets 404 ([The endpoints of
  `ostrya serve`](extensions/serve-endpoints.md)).
- A pull from a local repository, also at a `file://` address, reads the deltas
  of the source in the layout of the system that runs the pull.
- An S3 bucket repository keeps the base64 layout on each system ([The S3 bucket
  repository](extensions/s3-bucket.md)).

Outside a `bare-user-shared` repository, the `superblock`, each part file, and
each index file have mode 0644 at any umask. This applies at the repository
location and in a `--filename` directory, and to `reindex` with and without
`--to`. The directories that Ostrya creates get mode 0755, reduced by the umask.
The tool requests 0775 for each new directory (`mkdirat`, observed on ostree
2026.4). In a `bare-user-shared` repository, Ostrya gives 02770 to `deltas/`, to
`delta-indexes/`, and to each new directory below them, and 0640 to each file in
them ([bare-user-shared mode](extensions/bare-user-shared.md)). A file in a
`--filename` or `--output-dir` directory has mode 0644 in each repository mode.

Ostrya reads and writes the deltas of the repository below the handles of
`deltas/` and of `delta-indexes/`. Each open is one `openat2` with
`RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`, and each open of a file adds
`O_NONBLOCK`.

A symlink at one of these entries fails the call:

- `deltas` or `delta-indexes`;
- a fanout directory that a command names;
- an index file or a part file that a read names.

The message is `invalid format: PATH passes through a symlink; ostrya refuses a
symlink in the repository`. A dangling symlink fails in the same way. A symlink
at a delta directory that a command names fails each command other than
`static-delta delete` in the same way. A symlink at a `superblock` fails each
read and each listing of the delta, and `static-delta generate -n`, in the same
way. `static-delta generate` replaces a symlink at `superblock` with a regular
file. `static-delta reindex --to` reads only the superblocks of its target, so a
symlink at a `superblock` of another target does not fail it.

A file at `deltas` or at a fanout directory that a command names fails with
`invalid format: PATH is not a directory`. A listing of the deltas and a listing
of the index files skip a symlink at a fanout directory or at a delta directory.
A listing counts each entry at `superblock` as a superblock, a directory and an
empty file included, and refuses a symlink there. The index walk of a summary
update counts a symlink at an index file or at its fanout as no index file.

Ostrya reads at most 128 MiB of a superblock or of an index file. A larger file
fails with `invalid format: PATH is larger than its cap of 134217728 bytes`. In
each message of this section, `PATH` is relative to the repository root.

`static-delta delete` removes the entry at the delta path with no symlink
followed. A directory goes with its tree, and each other entry, a symlink
included, is unlinked. A dangling symlink at the delta path is removed.

Ostrya writes each part, each superblock, and each index file at the repository
location to a temp file `tmp/.ostrya-tmp-<pid>-XXXXXX`. It streams a part into
its temp file and sets the mode of the file. Then it renames each file into
place. With `[core] fsync`, it syncs the file with `fsync` before the rename,
and syncs the directory that holds the file after the rename. Without `[core]
fsync`, the write syncs nothing.

With `[core] fsync`, Ostrya also syncs these directories:

- the parent of each directory that it makes under `deltas/` or
  `delta-indexes/`;
- the delta directory after the removal of an old superblock;
- the delta directory after the cleanup of old part files;
- each fanout directory after the removal of a delta by a delete or a prune;
- each fanout directory of `delta-indexes/` after the removal of an index file.

A rename does not cross a file system, so `deltas/`, `delta-indexes/`, and each
directory below them must be on the file system of `tmp/`. A directory below
them on another mount fails each write with `EXDEV`. `static-delta generate`
compares the device of the delta directory with the device of `tmp/` before it
removes or writes a file in the delta directory. A delta directory on another
file system fails with `EXDEV` before that removal, and the previous delta
stays. A bind mount of the file system of `tmp/` has the same device. So a delta
directory on such a mount still fails with `EXDEV` at the first rename, after
the removal of the old superblock.

The cleanup after a generation removes the part files of a longer previous
delta. It also removes each name `.<name>.tmp-<pid>-<n>` that is one hour old or
older from the delta directory.

In a `--filename` or `--output-dir` directory, Ostrya writes each file through a
temp name `.<name>.tmp-<pid>-<n>` in that directory, and with `[core] fsync` it
syncs the file with `fdatasync` and the directory after the rename. On macOS it
syncs each file with `fsync` in place of `fdatasync`.

On macOS, with `[core] fsync`, a write of a delta also runs one full fsync
(`F_FULLFSYNC`) at these steps:

- after the removal of an old superblock;
- if the delta has part files, before the superblock gets its name, so the parts
  are durable before the superblock names them. At the repository location the
  full fsync runs before the write of the superblock. In a `--filename` or
  `--output-dir` directory it runs after the write and the `fsync` of the temp
  file of the superblock, before its rename;
- at the end of the write: after the cleanup of the delta directory at the
  repository location, and after the sync of the directory that holds the
  superblock in a `--filename` or `--output-dir` directory.

A write of an index file and a removal of an index file also end with one full
fsync.

## Static delta index files

An index file is at `delta-indexes/<to_b64[0:2]>/<to_b64[2:]>.index`. On macOS,
Ostrya writes it at `delta-indexes/<to_hex[0:2]>/<to_hex[2:]>.index` ([Static
delta directories](object-store-layout.md "Static delta directories")). It is an
`a{sv}` with one entry, `ostree.static-deltas`, whose variant is the `a{sv}` map
that the summary holds under the same key ([Summary --
`(a(s(taya{sv}))a{sv})`](summary.md "Summary -- `(a(s(taya{sv}))a{sv})`")). One
index file per target commit lists every delta into that commit.

`static-delta generate` does not write or refresh an index. `reindex` writes the
index files. `reindex` with no option rebuilds the index files from the deltas
present. It writes one index file per target and removes the index file of a
target with no delta left. The fanout directory that the removal empties stays.
`static-delta delete` does not refresh the index files.

Ostrya writes the entries of an index file in name order. An index file of one
entry is byte-identical between the two writers. The tool writes the entries of
an index file with two or more entries in the order of a hash table.

## Config file (`<repo>/config`, GKeyFile / INI)

The file `config` is a key file. A new repository gets a `[core]` group with
`repo_version=1`, `mode=<mode>`, and an optional `collection-id`. The `config`
of a new archive repository is exactly
`[core]\nrepo_version=1\nmode=archive-z2\n`. A library create with a remotes
directory given as a path also writes the group `[ex-ostrya]` with the key
`remotes-config-dir`. [Configuration keys of Ostrya](extensions/config-keys.md)
in [Ostrya extensions](extensions/index.md) states the value. A library create
can also write the keys that a program gives with `CreateOptions::set`. The
`[core]` group then holds `repo_version`, `mode`, and `collection-id` first, and
the other keys follow in the order of their first call. Each other group comes
at the place of its first key, with one blank line before its header. The key
`remotes-config-dir` of a remotes directory value comes last in `[ex-ostrya]`.

Ostrya opens `config` with one `openat2` relative to the repository root, with
`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK`, in each open mode. A
symlink at `config` and an entry that is not a regular file fail the open. A
FIFO does not block it. The tool follows a symlink at `config`.

A new `config` gets the mode 0644 at each umask, as the tool gives it. The
create of Ostrya writes `config` to a temp file in `tmp/`, syncs it, and puts it
at `config` only if no entry `config` exists. Each later write of `config` by
Ostrya, for example by `ostrya config set` or by a remote command, runs these
steps:

1. It writes a named temp file `.ostrya-tmp-<pid>-XXXXXX` in `tmp/` with the
   mode 0644.
2. When fsync is on, it runs `fsync` on the temp file.
3. It moves the temp file over `config` with one `renameat`.

A symlink at `config` is replaced. The write makes `tmp/` if it is absent, and
fails on a symlink or an entry that is not a directory at `tmp` or `tmp/cache`.

`ostrya-config(1)` lists each key of `config`, its type, and its default. The
list includes the keys of Ostrya, the client groups, and the server group.
Ostrya reads at most 1048576 bytes of `config`, and refuses a larger file.

A remotes directory holds remotes in `.conf` files. Each file is a key file with
the rules of `config` below. The remotes of a file are its `[remote "NAME"]`
groups, with the keys of a remote of `config`. A reader ignores each other group
of a file. The tool reads the directory `/etc/ostree/remotes.d` for the system
repository alone. The system repository of the tool is the directory of
`/ostree/repo`. A symlink to that directory and a bind mount of it also give the
system repository. `/sysroot/ostree/repo` is the system repository only when
`/ostree` leads to the same directory.

The library of Ostrya reads the directory that `[ex-ostrya] remotes-config-dir`
names ([Configuration keys of Ostrya](extensions/config-keys.md) in [Ostrya
extensions](extensions/index.md)), or the directory that a library caller gives
at the open. The library detects no system repository. The `ostrya` command
selects the remotes directory in this order:

1. the global option `--remotes-config-dir`;
2. the key `[ex-ostrya] remotes-config-dir`;
3. `/etc/ostree/remotes.d`, when the repository and `/ostree/repo` have one
   device and one inode;
4. no remotes directory.

`ostrya-config(1)`, "Remotes directory", states the rules of the read and the
write of Ostrya. A remotes directory can also hold the GPG keyring
`<remote>.trustedkeys.gpg` of a remote, which the verification reads only when
the repository holds no keyring of the remote ([GPG](signing.md "GPG")).

Ostrya writes a file of the remotes directory in this form. An add of the remote
`NAME` into the directory writes the file `<dir>/NAME.conf` with the one group
`[remote "NAME"]` and no blank line before it, as the tool writes it. The keys
follow in the order of `remote add`. The file mode is `0666` with the umask
applied. Such an add creates an absent directory and each absent parent at mode
`0777` with the umask applied. In a `bare-user-shared` repository, each
directory that an add creates for a relative value of `remotes-config-dir` gets
mode `02770`. A rewrite of a regular file keeps its mode, and a rewrite of a
symlink replaces the link with a regular file at the mode of a new file. A
rewrite of a file writes the groups in the layout of `config`, with one blank
line between two groups.

If the value in effect of `[core] add-remotes-config-dir` is `true`, an add
writes into the directory. If the value is `false`, an add writes into `config`.
The default of the key is `false`. The `ostrya` command takes `true` for the
system repository when `config` does not set the key and no
`--remotes-config-dir` is given. The key has no effect in a `.conf` file.

Ostrya reads `[core] auto-update-summary` through the key type
`config::repo::AutoUpdateSummary`, and does not read `commit-update-summary`.
Its readers in Ostrya are the reader of the receive policies,
`ReceivePolicies::from_config`, `Repo::regenerate_summaries_if_configured`, and
the commands `ostrya pull` and `ostrya pull-local`. Before the pull, the two
commands read the key to decide if they list the refs that the pull changes.

These commands call `Repo::regenerate_summaries_if_configured`:

- `ostrya commit`, after a run that writes a tag or a branch that is not a
  remote ref;
- `ostrya pull` and `ostrya pull-local`, after a run that creates or moves a ref
  that is not a remote ref, except `ostrya pull --mirror` with no ref;
- `ostrya refs --create` and `ostrya refs --delete`, after a run that writes or
  removes a ref that is not a remote ref. For `ostrya refs --delete`, a removal
  that fails with an I/O error counts as a removal of the ref;
- `ostrya media import`, after the last pull of a run that writes a ref, also
  when the run refuses other refs.

A run that writes or removes no such ref does not read the key.

Observed behavior: the tool reads and writes `config` by these rules.

- The reader splits the file into lines at each newline. It removes a trailing
  carriage return, so it accepts CRLF input.
- White space is ASCII space and tab alone. The reader ignores a leading space
  or tab before it classifies a line. A line of only spaces and tabs is blank.
  The reader trims a space or tab around a key. It never trims a non-breaking
  space (U+00A0) or other non-ASCII white space. A line whose only content is
  such a character is a parse error, and the whole file fails.
- A line whose first non-blank character is `#` is a comment. `;` does not start
  a comment. A line that starts with `;` and is not a `key=value` pair is a
  parse error.
- The reader ignores a blank line.
- A group header starts with `[`, and a leading space or tab can come before it.
  The name runs from `[` to the first `]`. Only white space can follow that `]`,
  so text after it, as in `[a]b]`, fails the whole file. An empty name (`[]`)
  fails the whole file. A name that holds `[`, as in `[a[b]`, is reported as an
  invalid group name. A name with a control character fails the whole file with
  `Invalid group name: <name>`. A `"` in a group name has no special meaning. A
  repeated header merges into the existing group.
- A `key=value` entry splits at the first `=`. The reader trims space and tab
  around the key. In the value, it removes leading space and tab, and it keeps
  trailing white space. A `#` in a value is literal, so a value has no inline
  comment. A repeated key takes the last value.
- A boolean is one of `true`, `false`, `1`, and `0`. The reader refuses each
  other spelling with a "value that cannot be interpreted" error: `yes`, `no`,
  `on`, `off`, mixed case such as `True`, an out-of-range number such as `2`,
  and the empty string. Before the match, the reader ignores a run of trailing
  space, tab, or form feed. So `fsync=true ` reads as `true`, and `ostree config
  get core.fsync` still prints the trailing byte. A trailing vertical tab fails
  the match.
- An integer is the leading run of decimal digits, with an optional `-` sign.
  The reader ignores the bytes that follow, so `101x`, `101 x`, and `101.9` all
  read as `101`. The out-of-range refusal of `min-free-space-percent` quotes the
  value as written, and it shows this rule. A value with no leading digit
  (`bogus`, `x101`, `+101`, the empty string) reads as no value. Then the
  default of the key applies, and the tool writes no diagnostic:
  `lock-timeout-secs=bogus` and `tmp-expiry-secs=bogus` both open.
- The value of `min-free-space-size` must match `^([0-9]+)(G|M|T)B$`. The reader
  takes the value as written, with no trim of trailing bytes. So
  `min-free-space-size=1MB ` is refused with `error: opening repo: Invalid
  min-free-space-size '1MB '`. Ostrya refuses the same value.
- The reader unescapes a string value. `\s` becomes a space, `\n` a newline,
  `\t` a tab, `\r` a carriage return, `\\` a backslash, and `\;` a `;`. The
  `gpgkeypath` key of a remote is an exception: the reader takes its raw value
  and decodes no escape sequence (see [GPG](signing.md "GPG")). Ostrya reads the
  `gpgkeypath` key of an `[ex-ostrya trust "NAME"]` group by the same rule.
- The writer escapes a backslash as `\\`, a newline as `\n`, and a carriage
  return as `\r` anywhere in a string value. In the leading run of white space,
  it writes each space as `\s` and each tab as `\t`. It writes a space or tab in
  another place, a trailing space or tab, and a `;` as they are.
- The writer puts each group as `[name]`, followed by its `key=value` lines. It
  puts a blank line between groups and no spaces around `=`.

Ostrya reads a boolean as `true`, `false`, `1`, or `0` with no other bytes, and
an integer as a whole decimal number with an optional `-` sign.
