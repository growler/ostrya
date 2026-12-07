# Summaries of auth items {#format-extensions-auth-summaries}

Ostrya writes the root summary ([Summary --
`(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`"))
and one summary for each auth item that has a summary. Removable media get the
root summary alone ([Removable media](removable-media.md)). An auth item has a
summary when its client group has `summary=true` (`ostrya-config(1)`, "Client
keys"). Each other item has no summary. The implicit group of a repository with
no client group sets `summary=true`, so the `anonymous` item there has a
summary.

## The refs and the deltas of a summary

The summary of an item is a summary GVariant with the format of [Summary --
`(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`"). It
holds the refs of a ref listing whose two lists of entries are empty ([The ref
listing](ref-listing.md)), with these changes:

- The group of the item gives the rights in each namespace, as [Read
  access](serve-endpoints.md "Read access") states.
- No group takes the claims of a client certificate. A group with
  `tls-accept-claim=true` cannot set `summary=true`.

So field 0 holds the local refs that the item reads, with the refs of
`refs/mirrors/ID/` of `[core] collection-id` under their plain names. The
collection refs go into `ostree.summary.collection-map`, and a collection with
no such ref is not in the map. A directory under `refs/mirrors/` whose name
fails the collection-id rule is in no summary. `ostree-metadata` is a local ref,
and a summary holds it only when the item reads it.

The global metadata has the keys and the order of [Summary --
`(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`").
Each summary of one run has the same `ostree.summary.last-modified`. The summary
of an item states `archive-z2` in `ostree.summary.mode` in each mode, because
the archive view serves the repository as an `archive` repository. The caller
keys of `summary -m` go into each summary.

Outside the `archive` mode, the summary of an item has no `ostree.static-deltas`
and no `ostree.summary.indexed-deltas`, and it drops these two caller keys. In
these modes, the archive view serves no file under `deltas/` and
`delta-indexes/`.

In an `archive` repository, `[core] indexed-deltas` sets
`ostree.summary.indexed-deltas` in the summary of each item. The map
`ostree.static-deltas` lists these deltas:

- When the summary holds each local ref and each collection ref of the
  repository, the map lists each delta.
- In other cases, the map lists the deltas whose `TO` commit is the commit of a
  ref in the summary. Another delta can name a commit that the item does not
  read. The checksum of a commit is enough to fetch that commit.

## The files of a summary

`HEX` below is the SHA-256 digest, in 64 lowercase hex digits, of the text of
the item in its parsed form (`ostrya-config(1)`, "Authentication items"). For
example, the text of `net:2001:0db8::/56` is `net:2001:db8::/56`.

- The root summary is `summary` and `summary.sig` in the repository root, where
  the tool writes them. It has no `.access` file.
- The summary of each item, `anonymous` included, is
  `extensions/ostrya/summary/HEX` and `extensions/ostrya/summary/HEX.sig`. The
  signature file has the format of [Summary signature --
  `a{sv}`](../summary.md "Summary signature -- `a{sv}`").
- Each item with a summary, `anonymous` included, has
  `extensions/ostrya/summary/HEX.access`. The file holds the access digest of
  the item in 64 lowercase hex digits and a newline.

`ostrya-repo(5)` states the modes of the files and of the directories.

## The access digest

The access digest of an item is the SHA-256 digest of this text:

```
collection-id=ID
namespace=NS
allow=ITEMS
deny=PATTERNS
summary=BOOL
```

- The text starts with the line `collection-id=ID`. `ID` is `[core]
  collection-id`, and it is empty when the repository has no collection id.
- Then each namespace of the group of the item adds the four lines `namespace=`,
  `allow=`, `deny=`, and `summary=`. These namespaces are the local refs, each
  collection with one or more items, and each other collection in the implicit
  group. The namespaces come in the byte-wise order of their `namespace=` lines.
- `NS` is empty for the local refs, the collection id for a collection, and `*`
  for each other collection of the implicit group. An item with `@ID:` of
  `[core] collection-id` is an item of the local refs.
- `ITEMS` is the allow items of the namespace in the form `MODES:PATTERN`, with
  no `@ID:`, and with the modes in the order `r`, `w`, `c`, `t`, `d`. Each
  distinct item occurs one time. The items are sorted byte-wise and joined by
  `;`.
- `PATTERNS` is the deny patterns of the namespace, in the same way.
- `BOOL` is `true` or `false`, the value of `summary` of the group.
- Each line ends with a newline.

For example, the text of the `anonymous` item of the implicit group in a
repository with no collection id is:

```
collection-id=
namespace=
allow=r:**
deny=
summary=true
namespace=*
allow=r:**
deny=
summary=true
```

The text holds each namespace in which the group has items. So the access digest
changes when a change to the config can change the refs of the summary. The
group name is not in the text, so a new group name keeps the digest.

## How the command writes the summaries

`ostrya summary -u` first writes the root summary:

1. It builds the summary and makes each signature.
2. It removes the old `summary.sig`, writes `summary`, and writes the new
   `summary.sig` when a key signs.
3. With `[core] fsync=true`, it syncs the repository root.

The command writes each file of a summary to a named temp file
`.ostrya-tmp-<pid>-XXXXXX` in `tmp/`, with the mode 0644. Then it moves the temp
file over the file with one `renameat`. The move replaces a symlink at the name
of the file. With `[core] fsync=true`, the command runs `fsync` on the temp file
before the move.

If `tmp/` is absent, the command makes it. A symlink or an entry that is not a
directory at `tmp` or `tmp/cache` fails the command before its first write. For
each summary, the command first writes the temp files of the summary, of its
signature file, and of its `.access` file. After that, it removes or moves the
files of that summary. So a failure in `tmp/` leaves each file of that summary
as it was.

After the root summary, the command writes the summary of each item that has a
summary. It writes one item at a time, in the order of the first group of each
item in the config:

1. It builds the summary and makes each signature. A summary with the bytes of
   an earlier summary of the run takes the signatures of that summary.
2. When the `.access` file of the item holds another digest, it removes that
   file.
3. It removes the old signature file, writes the summary, and writes the new
   signature file when a key signs.
4. When the `.access` file of the item does not hold the access digest of the
   item, it writes the `.access` file.

So while the `.access` file of an item holds a digest, the summary next to it is
a summary of that digest. An `.access` entry that is a symlink, a FIFO, or
another entry that is not a regular file and not a directory holds no digest.
Step 2 removes such an entry, and step 4 writes a regular file. A directory at
the name of the `.access` file fails step 2 with `error: i/o error: Is a
directory (os error 21)`, and the files of the item stay as they were.

With `[core] fsync=true`, the command syncs the directory of the `.access` file
after the removal of step 2 and after the write of step 4. It also syncs the
directory of the summary before step 4. A crash then cannot leave an `.access`
file next to a summary of another digest.

A summary is at most 64 MiB (67108864 bytes). The command refuses a larger
summary before it writes a file of the summary. Each reader of a summary in
Ostrya refuses a larger file. The summaries before the refused summary keep
their new files. The refused summary and the summaries after it keep their old
files. The root summary is the first in this order.

After the summaries of the items, the command removes the files under
`extensions/ostrya/summary/` of each item that has no summary, the `.access`
files first. It also removes each temp file `<name>.tmp-<pid>-<n>` in the
directory, where `<name>` is 64 lowercase hex digits, alone or followed by
`.sig` or `.access`. The command keeps each other entry of the directory. A temp
file of this form at the repository root stays.

The command opens `extensions` with one `openat2`, and then `ostrya/summary`
below it with one `openat2`, with `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`. A
symlink at `extensions`, `extensions/ostrya`, or `extensions/ostrya/summary`
fails the command with `invalid format: PATH passes through a symlink; ostrya
refuses a symlink in the repository`. An entry that is not a directory fails the
command with `invalid format: PATH is not a directory`. `PATH` is the path of
the open: `extensions` or `extensions/ostrya/summary`.

`ostrya summary -u -c` writes the summaries of the items alone. It does not
build, sign, or write the root summary, so `summary` and `summary.sig` stay as
they are. The steps for each item and the removal are the same.

The command checks every `-m` value, every key, and the client groups before it
writes a file. A refusal leaves each summary as it was. The command holds the
repository lock in shared mode and the update lock for the whole run ([The
update lock](../object-store-layout.md "The update lock")).

With `[core] auto-update-summary=true`, these commands write the root summary
and each summary of an item again, as `ostrya summary -u` does. The key groups
of `sign-summary` sign the summaries, GPG keys first.

- A push through `ostrya serve` or `ostrya receive` writes the summaries when it
  changes a ref. A one-way stream writes no summary, also when the key is true.
- `ostrya commit` writes the summaries after a run that writes a tag or a branch
  that is not a remote ref. It writes them through
  `Repo::regenerate_summaries_if_configured`. In a repository with a collection
  id, it writes no new anchor commit, and the summaries list `ostree-metadata`
  at its current commit.
- `ostrya pull` and `ostrya pull-local` write the summaries after a run that
  creates or moves a ref that is not a remote ref. The changed refs come from
  `PullReport::changed_refs` of `Repo::pull_with_report` and
  `Repo::pull_local_with_report`. For a pull with `--collection`, they come from
  `CollectionPullStats::changed_refs`. With `auto-update-summary` false or
  absent, a pull with no `--collection` calls `Repo::pull` or
  `Repo::pull_local`, which read no old ref.
- `ostrya refs --create` and `ostrya refs --delete` write the summaries after a
  run that writes or removes a ref that is not a remote ref. An alias under
  `refs/heads/` or `refs/mirrors/` is such a ref. These commands compare no old
  ref.
- `ostrya media import` writes the summaries after the last pull of a run that
  writes a ref. The written refs come from `MediaImportReport::written`. A run
  that also refuses a ref writes the summaries, and then exits 1.

A mirror pull that writes `summary` writes no file under
`extensions/ostrya/summary/`. It writes `summary` and `summary.sig` through temp
files in `tmp/`, as `ostrya summary -u` writes them, and syncs the repository
root after the two moves. Under `auto-update-summary`, the command keeps this
copy and writes no summary of its own.

A summary file of the repository is `summary`, `summary.sig`, or a file under
`extensions/ostrya/summary/`. When Ostrya reads a summary file, it opens the
file with one `openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and
`O_NONBLOCK`, in each open mode. The reads of `Repo`, of `ostrya serve`, and of
the media finder are such reads. These entries fail the read:

- A symlink at a component of the path fails the read with `invalid format: PATH
  passes through a symlink; ostrya refuses a symlink in the repository`.
- A FIFO, a socket, a device, or a directory at the file fails the read with
  `invalid format: PATH is not a regular file`. A FIFO does not block the read.
- A file larger than 64 MiB fails the read with `invalid format: PATH is larger
  than its cap of 67108864 bytes`.

`PATH` is relative to the repository root, for example
`extensions/ostrya/summary/HEX`.

A local pull reads `summary` and `summary.sig` of its source repository by the
same rule. It also reads the superblocks, the index files, and the part files of
its static deltas by this rule. A symlink, a FIFO, or a file over the cap fails
the pull, and the pull publishes nothing. The pull reads `summary` before
`summary.sig`.

## How the server sends a summary

The server computes the access digest of each item at start. A request for
`summary` or `summary.sig` gets the file of the summary of the identified item
under `extensions/ostrya/summary/` ([The files of a
summary](auth-summaries.md "The files of a summary")). This applies over HTTP
and over a stream. The server never serves the root summary. The request gets
the answer of an absent path in these cases:

- The item has no summary.
- The file does not exist.
- The `.access` file of the item holds a digest other than the access digest of
  the item, or the `.access` file does not exist while the file exists. `ostrya
  serve` writes an error to stderr one time for each item in each run, and
  `ostrya send` one time in each session. The error names the item and tells the
  operator to run `ostrya summary -u`.

The server reads the files for each request, so `ostrya summary -u` takes effect
while the server runs. It opens the file first and then reads the `.access`
file. Before it serves the file, it checks that the name of the file still names
the file that it opened. If a write replaced the file during the request, the
server starts again. It starts again at most three times, and then answers as
for an absent path.

Over HTTP, a 200 and a 404 of `summary` and `summary.sig` carry `Cache-Control:
private`, because the body depends on the client. A 401 and a 403 do not. A
request for a path under `extensions/ostrya/` gets 404.

The server opens `extensions` and then `ostrya/summary` below it as directories,
with one `openat2` each, so the server needs read permission on
`extensions/ostrya/summary`. It then opens the file and the `.access` file with
one `openat2` each, relative to that directory. Each open has `RESOLVE_BENEATH`
and `RESOLVE_NO_SYMLINKS`, and the open of a file has `O_NONBLOCK`. A symlink at
a component of a path gets the answer of a refused path. An absent component, a
component that is not a directory, and a file that is not a regular file get the
answer of an absent path. A FIFO does not block the request.
