# Summary and summary signature {#format-summary}

## Summary -- `(a(s(taya{sv}))a{sv})`

The file `summary` at the repository root. The outer tuple is `(refs,
global_metadata)`.

Field 0, `a(s(taya{sv}))`, is the ref array. It holds the local refs
(`refs/heads`), sorted by ref name with byte-wise comparison. It holds no ref of
`refs/mirrors/` and no remote ref. Each entry is `(s, (t, ay, a{sv}))`:

- `s` ref name.
- `t` size of the commit object in bytes, in host order, which is its on-disk
  length.
- `ay` commit checksum, 32 raw bytes.
- `a{sv}` per-ref metadata, in insertion order: `ostree.commit.version` (`s`),
  present only when the commit has a `version` metadata key, then
  `ostree.commit.timestamp` (`t`, big-endian), always present.

Observed behavior: in a repository with `[core] collection-id=ID`, `ostree
summary -u` of the tool 2026.1 puts each ref of `refs/mirrors/ID/` into field 0
under its plain name. When `refs/heads/NAME` and `refs/mirrors/ID/NAME` both
exist, field 0 holds one entry `NAME`, with the checksum of the mirror ref. `ID`
is not a key of `ostree.summary.collection-map`.

The port takes the collection id `ID` of the repository as its local namespace:
the refs of `ID` are the refs of `refs/heads/`. No writer of the port writes
`refs/mirrors/ID/`, and the summary writer of the port does not read that
directory. Its field 0 holds the refs of `refs/heads/` alone, so it differs from
the field 0 of the tool when `refs/mirrors/ID/` holds a ref.
`docs/conformance/cli-surface.md` records the divergence.

`Repo::resolve_ref_tip` reads the collection ref `@ID:NAME` of the collection
`ID` at `refs/heads/NAME`, and does not read `refs/mirrors/ID/`. For each other
collection id, it reads `refs/mirrors/ID/NAME`. The read takes no lock.
`Repo::list_collection_refs_in` lists the refs of the collection `ID` by the
same rule.

The resolve and the ref listing read an alias by one rule, the alias rule of
"Ref files". So an alias to a directory, an alias to an alias, and an absolute
alias name no ref in both.

The file `summary` at the repository root is the root summary. It holds each
local ref and each collection ref, whatever the client groups, and it is the
summary that the tool writes for the same refs. A local reader reads it, for
example `summary -v` and a local pull. `ostrya serve` and `ostrya send` never
serve it. The port also writes one summary for each auth item of the client
groups. "Summaries of auth items" states these summaries and the refs of each
one.

Field 1, `a{sv}`, is the global metadata. GVariant does not sort a dict again,
so the insertion order is the on-disk order. The writer writes the keys in this
order, and a key is absent when its condition is false:

- `ostree.summary.mode` -> `s`, the repository mode string (for example
  `archive-z2`, `bare`, `bare-user`). The root summary states the mode of the
  repository. The summary of an auth item states `archive-z2`, the mode of the
  archive view that serves it ("The archive view").
- `ostree.summary.last-modified` -> `t` big-endian, the generation time. It is
  wall-clock time, and `SOURCE_DATE_EPOCH` does not set it.
- `ostree.summary.tombstone-commits` -> `b`, the `[core] tombstone-commits`
  value (default false). Always present.
- `ostree.static-deltas` -> `a{sv}`: delta name (`FROM-TO` or `TO`, in hex) ->
  `ay`, the SHA-256 of the `superblock` file of the delta (32 bytes). Present
  only when the repository has static deltas. A summary of the port that does
  not hold each ref lists fewer deltas ("Summaries of auth items"). Outside the
  `archive` mode, the summary of an auth item has no such key ("The refs and the
  deltas of a summary"). The port writes the entries in name order
  (`conformance/cli-surface.md`, "P2", `summary`, records the order of the
  tool). Observed behavior: the tool writes the key between `tombstone-commits`
  and `indexed-deltas`. Not observed: the order of the key relative to
  `ostree.summary.collection-map` in the tool.
- `ostree.summary.collection-map` -> `a{sa(s(taya{sv}))}`, present only when the
  repository holds mirror refs (`refs/mirrors/<collection>/<ref>`) of a
  collection other than `[core] collection-id`. It maps each collection id to a
  ref array with the shape of field 0. Both levels are byte-wise sorted. A
  directory under `refs/mirrors/` whose name fails the collection-id rule is not
  in the map of the port.
- `ostree.summary.indexed-deltas` -> `b`, the `[core] indexed-deltas` value
  (default true). Always present in the root summary. Outside the `archive`
  mode, the summary of an auth item has no such key.
- `ostree.summary.collection-id` -> `s`, present only when `[core]
  collection-id` is set.
- `ostree.summary.expires` -> `t` big-endian, which the summary reports read.
  The port's writer does not write it. A caller gives it with `summary -m`, as a
  caller key. A caller value is stored in host order, so a caller gives the
  byte-swapped number to store a big-endian value.

A regeneration of the summary does not write or refresh `delta-indexes/`
("Static delta index files"). A repository can thus list deltas in its summary
and serve no index.

The keys that a caller adds with `summary -m` come after the keys of the writer.
When the writer writes a key in the same run, its value has precedence over the
caller value. These keys are `ostree.summary.mode`,
`ostree.summary.last-modified`, and `ostree.summary.tombstone-commits`, which
are always present, and `ostree.static-deltas`, `ostree.summary.collection-map`,
`ostree.summary.indexed-deltas`, and `ostree.summary.collection-id` in a summary
that holds them. The writer keeps each other caller key, whatever its name, and
the empty key. Outside the `archive` mode, the summary of an auth item drops the
caller keys `ostree.static-deltas` and `ostree.summary.indexed-deltas`, so it
names no delta.

A repeated caller key is stored once, with its last value. The value is the
GVariant text form. The port appends the caller keys in the order of their first
occurrence (`conformance/cli-surface.md`, "P2", `summary`, records the order of
the tool).

For a repository with a collection id, see "The `ostree-metadata` anchor
commit".

## The `ostree-metadata` anchor commit

When `[core] collection-id` is set, a regeneration of the summary first
refreshes an anchor commit on `refs/heads/ostree-metadata`. The anchor is an
empty-tree commit:

- Root dirtree
  `6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d` (no
  entries).
- Root dirmeta
  `446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488` (uid 0, gid
  0, mode `040755`, no xattrs).
- Metadata dict, in this order: `ostree.collection-binding` (`s`, the collection
  id of the repository), then `ostree.ref-binding` (`as`, the single element
  `ostree-metadata`).
- Empty subject and body.

The timestamp resolves as for any commit: the explicit value, then
`SOURCE_DATE_EPOCH`, then the current time. Each regeneration commits a new
anchor with the previous anchor as its parent, so the checksum changes on each
run. The first generation on a new repository has no parent and is reproducible.
The anchor ref is in field 0 by name, as any other local ref. `ostrya summary -u
-c` writes no anchor commit. The summary of removable media has no anchor commit
("Removable media").

The port adds no caller key to the anchor. In a repository with a collection id
it refuses any caller key before the anchor advances and before any write
(`conformance/cli-surface.md`, "P2", `summary`).

## Summary signature -- `a{sv}`

The file `summary.sig` at the repository root, a bare `a{sv}` with the signature
keys that "Signing details" lists. The signed payload is the exact byte content
of the `summary` file. A regeneration of the summary removes `summary.sig`,
because the old signature does not cover the new summary. A caller that wants a
signed summary regenerates it and then signs it.

`summary -u` writes its signatures after the regeneration: every `--gpg-sign`
signature under `ostree.gpgsigs` first, then every `--sign` signature under
`ostree.sign.<type>`. A file with both engines thus stores `ostree.gpgsigs`
first, whatever the command-line order. In each array the signatures follow the
command-line order, and a key given twice signs twice. A GPG signature holds its
creation instant, so two runs with one GPG key write different bytes. Two runs
with one ed25519 key over one `summary` write the same bytes.

The port makes every signature of a summary before it writes the summary. Then
it removes the old signature file, writes the summary, and writes the new
signature file. A signer that fails thus leaves that summary and its signature
file as they were. A signing with no regeneration (`conformance/cli-surface.md`,
"P2", `summary`) makes every signature of each summary of the port, and then
replaces each signature file.
