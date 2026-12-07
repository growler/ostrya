# The ref listing {#format-extensions-ref-listing}

A ref listing is a summary GVariant `(a(s(taya{sv}))a{sv})` with no signature.
The server builds a listing for each request. The listing holds the refs that
the entries of the request select ([Ref
selectors](ref-patterns.md "Ref selectors")). It holds only the refs that the
client of the request reads ([Read access](serve-endpoints.md "Read access")).
The listing has the format in [Summary --
`(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`").

A request has two lists of entries:

- The entries of the local refs select local refs by name.
- The entries of the collection refs select the refs under `refs/mirrors/ID/` of
  each other collection. An entry selects a ref by the path `ID/NAME`, for
  example `org.example.Os/stable`, `*/stable`, or `org.example.Os/**`. This list
  is optional. An empty list selects each collection ref. An entry of one part,
  such as `org.example.Os`, selects no ref. An entry of the collection id of the
  repository selects no ref.

Field 0 holds the local refs:

- The local refs are the refs under `refs/heads`. In a repository with `[core]
  collection-id=ID`, the server does not read `refs/mirrors/ID/`. The summary
  writer of Ostrya writes the same field 0 ([Summary --
  `(a(s(taya{sv}))a{sv})`](../summary.md "Summary -- `(a(s(taya{sv}))a{sv})`")).
- Field 0 is sorted byte-wise by name and holds each ref one time. It holds no
  remote ref.

`ostree.summary.collection-map` holds the collection refs, in the form of the
summary:

- The collections are sorted byte-wise by id.
- The refs of each collection are sorted byte-wise by name.

A collection with no selected ref is not in the map. When the listing selects no
collection ref, the global metadata dict holds no map. This is also the case
when the request has no list of the collection refs. The collection id of the
repository is not a key of the map.

These rules apply to each ref of the two parts:

- The listing holds a selected ref when the client group of the auth item of the
  client has `r` on its name in its namespace. For field 0, this is the local
  namespace. For the map, this is the namespace of the collection ([Read
  access](serve-endpoints.md "Read access")). The items of two namespaces never
  combine.
- The server checks the name before it reads the ref file. As a result, the
  server reads no ref file that the client cannot read. The content of such a
  file does not fail the listing.
- The server reads no directory of a collection whose items give no `r`. When
  the entries of a part hold no positive entry, the server reads a directory of
  the namespace only when both of these conditions are true:
  - The pattern of an allow item of the namespace that gives `r` can match the
    directory.
  - No deny item of the namespace covers the directory.
- An alias is in the listing under its own name, with the commit of its target,
  when the client reads its name and its target. The alias resolves by the alias
  rule of [Ref files](../object-store-layout.md "Ref files"). By this rule, the
  body is relative and stays inside `refs/`. By the same rule, the server
  follows one link and no symlink on the path of the target. The server reads
  the type of the target before it opens the target. The path of the target
  gives its namespace. These aliases are not in the listing:
  - an alias that breaks one of these rules
  - an alias of an alias
  - an alias to a ref under `refs/remotes/`
  - an alias whose target is no regular file, for example a directory
- An alias whose target is absent is not in the listing. A ref file that a write
  removes during the walk is not in the listing.
- The server reads the type of each ref entry from the listing of its directory.
  It does not open an entry that is a FIFO, a socket, or a device file. Such an
  entry is not in the listing. If an entry changes into such a file before its
  open, the entry is not in the listing either. The open does not wait for a
  writer.
- When the client reads one of these refs, the whole listing fails. The server
  leaves out no ref for these causes:
  - a ref file that is not UTF-8, or that holds no checksum
  - a ref whose commit is not in the object store, or does not parse
- Each entry has the bytes of the entry of the same ref in a summary of the same
  repository state.

When the request has a list of the collection refs, the server reads the top
level of `refs/mirrors/` one time. The rights of the client do not change this
read. The server leaves a directory out of the listing when its name fails the
collection-id rule. The server reads no file in that directory, and writes a
warning for it. The server leaves out these entries with no warning: a name that
is not UTF-8, and an entry at the top level that is not a directory or a
symlink. A symlink at the top level fails the listing with the message
`refs/mirrors/ID passes through a symlink; ostrya refuses a symlink in the
repository` ([Ref files](../object-store-layout.md "Ref files")).

When the request has no list of the collection refs, the server does not read
`refs/mirrors/`.

The global metadata dict holds these entries, in this order:

1. `ostree.summary.mode`: `archive-z2`, the mode of the archive view ([The
   archive view](serve-endpoints.md "The archive view")).
2. `ostree.static-deltas`: when the walk below finds a delta.
3. `ostree.summary.collection-map`: when the listing holds a collection ref.
4. `ostree.summary.collection-id`: when the repository has a collection id.

This is the order of the same keys in a summary. The dict holds no
`ostree.summary.last-modified`.

In an `archive` repository, the deltas come from the index files under
`delta-indexes/` ([Static delta index
files](../object-store-layout.md "Static delta index files")). The server reads
the index file of the commit of each listed ref, in field 0 and in the map. Then
it reads the index file of each source commit that an index file names, until it
finds no new commit. The `ostree.static-deltas` map of the listing is sorted by
delta name. These index files fail the listing:

- an index file that does not decode, or that is larger than 128 MiB
- an index file with no `ostree.static-deltas` map
- an index file that names a delta to another commit

These rules also apply to the index files:

- A `delta-indexes` path that is not a directory fails the listing.
- An absent `delta-indexes/` gives no delta.
- A commit with no index file adds no delta.
- An index path that is not a regular file counts as no index file.
- If an index file names one delta two times, the first entry applies.

In every other mode, the listing names no delta. The server reads nothing under
`delta-indexes/`. In these modes, the archive view serves no file under
`deltas/` and `delta-indexes/`.

A listing is at most 128 MiB. The server refuses a larger listing and never cuts
it short. The collection map counts toward this size. After each ref that it
selects, the server checks a lower bound of the size before it reads a commit.
The bound comes from the names of the refs and from the collection ids. When the
bound passes the size, the server reads no more ref files. The server writes the
listing one entry at a time, and checks the size at each entry. As a result, a
listing over the size fails before it is complete in memory.

A client reads the listing in `Repo::pull_collection` and in
`Repo::remote_list_collection_refs` ([The pull of collection
refs](collection-pull.md)). The listing holds only the refs that the client of
the request reads. When the listing does not hold a ref, there are two possible
causes: the repository does not hold the ref, or the client cannot read it. The
client cannot tell the two cases apart.
