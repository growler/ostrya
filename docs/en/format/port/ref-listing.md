# The ref listing {#format-port-ref-listing}

A ref listing is a summary GVariant `(a(s(taya{sv}))a{sv})` with no signature.
The server builds it for each request, from the refs that the entries of the
request select ("Ref selectors") and that the client of the request reads ("Read
access"). The format is that of "Summary -- `(a(s(taya{sv}))a{sv})`".

A request has two lists of entries:

- The entries of the local refs select local refs by name.
- The entries of the collection refs select the refs under `refs/mirrors/ID/` of
  each other collection by the path `ID/NAME`, for example
  `org.example.Os/stable`, `*/stable`, or `org.example.Os/**`. The list is
  optional. An empty list selects each collection ref. An entry of one part,
  such as `org.example.Os`, selects no ref, and an entry of the collection id of
  the repository selects no ref.

Field 0 holds the local refs:

- The local refs are the refs under `refs/heads`. In a repository with `[core]
  collection-id=ID`, the server does not read `refs/mirrors/ID/`. This is the
  field 0 that the summary writer of the port writes ("Summary --
  `(a(s(taya{sv}))a{sv})`").
- Field 0 is sorted byte-wise by name and holds each ref one time. It holds no
  remote ref.

`ostree.summary.collection-map` holds the collection refs, in the form of the
summary: the collections sorted byte-wise by id, and the refs of each collection
sorted byte-wise by name. A collection with no selected ref is not in the map.
With no selected collection ref, and with no list of the collection refs, the
dict holds no map. The collection id of the repository is not a key of the map.

These rules apply to each ref of the two parts:

- The listing holds a selected ref when the client group of the item has `r` on
  its name in its namespace: the local namespace for field 0, and the namespace
  of the collection for the map ("Read access"). The items of two namespaces
  never combine. The server checks the name before it reads the ref file. So it
  reads no ref file that the client cannot read, and the content of such a file
  fails no listing. The server reads no directory of a collection whose items
  give no `r`. When the entries of a part hold no positive entry, the server
  reads only the directories that the pattern of an allow item of the namespace
  that gives `r` can match, and no directory that a deny item of the namespace
  covers.
- An alias is in the listing under its own name, with the commit of its target,
  when the client reads its name and its target. The alias resolves by the alias
  rule of "Ref files": the body is relative and stays inside `refs/`, and the
  server follows one link and no symlink on the path of the target. The server
  reads the type of the target before it opens the target. The path of the
  target gives its namespace. These aliases are not in the listing: an alias
  that breaks one of these rules, an alias of an alias, an alias to a ref under
  `refs/remotes/`, and an alias whose target is no regular file, for example a
  directory.
- An alias whose target is absent, and a ref file that a write removes during
  the walk, are not in the listing.
- The server reads the type of each ref entry from the listing of its directory,
  and does not open an entry that is a FIFO, a socket, or a device file. Such an
  entry is not in the listing. An entry that changes into such a file before its
  open is not in the listing either, and the open does not wait for a writer.
- These refs fail the whole listing when the client reads them, and the server
  leaves out no ref for these causes:
  - a ref file that is not UTF-8, or that holds no checksum;
  - a ref whose commit is not in the object store, or does not parse.
- Each entry has the bytes of the entry of the same ref in a summary of the same
  repository state.

With a list of the collection refs, the server reads the top level of
`refs/mirrors/` one time, whatever the rights of the client. A directory whose
name fails the collection-id rule is left out of the listing, and the server
reads no file in it. The server writes a warning for each such directory. A name
that is not UTF-8, and an entry at the top level that is not a directory or a
symlink, are left out with no warning. A symlink at the top level fails the
listing with the message `refs/mirrors/ID passes through a symlink; ostrya
refuses a symlink in the repository` ("Ref files"). With no list of the
collection refs, the server does not read `refs/mirrors/`.

The global metadata dict holds these entries, in this order:

1. `ostree.summary.mode`: `archive-z2`, the mode of the archive view ("The
   archive view").
2. `ostree.static-deltas`: when the walk below finds a delta.
3. `ostree.summary.collection-map`: when the listing holds a collection ref.
4. `ostree.summary.collection-id`: when the repository has a collection id.

This is the order of the same keys in a summary. The dict holds no
`ostree.summary.last-modified`.

In an `archive` repository, the deltas come from the index files under
`delta-indexes/` ("Static delta index files"). The server reads the index file
of the commit of each listed ref, in field 0 and in the map. Then it reads the
index file of each source commit that an index file names, until it finds no new
commit. The map is sorted by delta name. These index files fail the listing:

- an index file that does not decode, or that is larger than 128 MiB;
- an index file with no `ostree.static-deltas` map;
- an index file that names a delta to another commit.

A `delta-indexes` path that is not a directory also fails the listing. An absent
`delta-indexes/` gives no delta. A commit with no index file adds no delta, and
an index path that is not a regular file counts as no index file. If an index
file names one delta two times, the first entry applies.

In every other mode, the listing names no delta, and the server reads nothing
under `delta-indexes/`. The archive view serves no file under `deltas/` and
`delta-indexes/` in these modes.

A listing is at most 128 MiB. The server refuses a larger listing and never cuts
it short. The collection map counts toward this size. The server checks a lower
bound of the size from the names of the refs and from the collection ids after
each ref that it selects, before it reads a commit. It reads no more ref file
when the bound passes the size. It writes the map one ref entry at a time, so a
listing over the size fails before it is whole in memory.

A client reads the listing in `Repo::pull_collection` and in
`Repo::remote_list_collection_refs` ("The pull of collection refs"). The listing
holds only the refs that the client of the request reads. So when the listing
does not hold a ref, the repository does not hold the ref, or the client cannot
read it. The client cannot tell the two cases apart.
