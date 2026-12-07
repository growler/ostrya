# The pull session over a stream {#format-extensions-pull-session}

A pull session over a stream gets files of the archive view and ref listings.
The server reads one request, answers it to the end of its body, and then reads
the next request. A reply carries no request id, so the replies come in the
order of the requests.

A client can send a request before the reply to its previous request arrives.
Before each read that can wait, the server flushes its output. A read can wait
when the input of the server holds no whole frame.

## PullHello and the version

The first frame of the client must be `PullHello`. Each other first frame is
`protocol`.

An end of the input at a frame boundary ends the session with no error. This
also applies before `PullHello`. For these ends of the input, the server sends
an `Error`, and the session ends:

- an end inside a frame is `protocol`;
- a read error of the input is `internal`.

A `PullHello` with version 0 is `version-unsupported`. For each other version,
the server answers with a `PullHelloReply` that holds the lower of the version
of the client and 1. Each side ignores a key of the dict that it does not know.

Then the client sends any mix of `Get` and `ListRefs`. Each other kind of frame
is `protocol`.

## Get and GetReply

The path of `Get` is relative to the repository root, with no leading `/`. The
server does not percent-decode it. The server answers it as [The archive
view](serve-endpoints.md "The archive view") states, with the read rights of the
client of the session ([Read access](serve-endpoints.md "Read access")):

- An absent path, a refused path, and a path that the client cannot read get a
  `GetReply` with `found` false. The session goes on.
- A path that the view serves gets a `GetReply` with `found` true, then the body
  as chunks, then a chunk of length 0. `len` is the length of the body. A
  `.filez` built on request has no `len`.
- If the view fails before the reply, the server sends `Error` with `internal`
  in place of the reply, and the session ends.
- If the body fails after the reply, the server ends the body with the abandon
  marker. Then it sends `Error` with `internal` and ends the session. Examples
  are a read error and a stored file that holds fewer or more bytes than `len`.
  A `.filez` built on request can fail in the same way.

`Get _ostrya/refs/v1` is an absent path. A client gets a ref listing with
`ListRefs`.

## ListRefs

The server answers a `ListRefs` with a `GetReply` that holds `found` true and
`len`. Then it sends the listing as chunks.

The listing holds the refs that the client of the session reads ([The ref
listing](ref-listing.md)). The entries of field 0 select the local refs. The
entries of `collections` select the collection refs. With no `collections` key,
the listing holds no collection ref. For the same entries and the same rights,
the listing has the same bytes as the body of `GET /_ostrya/refs/v1`.

If a reply to a `ListRefs` has `found` false or no `len`, the client ends the
session with the error `protocol`.

In these cases, the server sends an `Error` in place of the reply, and the
session ends:

- `protocol`: more than 256 entries in the two lists together, an entry over the
  limits of one entry, or an entry that is not a selector entry ([Ref
  selectors](ref-patterns.md "Ref selectors")). The message of a refused entry
  of `collections` names the key.
- `limit-exceeded`: a listing larger than 128 MiB.
- `internal`: each other failure of the build of the listing.

[Ref selectors](ref-patterns.md "Ref selectors") states how the server counts
the entries.

A listing does not include some directories because of their names ([The ref
listing](ref-listing.md)). For each such directory, `ostrya send` writes one
warning line to standard error, one time in each session. The session goes on.

## The pull over HTTP and over a stream

The pull over HTTP sends no frame. A client gets a file with a `GET` of the
archive view, and a ref listing with a `GET` of `/_ostrya/refs/v1`. The response
bodies hold the same bytes as the stream bodies. The HTTP answers map to the
stream answers in this way:

- 404 is a `GetReply` with `found` false.
- `Content-Length` is `len`.
- 400 is an `Error` with `protocol`.
- 500 is an `Error` with `internal`. For a ref listing larger than 128 MiB, 500
  is an `Error` with `limit-exceeded`.
- 405 and 503 have no counterpart on a stream.

Over HTTP, the server keeps one copy of an entry that the query repeats ([GET
/_ostrya/refs/v1](serve-endpoints.md "GET /_ostrya/refs/v1")). A stream server
keeps each copy. A repeated entry does not change the selection, so the listing
has the same bytes over the two transports.

A pull of collection refs reads the ref listing or the summary of a remote, over
both transports ([The pull of collection refs](collection-pull.md)).

A pull of Ostrya requests the attachments of a commit over both transports, as
`.commitmeta` and `.commit` requests of their own ([Attachments in a pull from a
remote](related-commits.md "Attachments in a pull from a remote")). If the
repository holds an attachment complete, the pull requests neither file of that
attachment. The pull still requests each attachment below it that the repository
does not hold complete.
