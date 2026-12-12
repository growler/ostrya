# The endpoints of `ostrya serve` {#format-extensions-serve-endpoints}

`ostrya serve` answers HTTP requests with three endpoints: the archive view, the
ref listing at `/_ostrya/refs/v1`, and the receive endpoint of a push under
`/_ostrya/receive/v1/`. No repository layout uses a path under `/_ostrya/`. Each
endpoint identifies the client of a request ([Authentication of the receive
endpoint](serve-endpoints.md "Authentication of the receive endpoint")). With
`proxy-protocol=true`, each connection starts with a PROXY protocol header
before the TLS handshake and the first request ([Authentication of the receive
endpoint](serve-endpoints.md "Authentication of the receive endpoint") states
its rules).

## Routing

The server routes a request by these rules, in this order:

1. If the server has a receive endpoint, a request goes to the receive endpoint
   when its raw path starts with `/_ostrya/receive/v1/` and its method is not
   `GET` or `HEAD`.
2. A request whose raw path is `/_ostrya/refs/v1` goes to the ref listing, for
   each method.
3. Each other request goes to the archive view. A method other than `GET` and
   `HEAD` gets 405 with `Allow: GET, HEAD` and `Content-Length: 0`. Then the
   server identifies the client ([Read
   access](serve-endpoints.md "Read access")). Then a path that does not decode
   gets 404.

The first two rules compare the raw path, with no percent-decoding. A path under
`/_ostrya/` that matches neither rule, for example
`/_ostrya/receive/v2/session`, gets the rules of the archive view.

A `GET` and a `HEAD` under `/_ostrya/receive/v1/` go to the archive view and
get 404. `ostrya serve` always has the receive endpoint. A server of
`ostrya-server` with no receive policies has no receive endpoint, so a `POST`
and a `DELETE` under that prefix go to the archive view and get 405.

A host application can mount the receive endpoint in a router of its own
([Commit and CommitReply](push-session.md "Commit and CommitReply"), check 9,
defines the term). In that router, a request to a known route of the endpoint
gets 405 when its method is not the method of the route. This rule includes
`GET` and `HEAD`. The response carries `Allow: POST` or `Allow: DELETE`.

## The archive view

`ostrya serve` serves a repository of any mode as an archive repository, so that
the tool can pull from it. `ostrya send` serves the same view over a stream
([Get and GetReply](pull-session.md "Get and GetReply")). The view answers a
path relative to the repository root in this way:

- The view builds `config`: `[core]\nrepo_version=1\nmode=archive-z2\n`, then
  `collection-id=ID\n` when the repository config sets it. In an `archive`
  repository, `indexed-deltas=VALUE\n` comes next when the repository config
  sets it. Each value is as the repository config writes it. The view serves no
  other key and no other group. The view parses the repository config again when
  its inode number, size, modification time, or change time differs from the
  last parse. One `statx` of `config`, which follows no symlink, reads these
  values. The next answer then shows the change. A symlink at `config` fails the
  read of the config, so the answer is an error of the view.

- The view serves these files as stored: the files under `refs/` and
  `extensions/`, and the `.commit`, `.dirtree`, `.dirmeta`, and `.commitmeta`
  objects. In an `archive` repository, it also serves the `.filez` objects and
  the files under `deltas/` and `delta-indexes/` as stored. A client requests a
  delta file by its modified-base64 path. On macOS the view reads the file at
  its hex path, and a path below `deltas/` or `delta-indexes/` that does not
  decode to the base64 path of a delta file is absent ([Static delta
  directories](../object-store-layout.md "Static delta directories")). [Read
  access](serve-endpoints.md "Read access") states which of these files a client
  gets. `extensions/ostrya` and each path under it are absent.

- `summary` and `summary.sig` are the files of the summary of the auth item of
  the client, as stored ([How the server sends a
  summary](auth-summaries.md "How the server sends a summary")). The root
  summary is never served.

- In each other mode, the view builds a `.filez` object on request. The object
  is the framed archive header of the logical metadata that the mode stores,
  then the payload in raw DEFLATE at `[archive] zlib-level`. An `archive`
  repository of Ostrya stores the same bytes for the same object at the same
  level. A symlink object is the header alone.

- If the file of a built `.filez` holds another size than its header states, the
  body fails during the transfer. The server sent the status and the headers
  before this failure.

- In these modes, `deltas/` and `delta-indexes/` are absent. The summary of an
  item and the ref listing name no delta ([The refs and the deltas of a
  summary](auth-summaries.md "The refs and the deltas of a summary"), [The ref
  listing](ref-listing.md)), so a pull fetches the objects loose.

- The view serves a ref alias under `refs/` as the ref that it names, when that
  ref is a regular file under `refs/`. The view resolves `.` and `..` in the
  alias body by name, from the directory of the alias, with no lookup in the
  file system. These paths are absent:

  - an alias of an alias;
  - an alias with an absolute body, also one that names a file under `refs/`;
  - an alias body that is not UTF-8;
  - an alias body with a `..` that goes above `refs/` at any step, also when the
    end result is under `refs/`;
  - an alias body with an empty component, as a trailing `/` gives;
  - an alias body with a component that the view refuses by name, for example a
    component that starts with `.`, other than `.` and `..`;
  - a symlink at another place on a path.

- The view opens a stored file with one `openat2` with `RESOLVE_BENEATH`,
  `RESOLVE_NO_SYMLINKS`, and `O_NONBLOCK`. The open is relative to the
  repository root, or to the `objects/` directory that the repository handle
  opened. Then the view checks the file type with one `statx`. The open of the
  handle refuses a symlink at `objects`. A FIFO, a socket, a device, or a
  directory at a served path is absent. A FIFO does not block the request. The
  view reads the body of an alias with `readlinkat` on a descriptor of the link
  itself.

- The view refuses these paths:

  - `.lock` and `.update.lock`;
  - `tmp` and `state`, and each path under them;
  - each path with an empty component or with a component that starts with `.`;
  - a `.file` path, and each path outside the families above;
  - a name longer than the kernel accepts.

  A refused path and an absent path get the same answer.

- A directory on the path that the server cannot search, and a file that the
  server cannot open, are errors of the view. For `summary` and `summary.sig`,
  the view also needs read permission on `extensions/ostrya/summary` ([How the
  server sends a summary](auth-summaries.md "How the server sends a summary")).

Observed behavior: with no summary, a pull of an alias name succeeds when the
commit has no ref binding.

One view deflates at most 16 `.filez` objects at the same time. The payload of
another built `.filez` waits until a compressor is free. `ostrya serve` has one
view. Each `ostrya send` session has its own view.

Over HTTP, `ostrya serve` applies these rules:

- The server removes the leading `/` of the request path and percent-decodes the
  rest. An escape takes hex digits in either case, and `+` stays `+`. A path
  with a bad escape, a NUL, or bytes that are not UTF-8 gets 404. A request path
  with no leading `/` gets 404.
- The server ignores the query. It identifies the client with the headers of the
  request ([Read access](serve-endpoints.md "Read access")).
- A path that the view serves gets 200 with its bytes. The response carries
  `Content-Length` when the view knows the length. A `.filez` built on request
  has no `Content-Length`.
- An absent path and a refused path get 404 with an empty body and
  `Content-Length: 0`. An error of the view gets 500 with an empty body and
  `Content-Length: 0`.
- No response of the view carries `Content-Type`.

For each request that gets 500 from an error of the view, `ostrya serve` writes
one error line to standard error:

```text
error: METHOD PATH: the read failed, and the server answers 500: ERROR
```

`PATH` is the request path as the client sent it, before the decode and with no
query. `ERROR` is the text of the error, for example `i/o error: Permission
denied (os error 13)` for a content object that the server cannot open. The line
writes each control character as an escape sequence, for example `\n`. A body
that fails after the status 200 gives no line.

A `HEAD` gets the status and the `Content-Length` of a `GET`, with no body. For
a `.filez` built on request, a `HEAD` reads no byte of a regular file object, no
xattr, and no `config`. In the modes `bare` and `bare-user-only`, the object of
a symlink is a symlink, and a `HEAD` reads its target. These cases get 200 for
`HEAD` and 500 for `GET`:

- an object whose metadata does not parse, or whose archive header the view
  cannot write;
- a `config` that the server cannot read as a repository config;
- an `[archive] zlib-level` value that is not a signed 64-bit decimal integer, a
  value with a leading `+` included. The view clamps a value in that range to
  the range 1 to 9.

For a built `.filez`, the result of the `config` read of a `GET` has precedence
over the result of the object lookup. So a missing object in a repository with a
bad `config` or `zlib-level` gets 404 for `HEAD` and 500 for `GET`.

The summary of an item states `archive-z2` in `ostree.summary.mode` in each
mode, `bare-user-shared` and `bare-user-private` included. Observed behavior:
the tool refuses a summary that states `bare-user-shared`. So the tool pulls
with a summary from a `bare-user-shared` repository only because the summary
states `archive-z2`. Not observed: the refusal of a summary that states
`bare-user-private`. The root summary states `bare-user-shared` or
`bare-user-private` in these two modes, and the view never serves it.

## Read access

`ostrya serve` and `ostrya send` serve the files of the archive view and the ref
listing to an identified client alone. `ostrya serve` identifies the client of
each request by the steps of [Authentication of the receive
endpoint](serve-endpoints.md "Authentication of the receive endpoint"). `ostrya
send` identifies the client of a session by its name (same section). A request
that identifies no item gets the status of its refusal, 401 or 403, with an
empty body and `Content-Length: 0`. A 401 carries the two `WWW-Authenticate`
headers. The server sends no message of the refusal. The steps also apply in a
repository with no client group: a credential over plain HTTP gets 403, and a
credential that matches no item gets 401.

When a group with `tls-accept-claim=true` carries the item of a client
certificate whose claims do not parse, each read of that client gets 403. This
also applies to the read of an object and of `config`. For each such read,
`ostrya serve` writes the error line of [Claims of a client
certificate](serve-endpoints.md "Claims of a client certificate").

The client group of the item then gives the rights (`ostrya-config(1)`, "Access
modes and patterns"):

- `refs/heads/NAME` is in the local namespace. `refs/mirrors/ID/NAME` is in the
  namespace of the collection `ID`. When `ID` is `[core] collection-id`, the
  server serves no path under that directory, also to a client that reads the
  local ref `NAME`.
- The server serves such a ref when the group of the item has `r` on `NAME` in
  its namespace. `w`, `c`, and `t` include `r`, and `d` alone does not. In a
  group with `tls-accept-claim=true`, the claims of the namespace replace the
  items of the group there ([Claims of a client
  certificate](serve-endpoints.md "Claims of a client certificate")).
- An alias needs `r` on its name and on its target. A target in another
  namespace takes the items of the group for that namespace.
- The server does not serve `refs/remotes/`, each other path under `refs/`, and
  `extensions/ostrya/`. An id under `refs/mirrors/` that fails the collection-id
  rule gives no right, so its refs are not served, and the ref listing leaves
  out its directory ([The ref listing](ref-listing.md)).
- `summary` and `summary.sig` are the files of the summary of the item ([How the
  server sends a summary](auth-summaries.md "How the server sends a summary")).
  An item with no summary gets the answer of an absent path.
- The server serves objects, `deltas/`, `delta-indexes/`, `config`, and the
  other files under `extensions/` to each identified client. The checksum of an
  object is the capability.

A path that the client cannot read gets the answer of an absent path: 404 over
HTTP, and a `GetReply` with `found` false over a stream. The server checks the
rights before it opens a file, so it reads no ref that the client cannot read.

A repository with no client group has one implicit group (`ostrya-config(1)`,
"No client group"). Each client then reads each local ref and each mirror ref,
and gets the summary of the `anonymous` item. A server of `ostrya-server` with
no receive policies identifies no client. Each read there gets the rights of the
`anonymous` item under the implicit group. `ostrya serve` always reads the
client groups.

A collection pull from a `file://` candidate reads the source through the file
system, and no client group applies ([The pull of collection
refs](collection-pull.md)).

## GET /_ostrya/refs/v1

A `GET` of `/_ostrya/refs/v1` gets a ref listing ([The ref
listing](ref-listing.md)). The server serves it with and without a receive
endpoint. The listing holds the refs that the client of the request reads ([Read
access](serve-endpoints.md "Read access")). The version of the listing is the
`v1` in the path, and no request negotiates it.

The query holds the entries of the two ref selectors of [The ref
listing](ref-listing.md):

- `&` splits the query into pairs.
- Each pair is `pattern=VALUE`, an entry of the local refs, or
  `collection=VALUE`, an entry of the collection refs. The key is the raw bytes
  `pattern` or `collection`, with no decoding, and the case counts. The pair
  splits at its first `=`. The pairs of the two keys can come in any order.
- The value is percent-decoded as a path is ([The archive
  view](serve-endpoints.md "The archive view")), so `+` stays `+`. The decoded
  value is one entry.
- A query with no `pattern` pair gives an empty selector of the local refs. This
  selector selects every local ref.
- A query with one or more `collection` pairs holds the list of the collection
  refs. A query with no `collection` pair holds no such list, so the listing
  holds no collection ref. A client sends an empty list as the one pair
  `collection=**`, which selects each collection ref.
- The server keeps one copy of an entry that more than one pair of the same key
  gives. Each pair of the two keys counts toward the limit of 256 entries ([Ref
  selectors](ref-patterns.md "Ref selectors")).

The HTTP layer of the server can refuse a request with a long target before
these checks. The rustdoc of `Server` in `ostrya-server`, "HTTP behavior",
states the limits of the HTTP layer. The server checks a request in this order:

1. A method other than `GET`, `HEAD` included, gets 405 with `Allow: GET`.

2. The server identifies the client. A refusal gets its status ([Read
   access](serve-endpoints.md "Read access")).

3. A bad query gets 400. A query is bad when it holds one of these:

   - an empty pair, a pair with no `=`, or a pair with a key other than
     `pattern` and `collection`;
   - a raw value larger than 12288 bytes, or a value that does not decode;
   - more than 256 pairs of the two keys together, or an entry over the limits
     of [Ref selectors](ref-patterns.md "Ref selectors");
   - an entry that is not a selector entry.

   The server refuses the 257th pair before it decodes it.

4. If 4 listings are in flight over all connections, the request gets 503 with
   `Retry-After: 1`. A listing is in flight from the start of its build until
   its response body drops.

5. Each error of the build gets 500, a listing larger than 128 MiB included.

`ostrya serve` writes one warning line to standard error for each directory that
a listing leaves out for its name ([The ref listing](ref-listing.md)), one time
in each run. For each request that gets 500 in step 5, it writes one error line,
in the form of an error of the view ([The archive
view](serve-endpoints.md "The archive view")). `PATH` is `/_ostrya/refs/v1`,
with no query.

A listing gets 200 with `Content-Length`. The body is the raw listing, with no
frame. A 400, a 405, a 500, and a 503 have an empty body and `Content-Length:
0`. No response carries `Content-Type`.

## The receive endpoint

Each request under the raw path prefix `/_ostrya/receive/v1/` is one step of a
push session. The endpoint does not percent-decode the path, and it ignores the
query. The routes are these:

- `POST session` opens a session. The body is one `Hello` frame. The answer is
  200 with the `HelloReply` frame and the header `ostrya-session`, which holds
  the session id.
- `POST session/ID/have`: the body is one `Have` frame. The answer is 200 with
  `HaveReply`.
- `POST session/ID/objects`: the body is one object stream. The answer is 200
  with `ObjectsReply`.
- `POST session/ID/commit`: the body is one `Commit` frame. The answer is 200
  with `CommitReply`.
- `DELETE session/ID` ends the session and its requests in flight. The answer is
  204 with no body and no `Content-Length`.

The steps of a session map to the messages of a push session over a stream.
`DELETE` takes the place of `Abort`, and the status of an error follows its code
([Error codes](error-codes.md)).

A session id is 32 bytes from the random source of the operating system, written
as 64 lowercase hex digits. The endpoint accepts an id in that form alone. If
the random source fails, `POST session` gets 500 with `internal`.

`POST session` runs these steps in this order:

1. It reads the `Hello` frame. If the whole body does not arrive within the idle
   time of the endpoint, the request gets 422 with `protocol`.
2. A `Hello` with `one-way` true gets 422 with `protocol`.
3. It runs checks 2 to 6 of [Hello and
   HelloReply](push-session.md "Hello and HelloReply"). Step 2 is check 1. These
   checks do not read the client group.
4. It takes a place in the session table. The open sessions, the sessions that
   open now, and the sessions that commit count toward the session limit of the
   endpoint. If they reach the limit, or if the endpoint stops, the request gets
   503 with `limit-exceeded`.
5. It makes the session id.
6. It gets the setup of the session from the authentication of the endpoint. A
   refusal gets 401 or 403 with `unauthorized`, and the place in the table
   becomes free. Under `ostrya serve`, an item that no client group carries, and
   a client group that opens no push session, give a refusal with 403.
7. It runs checks 7 to 10 of [Hello and
   HelloReply](push-session.md "Hello and HelloReply") with the client group of
   the setup. Then it opens the session transaction, as [Hello and
   HelloReply](push-session.md "Hello and HelloReply") states. If the endpoint
   stopped during these steps, the request gets 503 with `limit-exceeded`.

The idle time, the session limit, and `parallel-uploads` are settings of the
endpoint. `ostrya-serve(1)` states the options that set them for `ostrya serve`,
with their defaults.

These requests get 404 with an empty body:

- a path under the prefix that names no route;
- an id that is not a session of the owner of the request ([Authentication of
  the receive
  endpoint](serve-endpoints.md "Authentication of the receive endpoint"));
- a session that ended.

These events end a session:

- a commit, a failed step, and a `DELETE`;
- a request that ends before its response;
- a request body that sends no byte for the idle time;
- the idle time with no request in progress;
- a stop of the endpoint.

A request to a known route that reaches the endpoint with another method gets
405 with an empty body and `Allow: POST` or `Allow: DELETE`. Under `ostrya
serve`, a `GET` and a `HEAD` do not reach the endpoint
([Routing](serve-endpoints.md "Routing")).

The body of `session`, `have`, and `commit` is exactly one frame of at most 1
MiB. An empty body, a short body, a frame length of 0, bytes after the frame,
and a frame of another kind get 422 with `protocol`. A larger frame gets 422
with `limit-exceeded`.

The body of `objects` is one object stream, from the first `ObjectHeader` or
`ObjectsEnd` to `ObjectsEnd`, and then the end of the body. These bodies of
`objects` get 422 with `protocol`, and the session ends:

- a body that ends before `ObjectsEnd`;
- a byte after `ObjectsEnd`;
- an `Abort` frame in the body, with or without the abandon marker before it.

The body of `objects` has no size limit of its own.

A request body that fails, for example with a malformed chunked encoding, gets
500 with `internal`. The session ends as for a request that ends before its
response.

Each response body that is not empty is one frame, and the response carries
`Content-Length`. The endpoint adds no `Content-Type` and no `Retry-After` to a
response. The endpoint replaces an `Error` frame larger than 1 MiB with a short
`internal` frame and the status 500.

The endpoint drains the request body before some answers: a 404, a 405, a
refusal of the authentication, and the answer to a `DELETE`. It reads and drops
the body until the body ends, until more than 1 MiB has arrived, or until a time
limit ends. A failed step answers at once, with no drain, so bytes of the
request can stay unread.

One session runs its steps by these rules:

- Up to `parallel-uploads` `objects` requests run at the same time. One more
  gets 422 with `limit-exceeded`, and the session ends.
- One `have` request runs next to them. A second one gets 422 with
  `limit-exceeded`, and the session ends.
- If another request of the session is in flight, a `commit` request gets 422
  with `protocol`, and the session ends.
- An `objects` request counts from its start. A `have` request counts from the
  end of its body. A `DELETE` does not count.
- A failed step ends the session, unless the session commits. Each other request
  of the session in flight then gets 422 with `protocol` and the message `the
  session was aborted: CAUSE`.
- A request that ends before its response ends the session, unless the session
  commits.
- The endpoint aborts a session with no request in progress for the idle time of
  the endpoint. It also aborts a session whose request body sends no byte for
  that time.

The commit runs in a task of its own. A `DELETE`, a disconnect, and the idle
time do not stop it. A host application that stops the endpoint and keeps its
process running lets the commit go on to its end. `ostrya serve` has no graceful
shutdown: when its process ends, a commit in progress ends with it.

While the commit runs, each other request of the session gets 422 with
`protocol`, and the commit goes on. These requests are a `have`, an `objects`, a
second `commit`, and a `DELETE`. After the commit, each request of the session
and a `DELETE` get 404.

## Authentication of the receive endpoint

The endpoint checks the route and the method before it authenticates a request.
So a client with no credential gets 404 or 405 for a bad route or method. The
endpoint authenticates a request before it reads a byte of the body.

`ostrya serve` identifies the client of a request by the auth items of the
client groups (`ostrya-config(1)`, "Authentication items"). The steps apply to
each request of `ostrya serve`: the requests of the receive endpoint, and the
reads of the archive view and of the ref listing ([Read
access](serve-endpoints.md "Read access")). The identification gives one auth
item. The server takes the first step that applies:

1. A request with more than one `Authorization` header gets 401.

2. Over plain HTTP, a `Bearer` or `Basic` credential gets 403. This step also
   applies when a group has the `anonymous` item. The step does not apply in
   these cases:

   - `allow-cleartext-credentials` is true, from the key or from the option of
     `ostrya serve`;
   - a trusted proxy reports the scheme `https`.

3. A request with an `Authorization` header gets the item of its credential. A
   credential that matches no item gets 401, also when the request has a client
   certificate. A header with another scheme gets 401.

4. A request with a client certificate gets the first item that matches, in this
   order: `tls-sha256:HEX`, `tls:NAME`, `tls:*`. A certificate that matches no
   item gets 403. From a trusted proxy with `trusted-proxy-client-cert`, the
   certificate comes from that header alone, and never from the TLS handshake. A
   server with no `tls-client-ca` gets no client certificate, so its
   `tls-sha256:HEX`, `tls:NAME`, and `tls:*` items match no request. The other
   items of their groups still match. `ostrya serve` with no `tls-cert` and no
   `trusted-proxy-client-cert` ignores the `tls-client-ca` key, so a plain HTTP
   server and an HTTPS server can serve one repository.

5. A request whose client address is in the network of a `net:` item gets that
   item. When two items match, the item with the longer prefix wins.

6. A request gets the `anonymous` item, if a group has it.

7. Else, if a `token-sha256` or a `basic-sha256` item exists, the request
   gets 401. If no such item exists, the request gets 403.

The server splits `Authorization` at its first space, and removes the ASCII
white space at the start of the rest. The server compares the scheme with no
regard to case.

- A bearer token gets the item `token-sha256:HEX`. `HEX` is the SHA-256 digest
  of the token. The first field of the output of `printf %s "$TOKEN" |
  sha256sum` gives it.
- A Basic credential is the base64 of `USER:PASSWORD`. `USER` runs to the first
  `:`, so `PASSWORD` can hold `:`. The padding of the base64 is optional. The
  credential gets the item `basic-sha256:USER:HEX`, where `HEX` is the digest of
  the password.
- These credentials match no item:
  - an empty token, also `Bearer` with no space after it;
  - a Basic value that is not base64, for example a value that holds a `!`;
  - a Basic credential with no `:` or with an empty password;
  - a Basic credential whose user name is not UTF-8.

The server compares the digest of a bearer token with every `token-sha256` item
in constant time. It compares the digest of the user name and the digest of the
password of a Basic credential with every `basic-sha256` item in constant time.
It does not stop at a match.

With `tls-client-ca`, the TLS handshake verifies a client certificate against
the CA. A client with no certificate also connects. The server reads the
end-entity certificate one time for each connection:

- `tls-sha256:HEX` compares the SHA-256 digest of the DER bytes of the
  certificate.
- `tls:NAME` compares the CN of the subject with `NAME`, byte for byte. The
  subject must hold exactly one CN, in any RDN, of type UTF8String or
  PrintableString. A subject with no CN, with two CNs, or with a CN of another
  type matches no `tls:NAME` item. A certificate whose bytes do not parse
  matches no `tls:NAME` item, and can match `tls-sha256:HEX` and `tls:*`.

The client address is the TCP peer address, with the changes of the PROXY
protocol and of the trusted proxies below. An IPv4-mapped IPv6 address counts as
its IPv4 address.

With `proxy-protocol=true`, each listener reads a PROXY protocol header at the
start of each connection, before the TLS handshake. The source address of the
header replaces the peer address. These connections close with no byte of
response:

- a connection with no valid header;
- a connection that ends or fails in the header;
- a connection with no header within 30 seconds.

The bytes after the header go to the TLS handshake or to the first request. Each
peer that can connect states its own client address in the header, so only the
proxy must be able to reach the listener. The header is one of these forms:

- Version 1, a text line. The line starts with `PROXY ` and ends at its first
  CRLF, with at most 107 bytes, the CRLF included. `TCP4 SRC DST SPORT DPORT`
  and `TCP6 SRC DST SPORT DPORT` give the address `SRC`. One space separates two
  fields. Each address is of the family of the protocol. Each port is decimal
  digits alone, at most 65535. `UNKNOWN`, with any rest of the line, gives no
  address. Each other line is not valid, for example `UDP4` or a protocol in
  lowercase.

- Version 2, binary. The header is the 12-byte signature `\r\n\r\n\0\r\nQUIT\n`,
  a byte with the version 2 and the command, a family byte, a 16-bit big-endian
  length, and that number of bytes. The command `LOCAL` gives no address, and
  the server ignores its family. Under the command `PROXY`, the families give
  these results:

  - `0x00` gives no address.
  - `0x11` gives the IPv4 source address of an address block of at least 12
    bytes.
  - `0x21` gives the IPv6 source address of a block of at least 36 bytes.
  - `0x31` gives no address, with a block of at least 216 bytes.
  - Each other family is not valid, for example a datagram family.

  Each other version and command is not valid. The server ignores the TLVs after
  the address block.

A header with no address keeps the peer address. The check of `trusted-proxy`
below uses the source address of the header. So for a proxy that states the
address of its client in the PROXY header, the server does not read the
forwarding headers and the forwarded certificate.

`trusted-proxy` lists the networks of the trusted proxies.
`trusted-proxy-header` names the one request header from which the server reads
the client address of a request from a trusted proxy: `forwarded`,
`x-forwarded-for`, or `x-real-ip`. Each key needs the other. When the peer
address is in `trusted-proxy`, the server reads that header and no other header
of a client address:

- `Forwarded` (RFC 7239): each element of the list is one hop. A pair is
  `NAME=VALUE`. The server compares the names with no regard to case. A value is
  a token or a quoted string with `\` escapes. The `for` value of a hop is
  `IPV4`, `"IPV4:PORT"`, `"[IPV6]"`, or `"[IPV6]:PORT"`. `unknown`, an
  obfuscated name such as `_hidden`, a hop with no `for`, and another value give
  a hop with no address. An IPv6 address with no quotes, an unterminated quoted
  string, and another value that does not tokenize give a client with no
  address.
- `X-Forwarded-For`: each item of the comma list is one hop, with the white
  space around it removed: `ADDR`, `IPV4:PORT`, or `[IPV6]:PORT`. Another item
  is a hop with no address.
- `X-Real-IP`: one hop, in the forms of an `X-Forwarded-For` item.

In each form, `PORT` is decimal digits with a value of 65535 at most. A hop with
a larger port is a hop with no address.

The lines of the header join in their order. The server walks the hops from the
right, and skips each hop whose address is in `trusted-proxy`. The first other
hop is the client. When all hops are trusted, the client is the leftmost hop. A
hop with no address gives a client with no address, which matches no `net:`
item: the server does not take the address of the proxy in its place.

A header that is absent, or that has one line of white space alone, keeps the
peer address. A header with other text and no hop, for example `X-Forwarded-For:
, ,` or `Forwarded: ;`, gives no address. A header that is not UTF-8 gives no
address.

From a trusted proxy, the request counts as TLS for step 2 when the proxy
reports the scheme `https`, in any case. With `trusted-proxy-header=forwarded`,
the report is the `proto` of the selected hop. With the other two headers, it is
the rightmost value of `X-Forwarded-Proto`: the last comma item of its last
line, with no white space around it. The server reads the scheme also when the
header of the client address is absent.

`trusted-proxy-client-cert` names the request header that carries the client
certificate from a trusted proxy. It needs `tls-client-ca` and `trusted-proxy`.
The server reads the header for each request and never keeps the result for a
connection, because a proxy sends the requests of many clients over one
connection. The server percent-decodes the value, and `+` stays `+`. Then the
value is one of:

- a PEM certificate that starts with `-----BEGIN`, as nginx
  `$ssl_client_escaped_cert` gives it URL-escaped;
- the base64 of the DER bytes, as HAProxy `ssl_c_der,base64` gives it, or
  URL-escaped, as Traefik `passTLSClientCert` gives it.

An empty value, or white space alone, is no certificate. These values get 403
with `unauthorized`:

- a value with a comma, as the chain of Traefik holds;
- more than one line of the header;
- PEM with more than one `CERTIFICATE` section;
- a value that does not decode;
- a certificate that does not verify.

The server builds one verifier from `tls-client-ca` at start, and the TLS
handshake and each forwarded certificate use it, also on a plain HTTP listener.
The verifier checks the chain to a CA of `tls-client-ca`, the validity period,
and the `clientAuth` extended key usage. The server uses no intermediate
certificate from the proxy, so `tls-client-ca` must hold each intermediate CA.

The server keeps each verified certificate in a cache of 1024 entries, keyed by
the SHA-256 digest of its DER bytes, until the notAfter time of the certificate.
A full cache removes its oldest entry. The cache keeps no refusal.

From a trusted proxy, the header of `trusted-proxy-client-cert` alone gives the
certificate. The server does not use the certificate of the TLS handshake, which
is the certificate of the proxy. A request with no such header gives no
certificate. From a peer that is not in `trusted-proxy`, or with no
`trusted-proxy-client-cert`, the certificate of the TLS handshake applies.

From a peer that is not in `trusted-proxy`, the server reads no forwarding
header, no `X-Forwarded-Proto`, and no forwarded certificate. A trusted proxy
must set or remove the header of `trusted-proxy-header`, `X-Forwarded-Proto`,
and the header of `trusted-proxy-client-cert` in each request. If it does not, a
client can send these headers through the proxy, and take another address, the
scheme `https`, or another certificate.

A `session` request then selects the client group that carries the item. The
session takes the items of the group for the namespace of each ref of its
`Hello` ([Hello and HelloReply](push-session.md "Hello and HelloReply")). The
server does not try another item: a certificate that gets a `tls:NAME` item gets
no group of `tls:*`. These requests get 403 with `unauthorized`:

- a request whose item no group carries. The message is `no client group carries
  the item of the request`.
- a request whose group opens no push session in any namespace. The message is
  `client group 'NAME' opens no push session`. With no client group, the
  implicit group `anonymous` reads each ref and opens no push session.
- a request whose group has `tls-accept-claim=true`, when the claims of the
  certificate do not parse, or when they replace the rules of the group and open
  no push session ([Claims of a client
  certificate](serve-endpoints.md "Claims of a client certificate")).

Each 401 of `ostrya serve` carries two headers: `WWW-Authenticate: Bearer
realm="ostrya"` and `WWW-Authenticate: Basic realm="ostrya"`.

The owner key of a request is the text of its auth item, for example
`token-sha256:HEX` or `net:10.0.1.0/24`. A bearer token and a Basic credential
are two items, so they give two owner keys. The endpoint gives a session to its
owner alone. A request of another owner gets 404 for that session id. All
clients with one item share one owner key. So each anonymous client that knows a
session id reaches the session, and so does each client of one `net:` item.

A client certificate that gets a `tls:*`, `tls:NAME`, or `tls-sha256:HEX` item
of a group with `tls-accept-claim=true` gives `tls-sha256:HEX`, the SHA-256
digest of the DER bytes of the certificate. So two certificates with different
claims never share a session. This key is the key of no other client. The
certificate sets the item that it matches, and only the certificate of that
digest matches the item `tls-sha256:HEX`.

A refusal of the authentication gets its status, 401 or 403, and an `Error`
frame with `unauthorized`. A host application can mount the endpoint with an
authentication of its own. That authentication sets the status of a refusal, 401
or 403, its message, and its headers. The endpoint keeps these headers, also a
`Content-Type` or a `Retry-After`. It drops `Content-Length`,
`Transfer-Encoding`, and `Connection`, because it sets the framing and the
connection state itself. It cuts the message of the refusal to 4096 bytes at a
character boundary.

`ostrya receive` and `ostrya send` identify the client of an ssh session by its
name: `--client NAME`, else the value of `LOGNAME`, which sshd sets from the
password entry of the user. An empty `LOGNAME` counts as absent.

`ostrya receive` gives the session the policy of the client group that carries
`ssh:NAME`, with the items of the namespace of each ref. With no such group,
`Hello` gets `ref-denied`. `ostrya send` serves the refs that the client group
of `ssh:NAME` reads ([Read access](serve-endpoints.md "Read access")). When the
repository has client groups and no group carries `ssh:NAME`, `ostrya send`
writes one `error: MESSAGE` line and exits 1 before it reads its input. An ssh
session uses no `anonymous` item and no `net:` item, with one exception: in a
repository with no client group, an `ostrya send` session gets the `anonymous`
item, so the implicit group applies. `--client` is safe only under a forced
`command=` in `authorized_keys`, because a user with a shell can give any name.

## Claims of a client certificate

A claim is a URI SAN of a client certificate that states an allow item or a deny
item. A client group with `tls-accept-claim=true` reads the claims of the
certificate that gives the item of a request. A claim has one of these forms:

- `ostrya:ref:[MODES:]PATTERN` -- an allow item of the local refs.
- `ostrya:ref:!PATTERN` -- a deny item of the local refs.
- `ostrya:ref:[MODES:]@ID:PATTERN` -- an allow item of the collection `ID`.
- `ostrya:ref:!@ID:PATTERN` -- a deny item of the collection `ID`.

The text after `ostrya:ref:` is an `allow` item, or `!` and a `deny` item, in
the grammar of the client group (`ostrya-config(1)`, "Access modes and
patterns"). One parser reads both. A claim with no `MODES` has the mode `r`.
`MODES` comes before `@ID:`, and `!` comes before `@ID:`, so
`ostrya:ref:@ID:r:PATTERN` does not parse. `ID` passes the collection-id rule
and is at most 255 bytes. The server reads the URI SANs alone. It does not
percent-decode a URI, and it removes no white space.

- A claim with no `@ID:`, and a claim with `@ID:` of `[core] collection-id`,
  name the local refs. A claim with another `@ID:` names the collection `ID`.
- When the certificate holds one or more claims for a namespace, they replace
  the items of the group for that namespace. Deny claims alone leave no allow
  item, so they give no right there.
- In a namespace for which the certificate holds no claim, the items of the
  group apply.
- A URI whose scheme is not `ostrya`, in any case, has no effect. So do the SANs
  of other types, for example a DNS name.

The claims set the access alone. `verify`, `allow-unsigned`, `sign`,
`allow-privileged`, and `disable-verify-bindings` still come from the group, and
so does the group name of the report. The claims can give more rights than
`allow` of the group, so the CA of `tls-client-ca` grants the rights of each
certificate that it signs.

The claims of a certificate do not parse in these cases:

- A URI whose scheme is `ostrya`, in any case, is no claim form. A claim has the
  one kind `ref`, and the scheme and the kind are lowercase in a claim, so
  `OSTRYA:ref:a`, `ostrya:Ref:a`, and `ostrya:collection:ID:r:a` do not parse.
- The certificate holds more than 256 URIs whose scheme is `ostrya`.
- The certificate does not decode. The reason is `the certificate does not
  decode`.
- The certificate holds more than one subjectAltName extension. The reason is
  `the certificate holds more than one subjectAltName extension`.
- The subjectAltName extension does not decode. The reason is `the
  subjectAltName extension of the certificate does not decode`.

The server refuses such a request with 403 and `unauthorized`, when the selected
group has `tls-accept-claim=true`. A claim of any namespace that does not parse
refuses the request. A read gets 403 when a group with `tls-accept-claim=true`
carries the item of the certificate ([Read
access](serve-endpoints.md "Read access")). The message starts with `the claims
of the client certificate do not parse: `. `ostrya serve` writes an error to
standard error, which names the SHA-256 digest of the DER bytes of the
certificate and the URI:

```text
error: refused the client certificate tls-sha256:HEX: malformed claim 'URI': REASON
```

When no one URI is at fault, the line has the reason after the digest. The line
writes each control character of the URI and of the reason as an escape
sequence, for example `\n`. A group with `tls-accept-claim=false` reads no
claim, so claims that do not parse have no effect in it.

When the claims replace the rules of the group and open no push session, a
`session` request gets 403. The message is `the claims of the client certificate
open no push session in client group 'NAME'`.

The server reads the claims of the certificate of a TLS handshake one time for
each connection, and the claims of a forwarded certificate one time for each
entry of the cache of forwarded certificates. A cache entry also keeps claims
that do not parse. Claims never apply to a credential, a `net:` item, an ssh
client, or the `anonymous` item, also when the request has a client certificate.
