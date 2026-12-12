# The S3 bucket repository {#format-extensions-s3-bucket}

A bucket repository is a repository in `archive` form in an S3 bucket. Each file
of the repository is one object of the bucket. The key of the object is the path
of the file under the prefix of the address. The bucket client of Ostrya
(`ostrya_remote::s3::Bucket`) reads and writes the objects with the S3 API. It
signs each request with AWS Signature Version 4.

The keys have the layout of a static `archive` repository. The `ostree` command
reads this repository over HTTP with no signature, at the URL of the bucket
followed by `/PREFIX`. The `ostree` command reads no key under `extensions/`.

## The address

The address of a bucket repository is `s3://BUCKET[/PREFIX]`.

- `BUCKET` is 3 to 63 characters: lowercase ASCII letters, digits, `.`, and `-`.
  It starts and ends with a letter or a digit. It holds no `..`, and it is not
  four decimal numbers that `.` separates.
- `PREFIX` is one or more segments that `/` separates. Each segment is not
  empty, is not `.` or `..`, and holds the characters `A-Z a-z 0-9 - . _ ~`
  alone. Ostrya drops one trailing `/`.
- The address holds no userinfo, no port, no query, and no fragment.

The endpoint and the addressing style give the URL of the bucket:

- With no endpoint, the endpoint is AWS, `https://s3.REGION.amazonaws.com`.
- An endpoint is an `http://` or an `https://` URL with no path, no query, no
  fragment, and no userinfo.
- Path style puts the bucket in the path: `ENDPOINT/BUCKET`. Virtual-host style
  puts the bucket in the host: `SCHEME://BUCKET.HOST[:PORT]`.
- The default style is virtual-host for AWS and path for an endpoint of the
  caller. A bucket name that holds a `.` gets path style by default. A style
  that the caller sets wins.
- Ostrya refuses virtual-host style for a bucket name that holds a `.` over
  `https`, and for an endpoint whose host is an IP address.

## The keys of a bucket repository

The keys are relative to the prefix, and each key starts with `PREFIX/`. With no
prefix, a key has no leading `/`. The keys of a bucket repository are:

- `config`, `summary`, `summary.sig`, `extensions/ostrya/lock`, and
  `extensions/ostrya/lock-probe`
- `objects/XX/<62 hex digits>.<ext>`, in lowercase hex, with `XX` the first two
  digits of the checksum, and `<ext>` one of `commit`, `commitmeta`, `dirtree`,
  `dirmeta`, `filez`, and `tombstone-commit`
- `refs/heads/<name>`, with a ref name of [Ref name
  validation](../object-store-layout.md "Ref name validation")
- `refs/mirrors/<id>/<name>`, with a ref name of [Ref name
  validation](../object-store-layout.md "Ref name validation") and a collection
  id that the collection id rule of [Ref name
  validation](../object-store-layout.md "Ref name validation") accepts. The
  collection id is at most 255 bytes. The refs of the collection id of the
  bucket are under `refs/heads/`, and no writer of Ostrya writes
  `refs/mirrors/<id>/` of that id. A key there comes from outside Ostrya. The
  push and the summary update skip it. The prune reads it as a root, and the
  fsck gives it a `ref` note.
- `deltas/<2>/<41>/<target>` and `deltas/<2>/<41>-<43>/<target>`, the layout of
  [Static delta
  directories](../object-store-layout.md "Static delta directories"), with the
  checksums in modified base64 and the target `superblock` or a part number with
  no leading zero. A bucket keeps this layout also on macOS, because S3 keys
  tell apart letter case.
- `delta-indexes/<2>/<41>.index`, the layout of [Static delta index
  files](../object-store-layout.md "Static delta index files") in modified
  base64
- `state/<64 hex digits>.commitpartial`, in lowercase hex: the partial-commit
  marker of a commit ([The fsck of a bucket
  repository](s3-bucket.md "The fsck of a bucket repository")).

The bucket client refuses each other key before it sends a request. A key from a
listing that is not one of these keys is a stray key.

Each request of the bucket client and of an S3 pull sends the path of a key in
the canonical form of SigV4: each byte other than `A-Z a-z 0-9 - . _ ~ /` goes
as `%XX` with uppercase hex digits. A `+` of a delta key goes as `%2B`. A
non-ASCII character of a ref name goes as the `%XX` of each of its UTF-8 bytes.
The path is the canonical URI of SigV4, so the signature covers the path on the
wire. The signer refuses a request whose path is in another form.

A list of a bucket repository is `ListObjectsV2` with the encoding type `url`.
The `prefix` parameter of each list ends in `/`: `PREFIX/objects/XX/`,
`PREFIX/objects/`, `PREFIX/refs/`, `PREFIX/deltas/`, `PREFIX/state/`, and
`PREFIX/` for the list of the multipart uploads. The fsck lists
`PREFIX/objects/` with `delimiter=/` too, and lists in full each common prefix
of that list that is not a fan-out prefix. Without the `/`, a list for
`s3://b/repo` also gives the keys of `s3://b/repo2`. With no prefix, the list of
the multipart uploads covers the whole bucket. The bucket client keeps an upload
only when its key is a key of a bucket repository.

In a listing with the encoding type `url`, each `%XX` is the byte that it names
and each `+` is a space. `rclone serve s3` 1.76.0 writes the key `a+b` as
`a%2Bb`, the key `sp ace` as `sp%20ace`, and the key `ü` as `%C3%BC`.

The bucket client follows the pages of a list with `continuation-token`, and the
pages of the list of the multipart uploads with `key-marker` and
`upload-id-marker`. Each page must move forward, or the list fails:

- Each decoded key and common prefix of a page of `ListObjectsV2` comes after
  each one of the earlier pages, in the byte order of UTF-8.
- A truncated page of `ListObjectsV2` with no key and no common prefix gives a
  continuation token that no page gave after the last page with a key or a
  common prefix, that page included. A run of more than 1000 such pages fails
  the list.
- The `NextKeyMarker` of each truncated page of `ListMultipartUploads` does not
  come before the key marker of the page before it, in the byte order of UTF-8.
  While the key marker stays the same, the `NextUploadIdMarker` is one that no
  earlier page gave for that key marker. S3 sorts the uploads of one key by the
  time of their start, so the upload id markers of one key have no order.

## The config of a bucket repository

The `config` of a bucket repository is a key file. The init of Ostrya writes it,
and each writer reads it. A bucket repository with no `config` refuses a push,
so the init comes first.

The init writes these lines. The line `collection-id` comes only with a
collection id, and the empty line and the group `[archive]` come only with a
zlib level:

```text
[core]
repo_version=1
mode=archive-z2
collection-id=<id>

[archive]
zlib-level=<level>
```

A bucket repository with a collection id is the primary server of that
collection. Its refs of that collection are under `refs/heads/`. The init
refuses a bucket that holds a `config`, so the collection id of a bucket
repository never changes.

A writer refuses a `config` in each of these cases:

- The `config` does not parse as a repository config.
- It states a mode other than `archive-z2` and `archive`.
- Its `collection-id` fails the collection id rule or is longer than 255 bytes.
- Its `tombstone-commits`, `indexed-deltas`, or `[ex-ostrya]
  keep-detached-related` is not a boolean.
- Its `zlib-level` is not an integer.

The refusal changes nothing in the bucket but the probe key of the writer lock.
The summary takes `mode`, `tombstone-commits`, `indexed-deltas`, and
`collection-id` of `[core]` ([The summary of a bucket
repository](s3-bucket.md "The summary of a bucket repository")).

A push builds each `.filez` that it uploads at the `[archive] zlib-level` of the
`config`, as a local `archive` repository writes its `.filez` objects. A
`config` with no `zlib-level` gives the level 6. The push clamps a value outside
1 to 9 to that range, as for a local repository.

A push reads `[ex-ostrya] keep-detached-related` of the `config`, with the
default `true`. If it is `false`, the push drops `ostrya.related` from each
`.commitmeta` that it uploads ([The switch of the
destination](related-commits.md "The switch of the destination")). The init
writes no `[ex-ostrya]` group.

## Object uploads

The bucket client writes an object from a stream with one `PUT` or with a
multipart upload. It reads the stream in parts of one part size:

- A body of at most one part goes in one `PUT KEY`.
- A longer body goes in a multipart upload. `POST KEY?uploads` starts the
  upload, and its answer gives the upload id in the element `UploadId`. `PUT
  KEY?partNumber=N&uploadId=ID` sends each part, one part after the other, with
  the part numbers 1 to the number of parts and no gap. Each part other than the
  last one holds the part size. `POST KEY?uploadId=ID` completes the upload. In
  the query, the upload id has the encoding of a query value of SigV4.
- A failure after the start of the upload sends one `DELETE KEY?uploadId=ID`,
  which aborts the upload. A failure whose last answer is a 404 with the code
  `NoSuchUpload` sends no abort, because the server holds no such upload.

The part size of an object of `N` bytes is the larger of 8 MiB and `(2N + 1 MiB)
/ 10,000`, rounded up to a whole MiB. It is 8 MiB up to 41,942,515,712 bytes.
The bucket client refuses an object that needs a part size over 5 GiB, more than
26,843,545,075,712 bytes. A part size is at least 5 MiB and at most 5 GiB, and
an upload has at most 10,000 parts. These are the S3 limits.

The body of the request that completes the upload is one line with no XML
declaration:

```xml
<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Part><PartNumber>1</PartNumber><ETag>"ETAG1"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"ETAG2"</ETag></Part></CompleteMultipartUpload>
```

Each `ETag` is the `ETag` header of the answer to the part, with its quotes, and
with `&`, `<`, and `>` escaped. The request has no `Content-Type`.

The answer that starts an upload has the root `InitiateMultipartUploadResult`.
`rclone serve s3` 1.75.1 and 1.76.0 write the root `InitiateMultipartUpload`
with no namespace, and the bucket client reads both. The answer that completes
an upload has the root `CompleteMultipartUploadResult`, or the root `Error`
after the head of a 200. The `ETag` of the result is `"<MD5 of the MD5 values of
the parts>-N"`, with `N` the number of parts, on `rclone serve s3` 1.75.1 and on
SeaweedFS 4.36. On `rclone serve s3` 1.76.0, the `ETag` of the result is the MD5
of the whole object. A later read of the key on `rclone serve s3` 1.75.1 and
1.76.0 gives the MD5 of the whole object. A later read on SeaweedFS 4.36 gives
the value of the result.

A push to a bucket repository gets the part size of each object from the size of
that object: the size of the stored file, or for a `.filez` that the push builds
from a repository of another mode, the size of the payload. A `.filez` of `N`
bytes of content is smaller than `2N + 1 MiB`. The push holds one part buffer
for each upload in flight, and runs at most `max_outstanding` uploads, 8 by
default. With parts of 8 MiB, the part buffers then hold about 64 MiB. A part
can take a new buffer while the fetcher still holds the buffer of the part
before it, so the bound is not exact.

## The writer lock

The key `PREFIX/extensions/ostrya/lock` holds the writer lock of a bucket
repository. A writer holds the lock while it changes the repository: an init, a
push, a prune, an update of the summary, and an fsck that deletes objects. A
read takes no lock. The `ostree` command does not read the key.

The key `PREFIX/extensions/ostrya/lock-probe` holds the probe of the writer
lock. Its body is 18 ASCII bytes: the text `ostrya lock probe` and a line feed,
in hex `6f 73 74 72 79 61 20 6c 6f 63 6b 20 70 72 6f 62 65 0a`. Each version of
Ostrya writes the same bytes. A take writes the key if it is absent, and no
writer deletes it. Do not delete the key, and do not set an expiry rule on it. A
delete between the two requests of a probe gives a false result of no exclusion.
The result is safe, because the writer then writes no lock. The `ostree` command
does not read the key.

The lock is a key file with one group, in this order:

```text
[lock]
id=<64 lowercase hex digits>
host=<host name>
pid=<process id>
operation=push
started=<seconds since the epoch, UTC>
```

- `id` identifies one run of one writer. A reader compares it with its own id
  alone. Ostrya writes the SHA-256, in lowercase hex, of the text
  `HOST\nPID\nNANOS\nCOUNTER`: the host name, the process id, the time in
  nanoseconds since the epoch, and a counter of the process. Two runs give the
  same id only with the same host, process id, nanosecond, and counter value.
- `host` is the host name, with the escapes of a string value of a key file:
  `\s` for a space at the start, and `\\` for a backslash. The value is empty if
  the host name cannot be read.
- `operation` is `init`, `push`, `prune`, `summary`, or `fsck`.
- `started` is the time of the take.

A body is the lock of an unknown writer in each of these cases:

- The body is not UTF-8.
- The body is not a key file.
- The body has no group `[lock]`.
- The body is larger than 64 KiB.

An `id` that is not 64 lowercase hex digits names no writer. A take fails on
such a lock, and a break removes it.

A writer sends these requests:

- Probe: before a request to the lock key, `PUT` of the probe body to the probe
  key with `If-None-Match: *`. A 412 shows that the server honors the header. A
  2xx gives a second `PUT` of the same body. A 412 to the second request shows
  that the server honors the header. A 2xx to it shows that the server ignores
  the header, so the lock gives no exclusion. The writer then fails, and it
  wrote no lock. A lock that the key holds does not change. After a request with
  an unknown outcome, the writer reads the probe key. The probe body there after
  the first request gives the second request. The probe body there after the
  second request fails the operation with an unknown outcome, and the writer
  writes no lock. Other bytes there count as a 412. Only a program other than
  Ostrya writes other bytes to the probe key. A 412 to a request after an
  unknown outcome shows that the server honors the header. Each take runs the
  probe, and a writer keeps no result of an earlier probe.
- Take: after the probe, `PUT` of the body with `If-None-Match: *`. A 412 fails
  the operation. A take with no break then writes only the probe key. After a
  request with an unknown outcome, the writer reads the key. The body of the
  take there means that the take holds the lock, because no other run writes its
  `id`.
- Check: `GET` of the lock, and a compare of its `id` with the own `id`. Another
  `id`, no `id`, or no lock stops the writer before its next change.
- Release: `GET` of the lock. With the own `id`, `DELETE` with `If-Match` and
  the `ETag` of the `GET`. A 412 leaves the lock, and the writer reports that
  its lock was broken. A `GET` with no `ETag` gives a `DELETE` with no
  condition. If a `DELETE` removed the lock but its answer did not arrive, the
  writer sends the `DELETE` again. If another writer took the lock between the
  two requests, the second request gets 412. The writer then reports that its
  lock was broken, although its release was complete.
- Break: after the probe, `GET` of the lock, `DELETE` with `If-Match` and the
  `ETag` of the `GET`, and then a take. The break removes the lock that it read,
  whatever its `id`. A `GET` with no `ETag` fails the break, and the writer
  deletes no lock. After a 412, the writer reads the lock again. A lock there
  fails the break, because another writer changed the lock after the `GET`. No
  lock there means that its holder removed it, and the writer goes on to the
  take. If the take fails, the lock that the break deleted stays deleted.

The lock has no expiry time. A lock that a writer leaves when it ends with no
release stays until a break removes it.

The lock has two windows:

- Another writer can break the lock and take its own after a check, and before
  the change that the check guards. That writer does not stop the change.
- On a server that ignores `If-Match`, another writer can break the lock and
  take its own between the `GET` and the `DELETE` of a release or of a break.
  That writer then loses its lock.

Observed behavior of the servers:

- `rclone serve s3` 1.75.1 ignores `If-None-Match: *` on `PUT`: a second
  conditional `PUT` gives 200 and writes the object. It ignores `If-Match` on
  `DELETE`: a wrong `ETag` gives 204 and deletes the object, and an absent key
  gives 204. So the probe refuses each writer on this server before a request to
  the lock key.
- `rclone serve s3` 1.76.0 honors both headers. A conditional `PUT` to a key
  that holds an object gives 412 `PreconditionFailed`, and the object stays. A
  `DELETE` with a wrong `ETag` gives 412, and the object stays. A `DELETE` with
  the `ETag` of a `GET`, with its quotes or without them, gives 204. A `DELETE`
  with `If-Match` on an absent key gives 204, also with `If-Match: *`.
- SeaweedFS 4.36 honors both headers. A conditional `PUT` to a key that holds an
  object gives 412 `PreconditionFailed`, and the object stays. A `DELETE` with a
  wrong `ETag` gives 412, and the object stays. A `DELETE` with the `ETag` of a
  `GET`, with its quotes or without them, gives 204. A `DELETE` with `If-Match`
  on an absent key gives 412, also with `If-Match: *`.
- On each of these servers, a `PUT` gives a quoted `ETag`, and a later `GET` of
  the same bytes gives the same value.

## The init of a bucket repository

The init writes the `config` of a new bucket repository, with an optional
collection id and an optional zlib level. `ostrya remote init` runs it, with the
`s3://` address of its operand or of a remote:

1. It refuses a collection id that fails the collection id rule or is longer
   than 255 bytes, and a zlib level outside 1 to 9. It sends no request before
   these checks.
2. It takes the writer lock with `operation=init`.
3. It writes `config` with `If-None-Match: *`. A key that holds a `config`
   refuses the init, and the `config` stays as it is.
4. It releases the writer lock.

The init writes no summary and no ref. A failure before the write of `config`
changes nothing but the lock and the probe key, and the init releases the lock.
A failure after the write leaves the `config`, and the bucket repository is then
ready for a push. A crash leaves the lock, as for each writer.

## The push to a bucket repository

A push writes the commits of a set of refspecs to a bucket repository with no
session. Each object goes up in the bytes of an `archive` repository. From an
`archive` repository, the push uploads the stored file. From a repository of
each other mode, the push builds a `.filez` at the `[archive] zlib-level` of the
`config` of the bucket ([The config of a bucket
repository](s3-bucket.md "The config of a bucket repository")).

The steps of a push are:

1. The local checks: the depth, the collection, the refspecs, the source
   commits, and the bindings that need no `config`, as for a push over a
   session. A local refusal changes nothing in the bucket. The push refuses
   tags, a compression, and a refspec that deletes a ref, `:@ID:NAME` included.

2. The take of the writer lock with `operation=push`.

3. The read of `config`, which gives the namespace of each `DST`. Then these
   operations at the same time:

   - the listing and the read of the ref files of the ref directory of each
     namespace of the push, `refs/heads/` or `refs/mirrors/ID/`
   - the listing of the objects of the 256 fan-out prefixes

   The push reads no ref file of another namespace, and does not check the keys
   under `refs/` outside its ref directories. It does not list `refs/mirrors/`
   of the collection id of the bucket. The push trusts the listing of the
   objects alone. A bucket repository with no `config` refuses the push.

4. The check that no two `DST` refs name one ref of the bucket, `NAME` and
   `@OWN:NAME`, where `OWN` is the collection id of the bucket. Then the refusal
   of a `DST` `@OWN:NAME` whose `NAME` is 64 lowercase hex characters, as step 1
   refuses a plain `DST` of that form. Then the check of the bindings of each
   ref in its namespace, then the check of each ref update. Each tip of a ref in
   the bucket must be an ancestor of the new commit in the local repository,
   unless the push is forced. A tip that the local repository does not hold, or
   marks partial, is no ancestor. The fast-forward rule and the force apply to
   each ref in its own namespace.

5. The walk. It covers each source commit and its history, cut at the tip of the
   ref in the bucket. It also covers the full set of attachments of the offered
   commits, as a push over a session offers them ([Attachments in a
   push](related-commits.md "Attachments in a push")). It reads the trees of the
   commits that the bucket lacks, and of the offered commits with a
   partial-commit marker under `state/`. The walk reads no tree of another
   commit that the listing holds, because a commit object in the bucket has its
   whole tree in the bucket. The push lists `state/` only if the listing holds
   an offered commit. Each ref of the new ref set of each ref directory of the
   push must name a commit that the bucket holds or that the push uploads. Else
   the push fails before its first upload.

6. The upload of each tree object that the listing lacks. The upload also covers
   the `.commitmeta` of each commit that the bucket lacks and of each source
   commit. At most `max_outstanding` uploads run at a time. The bytes of a
   `.commitmeta` are the stored `.commitmeta`, without `ostrya.related` if
   `[ex-ostrya] keep-detached-related` of the `config` of the bucket is `false`.
   The push skips a `.commitmeta` that the bucket holds with the same bytes: the
   listing holds its key with the same size, and a read of the key gives the
   same bytes. A commit with no detached metadata after the switch uploads
   nothing, and the bucket keeps its copy. After a failed upload, the push
   starts no new upload and waits for the uploads in flight.

7. The upload of each commit object that the bucket lacks.

8. A check of the writer lock. Then the delete of the marker of each walked
   commit with a marker, at most `max_outstanding` deletes at a time. Then the
   write of each ref file that changes, in the order of the refspecs. A ref file
   holds the checksum in lowercase hex and a newline. A marker of a commit that
   the push does not offer stays.

9. The release of the writer lock.

The push writes no `summary` and no `summary.sig`. A `summary` and a
`summary.sig` that the bucket holds stay as they are. So they do not show the
refs that the push writes, as in a local `archive` repository with no
`auto-update-summary`. With no summary verification, a pull of a named ref reads
the ref file `refs/heads/<name>` when the summary does not list the ref.

Each `DST` of a push names its own namespace, as a ref of `Hello` does ([Hello
and HelloReply](push-session.md "Hello and HelloReply")). The collection `ID` of
the push adds `@ID:` to each plain `DST`, keeps an `@ID:` `DST`, and refuses a
`DST` of another collection. The `ostree.collection-binding` of a commit selects
no namespace. The `config` of the bucket takes the role of the server of a push
over a session:

| `DST`      | Collection id of the bucket | Ref key                | Collection binding of the commit         |
| ---------- | --------------------------- | ---------------------- | ---------------------------------------- |
| `NAME`     | any                         | `refs/heads/NAME`      | none, or the collection id of the bucket |
| `@ID:NAME` | `ID`                        | `refs/heads/NAME`      | none, or `ID`                            |
| `@ID:NAME` | another id, or none         | `refs/mirrors/ID/NAME` | `ID`                                     |

A commit whose collection binding is not in the last column of its row refuses
the push with `binding-mismatch`. So a commit with no collection binding goes to
`refs/heads/` alone. One push can write refs of more than one namespace. The
ref-binding check of check 7 of [Commit and
CommitReply](push-session.md "Commit and CommitReply") also applies: a commit
with `ostree.ref-binding` must hold the name part of its `DST`. A bucket has no
server and no client group, so `RepoPushOptions::disable_verify_bindings`, the
flag of `ostrya push --disable-verify-bindings`, alone skips this check. No flag
skips the check of the collection binding.

A push refuses an update when one ref directory of the new ref set holds a name
that is a directory of another name. An example is `a` and `a/b` in
`refs/heads/`. Each `refs/mirrors/ID/` is a ref directory of its own.

A commit object goes up only after each object of its tree. So at each point of
a push, a commit object in the bucket has its whole tree in the bucket, or it
has a partial-commit marker `state/<checksum>.commitpartial`. This is also true
for a push that failed. The repair of the fsck writes the marker before it
deletes an object of the tree of the commit. A push of the commit uploads the
objects of the tree that the bucket lacks before it deletes the marker.

A push that fails leaves one of these states:

- A failure before the ref writes changes no ref. The objects that went up stay,
  and a run again uploads only the rest. The push releases its lock.
- A failure of a ref write leaves some refs moved. A run again finds those refs
  at their new commits, and writes the other refs.
- A check of the lock that finds another lock, or no lock, stops the push before
  its next write. The push then releases no lock.
- A failure of the release, or a crash, leaves the lock. The next writer fails
  and names the holder, and a break of the lock removes it.
- A crash during a multipart upload leaves the upload open. It holds storage
  until a lifecycle rule of the bucket aborts it. A failed upload aborts its own
  multipart upload.

## The tree push to a bucket repository

A tree push writes a local directory to a bucket repository as one new commit,
with no session. `ostrya push-tree` with an `s3://` destination runs it. The
bucket has no server, so the client makes the commit. The commit is the server
commit of [Server commit](push-session.md "Server commit") and [The commit of
`push-tree`](push-tree-commit.md), with the `config` of the bucket in the role
of the server:

- The parent is the commit of the ref file of the branch in the namespace, which
  the push reads under the writer lock. With `orphan`, or when the branch is
  absent, the commit has no parent. With `orphan` on a branch that exists, the
  new commit replaces the tip with no check.
- The branch is `NAME` or `@ID:NAME`, and the collection of the push adds `@ID:`
  to a plain branch. The branch names its namespace by the table of [The push to
  a bucket repository](s3-bucket.md "The push to a bucket repository").
- `ostree.ref-binding` holds the name part of the branch, without `@ID:`, and
  each bound name, sorted.
- `ostree.collection-binding` holds the collection id of the bucket in
  `refs/heads/`, and the collection id of the namespace in `refs/mirrors/ID/`.
  The key is absent in `refs/heads/` of a bucket with no collection id.
- The timestamp is the value of the push, else the system clock of the client.
- The metadata entries, the subject, the body, and the root dirtree and root
  dirmeta are those of the push, in the order of [Server
  commit](push-session.md "Server commit").

With equal inputs, the commit is the commit that the receive side of a session
tree push writes, byte for byte.

The steps of a tree push are:

1. The local checks of the options, as for a session tree push, and the walk and
   the hash of the tree. A tree push to a bucket refuses tags. A local refusal
   and a failed walk send no request.
2. The take of the writer lock with `operation=push`.
3. The read of `config`, which gives the namespace of the branch. Then the read
   of the ref files of the ref directory of the namespace, and the listing of
   the objects, as for a push of commits. The push does not list `refs/mirrors/`
   of the collection id of the bucket.
4. The checks of the refs. `OWN` is the collection id of the bucket. The tree
   push refuses a branch `@OWN:NAME` if `NAME` is 64 lowercase hex characters,
   as step 1 refuses a plain branch of that form. It refuses the branch
   `ostree-metadata` in `refs/heads/` of a bucket with a collection id, as a
   server refuses it. The ref directory must hold no name that is a directory of
   another name after the push. Each ref of the namespace other than the branch,
   and the parent, must name a commit that the listing holds. A failed check
   uploads nothing.
5. The build of the commit object. The tree push refuses a commit object larger
   than the metadata size cap of [Foundational constants](../constants.md), 128
   MiB, before an upload. A tree push to a bucket has no frame, so the 1 MiB
   `Commit` frame of an ostrya server does not limit the commit.
6. The upload of each object of the tree that the listing lacks, at most
   `max_outstanding` uploads at a time. A dirtree and a dirmeta object go up as
   their bytes. A symlink goes up as the framed archive header alone. A regular
   file goes up as the framed archive header, then its payload in raw DEFLATE.
   The level is the level of the compression of the push, else the `[archive]
   zlib-level` of the `config` of the bucket.
7. The upload of the commit object, if the listing lacks it.
8. A check of the writer lock, then the write of the ref file of the branch, if
   the branch moves.
9. The release of the writer lock.

The push reads each file as a stream and hashes its header and its payload
again. A file that changed after the hash pass fails the read at the end of the
payload. The bucket client then has not sent the last part of the object: a
single `PUT` is not sent, and a multipart upload is aborted. The push uploads no
commit object and writes no ref.

A tree push writes no `summary`, no `summary.sig`, and no `.commitmeta`, and it
signs no commit. A signature of the commit comes from three operations: a pull
of the commit into a local repository, a sign there, and a push of the commit.
That push uploads the `.commitmeta` alone. The failure states are those of a
push of commits.

## The summary of a bucket repository

The summary update writes the summary of a bucket repository. It is the one
writer of `summary` and `summary.sig`: a push, the init, the fsck, and the prune
write no summary. `ostrya remote summary -u` runs it, with the `s3://` address
of its operand or of a remote.

The summary of a bucket repository is the root summary alone. The update writes
no summary of an auth item, no file under `extensions/ostrya/summary/`, and no
anchor commit.

A pull of collection refs reads the refs of a bucket repository from its summary
alone ([The pull of collection refs](collection-pull.md)). So a bucket
repository with no summary serves no collection ref.

- Field 0 holds the refs of `refs/heads/`, sorted byte-wise by name. A bucket
  repository with no ref gets a summary with an empty field 0.
- `ostree.summary.collection-map` holds the refs of each `refs/mirrors/ID/` with
  a ref, by collection id. The update skips each key under `refs/mirrors/ID/` of
  the collection id of the bucket. It does not check the key and does not read
  the ref file.
- `ostree.summary.mode`, `ostree.summary.tombstone-commits`,
  `ostree.summary.indexed-deltas`, and `ostree.summary.collection-id` come from
  `mode`, `tombstone-commits`, `indexed-deltas`, and `collection-id` of `[core]`
  in the `config` of the bucket, as the local summary takes them from a local
  `config`. A `config` that sets `tombstone-commits=true` gives
  `ostree.summary.tombstone-commits` the value true.
- `ostree.static-deltas` holds each delta of `deltas/` with a superblock, sorted
  by delta name, with the SHA-256 of its superblock. A delta directory with no
  superblock is not in the map. Each read of a superblock takes the strict rule
  of an absent key. A superblock that is gone at its read, with an answer 404
  `NoSuchKey`, is not in the map. Each other answer 404 refuses the update.
  These also refuse the update: a superblock key whose directory names do not
  decode as a delta, and a superblock larger than 128 MiB in the listing or in
  its read.
- `ostree.summary.last-modified` is the time of the write, or the value of the
  caller.
- The facts of a ref entry come from the commit object in the bucket. The update
  reads each commit object of a ref with one `GET`, up to the 128 MiB cap of a
  metadata object. It checks the SHA-256 of the object against its name. It
  sends no list of `objects/`. A ref whose commit has a partial-commit marker
  under `state/` is in the summary as each other ref. The update reads no key
  under `state/`.

The summary has the bytes of the root summary of a local repository with the
same refs, commits, deltas, `config`, and `last-modified`. One difference
applies, and it comes from outside the summary builder. A local repository with
a collection id writes a new `ostree-metadata` anchor commit to
`refs/heads/ostree-metadata` before its summary. So its ref set holds one more
ref. A bucket repository writes no anchor commit.

The steps of the update are:

1. The read of `config`, by the strict rule of an absent key. A bucket with no
   `config` refuses the update before the lock.
2. The take of the writer lock with `operation=summary`.
3. The list of `refs/` with a read of each ref file. An update with no summary
   signer probes `summary.sig` at the same time. The probe is a `GET` with
   `Range: bytes=0-0`, and only an answer 404 `NoSuchKey` is an absent key. An
   update with a summary signer sends no request for `summary.sig` before its
   write.
4. The refusals below.
5. At the same time: the reads of the commit objects, and the list of `deltas/`
   with the read of each superblock as a stream.
6. The build and the signatures of the summary.
7. A check of the lock, the write of `summary`, and then the write of
   `summary.sig` if a summary signer signed the summary.
8. The release of the lock.

These states refuse the update, and the refusal changes nothing in the bucket
but the probe key of the writer lock:

- a ref key under `refs/` other than `refs/heads/<name>` and
  `refs/mirrors/<id>/<name>`
- a ref file that does not hold 64 lowercase hex digits and a newline
- a ref name of `refs/heads/` or of one `refs/mirrors/<id>/` that is a directory
  of another ref name of the same directory, as `a` is of `a/b`
- a ref whose commit the bucket does not hold, and a commit object of a ref that
  does not have the checksum of its name
- a `summary.sig` in the bucket and no summary signer. The update never deletes
  `summary.sig`, so it never makes a signed bucket repository unsigned.

Between the two writes of step 7, a reader sees the new summary and the old
signature. A reader that verifies the summary refuses it. A reader never accepts
a summary that its signature does not cover. A read after an update that
succeeds finds a matching pair.

An update with a summary signer fails with an error that states the state of the
pair in two cases:

- The write of `summary.sig` fails after the server accepted the write of
  `summary`. The bucket holds the new summary. It can hold the old `summary.sig`
  or no `summary.sig`. If the write of `summary.sig` has an unknown outcome, the
  bucket can also hold the new `summary.sig`. The pair then matches.
- The write of `summary` fails with an unknown outcome: the HTTP client failed,
  or the last answer was 408, 429, or 5xx. The bucket can hold the new summary
  with the old `summary.sig` or with no `summary.sig`.

The error names `ostrya remote summary -u`. Before the error, the update tries
to release its lock. An update again with the same signers writes a matching
pair. A refusal of the write of `summary`, for example an answer 403, gives the
error of the bucket client. A refusal of the first request of that write changes
nothing. A refusal of a request that the bucket client sent again can leave the
new summary with the old `summary.sig`. The cause is that the server can accept
an earlier request of the same write. An update with no summary signer gives the
error of the bucket client in each case. A process that stops between the two
writes gives no error. The fsck with the summary keys reports each such pair as
an error on `summary.sig`.

## The fsck of a bucket repository

The fsck checks a bucket repository. `ostrya remote fsck` runs it. Without a
repair, the fsck takes no writer lock and writes no key. Each read of `config`,
of a ref file, of `summary`, of `summary.sig`, of a superblock, and of an object
takes the strict rule of an absent key: only a 404 with the code `NoSuchKey` is
an absent key, and each other 404 fails the run. At most `max_outstanding` reads
run at a time.

The steps of the fsck are:

1. With the repair, the read of `config`. A `config` that is absent or breaks a
   rule of [The config of a bucket
   repository](s3-bucket.md "The config of a bucket repository") refuses the
   repair. The run then writes no key and takes no lock. Else the take of the
   writer lock with `operation=fsck`. A lock of another writer fails the run
   before the read of an object. Without the repair, the read of the lock.

2. The check of `config`.

3. These operations at the same time:

   - the list of `refs/` and the read of each ref file
   - the listing of the objects of the 256 fan-out prefixes
   - the list of `objects/` with `delimiter=/`
   - the list of `state/`
   - the list of the incomplete multipart uploads

   Each key under `refs/` must be `refs/heads/<name>`, or
   `refs/mirrors/<id>/<name>` with an id other than the collection id of the
   bucket. Each ref file must hold 64 lowercase hex digits and a newline. Each
   key under `objects/` that is not an object key is a stray key. Each ref must
   name a commit of the listing. The list of the uploads needs a permission of
   its own, so a refusal of it fails the run before the read of an object.

4. The read of `summary`, and at the same time of `summary.sig` when the run
   verifies the signature of the summary. The list of `deltas/`, and the read of
   the superblock of each delta that the summary advertises.

5. The read of each commit object of the listing, whole, up to its size in the
   listing and to the metadata size cap of 128 MiB. An object that is larger
   than its listed size is read again up to the cap. The SHA-256 of the bytes
   must be the checksum of the name, and the bytes must parse as a commit. Then,
   without the repair, the check of field 2 of each commit that parses, as
   [Attachments in the fsck](related-commits.md "Attachments in the fsck")
   states. This check includes the commits with a partial-commit marker. The
   listing must hold the commit of each attachment, and `state/` must hold no
   marker `state/<checksum>.commitpartial` of it. An attachment with an `Absent`
   or a `Partial` finding of its own is `Partial`, at each depth. This check
   reads no object.

6. The walk of the tree of each commit that parses, also of a commit whose bytes
   do not match its name. The run reads each dirtree and each dirmeta once, and
   checks its checksum and its parse. A dirtree that does not parse ends its
   subtree.

7. The read of each `.filez` of the trees as a stream, in chunks of 64 KiB. The
   framed archive header must parse. A symlink has no payload. The payload of a
   regular file must inflate to the size that the header declares, with no bytes
   after its DEFLATE end. The content checksum must be the checksum of the name.
   A body that fails in transit is read again once from its start. A second
   failure in transit fails the run.

8. The count of the objects of the listing that no commit reaches. A
   `.commitmeta` of a commit of the listing is reached. The run reads no such
   object.

9. Without the repair, the read again of these objects, one time for each
   object:

   - each object of a `missing` finding that the listing does not hold;
   - the commit of each `Absent` attachment of an `attachment` finding.

   Then the read again of the commits of each object of a `missing` finding that
   is still absent. Each read is a `GET` with `Range: bytes=0-0`, by the strict
   rule of an absent key.

10. With the repair, the check of field 2 of step 5 against the state after the
    repair, then the repair below and the release of the lock. The markers after
    the repair are the markers of the list of `state/` that the repair does not
    delete, and the markers that the repair writes. A commit object that the
    repair deletes is absent, and a commit whose own object the repair deletes
    gets no check. Without the repair, the read of the lock again.

When a finding names a missing or a bad object of a tree, the run reads each
dirtree of the trees one more time. It then names the commits that reach the
object.

A run without the repair takes no lock, so a writer can change the bucket during
the run. The listing of the 256 fan-out prefixes is no snapshot: a push can
upload an object under a prefix that the run listed before, and its commit under
a prefix that the run lists after. A prune can remove a commit and its objects
after the run read the commit. So before the run records a `missing` finding for
an object that the listing does not hold, it reads the object again. If the key
holds an object now, the finding is a note. Else the run reads each commit of
the finding again, and the finding names only the commits that the bucket still
holds. If the bucket holds none of them, the run records no finding. A commit
that is gone at its read gives no finding. A run with the repair holds the lock,
so no writer changes the bucket during the run.

Each finding has one kind, and is an error or a note:

- `config`, an error: `config` is absent, or breaks a rule.
- `ref`, an error: a key under `refs/` that is no ref key, a ref file that does
  not parse or is gone at its read, or a ref whose commit the bucket does not
  hold.
- `ref`, a note: a ref key under `refs/mirrors/` of the own collection id. The
  run reads no such ref file. The summary update and the push skip the key, and
  the prune keeps the commit of the ref.
- `summary`, an error: the summary does not parse, fails the check of its
  signature, names a ref at a commit that the bucket does not hold, or names a
  delta whose superblock is absent or has another SHA-256. With the summary
  keys, an absent `summary` or `summary.sig` is an error too. A `summary` or a
  `summary.sig` larger than 64 MiB is one error. The detail of a `summary.sig`
  that the summary keys do not verify states that a summary update with the
  summary signers writes a matching pair. A `summary.sig` can hold more than 64
  blobs under the key of an engine of the summary keys. The detail is then the
  refusal of the limit, with no other text. This refusal comes before a verifier
  runs. The detail of an absent `summary.sig` states that a summary update with
  the summary signers writes a `summary.sig`.
- `summary`, an error: with a summary in the bucket, a delta map of the bucket
  that the run cannot build. This is a key `deltas/<fanout>/<leaf>/superblock`
  whose directory names do not decode as a delta, or a superblock larger than
  its cap. The run then does not compare the deltas. With no summary, the run
  does not list `deltas/`.
- `summary`, a note: an absent summary with no summary keys, or a summary that
  differs from the ref files or from the deltas of the bucket in another way.
- `stray`, an error: a key under `objects/` that is no object key.
- `missing`, an error: an object of a tree that the listing does not hold, or
  that is gone at its read.
- `missing`, a note: without the repair, an object of a tree that the listing
  does not hold, and that the read again finds.
- `mismatch`, an error: an object whose bytes do not have the checksum of its
  name.
- `corrupt`, an error: an object that does not parse, a `.filez` that does not
  inflate as its header declares, or an object over the metadata size cap.
- `attachment`, an error: an entry of field 2 of a commit that is `Absent`,
  `Partial`, or `Defective`. The key is the object key of the commit that holds
  the entry, and the detail is the reason of the finding of the local fsck. With
  the repair, the run classifies the entry against the state after the repair
  (step 10). The repair writes and deletes no key for it.
- `attachment`, a note: without the repair, an `Absent` attachment whose commit
  the read again finds. The run then drops each `Partial` finding that an
  attachment below it gives, when no `Absent` or `Partial` attachment error
  stays on that attachment. The run repeats this step until it drops no finding.
  In a run without the repair, a `Partial` finding whose attachment has no
  marker comes from an attachment below it. This step uses the findings alone
  and sends no request.
- `marker`, a note: without the repair, the partial-commit marker of a commit
  that the run walked, whose tree has no `missing`, `mismatch`, or `corrupt`
  finding, and whose own object has none.
- `upload`, a note: an incomplete multipart upload.
- `lock`, a note: a writer lock at the start or at the end of the run, or a lock
  of the run that is gone at its release.

The summary of a bucket repository changes only with the summary update, and a
push writes no summary. So a summary that lists old refs is a note. A summary
that a pull trusts and that leads the pull to an absent object is an error.

The repair runs after the checks:

1. A check of the lock. Then the write of the partial-commit marker
   `state/<checksum>.commitpartial` for each commit that reaches a tree object
   of a `missing`, a `mismatch`, or a `corrupt` finding. The marker holds the
   one byte `0x66`, as the `.commitpartial` marker of a local repository. A
   commit that holds a marker gets no new one, and a commit whose own object is
   bad gets none. Then the delete of each marker that a run without the repair
   gives a `marker` note. A marker of a commit that the listing does not hold
   stays until a prune ([The prune of a bucket
   repository](s3-bucket.md "The prune of a bucket repository")).
2. A check of the lock, and the delete of each object of a `mismatch` and a
   `corrupt` finding: the commit objects, then the objects of the trees. A bad
   commit object goes also when a ref names it, and the report names each such
   ref.

At most `max_outstanding` writes and deletes run at a time. After a failed write
or delete, the repair starts no new one, and waits for the ones in flight. A
failure after the first check of the lock gives an error. The error holds the
report, with each marker and each delete that completed. It also states that the
repair is incomplete. The bucket can then hold the marker of a commit whose bad
objects are still in the bucket. A push of that commit uploads no object that
the listing holds, and then deletes the marker, so the bad objects stay with no
marker. Run the fsck with the repair again before a push.

The repair deletes no commit because of a bad object of its tree. So each ref
keeps its commit, unless the object of the commit is bad. A ref whose commit
object the repair deleted is a `ref` error in the next run. A summary that names
that commit is a `summary` error. A push of a ref whose commit has a marker
uploads the objects of the tree that the bucket lacks. Then the push deletes the
marker ([The push to a bucket
repository](s3-bucket.md "The push to a bucket repository")). A push of a ref
whose commit object the repair deleted uploads the commit again. The pull of
Ostrya reads no key under `state/`.

## The prune of a bucket repository

The prune deletes the objects of a bucket repository that no root reaches.
`ostrya remote prune` runs it. The prune takes the options `--refs-only`,
`--depth`, `--keep-younger-than`, and `--no-prune` of `ostrya prune`, with the
same meaning. The library refuses each other option of the local prune before a
request. The prune also refuses `--break-lock` together with `--no-prune` before
a request. So a run with `--no-prune` removes no writer lock of another writer.

The prune keeps the objects of the listing that a local prune with the same
options keeps in a repository with the same refs and objects. The prune also
keeps the objects of the commits that the summary names and of their
attachments, under the bound of the run. Two differences apply:

- The prune reads field 2 of each commit that the walk reaches, and keeps the
  attachments as the local prune keeps them ([Related
  commits](related-commits.md)). It reads no `.commitmeta`, so it reads no
  supplement. So it deletes a supplement that no other root reaches, and the
  objects that only that commit reaches. It also deletes the `.commitmeta` of a
  supplement that the listing does not hold. The local prune keeps it. With
  `--refs-only` or `--keep-younger-than`, the local prune keeps each supplement
  of a reached commit. Without these options, each commit of the listing is a
  root, and the difference is the `.commitmeta` of an absent supplement alone.
- Without `--refs-only` and `--keep-younger-than`, the prune also deletes the
  `.commitmeta` of a parent commit that the listing does not hold. The local
  prune keeps it when its bound reaches that parent.

The roots are:

- the commit of each ref of `refs/heads/` and `refs/mirrors/<id>/`, under the
  bound of `--depth` or `--keep-younger-than`. The refs of `refs/mirrors/<id>/`
  of the collection id of the bucket are roots too, as in a local prune. The
  prune deletes none of them. A ref whose commit the bucket does not hold is no
  error, and it keeps nothing.
- the commit of each ref of the summary, in field 0 and in
  `ostree.summary.collection-map`, with no parent. A summary that does not
  parse, or that is larger than 64 MiB, fails the run before its first delete.
  With no summary, these roots are absent.
- without `--refs-only` and `--keep-younger-than`, each commit of the listing.
  Each root then keeps no parent, because each parent in the listing is a root
  of its own. The walk reads each commit one time. The kept objects of the
  listing do not change, with one exception: the walk does not reach a parent
  commit that the listing does not hold, so the prune deletes the `.commitmeta`
  of that commit.
- the commit of each field 2 entry of a commit that the walk reaches: the
  attachments. With `--refs-only` or `--keep-younger-than`, an attachment is a
  root under the bound of `--depth` or `--keep-younger-than`, also an attachment
  of a commit of the summary. Without these options, an attachment keeps no
  parent, as each other root, so the walk still reads each commit one time.

The walk reads field 2 from the bytes of each commit object that it reads, and
sends no other request for it. It roots on field 2 entries that are not sorted,
on two entries with one name, and on the field 2 entries of an attachment. A
defective field 2 entry, with an empty name or with a checksum that is not 32
bytes, roots nothing and gives one warning. The other entries of the field root
as usual. The text of the warning is `related commits in field 2 of commit
<checksum>: <reason>`, and `ostrya remote prune` writes each warning on standard
error after `warning: `, before the lines on standard output, and exits 0. An
entry that names a commit that the listing does not hold roots nothing and gives
no warning. The walk keeps the name of that commit, so the prune keeps its
`.commitmeta`.

The walk reads each commit and each dirtree that it reaches with one `GET`. It
reads the commits one at a time. It reads the dirtrees of the tree of one commit
at most `max_outstanding` at a time. It reads the next commit after the last of
these reads. If more than one read fails, the first read that fails in time
gives the error of the run. The walk drops the other reads in flight. It reads
at most the size of the object in the listing, and at most the metadata size cap
of 128 MiB. Each read holds the bytes of its object in memory, so the reads in
flight hold at most `max_outstanding` objects. The SHA-256 of the bytes of each
commit and dirtree must be the checksum of its name, and the bytes must parse.
Else the run fails before its first delete, and a run of the fsck with the
repair deletes the bad object. The walk sends no request for an object that the
listing does not hold, and reads it as absent: an absent commit or dirtree keeps
its own name and no object below it. A listed object that is gone at its read
fails the run. With `--keep-younger-than`, the walk can read a commit a second
time. This occurs when the time bound rejected the commit as a parent, and the
walk then reaches the commit as a root, for example as an attachment. The walk
reads each other commit one time.

A kept commit keeps its `.commitmeta`. A partial commit that the prune keeps
keeps its marker. An object is not reachable if only a dirtree that the fsck
deleted reaches it. So the prune deletes the object. A push of the commit of
that dirtree uploads the object again.

The steps of the prune are:

1. The read of `config`, by the strict rule of an absent key. These states of
   `config` refuse the run before it takes the lock: an absent `config`, a
   `config` that breaks a rule of [The config of a bucket
   repository](s3-bucket.md "The config of a bucket repository"), and a `config`
   that sets `[core] tombstone-commits=true`. The prune writes no tombstone.

2. The take of the writer lock with `operation=prune`. A run with `--no-prune`
   takes the lock too.

3. These operations at the same time:

   - the list of `refs/` and the read of each ref file
   - the listing of the objects of the 256 fan-out prefixes
   - the list of `deltas/`
   - the list of `state/`
   - the list of the incomplete multipart uploads
   - the read of `summary`

   A key under `refs/` other than `refs/heads/<name>` and
   `refs/mirrors/<id>/<name>` fails the run, also under `refs/mirrors/` of the
   collection id of the bucket. So does a ref file that does not hold 64
   lowercase hex digits and a newline.

4. The walk. A run with `--no-prune` then releases the lock, and reports the
   counts and the deletes that a run without it does.

5. The commits. One `DELETE` of each commit object to delete, then of its
   `.commitmeta` if it goes too, in one slot for each commit. Then the
   `.commitmeta` of each commit that the listing does not hold.

6. Each other object to delete. A `.tombstone-commit` stays.

7. The static deltas whose target commit is not in the bucket after the run:
   first the `superblock` of each, and then each other key of these deltas. A
   delta directory with no superblock goes too. A key under `deltas/` that is
   not a key of a bucket repository, and a directory whose names do not decode
   as a delta, stay. `delta-indexes/` does not change. Then the
   `state/<checksum>.commitpartial` marker of each commit that is not in the
   bucket after the run. A marker goes after the commit object of its commit.
   Each other key under `state/` stays.

8. The abort of each incomplete multipart upload of the repository, with `DELETE
   KEY?uploadId=ID`.

9. The release of the lock.

The run checks the lock before each of the steps 5 to 8 that has a key to delete
or an upload to abort. It also checks the lock after each 1000 deletes or aborts
of a step. A lock with another `id`, or no lock, stops the run before its next
delete, and the run releases no lock. Each delete is one `DELETE` of one key. At
most `max_outstanding` deletes or aborts run at a time. After a failed delete,
the run starts no new one, waits for the ones in flight, releases the lock, and
fails. A `DELETE` of a key that holds no object is a success.

The counts are the counts of [Prune removal
order](../object-store-layout.md "Prune removal order"): the total of the
objects of the listing, the objects to delete, and their size in the listing.
The counts leave out each `.commitmeta`, each `.tombstone-commit`, and the
static deltas. A delete of a key that holds no object counts too. The prune
deletes no ref.

A run that stops after its first delete leaves a bucket repository that a reader
can use: the commits go first, so each commit object in the bucket has each
object of its tree that it had before the run. The objects of the deleted
commits, their deltas, and their markers stay until the next run.

The prune writes no summary. The commits of the summary are roots, so the prune
deletes no commit that the summary names. A static delta of the summary goes if
its target commit is not in the bucket. The summary that names the delta stays
as it is until the summary update writes the summary again. A pull that trusts
that summary can then ask for an absent delta.
