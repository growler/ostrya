# The push session {#format-extensions-push-session}

A push session has this sequence:

1. `Hello`, which the server answers with `HelloReply`.
2. Any number of `Have` messages and object streams, in any order. The server
   answers each `Have` with `HaveReply` and each object stream with
   `ObjectsReply`.
3. `Commit`, which the server answers with `CommitReply`, or `Abort`.

A first message other than `Hello` is `protocol`. An object stream is one or
more objects, each one an `ObjectHeader` and its chunks, then `ObjectsEnd`. An
empty object stream, `ObjectsEnd` alone, gets an `ObjectsReply` with the counts
0 and 0.

The server enforces these rules, or depends on them, so a client must keep them:

- `Hello` names no ref two times: no name two times, and not `NAME` with
  `@OWN:NAME`, where `OWN` is the collection id of the server.
- The refs of `Commit` are a subset of the refs of `Hello`, each with the text
  of its name in `Hello`. The subset is not empty and names no ref two times.
  The refs of a server commit are its branch and its tags.
- `Have` and `missing` name objects of the types 1 to 4.
- An object has the encoding `deflate` only if it is a file and `HelloReply`
  lists `deflate`.
- A `Have` holds at most `max-have` entries, and its frame fits in `max-frame`.
- A session sends at most one detached metadata dict for each commit. The commit
  is a commit that the session sends, or the new commit of an update.
- Before `Commit`, a session sends each object that the tree of a commit of the
  session reaches, unless the server holds the object. The commits of the
  session are the commits that it sends and the new commits of the updates. The
  session does not need to send the parent commits. A session with a server
  commit sends the objects of its tree, and the objects of the tree of each
  commit object that it sends.
- A session with a server commit sends a commit object only for an attachment of
  the server commit. It sends a detached metadata dict only for such an
  attachment ([Server commit](push-session.md "Server commit")).
- To cancel an object, a client sends the abandon marker and then `Abort`.
- On a stream, a client sends one request and reads its reply before it sends
  the next one.

A push of a repository (`ostrya push`, `Repo::push`, and
`Repo::push_over_stream`) offers its commits in the first `Have`. The first
`Have` holds each source commit, its history, and then the full set of
attachments of the offered commits ([Attachments in a
push](related-commits.md "Attachments in a push")). With no depth, the history
ends before the current commit of the ref in `HelloReply`. If the server does
not hold the ref, or the local chain does not hold the commit of the ref, the
push offers no history commit. The client then offers the objects of the trees
of the commits that the server lacks, and of each source commit.

## Hello and HelloReply

The server runs these checks of `Hello` in this order. The checks do no I/O:

1. `one-way` true is `protocol`. A one-way stream starts with that `Hello` ([The
   one-way stream](one-way-stream.md)).
2. A version other than 1 is `version-unsupported`. The server offers no lower
   version.
3. A repository with `[core] locking=false` is `locking-disabled`. A malformed
   `[core] locking` value is `internal`.
4. A ref name that is not `NAME`, `REMOTE:NAME`, or `@ID:NAME` is `invalid-ref`.
   `NAME` and `REMOTE:NAME` follow the refspec rule ([Ref name
   validation](../object-store-layout.md "Ref name validation")). In `@ID:NAME`,
   `ID` follows the collection-id rule and is at most 255 bytes, and `NAME`
   follows the ref-name rule. The id is one name under `refs/mirrors/`, and a
   file system takes a name of 255 bytes at most.
5. Two names of one ref are `protocol`: one name two times, or `NAME` with
   `@OWN:NAME`, where `OWN` is the collection id of the repository. The server
   sends no `HelloReply`, so the client sends no object.
6. A `HelloReply` that holds a commit for each ref, and that needs a frame over
   1 MiB, is `limit-exceeded`.

Each ref of `Hello` has its own namespace. A plain `NAME` names the local ref,
under `refs/heads/NAME`. `@ID:NAME` names the ref `NAME` of the collection `ID`,
under `refs/mirrors/ID/NAME`. When `ID` is the collection id of the repository,
`@ID:NAME` names the local ref `refs/heads/NAME`, so `@OWN:NAME` and `NAME` name
one ref. One session can read and write local refs and the refs of more than one
collection.

Then the server runs the checks of the client group of the session. They do no
I/O, and each failure is `ref-denied`:

7. The session needs a client group that carries the auth item of the client.
8. A client group with no allow item that has `w`, `c`, `t`, or `d`, in any
   namespace, opens no push session.
9. A remote ref `REMOTE:NAME` in `Hello` is refused, because a push writes no
   remote ref.
10. A ref of `Hello` needs `r` in the effective rights of the group in the
    namespace of the ref (`ostrya-config(1)`, "Access modes and patterns"). `d`
    does not add `r`. `HelloReply` gives the current commit of each ref of
    `Hello`, so this check keeps a client from reading a ref through a push
    session.

`ostrya receive` and `ostrya serve` give a session the client group that carries
the auth item of the client ([Authentication of the receive
endpoint](serve-endpoints.md "Authentication of the receive endpoint")). The
session takes the allow items and the deny items of the group for the namespace
of each ref. With no such group, `ostrya receive` answers `Hello` with
`ref-denied` at check 7, and `ostrya serve` answers the `session` request
with 403.

A `Hello` with no ref passes checks 1 to 6, 9, and 10, so a client group that
opens a push session accepts it. A session whose `Hello` names no ref cannot
commit, because `Commit` names refs of `Hello` alone (check 1 of [Commit and
CommitReply](push-session.md "Commit and CommitReply")).

Then the server opens the transaction of the session, and the transaction takes
the repository lock shared ([Locks and on-disk state of a
receive](push-session.md "Locks and on-disk state of a receive")). A wait for
the lock past its time limit is `internal`. These steps follow, in this order:

1. The server reads `[core] lock-timeout-secs`, `[core] tmp-expiry-secs`,
   `[core] min-free-space-percent`, and `[core] min-free-space-size`. A
   malformed value is `internal`.
2. The server reads `[core] fsync`, `[core] per-object-fsync`, `[ex-integrity]
   fsverity`, `[ex-ostrya] keep-detached-related`, and, in an `archive`
   repository, `[archive] zlib-level`. A malformed value is `internal`.
3. In a `bare` repository, a new file in the staging directory must get the
   owner uid 0, else the session is `mode-refused`. Only root can store the
   owner of each file.
4. The server reads the ref of each name of `Hello` in its namespace. A failed
   read, and a ref file that does not parse, are `internal`.

An ostrya server announces these values in `HelloReply`:

- version 1;
- `mode`: the mode of the repository, with `archive` sent as `archive-z2`;
- `collection-id`: the collection id of the repository, when it has one;
- `max-frame`: 1 MiB;
- `max-have`: 16384;
- `encodings`: `raw` and `deflate`, in every mode;
- `parallel-uploads`: 1 on a stream, and the `parallel-uploads` setting of the
  endpoint over HTTP ([The receive
  endpoint](serve-endpoints.md "The receive endpoint"));
- the refs: the name of each ref of `Hello`, as `Hello` gives it, and the
  current commit of the ref in its namespace, in the order of `Hello`. A ref
  name that names a directory, or a path through a file, reads as absent. An
  alias gets the commit of its target.

A client of Ostrya checks the collection binding of the new commit of each ref
of a push of commits. A plain `NAME` and `@OWN:NAME`, where `OWN` is the
`collection-id` of `HelloReply`, take the collection id of the server.
`@ID:NAME` with another id takes `ID`. The client refuses these new commits:

- a new commit whose `ostree.collection-binding` is not that id;
- a new commit with no `ostree.collection-binding` on a ref of a collection
  other than the collection id of the server.

The client refuses a commit bound to `Y` on a ref `@X:NAME`, with `Y` other than
`X`, before it sends `Hello`. It runs the other checks after `HelloReply`, and
before it sends an object. It also refuses a ref `@OWN:NAME` that takes a commit
if `NAME` is 64 lowercase hex characters. Check 1 of [Commit and
CommitReply](push-session.md "Commit and CommitReply") refuses such a ref too.
Check 7 of [Commit and CommitReply](push-session.md "Commit and CommitReply")
states the same rules for the server. [Server
commit](push-session.md "Server commit") states the checks of a client of a
server commit.

## Have and HaveReply

A `Have` of more than 16384 entries is `limit-exceeded`. The server sets the bit
of an object when the session did not stage the object and `objects/` does not
hold it. Each entry gets its own bit, also an entry that the `Have` holds two
times. An empty `Have` gets an empty bitmap.

## Object streams

The server reads, hashes, and checks each object of a stream, also an object
that the repository or the session holds already. It stages an object that it
does not hold, and it drops the other objects. These conditions refuse an
object:

- A dirtree, dirmeta, or commit object larger than 128 MiB is `limit-exceeded`.

- The dirtree, dirmeta, and commit objects that the streams of a session read at
  the same time share one budget of 128 MiB. The bytes of an object count from
  its arrival to its stage step. The read that takes the session past the budget
  is `limit-exceeded`.

- An object of the types 1 to 4 whose bytes do not hash to its checksum is
  `checksum-mismatch`.

- The framed header of a file holds a length and 4 zero bytes ([File content
  object header](../metadata-objects.md "File content object header")). A
  non-zero pad byte is `protocol`, and a header larger than 1 MiB is
  `limit-exceeded`. A file object that ends inside its header, or whose header
  does not parse, is `protocol`.

- These are `protocol`:

  - a symlink with a payload;
  - a corrupt DEFLATE stream;
  - a payload of another size than the header states;
  - bytes after the end of an object;
  - a `deflate` payload of more than `D + D / 1024 + 65536` compressed bytes,
    where `D` is the payload size that the header states, with integer division.

- In a `bare` repository, these are `mode-refused`:

  - a file with the setuid or setgid bit;
  - a file or a dirmeta with a `security.capability` or `security.selinux`
    xattr.

  The key `allow-privileged` of the client group turns this check off
  (`ostrya-config(1)`, "Client keys").

- On macOS, in a `bare` repository, a regular file or a symlink whose header
  records the xattr `com.apple.provenance` is `mode-refused`. The kernel sets
  this xattr on each file with its own value, so a `bare` repository cannot
  store this xattr. The key `allow-privileged` does not change this check.

- In a `bare-user-only` repository, a file that the canonical rule of the mode
  does not allow is `mode-refused` ([Repository modes and on-disk
  storage](../modes.md)).

- An I/O error of the operating system is `internal`. An object that the
  free-space reserve of the repository refuses (`[core] min-free-space-*`) is
  `internal` too.

In an `archive` repository, the server stores a `deflate` body as sent. In each
other mode it inflates the body.

A detached metadata object (type 6) follows these rules:

- A second dict for one commit is `protocol`, also from another stream.
- All detached metadata of a session has one cap of 128 MiB. The read that takes
  the session past the cap is `limit-exceeded`. This cap is separate from the
  budget of the other metadata objects.
- The dict is an `a{sv}` in normal form that holds each key once. The value
  under `ostree.gpgsigs`, `ostree.sign.ed25519`, `ostree.sign.spki`, and
  `ostree.sign.dummy` is an `aay`. The value under `ostrya.x509.chains` is an
  `aaay` of at most 16 different chains. The value under `ostrya.x509.crls` is
  an `aay` of at most 16 different CRLs ([X.509 chains](x509-chains.md)). Each
  other dict is `protocol`.

The server writes no object and no dict to `objects/` before `Commit`.

`ObjectsReply` counts the objects of one stream that the server staged and the
dicts that it kept. `payload_bytes` counts the body bytes of these objects, with
the chunk framing removed, in the encoding of the wire. An object that the
server held already does not count. Over HTTP, an object that two `objects`
requests send at the same time can count in both replies.

## Commit and CommitReply

The server runs these checks of a `Commit` with no server commit in this order.
[Server commit](push-session.md "Server commit") states the checks of a `Commit`
with a server commit. Each failed check ends the session, and the session writes
nothing:

1. Each ref name has a form of check 4 of [Hello and
   HelloReply](push-session.md "Hello and HelloReply"). An update that writes a
   commit to a local name of 64 lowercase hex characters, also as `@OWN:NAME`
   for the collection id `OWN` of the server, fails this check too. A delete of
   such a name passes. A failure is `invalid-ref`. Then these are `protocol`:

   - a request with no update;
   - an update whose name is not the text of a name of `Hello`;
   - two updates of one ref.

2. A `CommitReply` that holds a commit in each `old` and the `new` of each
   update, and that needs a frame over 1 MiB, is `limit-exceeded`.

3. A detached metadata dict is `protocol` if all of these apply to its commit:

   - the session did not stage the commit;
   - no update names the commit as `new`;
   - the repository does not hold the commit.

4. The server reads the effective rights of the ref of each update in the client
   group, in the namespace of the ref. These updates are `ref-denied`:

   - an update of `ostree-metadata` in the local refs of a repository with a
     collection id, also as `@OWN:ostree-metadata`. In the namespace of another
     collection, `ostree-metadata` is a ref like the other refs;
   - an update of a remote ref `REMOTE:NAME`;
   - an update that writes a commit to a ref with neither `w` nor `t`.

   The server checks a delete at check 11.

5. The server reads the new commits in the order of the updates. A staged commit
   that does not parse is `protocol`, and a stored one is `internal`. Such a
   commit fails the check at once. A `new` commit that the session did not stage
   and that the repository does not hold is `missing-objects`. The absent
   commits fail together, after the read of the other commits.

   Then the server takes each detached metadata dict whose commit meets all of
   these conditions:

   - the repository holds the commit;
   - the session did not stage the commit;
   - no update names the commit as `new`.

   If an entry of field 2 of a commit of the session names that commit, the
   commit is an attachment that the repository holds. The server then drops the
   dict with no merge and no write. An entry with an empty name or with a
   checksum that is not 32 bytes names no commit.

   If a dict stays unnamed, the server reads field 2 of the held attachments
   that the commits of the session name. Then it reads field 2 of the commits
   that these attachments name. It continues one level at a time, until each
   dict is named or a level is empty. It reads the commit objects alone, each
   one time. The server also drops a dict that an entry of this walk names. Each
   other such dict is `protocol`.

6. Each object that the tree of a commit of the session reaches must be staged
   or present, else `missing-objects`. The parents of a commit are not required.
   The `missing` detail names at most 16384 objects. A staged dirtree that does
   not parse is `protocol`, and a stored one is `internal`.

   Then the server checks the attachments of each staged commit. These are the
   field 2 entries of each commit that the session staged, the staged parents of
   a new commit included ([Related commits](related-commits.md)). A new commit
   that the repository holds with a partial-commit marker gets the same check.
   The walk above completes its tree, and the session removes its marker. The
   server takes the new commits in the order of the updates, then the other
   staged commits in the order of their checksums. An entry with an empty name
   or with a checksum that is not 32 bytes is `protocol`.

   A new commit that the repository holds with no partial-commit marker gets the
   same check, in the same order. For such a commit, a defective entry in its
   field 2 is `internal`, and the message names that commit.

   Then the server reads each attachment that the session did not stage and that
   is not a new commit. An attachment can have attachments of its own. For an
   attachment that the repository holds with no partial-commit marker, the
   server reads field 2 from its commit object. It checks each attachment that
   this field 2 names by the same rules. It continues one level at a time, until
   a level is empty. It reads the commit objects alone, each one time, and reads
   no tree.

   A repository that the `ostree` command wrote can hold a complete commit whose
   attachments are absent. If field 2 of such a held attachment does not decode,
   the check is `internal`. If field 2 holds an entry with an empty name or with
   a checksum that is not 32 bytes, the check is `internal`. The message then
   names the held attachment.

   An attachment that the session did not stage and that the repository does not
   hold is `missing-objects`. The absent attachments of all levels fail
   together. The `missing` detail names each one in level order. In a level, it
   names them in the order of the commits that name them. The message is `<n>
   objects that the commits of the session and the held attachments below them
   name as attachments are neither staged nor present`. Past the cap of the
   detail, the message ends with `, the first <k> listed`.

   Then, in the same order, an attachment that the repository holds with a
   partial-commit marker is `missing-objects` with no `missing` detail. The
   message names the commit that holds the entry, field 2, and the defect. Below
   the first level, the commit that holds the entry is a held attachment.

   An attachment that the session staged is a staged commit, so its entries get
   this check. An attachment that the session staged, and an attachment that is
   a new commit, are complete through the walk above, also with a partial-commit
   marker. An entry below a held attachment that names such a commit passes. The
   walk does not read that commit, because the entries of its field 2 are in the
   first level.

7. The bindings of each new commit must agree with the ref of each update that
   takes the commit as its new value, else `binding-mismatch`. The server checks
   each ref in its own namespace:

   - If the commit has `ostree.ref-binding`, the list must hold the name part of
     the ref: `NAME` for `NAME`, for `@ID:NAME`, and for a remote ref
     `REMOTE:NAME` of a one-way stream. An empty list holds no name, so a commit
     with an empty list fails. A commit with no `ostree.ref-binding` passes this
     check. A client group with `disable-verify-bindings=true`
     (`ostrya-config(1)`, "Client keys"), and the rules of a one-way stream with
     the same flag, skip this check alone.
   - If the commit has `ostree.collection-binding`, the value must be the id of
     the namespace of the ref: `ID` for `@ID:NAME`, and the collection id of the
     repository for a local ref. In a repository with a collection id, a commit
     bound to `X` on a plain `NAME` thus fails unless `X` is that id. A one-way
     stream checks the key of the commit of a remote ref against the collection
     id of the repository. In a repository with no collection id, a two-way
     session refuses a commit with the key on a local ref. A one-way stream into
     such a repository does not check the key on a local ref and on a remote
     ref, and checks it on a ref `@ID:NAME`.
   - A commit with no `ostree.collection-binding` passes on a local ref and on a
     remote ref. On a ref `@ID:NAME` whose `ID` is not the collection id of the
     repository, it fails.
   - No key and no flag skips the checks of the collection binding.

8. A new commit that the client built must pass the signature verification of
   the client group, else `signature-required`. The verification reads the
   stored detached metadata of the commit and the incoming dict together, before
   the switch of step 9.

   In a group with `verify`, a dict that holds more than 64 blobs under the key
   of an engine that the trust group reads is also `signature-required`. A group
   with no `verify` checks no signature. A group with `verify=trust:NAME` checks
   each axis of the trust group. With `allow-unsigned=true`, a commit whose dict
   holds no blob under `ostree.gpgsigs`, `ostree.sign.ed25519`,
   `ostree.sign.spki`, and `ostree.sign.dummy` passes. A commit with a blob
   under one of these keys must pass the check, so a signature of an engine that
   the trust group does not read fails.

   A trust group with an X.509 trust checks each chain with the admission check
   ([The trust of a remote](x509-chains.md "The trust of a remote")). The check
   writes the CRLs that it keeps to the CRL cache ([The CRL
   cache](x509-chains.md "The CRL cache")), also for a commit that it refuses.

   A commit that no update names gets no verification, a staged parent and an
   attachment included. The checksum of an attachment is in field 2 of a commit
   of the session. A new commit is that commit, or binds it through the parent
   checksums of its history. The signatures of the new commit cover these
   checksums. The server checks that the bytes of each object hash to the
   checksum that names it ([Object streams](push-session.md "Object streams")),
   so a signature on an attachment adds no trust. An attachment that only a
   staged commit outside each history names is bound to no new commit. An
   attachment that is also a new commit gets the verification of its own updates
   alone, and the message names it as a new commit.

9. If `[ex-ostrya] keep-detached-related` is `false`, the server drops
   `ostrya.related` from each incoming dict ([The switch of the
   destination](related-commits.md "The switch of the destination")). The server
   then makes the staged objects durable. It signs each new commit one time with
   each key of the key `sign` of the client group.

   The search for the signature of a key reads the merged dict with no server
   signature of the session. It reads at most 64 blobs under the key of its
   engine, and a merged dict with more blobs is `signature-required`. The search
   checks the signatures of the keys before it in the session on their own.
   These signatures do not count to the limit.

   Each signature of a key carries the chain and the CRLs of its key group, by
   the append rule ([X.509 chains](x509-chains.md), [The
   writers](x509-chains.md "The writers")). A key that makes no signature
   appends no chain and no CRL. The server signs no other commit, a staged
   parent and an attachment included. The incoming dict of each other commit of
   the session, a staged attachment included, merges into its stored dict with
   no signature.

   The server then walks the history of each update that needs the fast-forward
   check. The walk starts at the new commit and follows the parents until it
   reaches the commit of the ref, an absent commit, or a root commit. An update
   of an absent ref needs no walk, so the parent chain of a new branch can stop
   at any depth. With `force` in the request and `w` and `d` on the ref, no walk
   runs. With `t` and no `w` on the ref, no walk runs. If the ref is present,
   check 11 refuses the update.

   A host application is a program that embeds the receive path of Ostrya. Its
   hook before the update can refuse with `ref-denied` or `internal`. The hooks
   get the name of each ref in canonical form. In this form, a ref of the
   collection id of the repository is a local ref. So `main` and `@OWN:main`
   give a hook the same value.

10. The server takes the update lock and reads the refs again, each ref in its
    namespace. These are `ref-denied`:

    - a ref that is an alias;
    - a ref path that a ref write cannot replace;
    - two updates that write a commit, where one names a directory of the other.

11. For each update, in this order:

    - A ref that is not in the expected state is `ref-mismatch`, with `ref` and
      `current`.
    - An update that writes a commit to a ref that is present, with `t` and no
      `w` on the ref, is `ref-mismatch`, with `ref` and `current`. This applies
      also when the commit is the current commit.
    - A delete of a ref that is present is `delete-denied` unless the ref has
      `d`. A delete of an absent ref changes nothing.
    - A new commit whose parent chain stops at an absent commit or a root commit
      before it reaches the commit of the ref is `non-fast-forward`. With
      `force` in the request and `w` and `d` on the ref, this check does not
      run.

12. A merged detached metadata dict larger than 128 MiB is `limit-exceeded`. The
    hooks of a host application can add entries to the dict. The merge of these
    entries can give this error before the update lock, at step 9. Then the
    server commits the transaction.

`CommitReply` has one entry for each update, in the order of `Commit`, with the
name that the client sent. [Locks and on-disk state of a
receive](push-session.md "Locks and on-disk state of a receive") states when the
server sends it.

### Server commit

A server commit is a commit that the server makes from a tree and the fields
that the client sends in `server-commit` ([Messages](messages.md)). Its parent
is the tip of the branch on the server. The server runs these checks in this
order. Each failed check ends the session, and the session writes nothing:

1. The branch and each tag are `NAME` or `@ID:NAME` with the rules of check 4 of
   [Hello and HelloReply](push-session.md "Hello and HelloReply"). None of them
   is a local name of 64 lowercase hex characters, also as `@OWN:NAME` for the
   collection id `OWN` of the server. Each bound name passes the refspec rule
   and holds no `:`. A failure is `invalid-ref`. Then these are `protocol`:

   - a `Commit` with an update;
   - a `Commit` with `force`;
   - a branch or a tag that is not the text of a name of `Hello`;
   - a ref that occurs two times among the branch and the tags.

   The branch and the tags must be in one namespace, after the server maps the
   refs of its collection id to the local refs, else `protocol`. So a branch
   `main` with a tag `@OWN:t` passes, and a branch `main` with a tag `@X:t`
   fails.

   A metadata value of the client that the commit cannot hold is also
   `protocol`. Ostrya reads and writes the metadata dict of a commit with at
   most 128 levels of containers. In that dict, the `v` of each value is under
   two containers: the dict and its entry. So the `v` can hold two levels fewer
   than in the message. Two attachments with one name are `protocol`.

2. A `CommitReply` that holds a commit in `old` of the branch, and that needs a
   frame over 1 MiB, is `limit-exceeded`.

3. The server reads the full set of attachments of the server commit. The full
   set is the attachments that field 2 of the server commit names, then the
   attachments that field 2 of each of these names. The server reads one level
   at a time, until a level is empty. It reads field 2 of a staged commit, and
   of a commit that the repository holds with no partial-commit marker. It reads
   each commit object one time, and reads no tree. A staged commit of the full
   set that does not parse is `protocol`. An entry of its field 2 with an empty
   name or with a checksum that is not 32 bytes is `protocol` too. Such an entry
   in field 2 of a held commit is `internal`, and the message names that commit.

   Then a detached metadata dict of the session is `protocol`, unless its commit
   is in the full set and the session staged it or the repository holds it. A
   commit object that the session staged is `protocol`, unless it is in the full
   set. With an empty field 2, the server reads no commit object, and each dict
   and each staged commit object is `protocol`.

   The server reads no field 2 of a commit with a partial-commit marker, so a
   dict or a staged commit object can be for a commit below it. One of these two
   checks can fail while the repository holds a commit of the full set with a
   partial-commit marker. In that case, the failure is the `missing-objects`
   failure of check 5 for that commit, with no `missing` detail.

4. These are `ref-denied`:

   - a branch or a tag `ostree-metadata` in the local refs of a repository with
     a collection id;
   - a remote ref `REMOTE:NAME`;
   - a branch without `c` in its namespace;
   - a tag with neither `t` nor `w` in its namespace.

   A bound name gets no ref and needs no right.

5. Each commit of the full set must be staged or present, else
   `missing-objects`. Then a commit of the full set that the repository holds
   with a partial-commit marker is `missing-objects`, with no `missing` detail.
   These are the rules of the second part of check 6 of [Commit and
   CommitReply](push-session.md "Commit and CommitReply"), with one change. An
   entry of field 2 of the server commit has no commit that holds it, so its
   message names no commit. The message of the absent commits is `<n> objects
   that the server commit and the attachments below it name as attachments are
   neither staged nor present`. A staged commit of the full set passes this
   check, also with a partial-commit marker, and check 6 walks its tree. The
   server uses the states that check 3 read, and reads no tree for this check.

6. Each object that the tree of the commit reaches, or the tree of a staged
   commit of the full set, must be staged or present, else `missing-objects`.

The commits of the session are the server commit and each staged commit of the
full set.

Checks 7 and 8 of a `Commit` with no server commit do not apply. The server
writes the binding keys, and `verify` and `allow-unsigned` of the client group
do not apply. The trust in a server commit comes from the authentication of the
client and from `sign`. A client group with no `c` gets no server commit, so
`verify` applies to each commit that its clients write (`ostrya-config(1)`,
"Access modes and patterns").

After the checks, the server makes the staged objects durable. At the same time,
if `[ex-ostrya] keep-detached-related` is `false`, the server drops
`ostrya.related` from the dict of each staged commit of the full set. It then
finds the size of the merge of each such dict into its stored dict. A merged
dict larger than 128 MiB is `limit-exceeded`. In a session with the hooks of a
host application, the hook of the host gets the server commit next, with the
branch and the tags in canonical form. The hook can refuse with `ref-denied` or
`internal`. Then no ref changes. A host whose hooks take no server commit
refuses with `ref-denied` at this step.

The server then takes the update lock. Under the lock, it reads the branch and
the tags in their namespace, and check 10 applies, with a write to each of these
refs. Then the server checks the branch, and then each tag, in order:

- A server commit with `orphan` on a branch that is present is
  `non-fast-forward`, unless the branch has `d`.
- A tag that is present is `ref-mismatch`, with `ref` and `current`. This
  applies also with `w` on the tag.

Then the server builds the commit under the update lock:

- The parent is the commit of the branch. With `orphan`, or when the branch is
  absent, the commit has no parent.

- The subject, the body, and the root dirtree and root dirmeta are the values of
  the client. Field 2 holds the attachments of the client, sorted by name in
  byte order.

- The timestamp is the value of `timestamp`, else the system clock of the
  server. The server does not read `SOURCE_DATE_EPOCH`.

- The metadata dict holds these entries, in this order, which is the order of
  `commit`:

  1. each entry of the client, in order, with duplicate keys kept. The server
     drops each entry under `ostree.ref-binding` and
     `ostree.collection-binding`, and moves each entry under
     `ostree.composefs.digest.v0` and `ostree.sizes` to items 4 and 5;
  2. `ostree.ref-binding` (`as`): the name part of the branch and of each tag,
     without `@ID:`, and each bound name, sorted byte-wise, with duplicates
     kept;
  3. `ostree.collection-binding` (`s`): the id of the namespace of the branch
     and the tags: `ID` for the refs `@ID:NAME` of a collection, or the
     collection id of the repository for the local refs. The key is absent for
     the local refs of a repository with no collection id;
  4. each entry of the client under `ostree.composefs.digest.v0`, in order;
  5. each entry of the client under `ostree.sizes`, in order.

  The server adds no `ostree.sizes` of its own.

Inputs that equal those of a commit that the repository holds give the checksum
of that commit. Then the commit object stays as it is.

The server signs the commit under the update lock with each key of `sign` of the
client group, each key one time. A key that signed the commit in its stored
detached metadata adds no signature. Each signature carries the chain and the
CRLs of its key group, by the append rule ([X.509 chains](x509-chains.md), [The
writers](x509-chains.md "The writers")). Check 12 applies to the merged dict.
The server signs no attachment.

The dict of each staged commit of the full set merges into its stored dict with
no signature, as in check 9 of [Commit and
CommitReply](push-session.md "Commit and CommitReply"). The server drops the
dict of a held commit of the full set with no merge and no write. Under the
update lock, the server reads each stored dict of a merge again. If a stored
dict changed, check 12 applies to its merged dict.

The server then moves the branch to the commit and creates each tag at the
commit, in one transaction commit. If the branch already names the commit, the
branch does not change. A bound name gets no ref. The steps of [Locks and
on-disk state of a
receive](push-session.md "Locks and on-disk state of a receive") follow.

A failure of the build is `internal`, for example a system clock before the Unix
epoch, or an I/O error.

With equal inputs and an empty field 2, the checksum of a server commit is equal
to the checksum of `ostree commit --no-xattrs -b BRANCH --bind-ref NAME ...`
with the same parent. For this comparison, the tool commits in a repository
whose `collection-id` is the collection of the target. The tool writes no
field 2. Each tag and each bound name is one `--bind-ref`, and `orphan` is
`--parent=none`.

Observed behavior: the tool version 2026.1 makes each commit in an `archive`
repository with `SOURCE_DATE_EPOCH=1700000000`. The commit has a subject, a
body, two `--add-metadata-string` entries with one key, and one `--add-metadata`
entry. The server commit carries the fields of the commit of the tool and its
metadata without the binding keys. The checksums are equal in these cases:

- no collection id in either repository;
- the local refs of a repository whose collection id is that of the tool;
- the collection of the tool in a repository with another collection id, and in
  a repository with no collection id;
- one `--bind-ref` as a tag and one as a bound name;
- a second commit on the branch, with the tip as its parent;
- `--parent=none` and `orphan` on a branch that exists.

`ostree fsck` passes on the repository of Ostrya after these commits. `ostree
refs -c` lists the collection refs that Ostrya writes, and `ostree show` reads
the commit.

The clients of a server commit are `ostrya push --onto` and `ostrya push-tree`
([The commit of `push-tree`](push-tree-commit.md)). Each client follows these
rules:

- `Hello` names the branch, then each tag, each as `NAME` or `@ID:NAME`.
  `--collection=ID` adds `@ID:` to a plain branch and to each plain tag. It
  keeps an `@ID:` operand. The client refuses an operand `@Y:NAME`, with `Y`
  other than `ID`, before it sends `Hello`. `--collection` does not change a
  bound name.

- After `HelloReply`, the client maps each ref of the `collection-id` of the
  reply to the local refs. The client refuses a branch and tags of more than one
  namespace before it sends an object, as check 1 refuses them on the server. It
  also refuses a branch or a tag `@OWN:NAME` whose `NAME` is 64 lowercase hex
  characters, with `invalid input`.

- After `HelloReply`, a tag that the server reports at a commit is
  `ref-mismatch` on the client. Then the client runs the checks of the server at
  `Commit` that need no state of the server:

  - The client refuses a metadata value that a commit cannot hold (check 1) as
    invalid input. Bytes that are not a `v` in normal form are `protocol` on the
    client.
  - The client encodes the `CommitReply` with an old commit on the branch and
    each tag (check 2). If its frame is longer than the `max-frame` of the
    server, the client refuses the server commit with `limit-exceeded`. A tag
    adds about 40 bytes and its name to the reply.
  - The client encodes the `Commit` frame of the server commit. A frame longer
    than the `max-frame` of the server is `limit-exceeded` on the client.

  An ostrya server announces 1 MiB. Thus the names, the subject, the body, and
  the metadata of the server commit must fit in one frame of 1 MiB, and so must
  the reply. These checks come before the first `Have`, so a refused server
  commit sends no object.

- `ostrya push-tree` offers the objects of the tree and sends the objects that
  the server lacks. It sends no commit object and no detached metadata. `ostrya
  push --onto` follows the rules below.

- A host whose hooks take no server commit answers `ref-denied`. The client has
  no fallback to a commit that it builds.

- The `CommitReply` must hold the branch, then each tag, in order. Each entry
  must have one new commit, the same for each entry, and a tag must have no old
  commit. Any other reply is `CommitOutcomeUnknown` on the client. The client
  prints the new commit.

`ostrya push --onto BRANCH REF` makes the server commit from the local commit of
the revision `REF`. The client does not split `REF` at `:`. The server commit
holds these fields of the local commit:

- the root dirtree, the root dirmeta, the subject, and the body;
- each metadata entry, in order, with the bytes of its value, except each entry
  under `ostree.ref-binding` and `ostree.collection-binding`. The entries under
  `ostree.sizes` and `ostree.composefs.digest.v0` pass unchanged. The server
  writes the bindings of the namespace of the branch, so the client does not
  check the bindings of the local commit;
- each entry of field 2, in the stored order;
- the timestamp of the local commit, or the value of `--timestamp`.

The client sends no parent, and no commit object and no `.commitmeta` of the
local commit. So a signature of the local commit does not reach the server, and
the server signs the new commit with `sign`. The client sends no supplement of
the local commit. The client refuses a local commit that the repository marks
partial before it writes a byte.

The client sends the full set of attachments of the local commit, by the rules
of [Attachments in a push](related-commits.md "Attachments in a push"):

- Under the repository lock and before `Hello`, the client reads the full set
  from the local repository, one level at a time. It reads the commit objects
  alone, and each commit one time.

- The first `Have` round offers the objects of the tree of the local commit and
  the commit of each attachment of the full set. If the server lacks an
  attachment, the client walks the tree of each lacking attachment. A second
  round runs only if these trees hold objects that the first round did not
  offer, and it offers these objects alone. The client walks no tree of an
  attachment that the server holds. With an empty field 2, the client runs one
  round.

- The client sends the objects that the server lacks: the objects of the tree,
  and the commit object and the tree objects of each lacking attachment. It
  sends the `.commitmeta` of each lacking attachment.

- The client refuses these cases with `Error::InvalidRelations` before it writes
  a byte:

  - an attachment that the local repository does not hold or marks partial, at
    each level;
  - an entry with an empty name or with a checksum that is not 32 bytes, in
    field 2 of the local commit or of an attachment;
  - two entries of field 2 of the local commit with one name, or entries that
    are not sorted by name in byte order.

- If the server holds an attachment and marks it partial, the client sends
  nothing for it. The server then refuses the server commit with
  `missing-objects` (check 5).

Observed behavior: a local commit of `ostrya commit --no-xattrs` in a repository
with a collection id, with a `--bind-ref` of its own, goes to a server with no
collection id. With `SOURCE_DATE_EPOCH=1700000000` on both sides, the checksum
of the server commit is equal to the checksum of `ostree commit --no-xattrs -b
BRANCH` over the same tree. The tool commit has the same subject, body, and
metadata options. A second push with `--tag`, `--bind-ref`, and `--timestamp`
gives the second commit of the tool with `--bind-ref` for each name and the same
`--timestamp`.

## Abort, abandon, and end of input

On a stream, these events end a session, and the server sends no `Error`:

- `Abort` between two messages;
- the abandon marker in an object, and then `Abort`;
- an end of the input before `Commit`, at a frame boundary or inside a frame or
  a chunk;
- a read error or a write error of the stream.

Over HTTP, `DELETE` takes the place of `Abort`. An `Abort` frame and an early
end in the body of an `objects` request get an `Error` with `protocol` ([The
receive endpoint](serve-endpoints.md "The receive endpoint")).

Each other failure ends the session after one `Error` frame. The server then
drops the transaction. The server reads no more input of the session after the
`Error` frame.

A failure before the transaction commit does not change the repository. A
failure in the transaction commit can leave objects, detached metadata, and some
refs written. An error of the hook after the update comes after the server wrote
the refs ([Locks and on-disk state of a
receive](push-session.md "Locks and on-disk state of a receive")).

## Locks and on-disk state of a receive

[Repository lock and
staging](../object-store-layout.md "Repository lock and staging"), [The update
lock](../object-store-layout.md "The update lock"), [Commit-state
markers](../object-store-layout.md "Commit-state markers"), [Ref
durability](../object-store-layout.md "Ref durability"), and [The
`ostree-metadata` anchor
commit](../summary.md "The `ostree-metadata` anchor commit") state the files
that a receive uses. A receive uses them in this order:

1. The transaction of the session opens after the `Hello` checks. It takes the
   repository lock shared, and it holds the lock to the end of the transaction
   commit. Under `[core] locking=false`, a one-way stream takes no repository
   lock.
2. At `Commit`, after check 9, the server takes the update lock. Under the lock
   it reads the refs again and runs checks 10 to 12. For a server commit, the
   server takes the update lock after check 6 of [Server
   commit](push-session.md "Server commit") and after the hook of the host
   application. The server also builds, writes, and signs the commit under the
   lock, because the commit bytes exist only after the read of the tip ([Server
   commit](push-session.md "Server commit")). A GPG signature then holds the
   lock for the time of the `gpg` run.
3. The server queues the detached metadata and the ref writes in the
   transaction. The policy regenerates the summary when `[core]
   auto-update-summary` is true ([Config file (`<repo>/config`, GKeyFile /
   INI)](../object-store-layout.md "Config file (`<repo>/config`, GKeyFile / INI)")).
   The server can also stage the anchor commit of `ostree-metadata` in the
   transaction. It does so if the policy regenerates the summary, a ref changes,
   and the repository has a collection id. The server reads the tip of
   `ostree-metadata` under the update lock. A failure of the anchor commit is
   `internal`, and the server publishes nothing.
4. The server commits the transaction. The transaction releases the repository
   lock at the end of this step.
5. The server removes `state/<commit>.commitpartial` of each commit of the
   session. With `[core] fsync`, it syncs `state/` one time after the last
   unlink ([Commit-state
   markers](../object-store-layout.md "Commit-state markers")).
6. If the policy regenerates the summary and a ref changed, the server builds
   the summary. It signs the summary with each key of `sign-summary` of
   `[ex-ostrya server]`, GPG keys first. Then it removes `summary.sig`, writes
   `summary`, and writes `summary.sig` if `sign-summary` names keys. A failed
   build or signature leaves the old `summary` and `summary.sig`.
7. The server releases the update lock. In a session with the hooks of a host
   application, the hook after the update runs next. Then the server sends
   `CommitReply`.

A failure in step 5 or 6 does not fail the commit. The server reports it as a
warning, and the warning does not go on the wire.

The server holds no lock for each ref. Two sessions that update one ref
serialize at step 2: each one reads the refs again and checks the expected state
under the update lock. The transaction commit is not atomic as a whole. A
failure in it can leave the detached metadata and some refs written.

If the send of `CommitReply` fails, the refs stay written, and the report of the
server holds the warning `reply-not-delivered`. If the hook after the update
returns an error, the server sends `internal` in place of `CommitReply`, and the
refs stay written.
