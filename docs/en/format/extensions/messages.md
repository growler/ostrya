# Messages {#format-extensions-messages}

Each message kind has a number, a direction, a protocol, and a body type:

- 1 `Hello` -- client to server, push, `(ua{sv}as)`.
- 2 `HelloReply` -- server to client, push, `(ua{sv}a(smay))`.
- 3 `Have` -- client to server, push, `a(yay)`.
- 4 `HaveReply` -- server to client, push, `ay`.
- 5 `ObjectHeader` -- client to server, push, `(yayy)`.
- 6 `ObjectsEnd` -- client to server, push, a body of zero bytes with no
  GVariant type.
- 7 `ObjectsReply` -- server to client, push, `(ut)`.
- 8 `Commit` -- client to server, push, `(a(symaymay)a{sv})`.
- 9 `CommitReply` -- server to client, push, `a(smaymay)`.
- 10 `Error` -- server to client, push and pull, `(ssa{sv})`.
- 11 `Abort` -- client to server, push, `()`, which is the one byte `0x00` in
  normal form.
- 12 `PullHello` -- client to server, pull, `(ua{sv})`.
- 13 `PullHelloReply` -- server to client, pull, `(ua{sv})`.
- 14 `Get` -- client to server, pull, `s`.
- 15 `GetReply` -- server to client, pull, `(bmt)`.
- 16 `ListRefs` -- client to server, pull, `(asa{sv})`.

A session refuses a message kind of the other protocol with `protocol`.

`Hello` holds the protocol version, a dict, and the ref names of the session.
Each ref name is the text of one ref ([Revision
syntax](../object-store-layout.md "Revision syntax")), with no `^`:

- `NAME`: a local ref of the server;
- `@ID:NAME`: a ref of the collection `ID`. When `ID` is the collection id of
  the server, the name is the local ref `NAME`;
- `REMOTE:NAME`: a remote ref. Only a one-way stream writes a remote ref.

These other name fields of the push protocol hold the same forms:

- the name of each entry of `HelloReply`;
- the name of each update of `Commit`;
- the name of each entry of `CommitReply`;
- the branch and the tags of `server-commit`.

The name of each ref carries its namespace. Thus one session can write local
refs and the refs of more than one collection.

The dict of `Hello` holds these keys:

- `agent` (`s`, optional): the name and the version of the client.
- `one-way` (`b`, optional): true for a one-way stream. A writer puts the key in
  the dict only when its value is true.

`HelloReply` holds the protocol version, a dict, and one `(name, commit)` entry
for each ref of `Hello`, in the order of `Hello`. The name of each entry is the
text of the name in `Hello`. An absent commit is an absent ref. The dict of
`HelloReply` holds these keys:

- `mode` (`s`, required): the mode of the repository.
- `collection-id` (`s`, optional): the collection id of the repository. A client
  reads it to find the namespace of each ref before it sends an object.
- `max-frame` (`u`, required): the frame limit ([Frame
  limits](frames.md "Frame limits")).
- `max-have` (`u`, required): the most entries of one `Have`.
- `encodings` (`as`, required): the encodings that the server accepts.
- `parallel-uploads` (`u`, required): the most object streams that run at the
  same time in one session over HTTP.

A `HelloReply` with no value for a required key is `protocol`. A `max-have` or a
`parallel-uploads` of 0 is `protocol`. A client drops an encoding name that it
does not know.

`Have` is a list of object names: the object type (1 to 4) and the checksum. An
object type outside 1 to 4 is `protocol`. `HaveReply` is a bitmap with one bit
for each entry of the `Have`:

- Bit `i` is bit `i % 8` of byte `i / 8`, with bit 0 the least significant.
- A set bit means that the server needs the object.
- For `n` entries, the bitmap has `ceil(n / 8)` bytes, and each bit after the
  last entry is zero.

A client refuses a `HaveReply` of another length, or with a set bit after the
last entry, with `protocol`.

`ObjectHeader` holds the object type, the checksum, and the encoding. For type
6, the checksum is the checksum of the commit that the detached metadata belongs
to. Only type 1 can have the encoding `deflate`. These headers are `protocol`:

- a type other than 1, 2, 3, 4, and 6;
- an encoding byte other than 0 and 1;
- the encoding `deflate` with a type other than 1.

The body of the object follows as chunks:

- `raw` -- for a file, the framed header and the payload of [File content object
  header](../metadata-objects.md "File content object header"). For each other
  type, the bytes of the object.
- `deflate` -- the framed archive header and the payload in raw DEFLATE, as a
  `.filez` object stores them.

`ObjectsReply` holds two counts of one object stream: `objects` (`u`) and
`payload_bytes` (`t`). [Object streams](push-session.md "Object streams") states
what they count.

`Commit` holds a list of ref updates and a dict. Each update is `(name, state,
expected, new)`:

- `state` 0: the ref must be absent. `expected` is absent.
- `state` 1: the ref must point at the commit `expected`.
- `state` 2: the ref can be in any state. `expected` is absent.
- `new` is the new commit. An absent `new` deletes the ref.

A `state` greater than 2 is `protocol`. An `expected` that does not agree with
its `state` is `protocol`. The dict of `Commit` holds these keys:

- `force` (`b`, optional): true asks the server to accept an update that is not
  a fast-forward. The policy of the server decides for each ref (check 11 of
  [Commit and CommitReply](push-session.md "Commit and CommitReply")). A writer
  puts the key in the dict only when its value is true.
- `server-commit` (`(sasas(ayay)ssa{sv}a(say)a{sv})`, optional): a commit that
  the server makes from a tree and the fields of the client ([Server
  commit](push-session.md "Server commit")). A writer puts the key in the dict
  only for a server commit, and the list of updates is then empty.

The value of `server-commit` holds these members, in this order:

1. `s`: the branch, `NAME` or `@ID:NAME`.
2. `as`: the tags, each `NAME` or `@ID:NAME`, in the order of the client.
3. `as`: the bound names, in the order of the client. A bound name is a plain
   name, because `ostree.ref-binding` holds names alone.
4. `(ayay)`: the checksums of the root dirtree and of the root dirmeta.
5. `s`: the subject.
6. `s`: the body.
7. `a{sv}`: the metadata of the client. This dict is data, and the dict rules of
   [Wire conventions](wire-conventions.md) do not apply to it. A reader keeps
   each entry in order. When a key occurs two times, the reader keeps the two
   entries. If a value is not a `v` in normal form, the message is `protocol`.
8. `a(say)`: the attachments, field 2 of the commit, in the order of the client.
   Each entry is a name and the 32 bytes of a commit checksum. An entry with an
   empty name, or with a checksum that is not 32 bytes, is `protocol`. When two
   entries have one name, a reader keeps the two entries. The server then
   refuses them ([Server commit](push-session.md "Server commit")).
9. `a{sv}`: the options, with the dict rules of [Wire
   conventions](wire-conventions.md). The dict holds these keys:
   - `timestamp` (`t`, optional): the commit time in seconds since the Unix
     epoch, UTC.
   - `orphan` (`b`, optional): true for a commit with no parent. A writer puts
     the key in the dict only when its value is true.

`CommitReply` holds one `(name, old, new)` entry for each update, in the order
of `Commit`. The name of each entry is the text that the client sent. `old` is
the commit of the ref before the write, and `new` is the commit after it. An
absent commit is an absent ref.

For a server commit, the reply holds one entry for the branch, then one entry
for each tag, in the order of `server-commit`. `new` of each entry is the new
commit, and `old` of each tag is absent. A bound name has no entry.

`Error` holds the code, a message for a person, and a dict of details:

- `missing` (`a(yay)`): the objects that a `missing-objects` error names, of the
  types 1 to 4. An entry of another type is `protocol`.
- `ref` (`s`) and `current` (`may`): the name and the current commit of the ref
  of a `ref-mismatch` error.

`ref` and `current` come together. One of them alone is `protocol`. A
`ref-mismatch` without them is `protocol`.

`PullHello` holds the highest pull version of the client and a dict with the
optional key `agent` (`s`). `PullHelloReply` holds the version of the session
and a dict. In version 1, the dict of `PullHelloReply` is empty.

`Get` holds a path. `GetReply` holds `found` and `len`. `len` is the length of
the body. When the server does not know the length, `len` is absent. A
`GetReply` with `found` false and a `len` is `protocol`.

`ListRefs` holds the entries of the ref selector of the local refs ([Ref
selectors](ref-patterns.md "Ref selectors")) and a dict. A `ListRefs` body of
the type `as` alone is `protocol`. The dict holds the key `collections` (`as`,
optional): the entries of the ref selector of the collection refs ([The ref
listing](ref-listing.md)). A writer puts the key in the dict only when the
client asks for collection refs. The writer puts the key also when its list is
empty. A reader ignores a key that it does not know.
