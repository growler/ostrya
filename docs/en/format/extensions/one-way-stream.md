# The one-way stream {#format-extensions-one-way-stream}

A one-way stream carries a push in one direction, from a client to a server. The
server sends no message. The stream holds these parts, in this order:

1. one `Hello` with `one-way` true;
2. zero or more object streams, each one closed by `ObjectsEnd`;
3. one `Commit`;
4. the end of the input.

A server can stop at `Commit`. This mode is for a channel that gives no end of
the input, for example a virtio-serial port. In this mode, the server starts no
read after the `Commit` frame. A read that completes the `Commit` frame can also
get bytes after the frame. The server discards these bytes with no check. A
stream has the same bytes in both modes. Only the server selects the mode.

In ostrya, `Repo::receive_stream_to_commit` stops at `Commit`, and
`Repo::receive_stream` reads to the end of the input.

[Frame limits](frames.md "Frame limits") states the frame limit and the chunk
limit. Each of these is `protocol`:

- a first message other than a `Hello` with `one-way` true;
- a `Have`, and each other message out of this order;
- an `Abort` frame between two objects;
- a byte after `Commit`, unless the server stops at `Commit`;
- an update whose state is 1, an update with no `new`, and a `Commit` with
  `server-commit`. The server refuses these when it reads `Commit`.

If a client cannot complete an object, it sends the abandon marker and then
`Abort` ([Abort, abandon, and end of
input](push-session.md "Abort, abandon, and end of input")). The server then
ends the session and drops its transaction. The server writes no object, no
detached metadata, and no ref.

An ostrya sender also sends the full set of attachments of each new commit, with
no ref update ([Attachments in a one-way
stream](related-commits.md "Attachments in a one-way stream")).

An ostrya sender checks the bindings of each update before it writes the first
byte. On a ref `@X:NAME`, it refuses these commits:

- a commit with no `ostree.collection-binding`;
- a commit bound to `Y`, with `Y` other than `X`.

The sender does not know the collection id of the receiver. Thus it refuses a
commit with no binding on each ref `@X:NAME`, also when `X` is the collection id
of the receiver. It leaves the check of the collection binding of a plain `NAME`
to the receiver. It checks `ostree.ref-binding` as check 7 of [Commit and
CommitReply](push-session.md "Commit and CommitReply") does, unless its caller
skips that check.

The server runs `Hello` checks 2, 3, 5, and 6 of a push session ([Hello and
HelloReply](push-session.md "Hello and HelloReply")). In place of check 1, a
`Hello` with no `one-way` true is `protocol`. A name of a one-way `Hello` is
`NAME`, `@ID:NAME`, or `REMOTE:NAME`, so a one-way stream writes local refs,
collection refs, and remote refs. `Hello` checks 8 to 11 do not apply. The
server then opens the transaction as in a push session, with the same config
reads and the same `bare` owner check. It reads no ref of `Hello` and sends no
`HelloReply`.

The server accepts a repository with `[core] locking=false`. It then takes no
repository lock, and `Commit` still takes the update lock ([The update
lock](../object-store-layout.md "The update lock")).

The size check of `CommitReply` (check 2 of [Commit and
CommitReply](push-session.md "Commit and CommitReply")) applies. The server runs
the other `Commit` checks after the end of the input, or at `Commit` if it stops
at `Commit`. Check 6 checks the attachments of the staged commits as in a push
session. A one-way stream adds no server signature, writes no anchor commit, and
does not regenerate the summary, also when `[core] auto-update-summary` is true.
It calls no hook of a host application.

A one-way stream has rules of its own, and a client group does not apply to it.
A host application gives the rules in code, or `ostrya receive --one-way` builds
them from its options.

Each rule has a pattern of the part grammar ([Ref patterns](ref-patterns.md))
with an optional prefix:

- `REMOTE:` or `*:` for remote refs;
- `@ID:` with a literal collection id for the refs of that collection.

A pattern `@OWN:PATTERN`, where `OWN` is the collection id of the repository,
matches the local refs as `PATTERN` does. It also has the rank of `PATTERN` when
two patterns match one ref. A default rule covers each local ref that no pattern
rule matches. A remote ref and a ref `@ID:NAME` of a collection other than the
collection id of the repository take no default rule. Each of these refs needs a
pattern rule that matches it.

A rule states these items:

- if it accepts an update;
- the trusted keys of check 8 of [Commit and
  CommitReply](push-session.md "Commit and CommitReply");
- if it allows a delete;
- if it allows an update that is not a fast-forward under `force`.

Check 4 refuses an update that no rule covers and an update whose rule does not
accept it, with `ref-denied`. Check 11 refuses a delete that the rule does not
allow, with `delete-denied`. The rules can also skip the check of
`ostree.ref-binding` of check 7. They never skip the checks of the collection
binding.

Check 8 with trusted keys refuses a commit with no signature. The trusted keys
of the rule of an update apply to the new commit of that update alone. If an
attachment is also a new commit, the rules of its own updates apply to it. Each
other attachment gets no verification.
