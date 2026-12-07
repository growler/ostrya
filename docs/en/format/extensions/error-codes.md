# Error codes {#format-extensions-error-codes}

An `Error` message carries one of these codes. Each entry gives the main causes
of the code. [The push session](push-session.md) and [The pull session over a
stream](pull-session.md) give the condition of each refusal.

- `version-unsupported` -- the server does not speak the protocol version of the
  client.

- `locking-disabled` -- the repository of the server sets `[core]
  locking=false`.

- `unauthorized` -- the server refuses the credential of an HTTP request.

- `protocol` -- a frame is malformed, a kind is unknown, a message comes out of
  order, or a message breaks a rule of the session.

- `limit-exceeded` -- a frame, a chunk, a batch, a reply, a metadata object, a
  listing, or a session is over its limit.

- `checksum-mismatch` -- the bytes of an object do not hash to its name.

- `mode-refused` -- the repository mode cannot store the content, or the client
  group does not allow privileged content.

- `missing-objects` -- a commit reaches objects that the server does not hold.

- `ref-mismatch` -- one of these conditions occurs:

  - a ref is not in the state that its update expects;
  - an update with `t` and no `w` writes a commit to a ref that exists;
  - a tag of a server commit exists.

- `non-fast-forward` -- the new commit does not descend from the commit of the
  ref, and the client group or the request does not allow it. If the client
  group has no `d` on the branch, a server commit with `orphan` on a branch that
  exists gets this code too.

- `delete-denied` -- the client group has no `d` on a ref that an update
  deletes.

- `invalid-ref` -- the server refuses a ref name. The server also gives this
  code for the collection id of a name `@ID:NAME` when the id is longer than 255
  bytes or fails the collection-id rule.

- `ref-denied` -- one of these conditions occurs:

  - no client group carries the auth item of the client ([Authentication of the
    receive
    endpoint](serve-endpoints.md "Authentication of the receive endpoint"));
  - the client group opens no push session;
  - a ref of `Hello` has no `r` in its namespace;
  - an update writes a commit without `w` or `t`;
  - an update names a ref that a push does not write.

  A server commit gets this code if the client group has no `c` on its branch,
  or has neither `t` nor `w` on a tag. A hook of a host application can also
  refuse a commit with ref updates or a server commit with this code.

- `signature-required` -- one of these conditions occurs:

  - a commit has a signature that does not verify;
  - a commit has no signature, and the client group requires one;
  - a commit holds more than 64 blobs under the key of an engine that the check
    reads.

- `binding-mismatch` -- the ref binding of a commit does not name its target
  ref, or its collection binding does not name the collection of the namespace
  of the ref. A commit with no collection binding on a ref of a collection other
  than the collection id of the server gets this code too.

- `internal` -- a failure on the server side, for example an I/O error. A hook
  of a host application can also refuse a commit with ref updates or a server
  commit with this code.

An unknown code in a received `Error` counts as `protocol`. The server sends an
error that has no wire code as `internal`, with the text of the error. [Abort,
abandon, and end of input](push-session.md "Abort, abandon, and end of input")
states the exceptions.

Over HTTP, the code of an `Error` sets the status of the response:

- `ref-mismatch` and `non-fast-forward` get 409.
- `internal` gets 500.
- `unauthorized` gets 403. A refusal of the authentication gets 401 or 403
  ([Authentication of the receive
  endpoint](serve-endpoints.md "Authentication of the receive endpoint")).
- Each other code gets 422.
- A `session` request gets 503 with `limit-exceeded` when the endpoint cannot
  take it. This occurs when the number of open sessions is at its limit, or when
  the endpoint stops.

A ref listing over HTTP sends no `Error` message. [GET
/_ostrya/refs/v1](serve-endpoints.md "GET /_ostrya/refs/v1") states its
statuses.
