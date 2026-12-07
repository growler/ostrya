# Wire conventions {#format-extensions-wire-conventions}

The push sends frames over a byte stream or over HTTP. The pull sends frames
over a byte stream ([The pull over HTTP and over a
stream](pull-session.md "The pull over HTTP and over a stream")).

In this part, the reader of a message is the side that reads it, a server or a
client. A word in code font that names an error code, such as `protocol`, means
that the reader refuses the message with that code ([Error
codes](error-codes.md)). A server that refuses a message sends an `Error` with
the code. An `Error` goes only from a server to a client. Thus, a client that
refuses a message ends the session and sends no `Error`.

These rules apply to each message:

- The frame length and the chunk length are big-endian `u32` values.
- A message body is a GVariant in normal form. Each integer in a body is
  little-endian, whatever the byte order of the machine. The protocol applies no
  byte swap to a value.
- Each checksum in a body is an `ay` of exactly 32 bytes. A checksum of another
  length is `protocol`.
- A ref name in a message is `NAME` for a local ref and `REMOTE:NAME` for a
  remote ref.
- An object type is one byte. The values are 1 for a file, 2 for a dirtree, 3
  for a dirmeta, 4 for a commit, and 6 for detached metadata.
- An encoding is one byte: 0 for `raw` and 1 for `deflate`. In the `encodings`
  list of `HelloReply`, the names are `raw` and `deflate`.

These rules apply to each dict (`a{sv}`) in a body:

- A reader ignores a key that it does not know. The value of that key must still
  be in normal form.
- A known key whose value has another type is `protocol`.
- If a key occurs two times, the reader uses the first one. The reader checks a
  later duplicate only for normal form.
- The order of the keys has no effect.
