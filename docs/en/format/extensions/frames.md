# Frames and the object stream {#format-extensions-frames}

## Frame layout

A frame has this layout:

```text
u32   length, big-endian, of the bytes that follow (kind byte + body)
u8    message kind
...   GVariant body, normal form, of the type that the kind names
```

A frame holds at least the kind byte, so a frame length of 0 is `protocol`. A
frame length greater than the current limit ([Frame
limits](frames.md "Frame limits")) is `limit-exceeded`. The reader checks the
length before it reads the body.

Each of these is `protocol`:

- a kind that [Messages](messages.md) does not list;
- a body that is not in normal form for the type of its kind;
- a body with bytes after its value;
- an `ObjectsEnd` body that is not empty;
- an `Abort` body other than the one byte `0x00`.

## Chunks and the abandon marker

A body of bytes follows two kinds of frame: an `ObjectHeader` of the push, and a
`GetReply` of the pull whose `found` is true. The body is a sequence of chunks.
A chunk has no kind byte. It has this layout:

```text
u32   length, big-endian
...   that number of bytes
```

The length of a chunk has these meanings:

- 0 ends the body. Then frames follow again.
- `0xFFFFFFFF` is the abandon marker. It ends a body that the sender cannot
  complete. After the marker, the next frame must be `Abort` in the push and
  `Error` in the pull. Each other frame is `protocol`. [Abort, abandon, and end
  of input](push-session.md "Abort, abandon, and end of input") states the
  answer of the server to the marker in the push.
- Each other length greater than the current limit is `limit-exceeded`. The
  chunk limit and the frame limit are the same number.

The sender selects the length of each chunk, up to the limit. A body has no
limit on its number of chunks. In the push, after the end chunk of an object,
the next frame is one of these:

- the `ObjectHeader` of the next object;
- `ObjectsEnd`, which closes the object stream;
- `Abort` ([Abort, abandon, and end of
  input](push-session.md "Abort, abandon, and end of input")).

## Frame limits

- Before an announcement, the frame limit is 1 MiB (1,048,576 bytes) in both
  directions.
- The server of a push session announces its limit in the key `max-frame` of
  `HelloReply`. The announced limit applies to each frame and each chunk that
  the client then sends.
- The value of `max-frame` is from 1 MiB to `0xFFFFFFFE`, both included. A value
  out of this range is `protocol`. `0xFFFFFFFE` is one less than the abandon
  marker, so a chunk length that a limit allows never equals the marker.
- An ostrya server announces 1 MiB. It sends frames of at most 1 MiB.
- A one-way stream and a pull session carry no announcement. The frame limit and
  the chunk limit of a one-way stream are 1 MiB. In a pull session, the two
  limits are 1 MiB in both directions.

An `ObjectHeader` frame is always 40 bytes: the length, the kind, and a body of
35 bytes. A `GetReply` frame is 21 bytes with a `len` and 13 bytes with no
`len`.
