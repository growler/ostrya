# Credential files {#format-extensions-credential-files}

## The push token file of a client

The key `push-token-file` of a remote and the option `--push-token-file` name a
file. This file holds the token of a push over HTTP. The token is on the first
line of the file:

- The push takes the bytes before the first LF (0x0a). If the file has no LF,
  the token is the whole file.
- The push ignores the bytes after the first LF.
- The push reads at most 1 MiB and one byte of the file.
- The push refuses a first line of more than 1 MiB.
- The push refuses the token in these cases:
  - it holds a CR (0x0d);
  - it is empty;
  - it is not UTF-8;
  - it is not token68.
- A token68 value is one or more ASCII letters, digits, `-`, `.`, `_`, `~`, `+`,
  or `/`, then zero or more `=`.
- No message of the push holds the token.
- The push checks no permission of the file.
- The path resolves by the rules of [Paths in
  keys](config-keys.md "Paths in keys") in [Configuration keys of
  Ostrya](config-keys.md).
- If the path names a FIFO, a device, or a socket, the push fails.
