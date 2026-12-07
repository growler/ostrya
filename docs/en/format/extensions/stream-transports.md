# Stream transports {#format-extensions-stream-transports}

## The remote command over ssh

A push or a pull to an ssh address runs the ssh client with this command line:

```text
SSH_COMMAND... [-p PORT] [USER@]HOST "REMOTE_COMMAND --repo=QUOTED_PATH"
```

- The last argument is one string, and the remote shell parses it. `QUOTED_PATH`
  is the path in POSIX single quotes. The client writes each `'` in the path as
  `'\''`. As a result, the remote shell does not expand the path.
- The standard input and the standard output of the ssh client are pipes of the
  session. Its standard error is the standard error of the client.
- `REMOTE_COMMAND` is `ostrya receive` for a push and `ostrya send` for a pull
  by default. `SSH_COMMAND` is `ssh` by default. `ostrya-config(1)`, "REMOTE
  KEYS" and "ENVIRONMENT", states the keys and the environment variable that
  replace them. The man page of each command states its options.

The user of an address holds only ASCII letters, digits, `.`, `-`, and `_`. The
host holds the same characters, or it is a host in brackets. A host in brackets
holds only hex digits, `:`, and `.`, then an optional `%ZONE` of ASCII letters
and digits. The client does not check the IPv6 syntax. A user and a host do not
start with `-`. The client gives a host in brackets to ssh without the brackets.

The address maps to the `--repo` value in this way:

- `ssh://[USER@]HOST[:PORT]/ABSOLUTE/PATH` gives `--repo='/ABSOLUTE/PATH'`.
- `ssh://[USER@]HOST[:PORT]/~/RELATIVE/PATH` gives `--repo='RELATIVE/PATH'`,
  which the remote side reads from its home directory.
- In the scp form `[USER@]HOST:PATH`, a `PATH` that starts with `~/` or `/~/`,
  or with neither `/` nor `~`, is relative to the home directory. Each other
  `PATH` that starts with `/` is absolute.
- After a `~/` or `/~/` prefix, the client removes each further leading `/` of
  the path, so `~//r` gives `--repo='r'`.
- The client refuses a path that starts with `/~` and not with `/~/`, for
  example `/~USER/r`. In the scp form, it also refuses a path that starts with
  `~` and not with `~/`.
- The client refuses a `USER:PASSWORD@` user in the `ssh://` form. In the scp
  form, the first `:` outside brackets ends the host, so `u:p@host:path` gives
  the host `u`.
- The client decodes no percent escape.

The client refuses other malformed addresses too, for example an address with an
empty path or a port out of the range 1 to 65535. The rustdoc of
`SshAddress::parse` in `ostrya-remote` lists each refusal.

## Standard streams and exit status

On the remote side, the standard output of `ostrya receive` and of `ostrya send`
holds only the frames of the session. Standard error holds an `error: MESSAGE`
line for a failure. For each warning of a session that committed, `ostrya
receive` writes one `warning: STEP: MESSAGE` line.

- `ostrya receive` exits 0 after a session that committed, also when the session
  has warnings. It exits 1 in each other case.
- `ostrya send` exits 0 when its input ends at a frame boundary. It exits 1 in
  each other case.

`ostrya receive` and `ostrya send` need a client name ([Authentication of the
receive endpoint](serve-endpoints.md "Authentication of the receive endpoint")).
With no name, each command writes one `error: MESSAGE` line and exits 1 before
it opens the repository. Each command does the same with a name that an `ssh:`
item cannot hold. The message shows the name in escaped form, so a control
character in the name does not split the line. A refusal writes no frame.

`ostrya receive` reads the client groups, the server group, the trust groups,
and the key groups before it reads `Hello`. If a group does not load, `ostrya
receive` writes no frame and exits 1. The exit closes the standard output, so
the client reads the end of the stream with no `Error` frame.

`ostrya send` reads the client groups and the server group before it reads
`PullHello`. It reads no key of a trust group or of a key group. In these cases,
`ostrya send` writes one `error: MESSAGE` line and no frame, and exits 1:

- A group does not load.
- The repository has client groups, and no group carries `ssh:NAME`.
