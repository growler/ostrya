# Push {#transfer-push}

This page is for the operator of a build host that sends commits to a server
repository. The steps push over ssh and over HTTP, copy and delete refs with
refspecs, and let the server make a commit. The page also shows what the client
gets when the server refuses a push.

## Conditions {#transfer-push-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The working directory is empty. Run each command in this directory.
- No other program listens on the TCP port 8000 of the address `127.0.0.1`.
- For the push over ssh: the ssh client logs in to `localhost` with a key and
  with no prompt. The host key of `localhost` is known. The command `ostrya` is
  in the `PATH` of the ssh session.

The checksums, the dates, and the paths in your output are different from the
output on this page.

## Make the repositories {#transfer-push-repositories}

1. Make the repository of the build host. Then commit a directory to it. The
   option [`--bind-ref`](../man/ostrya-commit.1.md#ostrya-commit-1-opt-bind-ref)
   also binds the commit to `exampleos/testing`, so that a refspec can send it
   to that ref:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --bind-ref=exampleos/testing --subject='Build 1' rootfs
   ```

   ```text
   514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e
   ```

2. Make the server repository:

   ```sh
   ostrya init --repo=server --mode=archive
   ```

3. Write the client group `builder` of the server. The group takes the ssh
   session of your user name, writes each ref below `exampleos/`, and deletes
   `exampleos/testing`:

   ```sh
   ostrya config --repo=server --group='ex-ostrya client "builder"' set auth ssh:$LOGNAME
   ostrya config --repo=server --group='ex-ostrya client "builder"' set allow 'w:exampleos/**;d:exampleos/testing'
   ```

A server takes no push from a client that no client group names. See [Client
groups](serve.md#transfer-serve-groups).

## Push over ssh {#transfer-push-ssh}

A push over ssh runs the ssh client. On the server, the ssh session runs `ostrya
receive`, which writes the objects and the refs. The client name of the session
is the user name of the ssh login.

1. Push the ref to the server:

   ```sh
   ostrya push --repo=repo ssh://localhost$PWD/server exampleos/stable
   ```

   ```text
   exampleos/stable (new) 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e
   ```

Each output line gives the ref of the server, its old state, and its new state.
The remote key
[`receive-command`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-receive-command)
gives the command that the server runs. The remote key
[`ssh-command`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-ssh-command)
gives the ssh command.

## Copy and delete refs with refspecs {#transfer-push-refspecs}

A refspec `SRC:DST` sends the commit of the revision `SRC` to the ref `DST` of
the server. A refspec `:DST` deletes the ref `DST` of the server. `SRC` takes no
revision chain, so the push refuses a `SRC` with `#`.

1. Send the commit of `exampleos/stable` to `exampleos/testing`:

   ```sh
   ostrya push --repo=repo ssh://localhost$PWD/server exampleos/stable:exampleos/testing
   ```

   ```text
   exampleos/testing (new) 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e
   ```

2. List the refs of the server:

   ```sh
   ostrya refs --repo=server
   ```

   ```text
   exampleos/stable
   exampleos/testing
   ```

3. Delete `exampleos/testing` on the server:

   ```sh
   ostrya push --repo=repo ssh://localhost$PWD/server :exampleos/testing
   ```

   ```text
   exampleos/testing 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e (deleted)
   ```

The server updates all the refs of one push in one transaction. A ref `@ID:NAME`
names a ref of the collection `ID` on the server. See
[`REFSPECS`](../man/ostrya-push.1.md#ostrya-push-1-arg-refspecs).

## A refused push {#transfer-push-refused}

The server checks each ref of a push against the client group. If it refuses one
ref, it changes no ref. Over ssh, the client gets two equal lines. The first
line comes from `ostrya receive` on the server, and the second line comes from
`ostrya push`.

1. Try to delete `exampleos/stable`. The client group has no mode `d` on this
   ref:

   ```sh
   ostrya push --repo=repo ssh://localhost$PWD/server :exampleos/stable
   ```

   ```text
   error: delete-denied: the policy does not allow a delete of ref 'exampleos/stable'
   error: delete-denied: the policy does not allow a delete of ref 'exampleos/stable'
   ```

2. Commit a new build with no parent. Then try to send it to `exampleos/stable`.
   The new commit does not descend from the commit of the server:

   ```sh
   ostrya commit --repo=repo --branch=exampleos/rebuild --bind-ref=exampleos/stable --subject='Rebuild 1' rootfs
   ostrya push --repo=repo ssh://localhost$PWD/server exampleos/rebuild:exampleos/stable
   ```

   ```text
   d88b2a3b4883dbc93c0930790c458edb7851c38960a971452b714576f0030cb7
   error: non-fast-forward: commit d88b2a3b4883dbc93c0930790c458edb7851c38960a971452b714576f0030cb7 does not descend from 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e, the commit of ref 'exampleos/stable'
   error: non-fast-forward: commit d88b2a3b4883dbc93c0930790c458edb7851c38960a971452b714576f0030cb7 does not descend from 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e, the commit of ref 'exampleos/stable'
   ```

[`--force`](../man/ostrya-push.1.md#ostrya-push-1-opt-force) asks for an update
that is not a fast-forward. The server accepts it only if the client group has
the modes `w` and `d` on the ref. [Error
codes](../format/extensions/error-codes.md) lists each code of a refusal.

## Push over HTTP with a token {#transfer-push-http}

`ostrya serve` has a receive endpoint for a push over HTTP. The client sends a
token, and the server finds the client group with the SHA-256 digest of the
token.

1. Make a random token. Then write the client group `ci` with the digest of the
   token. The group writes each ref below `exampleos/` and makes commits on
   `exampleos/server`:

   ```sh
   head -c 32 /dev/urandom | base64 > push.token
   ostrya config --repo=server --group='ex-ostrya client "ci"' set auth token-sha256:$(head -n 1 push.token | tr -d '\n' | sha256sum | cut -d ' ' -f 1)
   ostrya config --repo=server --group='ex-ostrya client "ci"' set allow 'w:exampleos/**;c:exampleos/server'
   ```

2. Start the server in the background. The server reads the client groups at
   start. The option
   [`--allow-cleartext-credentials`](../man/ostrya-serve.1.md#ostrya-serve-1-opt-allow-cleartext-credentials)
   takes a token over plain HTTP. Use it on a loopback address, or behind a
   proxy that terminates TLS:

   ```sh
   ostrya serve --repo=server --listen=127.0.0.1:8000 --allow-cleartext-credentials &
   ```

   ```text
   http://127.0.0.1:8000/
   ```

3. Add the server as the remote `server`, with the token file:

   ```sh
   ostrya remote add --repo=repo --no-gpg-verify --set=push-token-file=$PWD/push.token server http://127.0.0.1:8000/
   ```

4. Commit a second build, and push it:

   ```sh
   echo v2 > rootfs/etc/motd
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 2' rootfs
   ostrya push --repo=repo --allow-cleartext-credentials server exampleos/stable
   ```

   ```text
   a32745a3d0357b343758c4849a67cd1e9dfd0e4efd0069c81ae30bbd30470a81
   exampleos/stable 514292158aad8d1ffdbdf74bd09c606938ebde6554bdf73a5d52e9b997a3684e a32745a3d0357b343758c4849a67cd1e9dfd0e4efd0069c81ae30bbd30470a81
   ```

The push reads the first line of the file that the remote key
[`push-token-file`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-token-file)
names, and sends this line as a bearer token. If the remote has the key
[`push-user`](../man/ostrya-config.1.md#ostrya-config-1-remote-keys-push-user),
the push sends the token as the password of a Basic credential. A push to an
`https://` address needs no
[`--allow-cleartext-credentials`](../man/ostrya-push.1.md#ostrya-push-1-opt-allow-cleartext-credentials).
See [Credential files](../format/extensions/credential-files.md) for the token
file.

## Let the server make the commit {#transfer-push-onto}

With [`--onto`](../man/ostrya-push.1.md#ostrya-push-1-opt-onto), the push sends
the tree of a local commit. The server makes a new commit of this tree on a
branch. The server selects the parent and writes the bindings. If the client
group has the key
[`sign`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-sign),
the server signs the commit with the key groups that this key names. If the
client group has no key `sign`, the server does not sign the commit. The client
group needs the mode `c` on the branch.

The local revision can be a revision chain, for example
`'exampleos/stable#role/mp'`. The push then sends the tree of the final commit
of the revision chain. A commit before the final commit can be partial, and the
final commit must be complete. See [Revision
chains](../guide/refs.md#guide-refs-chains). A pull of a revision chain holds
each commit before the final commit partial, unless the repository held it
complete before the pull, or another operand fetched it complete. A push of the
ref of such a pull then fails. See [Pull the commits of a revision
chain](pull.md#transfer-pull-chain).

1. Send the tree of `exampleos/stable` to the branch `exampleos/server`. The
   command prints the checksum of the new commit:

   ```sh
   ostrya push --repo=repo --allow-cleartext-credentials --onto=exampleos/server server exampleos/stable
   ```

   ```text
   bfa63d2bbedb09baff651cde98977c777f0ca201afb4f0eeefbfc7715a421cd2
   ```

2. Send the directory `rootfs` with `ostrya push-tree`, which makes no local
   commit:

   ```sh
   ostrya push-tree --repo=repo --allow-cleartext-credentials --onto=exampleos/server --subject='Tree 1' server rootfs
   ```

   ```text
   e3c0fb2130886c306c36ec80b832bb76f6f57f7f78b06a6cfdf628722f531e88
   ```

3. Show the log of the branch on the server. The commit of `push-tree` has the
   first server commit as its parent:

   ```sh
   ostrya log --repo=server exampleos/server
   ```

   ```text
   commit e3c0fb2130886c306c36ec80b832bb76f6f57f7f78b06a6cfdf628722f531e88
   Parent:  bfa63d2bbedb09baff651cde98977c777f0ca201afb4f0eeefbfc7715a421cd2
   ContentChecksum:  8cf8674da22b4431860d5d0f8259bb681a5065c0e28d601c57d507632162bd23
   Date:  2026-12-07 08:10:55 +0000

       Tree 1

   commit bfa63d2bbedb09baff651cde98977c777f0ca201afb4f0eeefbfc7715a421cd2
   ContentChecksum:  8cf8674da22b4431860d5d0f8259bb681a5065c0e28d601c57d507632162bd23
   Date:  2026-12-07 08:10:55 +0000

       Build 2

   ```

4. Stop the server:

   ```sh
   kill %1
   ```

See [The commit of `push-tree`](../format/extensions/push-tree-commit.md) for
the metadata of a server commit.

## Result {#transfer-push-result}

The server repository holds `exampleos/stable` at the second build, and the two
server commits on `exampleos/server`. The server refused the delete of
`exampleos/stable` and the update that was not a fast-forward.

## Reference {#transfer-push-reference}

- [ostrya-push(1)](../man/ostrya-push.1.md): the address, the refspecs, and the
  options of a push.
- [ostrya-push-tree(1)](../man/ostrya-push-tree.1.md): the push of a directory
  as a server commit.
- [ostrya-receive(1)](../man/ostrya-receive.1.md): the server side of a push
  over ssh.
- [Client keys](../man/ostrya-config.1.md#ostrya-config-1-client-keys) and
  [Access modes and
  patterns](../man/ostrya-config.1.md#ostrya-config-1-access-modes-and-patterns):
  the rights of a client group.
- [The push session](../format/extensions/push-session.md), [The commit of
  `push-tree`](../format/extensions/push-tree-commit.md), and [Credential
  files](../format/extensions/credential-files.md): the protocol of a push and
  the token file.
