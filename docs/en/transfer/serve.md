# Serve a repository {#transfer-serve}

This page is for the operator of a server repository. The procedures on this
page do these tasks:

- Serve a repository for pull with `ostrya serve`.
- Give each client its refs with client groups.
- Serve HTTPS with client certificates.
- Limit an ssh key to a pull or a push of one repository.

## Conditions {#transfer-serve-conditions}

- The command `ostrya` is installed. See [Install](../intro/install.md).
- The command `openssl` is installed.
- The working directory is empty. Run each command in this directory.
- The file system of the working directory accepts user extended attributes,
  because the clients have the mode `bare-user`.
- No other program listens on the TCP ports 8000 and 8001 of the address
  `127.0.0.1`.

The checksums, the dates, and the paths in your output are different from the
output on this page. The page shows no output of `openssl`.

## What the server serves {#transfer-serve-concept}

`ostrya serve` serves the repository over HTTP in the layout of an archive
repository, also when the repository has a different mode. A client pulls from
it as from a static HTTP server. On macOS, the repository holds the static
deltas and the delta indexes under hex names, and the server serves each of
them by the base64 name that a client requests. The server also has these
functions:

- The ref listing at `/_ostrya/refs/v1`, which a pull of collection refs reads.
- The receive endpoint, which takes a push over HTTP. See [Push over HTTP with a
  token](push.md#transfer-push-http).
- Client groups, which give each client its refs. A ref that a client does not
  read gets the response of an absent file.

The server serves the summary of the client, which [`ostrya summary
-u`](../man/ostrya-summary.1.md#ostrya-summary-1-opt-update) writes. It never
serves the root summary, which holds each ref. The server reads the client
groups at start. After a change of a client group, run `ostrya summary -u`. Then
start `ostrya serve` again.

After a change of a ref, run `ostrya summary -u` too, or set the key
[`auto-update-summary`](../man/ostrya-config.1.md#ostrya-config-1-core-keys-auto-update-summary).
With the key, these commands write the summaries again after they change a ref:

- `ostrya commit`
- `ostrya pull`
- `ostrya pull-local`
- `ostrya refs --create`
- `ostrya refs --delete`
- `ostrya media import`
- a push through `ostrya receive` or `ostrya serve`

`ostrya receive --one-way` does not read the key.

## Give each client its refs {#transfer-serve-groups}

A client group [`[ex-ostrya client
"NAME"]`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ex-ostrya-client-name)
holds the authentication items of its clients in the key
[`auth`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-auth),
and the refs of the clients in the key
[`allow`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-allow).
An allow item is `[MODES:]PATTERN`. The mode `r` gives the right to read a ref.
An item with no mode has the mode `r`. In a pattern, `*` matches one part of a
ref name, and `**` matches one or more parts. If the repository has no client
group, each client reads each local ref and each mirror ref.

1. Make a repository with two refs:

   ```sh
   ostrya init --repo=repo --mode=archive
   mkdir -p rootfs/etc && echo example > rootfs/etc/hostname
   ostrya commit --repo=repo --branch=exampleos/stable --subject='Build 1' rootfs
   ostrya commit --repo=repo --branch=exampleos/testing --subject='Test 1' rootfs
   ```

   ```text
   2ba9c662e6dda03473c25d90e5e1ee4d6c03bed8b459365e9ebc3f0b53e6d548
   b78b718fdb13ed576aed4430e82ebb864208d775b132220faf017ffe786c2a40
   ```

2. Write the client group `public`. A client with no credential reads
   `exampleos/stable` alone, and the group has a summary:

   ```sh
   ostrya config --repo=repo --group='ex-ostrya client "public"' set auth anonymous
   ostrya config --repo=repo --group='ex-ostrya client "public"' set allow exampleos/stable
   ostrya config --repo=repo --group='ex-ostrya client "public"' set summary true
   ```

3. Write the summary of each authentication item:

   ```sh
   ostrya summary --repo=repo -u
   ```

4. Start the server in the background:

   ```sh
   ostrya serve --repo=repo --listen=127.0.0.1:8000 &
   ```

   ```text
   http://127.0.0.1:8000/
   ```

5. Make a client repository, and list the refs that the server gives to it:

   ```sh
   ostrya init --repo=client --mode=bare-user
   ostrya remote add --repo=client --no-gpg-verify origin http://127.0.0.1:8000/
   ostrya remote refs --repo=client origin
   ```

   ```text
   origin:exampleos/stable
   ```

6. Pull the two refs. The server does not give `exampleos/testing` to this
   client:

   ```sh
   ostrya pull --repo=client origin exampleos/stable
   ostrya pull --repo=client origin exampleos/testing
   ```

   ```text
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   error: ref not found: exampleos/testing
   ```

7. Stop the server:

   ```sh
   kill %1
   ```

The modes `w`, `c`, `t`, and `d` give the rights of a push. A deny item in the
key
[`deny`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-deny)
removes each right on the refs that it matches. An item `@ID:PATTERN` applies to
the refs of the collection `ID`. See [Access modes and
patterns](../man/ostrya-config.1.md#ostrya-config-1-access-modes-and-patterns)
and [Ref patterns](../format/extensions/ref-patterns.md).

## Identify a client {#transfer-serve-auth}

The server identifies the client of each request with the items of the client
groups:

- [`anonymous`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-anonymous):
  a request with no credential.
- [`token-sha256:HEX`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-token-sha256-hex):
  a bearer token with the SHA-256 digest `HEX`. The server keeps no token, only
  its digest. [Push over HTTP with a token](push.md#transfer-push-http) makes a
  token and its item.
- [`basic-sha256:USER:HEX`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-basic-sha256-user-hex):
  a Basic credential with a user name and a password digest.
- [`tls:*`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-tls):
  a client certificate that the client CA verified.
- [`tls:NAME`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-tls-name):
  a verified client certificate whose subject holds one CN, equal to `NAME`.
- [`tls-sha256:HEX`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-tls-sha256-hex):
  a verified client certificate whose DER bytes have the SHA-256 digest `HEX`.
- [`net:CIDR`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-net-cidr):
  the address of the client.
- [`ssh:NAME`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ssh-name):
  the client name of an ssh session of `ostrya send` or `ostrya receive`.

The server refuses a token or a Basic credential over plain HTTP, unless
[`allow-cleartext-credentials`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-allow-cleartext-credentials)
is true. A request from a trusted proxy that reports the scheme `https` counts
as a request over TLS. A request that matches no item gets the status 401
or 403. See [The endpoints of `ostrya
serve`](../format/extensions/serve-endpoints.md) for the rules of each item.

## Serve over HTTPS {#transfer-serve-tls}

The server group [`[ex-ostrya
server]`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-ex-ostrya-server)
holds the settings of `ostrya serve`. An option of the command has precedence
over the key of its name. In this procedure, the server serves HTTPS and
identifies the host `host1` by its client certificate.

1. Write the file `tls.cnf` with the extensions of the certificates:

   ```text
   [req]
   distinguished_name=dn
   [dn]
   [ca]
   basicConstraints=critical,CA:TRUE
   keyUsage=critical,keyCertSign,cRLSign
   [server]
   subjectAltName=IP:127.0.0.1
   extendedKeyUsage=serverAuth
   [client]
   extendedKeyUsage=clientAuth
   ```

2. Make the key and the certificate of a certificate authority:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
   openssl req -x509 -new -sha256 -key ca.key -subj /CN=Example-CA -days 3650 -config tls.cnf -extensions ca -out ca.pem
   ```

3. Make the key and the certificate of the server:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
   openssl req -new -sha256 -key server.key -subj /CN=127.0.0.1 -config tls.cnf -out server.csr
   openssl x509 -req -sha256 -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile tls.cnf -extensions server -out server.pem
   ```

4. Make the key and the certificate of the client `host1`:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out host1.key
   openssl req -new -sha256 -key host1.key -subj /CN=host1 -config tls.cnf -out host1.csr
   openssl x509 -req -sha256 -in host1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -extfile tls.cnf -extensions client -out host1.pem
   ```

5. Write the server group. The server listens on port 8001, serves HTTPS, and
   verifies client certificates with the certificate authority:

   ```sh
   ostrya config --repo=repo --group='ex-ostrya server' set listen 127.0.0.1:8001
   ostrya config --repo=repo --group='ex-ostrya server' set tls-cert $PWD/server.pem
   ostrya config --repo=repo --group='ex-ostrya server' set tls-key $PWD/server.key
   ostrya config --repo=repo --group='ex-ostrya server' set tls-client-ca $PWD/ca.pem
   ```

6. Write the client group `hosts`. The certificate with the CN `host1` reads
   each ref below `exampleos/`:

   ```sh
   ostrya config --repo=repo --group='ex-ostrya client "hosts"' set auth tls:host1
   ostrya config --repo=repo --group='ex-ostrya client "hosts"' set allow 'exampleos/**'
   ostrya config --repo=repo --group='ex-ostrya client "hosts"' set summary true
   ```

7. Write the summaries again. Then start the server with the settings of the
   server group:

   ```sh
   ostrya summary --repo=repo -u
   ostrya serve --repo=repo &
   ```

   ```text
   https://127.0.0.1:8001/
   ```

8. Make the repository of `host1`. The remote trusts the certificate authority
   and sends the client certificate:

   ```sh
   ostrya init --repo=host1 --mode=bare-user
   ostrya remote add --repo=host1 --no-gpg-verify --set=tls-ca-path=$PWD/ca.pem --set=tls-client-cert-path=$PWD/host1.pem --set=tls-client-key-path=$PWD/host1.key origin https://127.0.0.1:8001/
   ```

9. List the refs. Then pull `exampleos/testing`:

   ```sh
   ostrya remote refs --repo=host1 origin
   ostrya pull --repo=host1 origin exampleos/testing
   ```

   ```text
   origin:exampleos/stable
   origin:exampleos/testing
   5 metadata, 1 content objects fetched; 306 B transferred in 0 seconds; 8 bytes content written
   ```

10. Make a repository with no client certificate. Then list the refs. The client
    gets the refs of the client group `public`, which has the item `anonymous`:

    ```sh
    ostrya init --repo=guest --mode=bare-user
    ostrya remote add --repo=guest --no-gpg-verify --set=tls-ca-path=$PWD/ca.pem origin https://127.0.0.1:8001/
    ostrya remote refs --repo=guest origin
    ```

    ```text
    origin:exampleos/stable
    ```

11. Stop the server:

    ```sh
    kill %1
    ```

A server behind a proxy reads the client address and the client certificate from
the headers of a trusted proxy. See
[`trusted-proxy`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-trusted-proxy)
and
[`trusted-proxy-client-cert`](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups-trusted-proxy-client-cert).
A client certificate can also carry claims in its URI SANs. See
[Claims](../man/ostrya-config.1.md#ostrya-config-1-claims).

## Give ssh access {#transfer-serve-ssh}

A pull over ssh runs `ostrya send` on the server, and a push over ssh runs
`ostrya receive`. Each command selects the client group with the item
`ssh:NAME`, where `NAME` is the user name of the ssh login. A forced command in
`~/.ssh/authorized_keys` limits an ssh key to one command and one repository.

These entries give one key a pull of `/srv/ostree/repo`, and a second key a push
to it:

```text
command="ostrya send --repo=/srv/ostree/repo",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKey host1
command="ostrya receive --repo=/srv/ostree/repo",restrict ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleBuildKey builder
```

If more than one client logs in with one user account, give each key its own
client name with the option
[`--client`](../man/ostrya-receive.1.md#ostrya-receive-1-opt-client). For
example, `command="ostrya receive --repo=/srv/ostree/repo --client=builder"`
selects the client group with the item `ssh:builder`. Use `--client` only in a
forced command, because a user with a shell can give any name.

## Result {#transfer-serve-result}

The repository `repo` has two client groups and the settings of an HTTPS server.
The repository `client` holds `exampleos/stable`, which a client with no
credential reads. The repository `host1` holds `exampleos/testing`, which only
the client certificate of `host1` reads.

## Reference {#transfer-serve-reference}

- [ostrya-serve(1)](../man/ostrya-serve.1.md): the options of the server, the
  served files, and the read rights.
- [ostrya-send(1)](../man/ostrya-send.1.md) and
  [ostrya-receive(1)](../man/ostrya-receive.1.md): the commands of an ssh
  session.
- [Client and server
  groups](../man/ostrya-config.1.md#ostrya-config-1-client-and-server-groups):
  the server keys, the client keys, the authentication items, and the access
  modes.
- [The endpoints of `ostrya serve`](../format/extensions/serve-endpoints.md):
  the routes, the archive view, and the receive endpoint.
- [Summaries of auth items](../format/extensions/auth-summaries.md): the summary
  of each client.
