# ostrya-serve(1) {#ostrya-serve-1}

## Name {#ostrya-serve-1-name}

ostrya-serve -- Serve the repository over HTTP as an archive repository for pull

## Synopsis {#ostrya-serve-1-synopsis}

```text
ostrya serve [OPTIONS]
```

## Description {#ostrya-serve-1-description}

Serve the repository over HTTP as an archive repository for pull.

The repository can be in any mode that ostrya reads. In a mode other than `archive`, the server builds each `.filez` object on request and serves no file under `deltas/` and `delta-indexes/`. The server also answers the ref listing at `/_ostrya/refs/v1`, and has the receive endpoint of a push. The client groups of the repository config give the read rights and the push rights. The server identifies the client of each request by the auth items of the client groups: a bearer token, a Basic credential, a client certificate, the client address, or `anonymous`. A request that identifies no item gets 401 or 403 and no file. A push session takes the policy of the client group that carries the item, with the allow items and the deny items of the namespace of each ref of its `Hello`. With no such group, or with a group that opens no push session, the session request gets 403.

A ref under `refs/heads/` or `refs/mirrors/ID/` is served when the client group of the item has `r` on its name. An alias needs `r` on its name and on its target. The ref listing holds the local refs that the client reads, and with a `collection` pair in its query the collection refs that the client reads. A directory under `refs/mirrors/` whose name is not a collection id is not served and not listed. No file under `refs/mirrors/` of the own collection id is served. `refs/remotes/`, each other path under `refs/`, and `extensions/ostrya/` get 404. Objects, deltas, `config`, and the other files under `extensions/` are served to each identified client. A denied path gets the 404 of an absent path. With no client group, each client reads each local ref and each mirror ref of another collection.

`summary` and `summary.sig` give the summary of the auth item of the client, which `ostrya summary -u` writes. The summary of an item and the ref listing state the mode `archive-z2`. In a mode other than `archive`, they name no static delta. An item with no summary gets 404. When the summary of the item does not match the client groups, the request gets 404, and the command writes one `error:` line that names the item and tells the operator to run `ostrya summary -u`, one time for each item in each run. The responses of `summary` and `summary.sig` carry `Cache-Control: private`. The server never serves the root `summary`, which holds each ref, so a `summary` that `ostree summary -u` or a mirror pull writes is not served. Also with no client group, the server serves the summary of the `anonymous` item, which `ostrya summary -u` writes.

The server takes its settings from `[ex-ostrya server]` of the repository config. Each option of the command with the name of a key has precedence over the key. A relative path in a key is relative to the repository directory, and a relative path in an option is relative to the current directory. `sign-summary` has no option. At start, the command reads and checks the client groups, the server group, the trust groups, and the key groups. A bad group, or a key group whose key the command cannot read, ends the command with status 1. Until it restarts, the command maps the collection refs, applies the client groups and the `anonymous` item, and computes the access digests with the `[core] collection-id` that it read at start. The served `config` file shows a new value of the key at once. After a change of the key, run `ostrya summary -u` and restart the command: until the restart, a summary request gets 404, because the access digests differ.

When all listeners are bound, the command writes the URL of each listener to standard output, one line each, and writes nothing else to standard output. Then it serves until the process ends. Warnings and errors go to standard error. For each push session that commits, the command writes one `warning: STEP: MESSAGE` line to standard error for each warning of the session. When a ref listing finds a directory under `refs/mirrors/` whose name is not a collection id, the command writes one `warning:` line that names it, one time in each run. When a read fails, for example on an object that the command cannot open, the request gets 500, and the command writes one `error:` line that names the method, the request path, and the error. With `[core] auto-update-summary=true`, each push that changes a ref writes the root summary and each summary of an item again, signed with the key groups of `sign-summary`.

## Options {#ostrya-serve-1-options}

[`--listen ADDR:PORT`]{#ostrya-serve-1-opt-listen}
:   Listen on ADDR:PORT, an IP address and a port.

    Give the option once for each address. The options replace the whole `listen` key. Without the option and the key, the server listens on `127.0.0.1:8080`. Port 0 lets the kernel choose a port. The command refuses a host name. When all listeners are bound, the command writes the URL of each listener to standard output, one line each.

[`--tls-cert FILE`]{#ostrya-serve-1-opt-tls-cert}
:   Serve HTTPS with the certificate chain in FILE, in PEM.

    The certificate needs a key, from --tls-key or from the `tls-key` key. ALPN selects HTTP/2 or HTTP/1.1. A relative FILE is relative to the working directory. The command reads FILE once, at start. It refuses a file that is not a regular file, and a file larger than 1 MiB.

[`--tls-key FILE`]{#ostrya-serve-1-opt-tls-key}
:   The private key of the server certificate, in PEM.

    The key needs a certificate, from --tls-cert or from the `tls-cert` key. The command refuses an encrypted key, because it has no option for a passphrase. A relative FILE is relative to the working directory. The command reads FILE once, at start. It refuses a file that is not a regular file, and a file larger than 1 MiB.

[`--tls-client-ca FILE`]{#ostrya-serve-1-opt-tls-client-ca}
:   Verify client certificates against the CA certificates in FILE, in PEM.

    The CA needs a server certificate, from --tls-cert or from the `tls-cert` key, or a header of a forwarded certificate, from --trusted-proxy-client-cert or from the `trusted-proxy-client-cert` key. The CA verifies the certificate of the TLS handshake and the certificate that a trusted proxy forwards. A client that presents a certificate in the handshake must present one that the CA signed. A client that presents no certificate completes the handshake, and the other auth items identify it. A client certificate that the CA signed can match a `tls:*`, `tls:NAME`, or `tls-sha256:HEX` item of a client group. A relative FILE is relative to the working directory. The command reads FILE once, at start. It refuses a file that is not a regular file, and a file larger than 1 MiB.

[`--trusted-proxy CIDR`]{#ostrya-serve-1-opt-trusted-proxy}
:   Read the forwarding headers of a peer in the network CIDR.

    CIDR is ADDR/LEN or a bare ADDR. A network with host bits set is refused. Give the option once for each network. The options replace the whole `trusted-proxy` key. The option needs a header of the client address, from --trusted-proxy-header or from the `trusted-proxy-header` key. From a peer in such a network, the server reads the client address from that header, the scheme `https`, and a forwarded client certificate. It walks the hops of the header from the right, and skips each hop in a trusted network. The first other hop is the client address. A proxy in the list must set or remove these headers in each request. No option removes the key: to trust no peer, remove the key.

[`--trusted-proxy-header HEADER`]{#ostrya-serve-1-opt-trusted-proxy-header}
:   Read the client address of a request from a trusted proxy in HEADER.

    HEADER is `forwarded` for the `Forwarded` header of RFC 7239, `x-forwarded-for`, or `x-real-ip`. The server reads this one header. With `forwarded`, the `proto` of the client hop gives the scheme. With the other two, the rightmost value of `X-Forwarded-Proto` gives the scheme. The option needs a trusted network, from --trusted-proxy or from the `trusted-proxy` key. No option removes the key.

[`--trusted-proxy-client-cert HEADER`]{#ostrya-serve-1-opt-trusted-proxy-client-cert}
:   Read the client certificate of a request from a trusted proxy in the request header HEADER.

    HEADER is a header name: an HTTP token of RFC 9110, which is one or more ASCII letters, digits, and token characters. The value is a URL-escaped PEM certificate, as nginx `$ssl_client_escaped_cert` gives it, or a base64 DER certificate, as HAProxy `ssl_c_der,base64` and Traefik `passTLSClientCert` give it. The client CA verifies the certificate, also on a plain HTTP listener. A value with more than one certificate, a value that does not parse, and a certificate that the CA does not verify get 403. The option needs a client CA and a trusted network, each from its option or its key. No option removes the key.

[`--proxy-protocol[=BOOL]`]{#ostrya-serve-1-opt-proxy-protocol}
:   Read a PROXY protocol header, version 1 or 2, at the start of each connection.

    `--proxy-protocol` reads the header, and `--proxy-protocol=false` does not. The header comes before the TLS handshake, and its source address is the client address. The server closes a connection with no valid header, or with no header within 30 seconds, with no response. Each peer that can connect states its own client address in the header, so only the proxy must be able to reach the listener. Possible values: true, false.

[`--allow-cleartext-credentials[=BOOL]`]{#ostrya-serve-1-opt-allow-cleartext-credentials}
:   Take a bearer or Basic credential over plain HTTP.

    `--allow-cleartext-credentials` takes such a credential, and `--allow-cleartext-credentials=false` refuses it. Without the option and the key, the server answers 403 to such a request, also when a client group has the `anonymous` item, unless a trusted proxy states the scheme `https` (see --trusted-proxy). Use it for a server on a loopback address, or behind a proxy that terminates TLS and is not a trusted proxy. A read of the files of a pull takes the same rule. Possible values: true, false.

[`--session-timeout SECONDS`]{#ostrya-serve-1-opt-session-timeout}
:   Abort a push session that stays idle for SECONDS.

    A push session is idle when it has no request in progress, or when its request body delivers no byte. The value is a positive integer. Without the option and the key, the value is 300.

[`--max-sessions N`]{#ostrya-serve-1-opt-max-sessions}
:   Serve at most N push sessions at the same time.

    The value is a positive integer. Without the option and the key, the value is 16. A request that opens a session past this limit gets the HTTP status 503.

[`--parallel-uploads N`]{#ostrya-serve-1-opt-parallel-uploads}
:   Let a push session send N object streams at the same time.

    The value is 1 to 31. Without the option and the key, the value is 4. The `HelloReply` of a session announces it. Over HTTP/2, the receive window of a stream is 2 MiB, and the window of a connection is N times 2 MiB.

[`--body-timeout SECONDS`]{#ostrya-serve-1-opt-body-timeout}
:   End a connection whose response waits more than SECONDS for the client.

    The response waits for the client to take its next bytes. If an HTTP/2 client does not answer a ping within SECONDS, it also loses its connection. The value is a positive integer. Without the option and the key, the value is 60.

The global options are listed in [ostrya(1)](ostrya.1.md).

## See also {#ostrya-serve-1-see-also}

[ostrya(1)](ostrya.1.md)
