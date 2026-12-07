# ostrya-fetch

Ostrya \[_n._ a botanical genus within the family Betulaceae, commonly
known as _ironwood tree_\] is a complete system for ostree repositories,
written in Rust: an async library, a command, an HTTP server, and a
mount daemon.

An async HTTP/1.1 and HTTP/2 client over rustls, for the mirrors of a remote.

A caller builds a `Fetcher` from the mirrors, headers, credentials, proxy,
TLS configuration, retry limits, and deadlines of one remote. The fetcher
downloads files with `GET` and sends uploads with `POST`, `PUT`, or
`DELETE`. A response body streams in bounded chunks, so no object is held
whole in memory.

The `Target` of a request is a path under each mirror, a path with a
query string under each mirror, or an absolute URL. The fetcher sends a
path and a query as written, so the caller escapes them. A fetcher with a
`RequestSigner` sends a path in the form that
`RequestSigner::request_path` gives.

A failed fetch gives the status of the response. On request, it also gives
the headers and a capped body of that response.

API documentation: <https://docs.rs/ostrya-fetch>

## Entry points

- `Fetcher::new` builds a fetcher from `FetcherOptions`.
- `Fetcher::fetch` sends a `FetchRequest` and returns a `Fetched`.
- `ErrorResponse` holds the headers and the capped body of an
  unsuccessful response, if the request asks for them.
- `Body` streams a response body in bounded chunks.
- `Fetcher::refetching` returns a `Refetch`, which fetches a failed body again.
- `Fetcher::upload` sends an `UploadRequest` and returns an `Uploaded`.
- `UploadBody` gives an upload body whole or streams it from an `UploadWriter`.
- `RequestSigner` signs each attempt through `FetcherOptions::signer`,
  and gives the form of each request path.
- `Error` is the error of each fallible operation of the crate.

## Modules

- `gate`: the priority admission gate that bounds concurrent work.

## Features

- `smol` (default): the `smol` backend of `ostrya-rt`.
- `tokio`: the `tokio` backend of `ostrya-rt`, with tokio I/O impls on `Body` and `UploadWriter`.

## Examples

```rust
use futures_lite::AsyncReadExt;
use ostrya_fetch::{FetchRequest, Fetched, Fetcher, FetcherOptions};
let fetcher = Fetcher::new(FetcherOptions::new("https://example.com/repo")).await?;
if let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("config")).await? {
    let mut config = Vec::new();
    body.read_to_end(&mut config).await?;
}
```
