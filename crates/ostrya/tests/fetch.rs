//! Integration tests of the fetcher.
//!
//! Each test sends its requests to an in-process server on the server half of
//! hyper. The server uses cleartext HTTP/1.1, or TLS where ALPN selects
//! HTTP/1.1 or HTTP/2. The upload tests send request bodies to the same
//! servers. The servers record the length and the SHA-256 digest of each body.
//!
//! The fixture certificates in `tests/fixtures/tls/` supply:
//!
//! - a certificate authority that the client trusts
//! - a server certificate for `localhost` and `127.0.0.1`
//! - a client certificate for the mutual-TLS test

#[path = "common/proxy.rs"]
mod proxy;
#[path = "common/socks.rs"]
mod socks;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use futures_io::{AsyncRead, AsyncWrite};
use futures_lite::future::or;
use futures_lite::io::{AsyncReadExt, AsyncWriteExt};
use hyper::body::{Body as _, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use ostrya::fetch::{Error, ErrorResponse, RequestSigner, SignPayload, SignRequest};
use ostrya::{
    BasicAuth, BearerToken, Checksum, ClientIdentity, FetchRequest, Fetched, Fetcher,
    FetcherOptions, LowSpeed, Priority, Protocol, Proxy, TlsOptions, TrustRoots, UploadBody,
    UploadMethod, UploadRequest, UploadWriter, Uploaded, VerifyingReader,
};
use ostrya_rt::{TcpListener, TcpStream, Timer, block_on, spawn};
use proxy::{TestProxy, Tunnel};
use rustix::net;
use sha2::{Digest, Sha256};
use socks::{Reply, Socks, TestSocks};

const CA_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/ca.pem");
const SERVER_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.pem");
const SERVER_KEY_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.key.pem");
const CLIENT_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/client.pem");
const CLIENT_KEY_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/client.key.pem");
const CLIENT_KEY_ENC_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/client.key.enc.pem");
/// The passphrase that `tests/fixtures/tls/generate.sh` used to encrypt the
/// key in `CLIENT_KEY_ENC_PEM`.
const CLIENT_KEY_PASSPHRASE: &str = "ostrya test passphrase";
const OTHERNAME_CERT_PEM: &[u8] =
    include_bytes!("../../../tests/fixtures/tls/server-othername.pem");
const OTHERNAME_KEY_PEM: &[u8] =
    include_bytes!("../../../tests/fixtures/tls/server-othername.key.pem");
const UNTRUSTED_CERT_PEM: &[u8] =
    include_bytes!("../../../tests/fixtures/tls/server-untrusted.pem");
const UNTRUSTED_KEY_PEM: &[u8] =
    include_bytes!("../../../tests/fixtures/tls/server-untrusted.key.pem");
const EXPIRED_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server-expired.pem");
const EXPIRED_KEY_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server-expired.key.pem");

// --- server plumbing -------------------------------------------------------

/// A `futures-io` stream adapted for hyper. It is the server-side counterpart
/// of the adapter that the fetcher uses.
struct TestIo<S> {
    inner: S,
    scratch: Vec<u8>,
}

impl<S: AsyncRead + Unpin> hyper::rt::Read for TestIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let want = buf.remaining().min(16 * 1024);
        if want == 0 {
            return Poll::Ready(Ok(()));
        }
        let me = self.get_mut();
        if me.scratch.len() < want {
            me.scratch.resize(want, 0);
        }
        let n = ready!(Pin::new(&mut me.inner).poll_read(cx, &mut me.scratch[..want]))?;
        buf.put_slice(&me.scratch[..n]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> hyper::rt::Write for TestIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
}

#[derive(Clone, Copy)]
struct TestExecutor;

impl<F> hyper::rt::Executor<F> for TestExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        drop(spawn(future));
    }
}

/// A response body made of prepared chunks.
struct TestBody {
    chunks: VecDeque<Bytes>,
    /// The exact length. If it is set, the response declares `Content-Length`.
    exact: Option<u64>,
    /// If `true`, the body stays open after its last chunk, so it never ends.
    endless: bool,
}

impl TestBody {
    /// Returns a body of `bytes` in one chunk, with a declared length.
    fn measured(bytes: &[u8]) -> TestBody {
        TestBody {
            chunks: VecDeque::from([Bytes::copy_from_slice(bytes)]),
            exact: Some(bytes.len() as u64),
            endless: false,
        }
    }

    /// Returns a body of `bytes` in `count` chunks, with no declared length.
    /// The server then answers with chunked transfer encoding.
    fn chunked(bytes: &[u8], count: usize) -> TestBody {
        let size = bytes.len().div_ceil(count.max(1));
        TestBody {
            chunks: bytes.chunks(size).map(Bytes::copy_from_slice).collect(),
            exact: None,
            endless: false,
        }
    }

    fn empty() -> TestBody {
        TestBody {
            chunks: VecDeque::new(),
            exact: Some(0),
            endless: false,
        }
    }

    /// Returns a body that delivers nothing and never ends.
    fn endless() -> TestBody {
        TestBody {
            chunks: VecDeque::new(),
            exact: None,
            endless: true,
        }
    }
}

impl hyper::body::Body for TestBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let me = self.get_mut();
        match me.chunks.pop_front() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            None if me.endless => Poll::Pending,
            None => Poll::Ready(None),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self.exact {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}

/// A request of the client, as the server received it.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    /// The path of the request target, without the query string.
    path: String,
    /// The full request target, with the query string.
    target: String,
    headers: HeaderMap,
    /// The request body as the server read it. The three fields are its
    /// length, its SHA-256 digest, and `true` if the read got to the end. If
    /// a handler reads the body itself, the fields keep the values of an
    /// unread body.
    body_len: u64,
    body_sha256: [u8; 32],
    body_complete: bool,
}

impl Seen {
    /// Records the head of `request`, with the values of an unread body.
    fn head(request: &Request<Incoming>) -> Seen {
        Seen {
            method: request.method().to_string(),
            path: request.uri().path().to_string(),
            target: request.uri().to_string(),
            headers: request.headers().clone(),
            body_len: 0,
            body_sha256: Sha256::digest(b"").into(),
            body_complete: false,
        }
    }

    /// Reads `body` to its end and records it. The function adds the size of
    /// each frame to `received` when the frame arrives. It hashes each frame on
    /// arrival and never holds the whole body.
    async fn read_body(&mut self, mut body: Incoming, received: &AtomicU64) {
        let mut digest = Sha256::new();
        loop {
            match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        digest.update(&data);
                        self.body_len += data.len() as u64;
                        received.fetch_add(data.len() as u64, Ordering::SeqCst);
                    }
                }
                Some(Err(_)) => break,
                None => {
                    self.body_complete = true;
                    break;
                }
            }
        }
        self.body_sha256 = digest.finalize().into();
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(HeaderName::from_bytes(name.as_bytes()).unwrap())?
            .to_str()
            .ok()
    }
}

/// How a server terminates connections.
enum Transport {
    /// Cleartext HTTP/1.1.
    Cleartext,
    /// TLS with the ALPN protocols in `alpn`. `client_auth` states what the
    /// server asks of its clients.
    Tls {
        alpn: Vec<&'static str>,
        client_auth: ClientAuth,
    },
}

/// What a TLS server asks of its clients.
#[derive(Clone, Copy)]
enum ClientAuth {
    /// The server asks for no certificate.
    None,
    /// The server demands a certificate signed by the fixture authority. It
    /// refuses a client that presents none.
    Required,
    /// The server asks for a certificate signed by the fixture authority. It
    /// also serves a client that presents none. The server records what each
    /// connection presented.
    Optional,
}

/// The server leaf certificate that a TLS test server presents. Each leaf
/// other than the fixture leaf fails exactly one check of the full
/// verification. With these leaves, a test shows which check a bypass drops.
#[derive(Clone, Copy)]
enum Leaf {
    /// A leaf signed by the fixture authority, in validity, with the names
    /// `localhost` and `127.0.0.1`.
    Fixture,
    /// A leaf signed by the fixture authority and in validity, with neither
    /// name.
    OtherName,
    /// A leaf with both names and in validity, signed by an authority that
    /// nothing trusts.
    Untrusted,
    /// A leaf signed by the fixture authority, with both names, and out of
    /// validity since 2020.
    Expired,
    /// The `server-untrusted` certificate with the `server` private key, which
    /// belongs to a different certificate. Under `DangerousAcceptAnyChain`,
    /// this pair passes each server certificate check that the bypass drops.
    /// The handshake signature, which the bypass still checks, uses the wrong
    /// key.
    MismatchedKey,
}

impl Leaf {
    /// Returns the certificate and the private key, both PEM-encoded.
    fn pem(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Leaf::Fixture => (SERVER_CERT_PEM, SERVER_KEY_PEM),
            Leaf::OtherName => (OTHERNAME_CERT_PEM, OTHERNAME_KEY_PEM),
            Leaf::Untrusted => (UNTRUSTED_CERT_PEM, UNTRUSTED_KEY_PEM),
            Leaf::Expired => (EXPIRED_CERT_PEM, EXPIRED_KEY_PEM),
            Leaf::MismatchedKey => (UNTRUSTED_CERT_PEM, SERVER_KEY_PEM),
        }
    }
}

/// The handler that a test installs. It gets the request and the 1-based
/// count of the requests that this server received, with this request
/// included. The server reads the request body to its end before it calls the
/// handler.
type Handler = Arc<dyn Fn(&Seen, usize) -> Response<TestBody> + Send + Sync>;

/// A handler that reads the request body itself. An error ends the exchange
/// with no response. An HTTP/1.1 connection closes, and an HTTP/2 stream is
/// reset.
type StreamHandler = Arc<
    dyn Fn(
            Request<Incoming>,
        ) -> Pin<Box<dyn Future<Output = io::Result<Response<TestBody>>> + Send>>
        + Send
        + Sync,
>;

/// How a server answers a request.
#[derive(Clone)]
enum Answering {
    /// The server reads the body, records it, and answers with the handler.
    Collected(Handler),
    /// The server records the head and gives the request to the handler.
    Streamed(StreamHandler),
}

/// An in-process HTTP server.
///
/// The accept loop runs in a detached task for the life of the test process.
/// The tests are short, and each server answers a small number of requests.
struct TestServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    /// The number of request body bytes that the server read. The count
    /// increases when each frame arrives.
    received: Arc<AtomicU64>,
    /// For each accepted TLS connection, `true` if it presented a client
    /// certificate. The entries are in the order of arrival.
    client_certificates: Arc<Mutex<Vec<bool>>>,
}

impl TestServer {
    async fn start(transport: Transport, handler: Handler) -> TestServer {
        TestServer::start_on(
            "127.0.0.1:0".parse().unwrap(),
            Leaf::Fixture,
            transport,
            handler,
        )
        .await
    }

    /// Starts a server on an ephemeral port that presents `leaf`.
    async fn start_with_leaf(leaf: Leaf, transport: Transport, handler: Handler) -> TestServer {
        TestServer::start_on("127.0.0.1:0".parse().unwrap(), leaf, transport, handler).await
    }

    async fn start_on(
        bind: SocketAddr,
        leaf: Leaf,
        transport: Transport,
        handler: Handler,
    ) -> TestServer {
        TestServer::start_answering(bind, leaf, transport, Answering::Collected(handler)).await
    }

    /// Starts a server on an ephemeral port whose handler reads each request
    /// body itself.
    async fn start_streamed(transport: Transport, handler: StreamHandler) -> TestServer {
        TestServer::start_answering(
            "127.0.0.1:0".parse().unwrap(),
            Leaf::Fixture,
            transport,
            Answering::Streamed(handler),
        )
        .await
    }

    async fn start_answering(
        bind: SocketAddr,
        leaf: Leaf,
        transport: Transport,
        handler: Answering,
    ) -> TestServer {
        let listener = TcpListener::bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let client_certificates: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(AtomicU64::new(0));
        let acceptor = match &transport {
            Transport::Cleartext => None,
            Transport::Tls { alpn, client_auth } => Some(futures_rustls::TlsAcceptor::from(
                Arc::new(server_config(alpn, *client_auth, leaf)),
            )),
        };
        let task_seen = seen.clone();
        let task_connections = connections.clone();
        let task_certificates = client_certificates.clone();
        let task_received = received.clone();
        drop(spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                task_connections.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                let seen = task_seen.clone();
                let certificates = task_certificates.clone();
                let received = task_received.clone();
                let acceptor = acceptor.clone();
                drop(spawn(async move {
                    match acceptor {
                        Some(acceptor) => {
                            let Ok(tls) = acceptor.accept(stream).await else {
                                return;
                            };
                            // The handshake is complete, so the certificate
                            // of the client is here if the client sent one.
                            let presented = tls.get_ref().1.peer_certificates().is_some();
                            certificates.lock().unwrap().push(presented);
                            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                            serve(tls, h2, handler, seen, received).await;
                        }
                        None => serve(stream, false, handler, seen, received).await,
                    }
                }));
            }
        }));
        TestServer {
            addr,
            seen,
            connections,
            received,
            client_certificates,
        }
    }

    /// Returns the base URL for clients.
    fn url(&self, tls: bool) -> String {
        let scheme = if tls { "https" } else { "http" };
        // The fixture server certificate covers `localhost` and `127.0.0.1`.
        format!("{scheme}://localhost:{}", self.addr.port())
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn requests(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn received(&self) -> u64 {
        self.received.load(Ordering::SeqCst)
    }

    /// Returns, for each accepted TLS connection, `true` if it presented a
    /// client certificate.
    fn client_certificates(&self) -> Vec<bool> {
        self.client_certificates.lock().unwrap().clone()
    }
}

/// Serves one connection.
async fn serve<S>(
    io: S,
    h2: bool,
    handler: Answering,
    seen: Arc<Mutex<Vec<Seen>>>,
    received: Arc<AtomicU64>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let io = TestIo {
        inner: io,
        scratch: Vec::new(),
    };
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = handler.clone();
        let seen = seen.clone();
        let received = received.clone();
        async move {
            let mut record = Seen::head(&request);
            let handler = match handler {
                Answering::Collected(handler) => handler,
                Answering::Streamed(handler) => {
                    seen.lock().unwrap().push(record);
                    return handler(request).await;
                }
            };
            record.read_body(request.into_body(), &received).await;
            let count = {
                let mut log = seen.lock().unwrap();
                log.push(record.clone());
                log.len()
            };
            Ok::<_, io::Error>(handler(&record, count))
        }
    });
    if h2 {
        let _ = hyper::server::conn::http2::Builder::new(TestExecutor)
            .serve_connection(io, service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    }
}

/// Returns the rustls configuration of a test server.
fn server_config(alpn: &[&str], client_auth: ClientAuth, leaf: Leaf) -> rustls::ServerConfig {
    let provider = Arc::new(rustls_graviola::default_provider());
    let (cert_pem, key_pem) = leaf.pem();
    let certs: Vec<_> = rustls_pemfile::certs(&mut io::BufReader::new(cert_pem))
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut io::BufReader::new(key_pem))
        .unwrap()
        .unwrap();
    // This code pairs the certificate and the key directly.
    // `with_single_cert` refuses a key that does not belong to the
    // certificate, and `Leaf::MismatchedKey` is such a pair.
    let signing_key = provider.key_provider.load_private_key(key).unwrap();
    let resolver: Arc<dyn rustls::server::ResolvesServerCert> = Arc::new(
        rustls::sign::SingleCertAndKey::from(rustls::sign::CertifiedKey::new(certs, signing_key)),
    );
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let verifier = |optional: bool| {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut io::BufReader::new(CA_PEM)) {
            roots.add(cert.unwrap()).unwrap();
        }
        let builder =
            rustls::server::WebPkiClientVerifier::builder_with_provider(roots.into(), provider);
        let builder = if optional {
            builder.allow_unauthenticated()
        } else {
            builder
        };
        builder.build().unwrap()
    };
    let mut config = match client_auth {
        ClientAuth::None => builder.with_no_client_auth().with_cert_resolver(resolver),
        ClientAuth::Required => builder
            .with_client_cert_verifier(verifier(false))
            .with_cert_resolver(resolver),
        ClientAuth::Optional => builder
            .with_client_cert_verifier(verifier(true))
            .with_cert_resolver(resolver),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    config
}

// --- client helpers --------------------------------------------------------

/// Returns a handler that answers each request with a 200 and `body`.
fn always(body: &'static [u8]) -> Handler {
    Arc::new(move |_seen, _count| {
        Response::builder()
            .status(StatusCode::OK)
            .body(TestBody::measured(body))
            .unwrap()
    })
}

/// Returns a handler that answers each request with `status` and no body.
fn always_status(status: u16) -> Handler {
    Arc::new(move |_seen, _count| {
        Response::builder()
            .status(status)
            .body(TestBody::empty())
            .unwrap()
    })
}

/// Returns a response that redirects to `location` with `status` and an
/// empty body.
fn redirect(status: u16, location: &str) -> Response<TestBody> {
    Response::builder()
        .status(status)
        .header("location", location)
        .body(TestBody::empty())
        .unwrap()
}

/// Returns a handler that redirects the first request to `location`. It
/// answers each later request with a 200 and `body`.
fn redirect_once(location: String, body: &'static [u8]) -> Handler {
    Arc::new(move |_seen, count| {
        if count == 1 {
            redirect(302, &location)
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(body))
                .unwrap()
        }
    })
}

/// Fetches `path` and returns the error of the failed fetch.
async fn fetch_error(fetcher: &Fetcher, path: &str) -> Error {
    match fetcher.fetch(FetchRequest::path(path)).await {
        Ok(_) => panic!("the fetch of {path} was expected to fail"),
        Err(err) => err,
    }
}

/// Starts a peer that accepts a connection, reads what the client sent, and
/// writes `answer`. Then the peer holds the connection open and sends no more
/// bytes. An empty `answer` acts as a mirror that never replies.
async fn stalling_server(answer: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    drop(spawn(async move {
        // The peer keeps the accepted connections, so it stays silent and does
        // not close them. This makes the client wait.
        let mut held = Vec::new();
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            if !answer.is_empty() {
                stream.write_all(answer).await.unwrap();
                stream.flush().await.unwrap();
            }
            held.push(stream);
        }
    }));
    addr
}

/// Starts a peer that answers each request with a head that declares the
/// length of `body`. Then the peer sends `body` in `step`-byte pieces, one
/// piece each `interval`. Each request gets a connection of its own. If `head`
/// is `false`, the peer answers nothing and holds the connection open.
///
/// The counter gives the number of requests that the peer read.
async fn trickling_server(
    head: bool,
    body: &'static [u8],
    step: usize,
    interval: Duration,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    drop(spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            counter.fetch_add(1, Ordering::SeqCst);
            if !head {
                held.push(stream);
                continue;
            }
            drop(spawn(async move {
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                if stream.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
                for piece in body.chunks(step) {
                    // A client that stopped closes the connection. Then the
                    // write fails, and the trickle ends.
                    if stream.write_all(piece).await.is_err() || stream.flush().await.is_err() {
                        return;
                    }
                    Timer::after(interval).await;
                }
            }));
        }
    }));
    (addr, requests)
}

/// The body the trickling tests send.
static TRICKLED: [u8; 4096] = [b'x'; 4096];

/// Returns a low-speed rule of `limit` bytes per second. The rate can stay
/// less than the limit for `millis` milliseconds.
fn low_speed(limit: u32, millis: u64) -> Option<LowSpeed> {
    Some(LowSpeed {
        limit,
        time: Duration::from_millis(millis),
    })
}

/// Starts a peer that accepts a connection, reads what the client sent, writes
/// `answer`, and closes the connection. If the head in `answer` declares more
/// bytes than `answer` carries, the body stops before its end.
async fn truncating_server(answer: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    drop(spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream.write_all(answer).await.unwrap();
            stream.flush().await.unwrap();
            stream.close().await.unwrap();
        }
    }));
    addr
}

/// Starts a peer that answers each `CONNECT` with a 200 and extra bytes after
/// it. Then the peer holds the connection open. No byte can follow a `CONNECT`
/// response before the client sends data, so the tunnel refuses those bytes.
async fn talkative_connect_proxy() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    drop(spawn(async move {
        // The peer keeps the accepted connections, so the client reads the
        // answer and does not see a close.
        let mut held = Vec::new();
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            let answer = b"HTTP/1.1 200 Connection established\r\n\r\nsurprise";
            stream.write_all(answer).await.unwrap();
            stream.flush().await.unwrap();
            held.push(stream);
        }
    }));
    addr
}

/// Starts a peer that answers each request with a redirect. The redirect
/// declares a body that the peer does not finish. Then the peer holds the
/// connection open and sends no more bytes. Each hop leaves a body shorter
/// than its declared length, and an attempt drains that body.
///
/// The counter gives the number of requests that the peer read.
async fn short_redirecting_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    drop(spawn(async move {
        // The peer keeps the accepted connections, so it stays silent and does
        // not close them. This leaves the declared body unfinished.
        let mut held = Vec::new();
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            let hop = counter.fetch_add(1, Ordering::SeqCst) + 1;
            let answer = format!(
                "HTTP/1.1 302 Found\r\nLocation: /hop{hop}\r\nContent-Length: 64\r\n\r\nshort"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            held.push(stream);
        }
    }));
    (addr, requests)
}

/// Returns the TLS options of a client that trusts the fixture authority.
fn tls_options(identity: Option<ClientIdentity>) -> TlsOptions {
    TlsOptions {
        roots: TrustRoots::Pem(CA_PEM.to_vec()),
        client_identity: identity,
    }
}

/// Fetches `path` at `priority` and reads the body to the end, so the permit
/// is released. The arguments are owned, so the call can run in a spawned
/// task.
async fn queued(fetcher: Fetcher, path: &'static str, priority: Priority) {
    let fetched = fetcher
        .fetch(FetchRequest {
            priority,
            ..FetchRequest::path(path)
        })
        .await
        .unwrap();
    let Fetched::Body(mut body) = fetched else {
        panic!("unexpected 304 for {path}");
    };
    let mut out = Vec::new();
    body.read_to_end(&mut out).await.unwrap();
}

/// Fetches `path` and returns the bytes of the body with the protocol that
/// carried it.
async fn fetch_bytes(fetcher: &Fetcher, path: &str) -> (Vec<u8>, Protocol) {
    match fetcher.fetch(FetchRequest::path(path)).await.unwrap() {
        Fetched::Body(mut body) => {
            let protocol = body.protocol();
            let mut out = Vec::new();
            body.read_to_end(&mut out).await.unwrap();
            (out, protocol)
        }
        Fetched::NotModified => panic!("unexpected 304 for {path}"),
    }
}

/// Fetches the absolute URL `url` and returns the bytes of the body with the
/// protocol that carried it.
async fn fetch_url_bytes(fetcher: &Fetcher, url: &str) -> (Vec<u8>, Protocol) {
    match fetcher.fetch(FetchRequest::url(url)).await.unwrap() {
        Fetched::Body(mut body) => {
            let protocol = body.protocol();
            let mut out = Vec::new();
            body.read_to_end(&mut out).await.unwrap();
            (out, protocol)
        }
        Fetched::NotModified => panic!("unexpected 304 for {url}"),
    }
}

/// Reads a fetched body to the end, which releases the admission permit.
async fn read_body(fetched: Fetched) -> Vec<u8> {
    let Fetched::Body(mut body) = fetched else {
        panic!("unexpected 304");
    };
    let mut out = Vec::new();
    body.read_to_end(&mut out).await.unwrap();
    out
}

/// Returns the options of a fetcher with no mirror. The fetcher serves the
/// URLs that its requests name. The fixture anchors replace the host trust
/// store, which an empty mirror list otherwise demands.
fn mirrorless_options() -> FetcherOptions {
    FetcherOptions {
        tls: tls_options(None),
        proxy: Proxy::None,
        ..FetcherOptions::default()
    }
}

/// Returns the options of a fetcher whose mirror is `url` and that connects
/// to each origin directly.
///
/// A test that is not about the proxy uses these options. Then the proxy
/// variables of the host that runs the suite have no effect. The default
/// options read those variables. If one is set, a fetcher with the default
/// options connects to a proxy that no test started.
fn direct_options(url: impl Into<String>) -> FetcherOptions {
    FetcherOptions {
        proxy: Proxy::None,
        ..FetcherOptions::new(url)
    }
}

/// Returns the credentials that a test sends.
fn basic_auth(user: &str, password: &str) -> BasicAuth {
    BasicAuth {
        user: user.to_owned(),
        password: password.to_owned(),
    }
}

// --- tests -----------------------------------------------------------------

#[test]
fn fetches_a_body_over_cleartext_http1() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"object bytes")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let (bytes, protocol) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
        assert_eq!(protocol, Protocol::Http11);
        assert_eq!(server.seen()[0].path, "/objects/ab/cd.filez");
        assert_eq!(
            server.seen()[0].header("user-agent"),
            Some(concat!("ostrya/", env!("CARGO_PKG_VERSION")))
        );
    });
}

/// A mirror URL can name its host as an IPv6 literal. The brackets are part
/// of the URL syntax. The connect target is the address alone, and the `Host`
/// header carries the form with brackets.
#[test]
fn fetches_from_an_ipv6_literal_mirror() {
    block_on(async {
        // A client of another test that connects to `localhost` tries `::1`
        // first, so the test also holds the port number on 127.0.0.1.
        let reserved = reserved_port();
        let port = reserved.port;
        let server = TestServer::start_on(
            format!("[::1]:{port}").parse().unwrap(),
            Leaf::Fixture,
            Transport::Cleartext,
            always(b"object bytes"),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(format!("http://[::1]:{port}/repo")))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
        assert_eq!(server.seen()[0].path, "/repo/objects/ab/cd.filez");
        assert_eq!(
            server.seen()[0].header("host"),
            Some(format!("[::1]:{port}").as_str())
        );
    });
}

/// An HTTP/1.1 request must carry the origin-form target and a `Host` header.
/// The absolute form is for proxy requests. A plain static-file server answers
/// 404 to it, and such a server usually serves an ostree repository.
#[test]
fn http1_requests_use_origin_form_with_a_host_header() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            String::from_utf8(head).unwrap()
        });

        let base = format!("http://127.0.0.1:{}/repo", addr.port());
        let fetcher = Fetcher::new(direct_options(base)).await.unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"ok");

        let head = server.await;
        let request_line = head.lines().next().unwrap();
        assert_eq!(request_line, "GET /repo/objects/ab/cd.filez HTTP/1.1");
        assert!(
            head.to_lowercase()
                .contains(&format!("host: 127.0.0.1:{}", addr.port())),
            "{head}"
        );
    });
}

/// A path with a query goes to each mirror with the query as written. The
/// first mirror answers 404, and the second mirror gets the same target under
/// its own base path. An upload takes the same target form.
#[test]
fn a_path_query_goes_to_each_mirror_as_written() {
    block_on(async {
        let absent = TestServer::start(Transport::Cleartext, always_status(404)).await;
        let live = TestServer::start(Transport::Cleartext, always(b"listing")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            mirrors: vec![
                format!("{}/one", absent.url(false)),
                format!("{}/two/", live.url(false)),
            ],
            ..direct_options("unused")
        })
        .await
        .unwrap();
        let query = "pattern=a%2Fb&pattern=x%20y%2Bz";
        let fetched = fetcher
            .fetch(FetchRequest::path_query("_ostrya/refs/v1", query))
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"listing");
        let absent_seen = absent.seen();
        let live_seen = live.seen();
        assert_eq!(absent_seen.len(), 1);
        assert_eq!(
            absent_seen[0].target,
            format!("/one/_ostrya/refs/v1?{query}")
        );
        assert_eq!(live_seen.len(), 1);
        assert_eq!(live_seen[0].path, "/two/_ostrya/refs/v1");
        assert_eq!(live_seen[0].target, format!("/two/_ostrya/refs/v1?{query}"));

        let mut upload = UploadRequest::path("unused", UploadBody::bytes(b"x".to_vec()));
        upload.target = ostrya::fetch::Target::PathQuery {
            path: "inbox",
            query: "id=1",
        };
        let uploaded = fetcher.upload(upload).await.unwrap();
        assert_eq!(uploaded.status(), 404);
        assert_eq!(absent.seen()[1].target, "/one/inbox?id=1");
    });
}

#[test]
fn alpn_selects_http2_over_tls() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"over h2"),
        )
        .await;
        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, protocol) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"over h2");
        assert_eq!(protocol, Protocol::Http2);
    });
}

#[test]
fn disabling_http2_negotiates_http1_over_tls() {
    block_on(async {
        // The server offers HTTP/2, so the offer of the client sets the version.
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"over h1"),
        )
        .await;
        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        options.http2 = false;
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, protocol) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"over h1");
        assert_eq!(protocol, Protocol::Http11);
    });
}

#[test]
fn a_conditional_fetch_resolves_to_not_modified() {
    block_on(async {
        let handler: Handler = Arc::new(|seen, _count| {
            if seen.header("if-none-match") == Some("\"v1\"") {
                return Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .body(TestBody::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header("etag", "\"v1\"")
                .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                .body(TestBody::measured(b"summary bytes"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let validators = match fetcher.fetch(FetchRequest::path("summary")).await.unwrap() {
            Fetched::Body(mut body) => {
                let validators = body.validators().clone();
                let mut out = Vec::new();
                body.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"summary bytes");
                validators
            }
            Fetched::NotModified => panic!("first fetch was conditional"),
        };
        assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            validators.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );

        let mut request = FetchRequest::path("summary");
        request.validators = Some(&validators);
        assert!(matches!(
            fetcher.fetch(request).await.unwrap(),
            Fetched::NotModified
        ));
        // The conditional request sent both validators again.
        let second = &server.seen()[1];
        assert_eq!(second.header("if-none-match"), Some("\"v1\""));
        assert_eq!(
            second.header("if-modified-since"),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );
    });
}

#[test]
fn a_missing_object_reports_its_status_without_retrying() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always_status(404)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("objects/ab/cd.filez"))
            .await
            .unwrap_err();
        match err {
            Error::HttpStatus {
                status, ref url, ..
            } => {
                assert_eq!(status, 404);
                assert!(url.ends_with("/objects/ab/cd.filez"), "{url}");
            }
            other => panic!("unexpected error: {other}"),
        }
        assert_eq!(server.requests(), 1);
    });
}

#[test]
fn a_server_error_is_retried_and_then_succeeds() {
    block_on(async {
        // The first two attempts fail with a retryable status.
        let handler: Handler = Arc::new(|_seen, count| {
            if count <= 2 {
                return Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(TestBody::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(b"eventually"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let mut options = direct_options(server.url(false));
        options.max_retries = 3;
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"eventually");
        assert_eq!(server.requests(), 3);
    });
}

#[test]
fn retries_stop_at_the_configured_count() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always_status(503)).await;
        let mut options = direct_options(server.url(false));
        options.max_retries = 1;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("config"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::HttpStatus { status: 503, .. }),
            "{err}"
        );
        // One round plus one retry.
        assert_eq!(server.requests(), 2);
    });
}

/// The definitive answer of a mirror is the same in each round, so a repeated
/// round asks only the mirrors with a retryable failure. When the rounds end,
/// the fetch reports the same error as when the mirrors end. That error is the
/// earliest definitive answer, here the answer of the first mirror in round 1.
#[test]
fn a_mirror_that_answered_definitively_is_not_asked_again() {
    block_on(async {
        let absent = TestServer::start(Transport::Cleartext, always_status(404)).await;
        let flapping = TestServer::start(Transport::Cleartext, always_status(503)).await;
        let gone = TestServer::start(Transport::Cleartext, always_status(410)).await;
        let mut options = direct_options(absent.url(false));
        options
            .mirrors
            .extend([flapping.url(false), gone.url(false)]);
        options.max_retries = 2;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("objects/ab/cd.dirtree"))
            .await
            .unwrap_err();
        // The first mirror in the list gave the first definitive answer.
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err}"
        );
        // The mirror whose answer can change on a new attempt gets three
        // rounds. Each of the two mirrors with a definitive answer gets one.
        assert_eq!(flapping.requests(), 3);
        assert_eq!(absent.requests(), 1);
        assert_eq!(gone.requests(), 1);
    });
}

/// A fetch reports the earliest definitive answer, from any round. An answer
/// from an earlier round stays valid after that round ends.
#[test]
fn a_definitive_answer_from_an_earlier_round_is_reported() {
    block_on(async {
        let absent = TestServer::start(Transport::Cleartext, always_status(404)).await;
        // Retryable in the first round, definitive in the second.
        let handler: Handler = Arc::new(|_seen, count| {
            let status = if count == 1 { 503 } else { 410 };
            Response::builder()
                .status(StatusCode::from_u16(status).unwrap())
                .body(TestBody::empty())
                .unwrap()
        });
        let turning = TestServer::start(Transport::Cleartext, handler).await;
        let mut options = direct_options(absent.url(false));
        options.mirrors.push(turning.url(false));
        options.max_retries = 3;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        // The 404 came first, in the round before the 410 that ended the fetch.
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err}"
        );
        // The second round asked only the mirror that was still retryable, and
        // its definitive answer left nothing to repeat.
        assert_eq!(absent.requests(), 1);
        assert_eq!(turning.requests(), 2);
    });
}

/// If a retryable failure comes first, the fetch still reports a later
/// definitive answer. A caller that reads 404 as absence then reads it through
/// an unreliable link.
#[test]
fn a_definitive_answer_after_a_retryable_failure_is_reported() {
    block_on(async {
        // Retryable in the first round, absent in the second.
        let handler: Handler = Arc::new(|_seen, count| {
            let status = if count == 1 { 503 } else { 404 };
            Response::builder()
                .status(StatusCode::from_u16(status).unwrap())
                .body(TestBody::empty())
                .unwrap()
        });
        let turning = TestServer::start(Transport::Cleartext, handler).await;
        let mut options = direct_options(turning.url(false));
        options.max_retries = 3;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        // The 503 of the first round does not hide the answer of the second.
        assert!(
            matches!(err, Error::HttpStatus { status: 404, .. }),
            "{err}"
        );
        // The 404 is final for the one mirror, so the fetch ran no more rounds.
        assert_eq!(turning.requests(), 2);
    });
}

#[test]
fn mirrors_are_tried_in_order_until_one_answers() {
    block_on(async {
        let broken = TestServer::start(Transport::Cleartext, always_status(500)).await;
        let absent = TestServer::start(Transport::Cleartext, always_status(404)).await;
        let good = TestServer::start(Transport::Cleartext, always(b"from the third")).await;
        let mut options = direct_options(broken.url(false));
        options.mirrors.extend([absent.url(false), good.url(false)]);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.dirtree").await;
        assert_eq!(bytes, b"from the third");
        // Each earlier mirror was asked once, in order.
        assert_eq!(broken.requests(), 1);
        assert_eq!(absent.requests(), 1);
        assert_eq!(good.requests(), 1);
    });
}

/// A path that a target cannot carry is invalid for each mirror, so the
/// fetcher refuses it before it admits the fetch. The fetcher connects to no
/// mirror and reports the failure once.
#[test]
fn an_invalid_path_connects_to_no_mirror() {
    block_on(async {
        let first = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let second = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let mut options = direct_options(first.url(false));
        options.mirrors.push(second.url(false));
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary?sig=1"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("no query and no fragment"),
            "{err}"
        );
        assert_eq!(first.connections(), 0);
        assert_eq!(second.connections(), 0);

        // The fetcher still serves the next request, so the refusal kept no
        // permit or connection.
        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"unreachable");
    });
}

// --- url targets, request headers, and request credentials ----------------

/// A URL target names the full request target, so its query string reaches
/// the handler as written, with its escapes.
#[test]
fn a_url_target_sends_its_query_string_verbatim() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"signed bytes")).await;
        let fetcher = Fetcher::new(mirrorless_options()).await.unwrap();

        let url = format!("{}/repo/summary?sig=a%2Fb&x=1", server.url(false));
        let (bytes, _) = fetch_url_bytes(&fetcher, &url).await;
        assert_eq!(bytes, b"signed bytes");
        assert_eq!(server.seen()[0].target, "/repo/summary?sig=a%2Fb&x=1");
        assert_eq!(server.seen()[0].path, "/repo/summary");
    });
}

/// A request never sends userinfo or a fragment. A URL target with one of
/// them then asks for a resource other than the one that the caller named.
/// The fetcher refuses both before it admits the fetch. It opens no connection
/// and serves the next request.
#[test]
fn a_url_target_with_userinfo_or_a_fragment_connects_to_nothing() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let fetcher = Fetcher::new(mirrorless_options()).await.unwrap();
        let port = server.addr.port();

        for (url, expected) in [
            (
                format!("http://user:pass@localhost:{port}/summary"),
                "userinfo",
            ),
            (format!("http://localhost:{port}/summary#frag"), "fragment"),
        ] {
            let err = fetcher.fetch(FetchRequest::url(&url)).await.unwrap_err();
            assert!(err.to_string().contains(expected), "{url}: {err}");
        }
        assert_eq!(server.requests(), 0);
        assert_eq!(server.connections(), 0);

        let url = format!("http://localhost:{port}/summary");
        let (bytes, _) = fetch_url_bytes(&fetcher, &url).await;
        assert_eq!(bytes, b"unreachable");
    });
}

/// A fetcher with no mirror serves the URLs that its requests name. It pools
/// their connections by origin, so two URL fetches of one origin use one
/// HTTP/2 connection.
#[test]
fn a_mirrorless_fetcher_pools_one_connection_per_origin() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2"],
                client_auth: ClientAuth::None,
            },
            always(b"over h2"),
        )
        .await;
        let fetcher = Fetcher::new(mirrorless_options()).await.unwrap();

        let base = server.url(true);
        for name in ["a", "b"] {
            let url = format!("{base}/{name}");
            let (bytes, protocol) = fetch_url_bytes(&fetcher, &url).await;
            assert_eq!(bytes, b"over h2");
            assert_eq!(protocol, Protocol::Http2);
        }
        assert_eq!(server.requests(), 2);
        assert_eq!(server.connections(), 1);
    });
}

/// The headers of a request merge over the headers of the fetcher. A request
/// header replaces the fetcher header of the same name, and the server sees it
/// once. A request header of another name goes with the fetcher headers.
#[test]
fn a_request_header_replaces_the_fetchers_header_of_the_same_name() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let mut options = direct_options(server.url(false));
        options.headers = vec![
            ("x-trace".to_owned(), "fetcher".to_owned()),
            ("x-fetcher-only".to_owned(), "yes".to_owned()),
        ];
        let fetcher = Fetcher::new(options).await.unwrap();

        // The name is in another case. Header names compare without regard to
        // case.
        let headers = vec![
            ("X-Trace".to_owned(), "request".to_owned()),
            ("x-request-only".to_owned(), "yes".to_owned()),
        ];
        let fetched = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");

        let seen = &server.seen()[0];
        assert_eq!(seen.header("x-trace"), Some("request"));
        assert_eq!(seen.headers.get_all("x-trace").iter().count(), 1);
        assert_eq!(seen.header("x-fetcher-only"), Some("yes"));
        assert_eq!(seen.header("x-request-only"), Some("yes"));
    });
}

/// The connection layer frames a request and holds its connection. The
/// fetcher refuses a request header with a name that this layer owns before it
/// admits the fetch. No request reaches the server. The connection pool does
/// not change, so the same fetcher serves the next fetch.
#[test]
fn a_request_framing_header_reaches_no_server() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let headers = vec![("content-length".to_owned(), "10".to_owned())];
        let err = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("content-length"), "{message}");
        assert!(message.contains("connection layer"), "{message}");
        assert_eq!(server.requests(), 0);
        assert_eq!(server.connections(), 0);

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"bytes");
        assert_eq!(server.requests(), 1);
    });
}

/// A fetcher header with a name that the connection layer owns fails the
/// constructor. The constructor is where the fetcher reads its own headers.
#[test]
fn a_fetcher_framing_header_fails_the_constructor() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let mut options = direct_options(server.url(false));
        options.headers = vec![("transfer-encoding".to_owned(), "chunked".to_owned())];
        let err = Fetcher::new(options).await.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("transfer-encoding"), "{message}");
        assert!(message.contains("connection layer"), "{message}");
        assert_eq!(server.connections(), 0);
    });
}

/// A fetch delivers the bytes that the remote stores, so each request states
/// once that it accepts no content coding.
#[test]
fn every_request_asks_for_no_content_coding() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"object bytes")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
        let seen = &server.seen()[0];
        assert_eq!(seen.header("accept-encoding"), Some("identity"));
        assert_eq!(seen.headers.get_all("accept-encoding").iter().count(), 1);
    });
}

/// A coded body differs from the bytes that the remote stores, so the fetcher
/// refuses a response that declares a coding. The error names the coding. The
/// refusal drains the short body that the response declared, so the next
/// fetch uses the same connection.
#[test]
fn a_coded_response_is_refused_and_keeps_its_connection() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, count| {
            let mut response = Response::builder().status(StatusCode::OK);
            if count == 1 {
                response = response.header("content-encoding", "gzip");
            }
            response.body(TestBody::measured(b"squeezed")).unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("objects/ab/cd.filez"))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::ContentEncoded { encoding, .. } if encoding == "gzip"),
            "{err}"
        );
        let message = err.to_string();
        assert!(message.contains("gzip"), "{message}");
        assert!(
            message.contains(&format!("{}/objects/ab/cd.filez", server.url(false))),
            "{message}"
        );

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"squeezed");
        assert_eq!(server.requests(), 2);
        assert_eq!(server.connections(), 1);
    });
}

/// `identity` names no coding. A response that declares it carries the bytes
/// that the remote stores, and the fetcher serves it whole.
#[test]
fn a_response_declaring_identity_is_served() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-encoding", "identity")
                .body(TestBody::measured(b"object bytes"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
    });
}

/// A caller can ask for a content coding at either layer. The value of the
/// caller replaces the value of the fetcher, and the server sees it once. The
/// fetcher still refuses the coding that the caller asked for. A caller that
/// wants a coded body decodes it outside the fetcher.
#[test]
fn a_caller_supplied_accept_encoding_replaces_the_fetchers() {
    block_on(async {
        // A server that obeys the request. If the request asks for gzip, the
        // server codes the response. Otherwise it sends the response uncoded.
        let handler: Handler = Arc::new(|seen, _count| {
            let mut response = Response::builder().status(StatusCode::OK);
            if seen.header("accept-encoding") == Some("gzip") {
                response = response.header("content-encoding", "gzip");
            }
            response.body(TestBody::measured(b"bytes")).unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;

        // A request header, with the name in another case.
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let headers = vec![("Accept-Encoding".to_owned(), "gzip".to_owned())];
        let err = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::ContentEncoded { encoding, .. } if encoding == "gzip"),
            "{err}"
        );
        let seen = &server.seen()[0];
        assert_eq!(seen.header("accept-encoding"), Some("gzip"));
        assert_eq!(seen.headers.get_all("accept-encoding").iter().count(), 1);

        // A fetcher header, and the `User-Agent` that the fetcher also sets.
        // The fetcher refuses the coded answer to the first. The second asks
        // for no coding, so the fetcher serves it.
        for (name, value, coded) in [
            ("accept-encoding", "gzip", true),
            ("user-agent", "caller/1", false),
        ] {
            let mut options = direct_options(server.url(false));
            options.headers = vec![(name.to_owned(), value.to_owned())];
            let fetcher = Fetcher::new(options).await.unwrap();
            let before = server.requests();
            let outcome = fetcher.fetch(FetchRequest::path("summary")).await;
            if coded {
                let err = outcome.unwrap_err();
                assert!(
                    matches!(&err, Error::ContentEncoded { encoding, .. } if encoding == "gzip"),
                    "{name}: {err}"
                );
            } else {
                assert_eq!(read_body(outcome.unwrap()).await, b"bytes", "{name}");
            }
            let seen = &server.seen()[before];
            assert_eq!(seen.header(name), Some(value), "{name}");
            assert_eq!(seen.headers.get_all(name).iter().count(), 1, "{name}");
        }
    });
}

/// A transfer coding other than `chunked` leaves the body coded, so the
/// fetcher refuses a response that declares one. The error names the coding.
///
/// `chunked` frames a message, and the connection removes the framing. A
/// response with `chunked` alone then delivers the body as the remote wrote it.
/// The test uses a raw peer, because the connection layer writes the transfer
/// coding of a response.
#[test]
fn a_transfer_coded_response_is_refused() {
    block_on(async {
        // Each row gives the full answer that the peer writes. Then it gives
        // the coding that the refusal names, or `None` if the fetcher serves
        // the response.
        for (answer, refused) in [
            // A final coding other than `chunked`, with a body that ends at the
            // close.
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nsqueezed"[..],
                Some("gzip"),
            ),
            // Chunked framing over a coded body. The connection removes the
            // framing, and the coding stays.
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n8\r\nsqueezed\r\n0\r\n\r\n"[..],
                Some("gzip, chunked"),
            ),
            // Chunked framing alone.
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nsqueezed\r\n0\r\n\r\n"[..],
                None,
            ),
        ] {
            let addr = truncating_server(answer).await;
            let base = format!("http://127.0.0.1:{}", addr.port());
            let fetcher = Fetcher::new(direct_options(base)).await.unwrap();
            let outcome = fetcher
                .fetch(FetchRequest::path("objects/ab/cd.filez"))
                .await;
            match refused {
                Some(coding) => {
                    let err = outcome.unwrap_err();
                    assert!(
                        matches!(&err, Error::ContentEncoded { encoding, .. } if encoding == coding),
                        "{coding}: {err}"
                    );
                    assert!(err.to_string().contains(coding), "{err}");
                }
                None => assert_eq!(read_body(outcome.unwrap()).await, b"squeezed"),
            }
        }
    });
}

/// The letter case of a host does not change its origin. Two URL targets that
/// differ only in the case of the host use one connection.
#[test]
fn a_host_written_in_two_cases_shares_one_connection() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let fetcher = Fetcher::new(mirrorless_options()).await.unwrap();
        let port = server.addr.port();

        for host in ["localhost", "LOCALHOST"] {
            let url = format!("http://{host}:{port}/summary");
            let (bytes, _) = fetch_url_bytes(&fetcher, &url).await;
            assert_eq!(bytes, b"bytes");
        }
        assert_eq!(server.requests(), 2);
        assert_eq!(server.connections(), 1);
    });
}

/// The credentials of a request replace the credentials of the fetcher. This
/// is true if the fetcher holds them as credentials or as an `Authorization`
/// header. Both layers reach an https destination, where a credential can go.
#[test]
fn a_request_basic_auth_overrides_the_fetchers_authorization() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"bytes"),
        )
        .await;
        let auth = basic_auth("u", "p");

        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        options.basic_auth = Some(basic_auth("fetcher", "secret"));
        let fetcher = Fetcher::new(options).await.unwrap();
        let fetched = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                ..FetchRequest::path("one")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");

        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        options.headers = vec![("authorization".to_owned(), "Basic ZmV0Y2hlcg==".to_owned())];
        let header_fetcher = Fetcher::new(options).await.unwrap();
        let fetched = header_fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                ..FetchRequest::path("two")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");

        // base64("u:p"), sent once by each fetcher.
        assert_eq!(server.requests(), 2);
        for seen in server.seen() {
            assert_eq!(seen.header("authorization"), Some("Basic dTpw"));
            assert_eq!(seen.headers.get_all("authorization").iter().count(), 1);
        }
    });
}

/// The bearer token of the fetcher reaches the server once with each fetch
/// and each upload. The `basic_auth` of a fetch replaces it for that fetch.
#[test]
fn a_fetcher_bearer_token_reaches_the_server_until_a_request_credential_replaces_it() {
    block_on(async {
        let server = TestServer::start(tls_transport("http/1.1"), always(b"bytes")).await;
        let options = FetcherOptions {
            bearer_token: Some(BearerToken {
                token: "abc.DEF-123~+/==".into(),
            }),
            ..upload_options(server.url(true))
        };
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "one").await;
        assert_eq!(bytes, b"bytes");
        let uploaded = fetcher
            .upload(UploadRequest::path("session", b"hello".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        let auth = basic_auth("u", "p");
        let fetched = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                ..FetchRequest::path("two")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");

        let seen = server.seen();
        assert_eq!(seen.len(), 3);
        for seen in &seen {
            assert_eq!(seen.headers.get_all("authorization").iter().count(), 1);
        }
        assert_eq!(
            seen[0].header("authorization"),
            Some("Bearer abc.DEF-123~+/==")
        );
        assert_eq!(seen[1].method, "POST");
        assert_eq!(
            seen[1].header("authorization"),
            Some("Bearer abc.DEF-123~+/==")
        );
        // base64("u:p")
        assert_eq!(seen[2].header("authorization"), Some("Basic dTpw"));
    });
}

/// The fetcher withholds a credential from no destination, so it refuses a
/// fetch to a cleartext destination and names the destination. A request that
/// sets `allow_cleartext_credentials` sends the credential over cleartext.
#[test]
fn a_request_credential_to_a_cleartext_origin_is_refused() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let auth = basic_auth("u", "p");

        let err = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("carries credentials"), "{message}");
        assert!(
            message.contains(&format!("http://localhost:{}", server.addr.port())),
            "{message}"
        );
        assert_eq!(server.requests(), 0);
        assert_eq!(server.connections(), 0);

        let fetched = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                allow_cleartext_credentials: true,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");
        assert_eq!(server.seen()[0].header("authorization"), Some("Basic dTpw"));
    });
}

/// Credentials together with an `Authorization` header give two answers to
/// one question. The constructor of the fetcher refuses this pair. A request
/// refuses it before the fetcher admits the request.
#[test]
fn basic_auth_beside_an_authorization_header_is_refused() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let auth = basic_auth("u", "p");

        // The mirror is https, so the refusal of a credential to a cleartext
        // mirror does not apply. The cause of the refusal is the ambiguity.
        // The fetcher never connects to the mirror.
        let mut options = FetcherOptions {
            tls: tls_options(None),
            ..direct_options("https://secure.example/repo")
        };
        options.headers = vec![("authorization".to_owned(), "Basic aaa".to_owned())];
        options.basic_auth = Some(auth.clone());
        let err = Fetcher::new(options).await.unwrap_err();
        assert!(err.to_string().contains("pass one of them"), "{err}");

        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let headers = vec![("authorization".to_owned(), "Basic aaa".to_owned())];
        let err = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                basic_auth: Some(&auth),
                allow_cleartext_credentials: true,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("pass one of them"), "{err}");
        assert_eq!(server.requests(), 0);
    });
}

/// The fetcher serves a path target under its mirrors. A fetcher with no
/// mirror has no place to send it, and it reports this before it admits the
/// fetch.
#[test]
fn a_path_target_without_a_mirror_reaches_no_server() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let fetcher = Fetcher::new(mirrorless_options()).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Fetch(_)), "{err}");
        assert!(err.to_string().contains("no mirror is configured"), "{err}");
        assert_eq!(server.requests(), 0);
        assert_eq!(server.connections(), 0);
    });
}

/// The key of the pool is the origin, so a URL target and a path target for
/// one origin use one connection.
#[test]
fn a_url_target_shares_the_pooled_connection_with_a_path_target() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let base = server.url(false);
        let fetcher = Fetcher::new(direct_options(base.clone())).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"bytes");
        let url = format!("{base}/objects/ab/cd.filez");
        let (bytes, _) = fetch_url_bytes(&fetcher, &url).await;
        assert_eq!(bytes, b"bytes");

        assert_eq!(server.requests(), 2);
        assert_eq!(server.connections(), 1);
    });
}

#[test]
fn a_declared_length_over_the_cap_fails_before_streaming() {
    block_on(async {
        let body = vec![b'x'; 4096];
        let handler: Handler = Arc::new(move |_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(&vec![b'x'; 4096]))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let mut request = FetchRequest::path("summary");
        request.max_size = Some(1024);
        let err = fetcher.fetch(request).await.unwrap_err();
        assert!(matches!(err, Error::FetchTooLarge { limit: 1024 }), "{err}");
        assert_eq!(body.len(), 4096);
    });
}

/// A 206 answers a request with a `Range` header. The fetch gives the part
/// as the body, with the status 206, and the connection serves the next
/// fetch. A fetch with no `Range` header gets the whole object with 200.
#[test]
fn a_ranged_fetch_takes_a_206_as_its_body_and_keeps_its_connection() {
    block_on(async {
        let handler: Handler = Arc::new(|seen, _count| match seen.header("range") {
            Some(_) => Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header("content-range", "bytes 0-0/6")
                .body(TestBody::measured(b"o"))
                .unwrap(),
            None => Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(b"object"))
                .unwrap(),
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let headers = vec![("Range".to_owned(), "bytes=0-0".to_owned())];
        for ranged in [true, true, false] {
            let request = FetchRequest {
                headers: if ranged { &headers } else { &[] },
                ..FetchRequest::path("objects/ab/cd.filez")
            };
            let Fetched::Body(mut body) = fetcher.fetch(request).await.unwrap() else {
                panic!("unexpected 304");
            };
            assert_eq!(body.status(), if ranged { 206 } else { 200 });
            let mut out = Vec::new();
            body.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, if ranged { &b"o"[..] } else { b"object" });
        }
        let seen = server.seen();
        assert_eq!(seen[0].header("range"), Some("bytes=0-0"));
        assert_eq!(seen[2].header("range"), None);
        assert_eq!(server.connections(), 1);
    });
}

/// A 206 to a request with no `Range` header holds a part of the object that
/// the caller did not ask for. The fetch fails with the status, and does not
/// ask again.
#[test]
fn a_206_to_a_fetch_with_no_range_is_an_error() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header("content-range", "bytes 0-0/6")
                .body(TestBody::measured(b"o"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let err = fetch_error(&fetcher, "objects/ab/cd.filez").await;
        assert!(
            matches!(err, Error::HttpStatus { status: 206, .. }),
            "{err}"
        );
        assert_eq!(server.requests(), 1);
    });
}

#[test]
fn a_fetch_error_converts_into_the_library_error() {
    block_on(async {
        for (status, kind) in [
            (404, io::ErrorKind::NotFound),
            (401, io::ErrorKind::PermissionDenied),
            (403, io::ErrorKind::PermissionDenied),
        ] {
            let server = TestServer::start(Transport::Cleartext, always_status(status)).await;
            let fetcher = Fetcher::new(FetcherOptions {
                max_retries: 0,
                ..direct_options(server.url(false))
            })
            .await
            .unwrap();

            let err = fetch_error(&fetcher, "summary").await;
            let rendered = err.to_string();
            let err = ostrya::Error::from(err);
            assert!(
                matches!(err, ostrya::Error::HttpStatus { status: s, .. } if s == status),
                "{err}"
            );
            assert_eq!(err.to_string(), rendered);
            let io = io::Error::from(err);
            assert_eq!(io.kind(), kind, "{rendered}");
            assert_eq!(io.to_string(), rendered);
        }

        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(&vec![b'x'; 4096]))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 0,
            ..direct_options(server.url(false))
        })
        .await
        .unwrap();
        let mut request = FetchRequest::path("summary");
        request.max_size = Some(1024);
        let err = fetcher.fetch(request).await.unwrap_err();
        let rendered = err.to_string();
        let err = ostrya::Error::from(err);
        assert!(
            matches!(err, ostrya::Error::FetchTooLarge { limit: 1024 }),
            "{err}"
        );
        assert_eq!(err.to_string(), rendered);
        let io = io::Error::from(err);
        assert_eq!(io.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(io.to_string(), rendered);
    });
}

#[test]
fn a_body_that_outgrows_the_cap_fails_the_read() {
    block_on(async {
        // The body has no declared length, so the fetcher can apply the cap
        // only while it streams the body.
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::chunked(&vec![b'y'; 4096], 8))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let mut request = FetchRequest::path("summary");
        request.max_size = Some(1024);
        let Fetched::Body(mut body) = fetcher.fetch(request).await.unwrap() else {
            panic!("unexpected 304");
        };
        assert_eq!(body.content_length(), None);
        let mut out = Vec::new();
        let err = body.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert!(err.to_string().contains("1024-byte cap"), "{err}");

        // A consumer that continues to read gets the same failure again, past
        // the end of the response. The loop reads more times than the body has
        // frames (eight). If a read reports the end of stream, the assertion
        // catches it.
        let mut buf = [0u8; 512];
        for _ in 0..16 {
            let repeat = body.read(&mut buf).await.unwrap_err();
            assert_eq!(repeat.kind(), io::ErrorKind::FileTooLarge);
            assert_eq!(repeat.to_string(), err.to_string());
        }
        assert!(body.read_to_end(&mut out).await.is_err());
    });
}

/// Credentials go only to `https` mirrors, so this test uses a TLS server.
#[test]
fn credentials_and_extra_headers_reach_the_server() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"authorized"),
        )
        .await;
        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        options.basic_auth = Some(BasicAuth {
            user: "alice".into(),
            password: "s3cret".into(),
        });
        options.headers = vec![("x-ostrya-test".into(), "yes".into())];
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"authorized");
        let seen = &server.seen()[0];
        // base64("alice:s3cret")
        assert_eq!(seen.header("authorization"), Some("Basic YWxpY2U6czNjcmV0"));
        assert_eq!(seen.header("x-ostrya-test"), Some("yes"));
    });
}

/// A credential goes to each mirror, so a cleartext mirror with a credential
/// fails the constructor. The credential never goes over the wire in
/// cleartext.
#[test]
fn credentials_with_a_cleartext_mirror_fail_the_constructor() {
    block_on(async {
        let cleartext = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let secure = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"unreachable"),
        )
        .await;

        let mut options = direct_options(secure.url(true));
        options.mirrors.push(cleartext.url(false));
        options.tls = tls_options(None);
        options.basic_auth = Some(BasicAuth {
            user: "alice".into(),
            password: "s3cret".into(),
        });
        let err = Fetcher::new(options).await.unwrap_err();
        assert!(
            err.to_string().contains(&cleartext.url(false)),
            "the cleartext mirror is named: {err}"
        );

        // The fetcher fetched nothing, so no connection reached either server.
        assert_eq!(cleartext.connections(), 0);
        assert_eq!(secure.connections(), 0);
    });
}

/// A bearer token of the fetcher with a cleartext mirror fails the constructor.
/// The cleartext permission of the fetcher admits the token, and also admits a
/// credential of a fetch or an upload that does not set its own permission.
#[test]
fn the_fetcher_cleartext_permission_admits_a_bearer_token_over_cleartext() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"bytes")).await;
        let token = || {
            Some(BearerToken {
                token: "t0k3n".into(),
            })
        };

        let options = FetcherOptions {
            bearer_token: token(),
            ..direct_options(server.url(false))
        };
        let err = Fetcher::new(options).await.unwrap_err();
        assert!(err.to_string().contains(&server.url(false)), "{err}");
        assert_eq!(server.connections(), 0);

        let options = FetcherOptions {
            bearer_token: token(),
            allow_cleartext_credentials: true,
            tls: tls_options(None),
            ..direct_options(server.url(false))
        };
        let fetcher = Fetcher::new(options).await.unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"bytes");
        let auth = basic_auth("u", "p");
        let fetched = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&auth),
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"bytes");
        let uploaded = fetcher
            .upload(UploadRequest {
                allow_cleartext_credentials: false,
                ..UploadRequest::path("session", b"hello".to_vec().into())
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);

        let seen = server.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].header("authorization"), Some("Bearer t0k3n"));
        // base64("u:p")
        assert_eq!(seen[1].header("authorization"), Some("Basic dTpw"));
        assert_eq!(seen[2].method, "POST");
        assert_eq!(seen[2].headers.get_all("authorization").iter().count(), 1);
        assert_eq!(seen[2].header("authorization"), Some("Bearer t0k3n"));
    });
}

#[test]
fn a_client_certificate_is_presented_when_the_server_demands_one() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::Required,
            },
            always(b"mutual"),
        )
        .await;

        let mut with_cert = direct_options(server.url(true));
        with_cert.tls = tls_options(Some(ClientIdentity {
            cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
            key_pem: CLIENT_KEY_PEM.to_vec(),
            key_passphrase: None,
        }));
        let fetcher = Fetcher::new(with_cert).await.unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"mutual");

        // Without the certificate, the handshake fails. A failed handshake is
        // retryable, so the fetcher repeats the attempt before it reports the
        // failure.
        let mut without_cert = direct_options(server.url(true));
        without_cert.tls = tls_options(None);
        without_cert.max_retries = 0;
        let fetcher = Fetcher::new(without_cert).await.unwrap();
        let err = fetcher
            .fetch(FetchRequest::path("config"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Fetch(_)), "{err}");
    });
}

/// The same client certificate with an encrypted PKCS#8 key completes client
/// authentication. The fetcher decrypts the key with the passphrase and
/// presents the certificate that the server demands.
#[test]
fn an_encrypted_client_key_is_presented_when_the_server_demands_one() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::Required,
            },
            always(b"mutual"),
        )
        .await;

        let mut options = direct_options(server.url(true));
        options.tls = tls_options(Some(ClientIdentity {
            cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
            key_pem: CLIENT_KEY_ENC_PEM.to_vec(),
            key_passphrase: Some(CLIENT_KEY_PASSPHRASE.to_string()),
        }));
        let fetcher = Fetcher::new(options).await.unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"mutual");
        assert_eq!(server.client_certificates(), [true]);
    });
}

/// Fetches one path over TLS from a server that presents `leaf`, and verifies
/// the server with `roots`. Retries are off, so a refused handshake reports at
/// once and spends no round and no backoff.
async fn tls_fetch(leaf: Leaf, roots: TrustRoots) -> Result<Vec<u8>, Error> {
    let server = TestServer::start_with_leaf(
        leaf,
        Transport::Tls {
            alpn: vec!["h2", "http/1.1"],
            client_auth: ClientAuth::None,
        },
        always(b"served"),
    )
    .await;
    let mut options = direct_options(server.url(true));
    options.tls = TlsOptions {
        roots,
        client_identity: None,
    };
    options.max_retries = 0;
    let fetcher = Fetcher::new(options).await?;
    match fetcher.fetch(FetchRequest::path("config")).await? {
        Fetched::Body(mut body) => {
            let mut out = Vec::new();
            body.read_to_end(&mut out).await.unwrap();
            Ok(out)
        }
        Fetched::NotModified => panic!("unexpected 304"),
    }
}

/// A leaf with neither name that the tests use fails only the host name
/// check. The fixture authority signed it, and it is in validity. Only the
/// bypass that drops the name check serves it.
#[test]
fn a_name_mismatch_is_served_only_where_the_name_check_is_dropped() {
    block_on(async {
        let bytes = tls_fetch(Leaf::OtherName, TrustRoots::DangerousAcceptAny)
            .await
            .unwrap();
        assert_eq!(bytes, b"served");

        for roots in [
            TrustRoots::Pem(CA_PEM.to_vec()),
            TrustRoots::DangerousAcceptAnyChain,
        ] {
            let err = tls_fetch(Leaf::OtherName, roots.clone()).await.unwrap_err();
            assert!(
                err.to_string()
                    .contains(r#"certificate not valid for name "localhost""#),
                "{roots:?}: {err}"
            );
        }
    });
}

/// A leaf with the right name that no trusted authority signed fails only the
/// chain check. Both bypasses serve it, and the anchors refuse it.
#[test]
fn an_untrusted_chain_is_served_by_either_bypass() {
    block_on(async {
        for roots in [
            TrustRoots::DangerousAcceptAnyChain,
            TrustRoots::DangerousAcceptAny,
        ] {
            let bytes = tls_fetch(Leaf::Untrusted, roots.clone()).await.unwrap();
            assert_eq!(bytes, b"served", "{roots:?}");
        }

        let err = tls_fetch(Leaf::Untrusted, TrustRoots::Pem(CA_PEM.to_vec()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("UnknownIssuer"), "{err}");
    });
}

/// A leaf with the right name, signed by the fixture authority, with a
/// validity that ended in 2020, fails only the expiry check. Both bypasses
/// serve it, and the anchors refuse it.
#[test]
fn an_expired_leaf_is_served_by_either_bypass() {
    block_on(async {
        for roots in [
            TrustRoots::DangerousAcceptAnyChain,
            TrustRoots::DangerousAcceptAny,
        ] {
            let bytes = tls_fetch(Leaf::Expired, roots.clone()).await.unwrap();
            assert_eq!(bytes, b"served", "{roots:?}");
        }

        let err = tls_fetch(Leaf::Expired, TrustRoots::Pem(CA_PEM.to_vec()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("certificate expired"), "{err}");
    });
}

/// A bypass keeps one check, the handshake signature. This server presents
/// the `server-untrusted` certificate and signs with the `server` private key.
/// It passes each check that either bypass drops. The name check finds the
/// right name in that certificate.
///
/// The server fails the signature check, so both bypasses refuse it. The
/// harness pairs the certificate and the key directly, because
/// `with_single_cert` refuses a pair that does not match.
#[test]
fn a_signature_made_with_another_key_is_refused_by_either_bypass() {
    block_on(async {
        for roots in [
            TrustRoots::DangerousAcceptAnyChain,
            TrustRoots::DangerousAcceptAny,
        ] {
            let err = tls_fetch(Leaf::MismatchedKey, roots.clone())
                .await
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("invalid peer certificate: BadSignature"),
                "{roots:?}: {err}"
            );
        }
    });
}

/// A redirect to another origin carries each header except the credentials.
/// The server that the route named receives the three credential headers. The
/// server that the hop reaches receives none of them. A header that is not a
/// credential reaches both.
#[test]
fn a_redirect_to_another_origin_leaves_the_credentials_behind() {
    block_on(async {
        let hop = TestServer::start(Transport::Cleartext, always(b"hopped")).await;
        let named = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/hopped", hop.url(false)), b"unreachable"),
        )
        .await;

        let fetcher = Fetcher::new(direct_options(named.url(false)))
            .await
            .unwrap();
        let headers = vec![
            ("authorization".to_owned(), "Basic aaa".to_owned()),
            ("proxy-authorization".to_owned(), "Basic bbb".to_owned()),
            ("cookie".to_owned(), "session=1".to_owned()),
            ("x-trace".to_owned(), "abc".to_owned()),
        ];
        let fetched = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                allow_cleartext_credentials: true,
                ..FetchRequest::path("config")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"hopped");

        let first = &named.seen()[0];
        assert_eq!(first.header("authorization"), Some("Basic aaa"));
        assert_eq!(first.header("proxy-authorization"), Some("Basic bbb"));
        assert_eq!(first.header("cookie"), Some("session=1"));
        assert_eq!(first.header("x-trace"), Some("abc"));

        let second = &hop.seen()[0];
        assert_eq!(second.path, "/hopped");
        assert_eq!(second.header("authorization"), None);
        assert_eq!(second.header("proxy-authorization"), None);
        assert_eq!(second.header("cookie"), None);
        assert_eq!(second.header("x-trace"), Some("abc"));
        // The headers of the fetcher also reach the hop.
        assert_eq!(second.header("accept-encoding"), Some("identity"));
        assert!(second.header("user-agent").is_some());
    });
}

/// The bearer token of the fetcher is a credential header, so a redirect to
/// another origin leaves it behind.
#[test]
fn a_redirect_to_another_origin_leaves_the_fetcher_bearer_token_behind() {
    block_on(async {
        let hop = TestServer::start(Transport::Cleartext, always(b"hopped")).await;
        let named = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/hopped", hop.url(false)), b"unreachable"),
        )
        .await;
        let options = FetcherOptions {
            bearer_token: Some(BearerToken {
                token: "t0k3n".into(),
            }),
            allow_cleartext_credentials: true,
            tls: tls_options(None),
            ..direct_options(named.url(false))
        };
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"hopped");
        assert_eq!(
            named.seen()[0].header("authorization"),
            Some("Bearer t0k3n")
        );
        let second = &hop.seen()[0];
        assert_eq!(second.path, "/hopped");
        assert_eq!(second.header("authorization"), None);
    });
}

/// A hop at the origin that the route named goes to the origin of the
/// credentials, so the credentials go with the hop.
#[test]
fn a_same_origin_redirect_keeps_the_credentials() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            redirect_once("/elsewhere".to_owned(), b"arrived"),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let headers = vec![("cookie".to_owned(), "session=1".to_owned())];
        let fetched = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                basic_auth: Some(&basic_auth("u", "p")),
                allow_cleartext_credentials: true,
                ..FetchRequest::path("config")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"arrived");

        let seen = server.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].path, "/elsewhere");
        for request in &seen {
            // base64("u:p")
            assert_eq!(request.header("authorization"), Some("Basic dTpw"));
            assert_eq!(request.header("cookie"), Some("session=1"));
        }
    });
}

/// The fetcher resolves a `Location` against the URL of the response that
/// carried it. A rooted `Location` names a path at that origin. A bare
/// `Location` names a sibling of the path of the response.
#[test]
fn a_relative_location_resolves_against_the_response() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| match count {
                1 => redirect(302, "/deep/path?q=1"),
                2 => redirect(302, "sibling"),
                _ => Response::builder()
                    .status(StatusCode::OK)
                    .body(TestBody::measured(b"arrived"))
                    .unwrap(),
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(format!("{}/base", server.url(false))))
            .await
            .unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"arrived");

        let seen = server.seen();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].target, "/base/config");
        assert_eq!(seen[1].target, "/deep/path?q=1");
        assert_eq!(seen[2].target, "/deep/sibling");
    });
}

/// A scheme-relative `Location` names another authority and takes the scheme of
/// the response that carried it.
#[test]
fn a_scheme_relative_location_keeps_the_scheme() {
    block_on(async {
        let hop = TestServer::start(Transport::Cleartext, always(b"hopped")).await;
        let named = TestServer::start(
            Transport::Cleartext,
            redirect_once(
                format!("//localhost:{}/hopped", hop.addr.port()),
                b"unreachable",
            ),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(named.url(false)))
            .await
            .unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"hopped");
        assert_eq!(hop.seen()[0].path, "/hopped");
    });
}

/// A fragment names a part of a representation and goes in no request, so a
/// redirect drops the fragment of its `Location`.
#[test]
fn a_fragment_in_a_location_reaches_no_server() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            redirect_once("/other/path#frag".to_owned(), b"arrived"),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"arrived");

        let seen = server.seen();
        assert_eq!(seen[1].target, "/other/path");
        for request in &seen {
            assert!(!request.target.contains('#'), "{}", request.target);
        }
    });
}

/// The fetcher does not follow a TLS request of the caller to cleartext. It
/// refuses the hop and names both URLs. The cleartext server gets no request.
#[test]
fn a_redirect_from_tls_to_cleartext_is_refused() {
    block_on(async {
        let cleartext = TestServer::start(Transport::Cleartext, always(b"unreachable")).await;
        let secure = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::None,
            },
            redirect_once(format!("{}/hopped", cleartext.url(false)), b"unreachable"),
        )
        .await;

        let mut options = direct_options(secure.url(true));
        options.tls = tls_options(None);
        let fetcher = Fetcher::new(options).await.unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let message = err.to_string();
        assert!(matches!(err, Error::Fetch(_)), "{message}");
        assert!(
            message.contains(&format!("{}/config", secure.url(true))),
            "{message}"
        );
        assert!(
            message.contains(&format!("{}/hopped", cleartext.url(false))),
            "{message}"
        );
        assert!(message.contains("cleartext"), "{message}");
        assert_eq!(cleartext.requests(), 0);
        assert_eq!(cleartext.connections(), 0);
    });
}

/// A chain longer than the limit fails the attempt. The error names the hop
/// where the limit stopped the chain.
#[test]
fn a_chain_longer_than_the_limit_is_refused() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| redirect(302, &format!("/hop{count}"))),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::RedirectLimit { url, hops } = &err else {
            panic!("{err}");
        };
        assert_eq!(*hops, 10);
        assert_eq!(url, &format!("{}/hop10", server.url(false)));
        // Eleven requests: the first, and one for each of the ten hops.
        assert_eq!(server.requests(), 11);
    });
}

/// A limit of zero follows no redirect, so a redirect is a definitive answer.
#[test]
fn a_limit_of_zero_follows_nothing() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            redirect_once("/elsewhere".to_owned(), b"unreachable"),
        )
        .await;
        let mut options = direct_options(server.url(false));
        options.max_redirects = 0;
        let fetcher = Fetcher::new(options).await.unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::HttpStatus { status, url, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(*status, 302);
        assert_eq!(url, &format!("{}/config", server.url(false)));
        assert_eq!(server.requests(), 1);
    });
}

/// The fetch reports a redirect with nothing to follow as its status.
#[test]
fn a_redirect_without_a_location_reports_its_status() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always_status(302)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::HttpStatus { status, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(*status, 302);
        assert_eq!(server.requests(), 1);
    });
}

/// The cap is the limit of the caller on the object, so the fetcher applies it
/// to the final response alone. An intermediate response that declares more
/// than the cap does not fail the fetch.
#[test]
fn the_size_cap_measures_the_final_response_alone() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| {
                if count == 1 {
                    // A redirect whose own body declares far more than the cap.
                    Response::builder()
                        .status(302)
                        .header("location", "/small")
                        .body(TestBody::measured(&[b'x'; 4096]))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"tiny"))
                        .unwrap()
                }
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let fetched = fetcher
            .fetch(FetchRequest {
                max_size: Some(16),
                ..FetchRequest::path("config")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"tiny");

        // The fetcher measures the final response. A final body over the cap
        // fails the fetch.
        let err = fetcher
            .fetch(FetchRequest {
                max_size: Some(2),
                ..FetchRequest::path("config")
            })
            .await
            .unwrap_err();
        assert!(matches!(err, Error::FetchTooLarge { limit: 2 }), "{err}");
    });
}

/// A configured client certificate identifies the fetcher only to the origin
/// that its route named. A hop at another origin presents no certificate.
///
/// Both servers ask for a certificate and also serve a client that presents
/// none. Each server records what its connection presented, and the chain runs
/// to its end.
///
/// TLS 1.3 sends the client certificate after the Finished message of the
/// server. The accept of the server resolves after the full flight of the
/// client arrives. At that time, a certificate that the client sent is on the
/// connection.
#[test]
fn a_client_certificate_reaches_the_named_origin_alone() {
    block_on(async {
        let hop = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::Optional,
            },
            always(b"hopped"),
        )
        .await;
        let named = TestServer::start(
            Transport::Tls {
                alpn: vec!["http/1.1"],
                client_auth: ClientAuth::Optional,
            },
            redirect_once(format!("{}/hopped", hop.url(true)), b"unreachable"),
        )
        .await;

        let mut options = direct_options(named.url(true));
        options.tls = tls_options(Some(ClientIdentity {
            cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
            key_pem: CLIENT_KEY_PEM.to_vec(),
            key_passphrase: None,
        }));
        let fetcher = Fetcher::new(options).await.unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"hopped");

        // The origin that the route named received the certificate. The hop
        // received none.
        assert_eq!(named.client_certificates(), [true]);
        assert_eq!(hop.client_certificates(), [false]);
        // One request each: the redirect, and the response that answered.
        assert_eq!(named.requests(), 1);
        assert_eq!(hop.requests(), 1);
    });
}

/// The fetcher discards an intermediate body as it discards an unsuccessful
/// body. A chain of short redirects on one origin then uses the connection
/// that the first hop opened.
#[test]
fn a_redirect_chain_on_one_origin_travels_over_one_connection() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| {
                if count <= 3 {
                    redirect(302, &format!("/hop{count}"))
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"arrived"))
                        .unwrap()
                }
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (bytes, protocol) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"arrived");
        assert_eq!(protocol, Protocol::Http11);
        assert_eq!(server.requests(), 4);
        assert_eq!(server.connections(), 1);
    });
}

/// All drains of one attempt share one progress window, for any number of
/// hops. A peer can answer each hop with a short declared body and send fewer
/// bytes than it declared. That peer spends the window once.
#[test]
fn one_progress_window_covers_every_drain_of_an_attempt() {
    block_on(async {
        let (addr, requests) = short_redirecting_server().await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(200);
        let fetcher = Fetcher::new(options).await.unwrap();

        let started = Instant::now();
        let err = fetch_error(&fetcher, "config").await;
        let elapsed = started.elapsed();
        assert!(
            matches!(err, Error::RedirectLimit { hops: 10, .. }),
            "{err}"
        );
        // Eleven requests: the first, and one for each of the ten hops.
        assert_eq!(requests.load(Ordering::SeqCst), 11);
        // One window is 200ms, and eleven of them are 2.2s.
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    });
}

/// A `Location` with no value resolves to the URL of the response that
/// carried it, so it names no new URL for a request. The attempt reports the
/// status of the response.
#[test]
fn an_empty_location_names_no_url() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| redirect(302, "")),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::HttpStatus { status, url, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(*status, 302);
        assert_eq!(url, &format!("{}/config", server.url(false)));
        assert_eq!(server.requests(), 1);
    });
}

/// The limit stops an attempt only at a URL that the attempt can follow. A
/// redirect with nothing to follow reports its status at any hop count. A
/// redirect that names a URL reports the limit.
#[test]
fn at_the_limit_a_redirect_reports_what_it_carried() {
    block_on(async {
        let nothing_to_follow = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| {
                if count <= 2 {
                    redirect(302, &format!("/hop{count}"))
                } else {
                    Response::builder()
                        .status(302)
                        .body(TestBody::empty())
                        .unwrap()
                }
            }),
        )
        .await;
        let mut options = direct_options(nothing_to_follow.url(false));
        options.max_redirects = 2;
        let fetcher = Fetcher::new(options).await.unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::HttpStatus { status, url, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(*status, 302);
        assert_eq!(url, &format!("{}/hop2", nothing_to_follow.url(false)));
        assert_eq!(nothing_to_follow.requests(), 3);

        let another_hop = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| redirect(302, &format!("/hop{count}"))),
        )
        .await;
        let mut options = direct_options(another_hop.url(false));
        options.max_redirects = 2;
        let fetcher = Fetcher::new(options).await.unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::RedirectLimit { url, hops } = &err else {
            panic!("{err}");
        };
        assert_eq!(*hops, 2);
        assert_eq!(url, &format!("{}/hop2", another_hop.url(false)));
        assert_eq!(another_hop.requests(), 3);
    });
}

#[test]
fn http1_connections_are_reused_between_fetches() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"pooled")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        for _ in 0..3 {
            let (bytes, protocol) = fetch_bytes(&fetcher, "config").await;
            assert_eq!(bytes, b"pooled");
            assert_eq!(protocol, Protocol::Http11);
        }
        assert_eq!(server.requests(), 3);
        assert_eq!(server.connections(), 1);
    });
}

#[test]
fn http2_multiplexes_concurrent_fetches_over_one_connection() {
    block_on(async {
        let server = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2"],
                client_auth: ClientAuth::None,
            },
            always(b"multiplexed"),
        )
        .await;
        let mut options = direct_options(server.url(true));
        options.tls = tls_options(None);
        let fetcher = Fetcher::new(options).await.unwrap();

        // The first fetch fills the pool, so the concurrent fetches share one
        // connection.
        let (bytes, protocol) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"multiplexed");
        assert_eq!(protocol, Protocol::Http2);

        let tasks: Vec<_> = (0..4)
            .map(|i| {
                let fetcher = fetcher.clone();
                spawn(async move {
                    let path = format!("objects/{i:02}/x.filez");
                    let (bytes, protocol) = fetch_bytes(&fetcher, &path).await;
                    assert_eq!(bytes, b"multiplexed");
                    assert_eq!(protocol, Protocol::Http2);
                })
            })
            .collect();
        for task in tasks {
            task.await;
        }
        assert_eq!(server.requests(), 5);
        assert_eq!(server.connections(), 1);
    });
}

#[test]
fn a_fetched_body_verifies_against_its_expected_digest() {
    block_on(async {
        let payload = b"content object payload";
        let server = TestServer::start(Transport::Cleartext, always(payload)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let Fetched::Body(body) = fetcher
            .fetch(FetchRequest::path("objects/ab/cd.filez"))
            .await
            .unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut reader = VerifyingReader::new(Checksum::sha256(payload), Sha256::new(), body);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);

        // The same stream against a different digest fails at the end.
        let Fetched::Body(body) = fetcher
            .fetch(FetchRequest::path("objects/ab/cd.filez"))
            .await
            .unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut reader =
            VerifyingReader::new(Checksum::sha256(b"a different object"), Sha256::new(), body);
        let mut out = Vec::new();
        let err = reader.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("checksum mismatch"), "{err}");
    });
}

/// If the caller drops a body before its end, the fetcher must not return the
/// connection to the pool. The rest of the response is still in flight.
#[test]
fn an_abandoned_body_is_not_pooled() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::chunked(&vec![b'z'; 64 * 1024], 16))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut head = [0u8; 16];
        body.read_exact(&mut head).await.unwrap();
        // The counter gives the bytes read from the connection, so it counts
        // the whole 4 KiB frame. The caller took only 16 bytes of that frame.
        assert_eq!(body.received(), 64 * 1024 / 16);
        drop(body);

        // The next fetch opens a new connection.
        let (bytes, _) = fetch_bytes(&fetcher, "big").await;
        assert_eq!(bytes.len(), 64 * 1024);
        assert_eq!(server.connections(), 2);
    });
}

/// A 404 is the usual answer for an object that a remote does not hold. An
/// attempt that ends on a 404 drains the short body that it declares and keeps
/// the connection. Without the drain, a scan opens a new connection for each
/// absent object.
#[test]
fn an_unsuccessful_status_with_a_short_body_keeps_its_connection() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(TestBody::measured(b"<html>not found</html>"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        for _ in 0..4 {
            let err = fetcher
                .fetch(FetchRequest::path("objects/ab/cd.filez"))
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::HttpStatus { status: 404, .. }),
                "{err}"
            );
        }
        assert_eq!(server.requests(), 4);
        assert_eq!(server.connections(), 1);
    });
}

/// A declared body longer than the cap of the request is the same type of
/// failure. If the declared length is small enough to drain, the attempt drains
/// the body and keeps the connection.
#[test]
fn an_over_cap_response_with_a_short_body_keeps_its_connection() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"more than asked for")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        for _ in 0..4 {
            let err = fetcher
                .fetch(FetchRequest {
                    max_size: Some(4),
                    ..FetchRequest::path("summary")
                })
                .await
                .unwrap_err();
            assert!(matches!(err, Error::FetchTooLarge { limit: 4 }), "{err}");
        }
        assert_eq!(server.requests(), 4);
        assert_eq!(server.connections(), 1);
    });
}

/// The fetcher does not drain a body with no declared length. The rest of the
/// response is still in transit and its size is unknown, so the fetcher closes
/// the connection.
#[test]
fn an_unsuccessful_status_with_an_undeclared_body_closes_its_connection() {
    block_on(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(TestBody::chunked(&vec![b'z'; 4096], 8))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        for _ in 0..3 {
            assert!(
                fetcher
                    .fetch(FetchRequest::path("objects/ab/cd.filez"))
                    .await
                    .is_err()
            );
        }
        assert_eq!(server.connections(), 3);
    });
}

/// The admission gate of the fetcher serves the queue in order of priority,
/// highest first. The state machine of a pull uses this order: the metadata
/// that blocks its scan goes before queued bulk content.
#[test]
fn a_queued_high_priority_fetch_is_served_before_a_low_priority_one() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"served")).await;
        let mut options = direct_options(server.url(false));
        options.max_outstanding = 1;
        let fetcher = Fetcher::new(options).await.unwrap();

        // A body that the test did not read to the end holds the one permit.
        let Fetched::Body(held) = fetcher.fetch(FetchRequest::path("held")).await.unwrap() else {
            panic!("unexpected 304");
        };

        // Queue the low-priority fetch first. Then only the priority can give
        // the released permit to the high-priority fetch.
        let low = spawn(queued(fetcher.clone(), "objects/low.filez", Priority::Low));
        Timer::after(Duration::from_millis(50)).await;
        let high = spawn(queued(
            fetcher.clone(),
            "objects/high.dirtree",
            Priority::High,
        ));
        Timer::after(Duration::from_millis(50)).await;
        // Neither fetch reached the server. The held body still has the permit.
        assert_eq!(server.requests(), 1);

        drop(held);
        high.await;
        low.await;

        let paths: Vec<String> = server.seen().iter().map(|s| s.path.clone()).collect();
        assert_eq!(
            paths,
            ["/held", "/objects/high.dirtree", "/objects/low.filez"]
        );
    });
}

/// The connect deadline includes the TLS handshake. If a peer accepts the
/// connection and then sends nothing, the attempt fails.
#[test]
fn a_stalled_handshake_times_out() {
    block_on(async {
        let addr = stalling_server(b"").await;
        let mut options = direct_options(format!("https://localhost:{}", addr.port()));
        options.tls = tls_options(None);
        options.connect_timeout = Duration::from_millis(150);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
    });
}

/// If a peer takes the request and sends no answer, the attempt fails when the
/// progress window ends.
#[test]
fn a_stalled_response_times_out() {
    block_on(async {
        let addr = stalling_server(b"").await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(150);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no response after"), "{err}");
    });
}

/// The deadlines of an attempt apply to one mirror. A fetch multiplies them by
/// the number of mirrors and the number of retries. The deadline of the whole
/// fetch limits that product. When it cancels an attempt, the attempt releases
/// its admission permit.
#[test]
fn a_fetch_gives_up_when_its_own_deadline_passes() {
    block_on(async {
        let addr = stalling_server(b"").await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(100);
        // With this number of rounds, the deadline of each attempt and the
        // backoff alone keep this fetch running for minutes.
        options.max_retries = 200;
        options.fetch_timeout = Some(Duration::from_millis(300));
        // One permit, so the fetcher admits a second fetch only if the first
        // fetch released its permit.
        options.max_outstanding = 1;
        let fetcher = Fetcher::new(options).await.unwrap();

        let err = fetcher
            .fetch(FetchRequest::path("summary"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("fetch of summary timed out after"),
            "{err}"
        );

        let second = or(
            async { Some(fetcher.fetch(FetchRequest::path("summary")).await) },
            async {
                Timer::after(Duration::from_secs(5)).await;
                None
            },
        )
        .await;
        let err = second.expect("the permit outlived the fetch").unwrap_err();
        assert!(
            err.to_string().contains("fetch of summary timed out after"),
            "{err}"
        );
    });
}

/// If the whole fetch has no deadline, the loop over the mirrors and the
/// retries runs to its own end. A response that arrives is not affected.
#[test]
fn a_fetch_without_a_deadline_still_completes() {
    block_on(async {
        let server = TestServer::start(Transport::Cleartext, always(b"object bytes")).await;
        let mut options = direct_options(server.url(false));
        options.fetch_timeout = None;
        let fetcher = Fetcher::new(options).await.unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
    });
}

/// If a body stops in mid-stream, the read that finds no bytes fails. Each
/// later read fails too, so the body does not wait for the rest forever.
#[test]
fn a_stalled_body_fails_the_read() {
    block_on(async {
        // A head that declares 64 bytes, then eight bytes, then silence.
        let addr = stalling_server(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nfirst   ").await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(150);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        assert_eq!(body.content_length(), Some(64));
        let mut head = [0u8; 8];
        body.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"first   ");

        let mut rest = [0u8; 8];
        for _ in 0..2 {
            let err = body.read(&mut rest).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(err.to_string().contains("delivered nothing"), "{err}");
        }
    });
}

/// If a peer stays silent past the window and then sends again, the body has
/// already failed. The read that reported the timeout latched the failure. The
/// bytes that follow never reach the consumer, and the body never gets a clean
/// end of stream.
#[test]
fn a_body_that_resumes_after_the_window_stays_failed() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let served = spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            // A head that declares 16 bytes, then eight bytes, then silence for
            // longer than the window, then the rest.
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nfirst   ")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            Timer::after(Duration::from_millis(400)).await;
            stream.write_all(b"second  ").await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(150);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut head = [0u8; 8];
        body.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"first   ");

        let mut rest = [0u8; 8];
        let err = body.read(&mut rest).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("delivered nothing"), "{err}");

        // The rest of the object is now on the wire. The body still reports the
        // failure. It does not give out the bytes that arrived and does not end
        // cleanly.
        served.await;
        for _ in 0..2 {
            let repeat = body.read(&mut rest).await.unwrap_err();
            assert_eq!(repeat.kind(), err.kind());
            assert_eq!(repeat.to_string(), err.to_string());
        }
        let mut out = Vec::new();
        assert!(body.read_to_end(&mut out).await.is_err());
        assert!(out.is_empty(), "{out:?}");
    });
}

/// If a peer closes the connection before the declared length, the read fails,
/// and each later read fails too. hyper reports the end of the body after it
/// reports the error. Without the latch, the next read can give a consumer a
/// clean end of stream for a truncated object.
#[test]
fn a_truncated_body_fails_the_read() {
    block_on(async {
        // A head that declares 64 bytes, then eight bytes, then a close.
        let addr =
            truncating_server(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nfirst   ").await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        assert_eq!(body.content_length(), Some(64));

        // The bytes that arrived are fewer than the declared length. The read
        // that finds the failure reports it. It does not report the end of the
        // object.
        let mut out = Vec::new();
        let err = body.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(out.len() < 64, "{} bytes", out.len());

        // A consumer that continues to read gets the same failure. It does not
        // get a clean end of stream.
        let mut buf = [0u8; 8];
        for _ in 0..8 {
            let repeat = body.read(&mut buf).await.unwrap_err();
            assert_eq!(repeat.kind(), err.kind());
            assert_eq!(repeat.to_string(), err.to_string());
        }
        assert!(body.read_to_end(&mut out).await.is_err());
    });
}

/// The window starts at the read that finds nothing. A body that no read found
/// empty is not on the clock, so a consumer that starts later than the window
/// can still read.
#[test]
fn an_unread_body_is_not_on_the_progress_clock() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        drop(spawn(async move {
            let (mut stream, _peer) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            // The payload comes later than the window of the client.
            Timer::after(Duration::from_millis(400)).await;
            stream.write_all(b"late one").await.unwrap();
            stream.flush().await.unwrap();
        }));

        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(300);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("late")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        // No read occurs for longer than the window. Then the read succeeds.
        Timer::after(Duration::from_millis(350)).await;
        let mut out = Vec::new();
        body.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"late one");
    });
}

/// After a read finds nothing, the window measures the silence since that read
/// asked for bytes. The window runs also while no read is pending. If the test
/// abandons a read while the peer is silent, the window continues, so the next
/// read finds it expired.
#[test]
fn an_abandoned_read_leaves_the_progress_window_running() {
    block_on(async {
        // A head promising 16 bytes, eight of them, and then silence.
        let addr = stalling_server(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nfirst   ").await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.progress_timeout = Duration::from_millis(200);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut head = [0u8; 8];
        body.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"first   ");

        // A read that finds nothing starts the window. The test then abandons
        // the read well before the window ends.
        let mut rest = [0u8; 8];
        let abandoned = or(async { Some(body.read(&mut rest).await) }, async {
            Timer::after(Duration::from_millis(50)).await;
            None
        })
        .await;
        assert!(abandoned.is_none(), "the silent peer delivered nothing");

        // No read runs while the rest of the window passes. The next read finds
        // the window expired and fails at once. The test races the read against
        // a timer shorter than the window. If the read started a new window, it
        // is still pending when the race ends.
        Timer::after(Duration::from_millis(400)).await;
        let settled = or(async { Some(body.read(&mut rest).await) }, async {
            Timer::after(Duration::from_millis(100)).await;
            None
        })
        .await;
        let err = settled
            .expect("the window was spent, so the read failed without waiting")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("delivered nothing"), "{err}");
    });
}

/// The fetcher reaches a cleartext origin behind a proxy over a connection to
/// the proxy. The request carries the absolute-form target and the `Host`
/// header of the origin. The fetch delivers the answer of the origin.
#[test]
fn a_cleartext_fetch_travels_through_the_proxy() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"object bytes")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.url()),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();

        let (bytes, protocol) = fetch_bytes(&fetcher, "objects/ab/cd.filez").await;
        assert_eq!(bytes, b"object bytes");
        // A connection to a proxy is cleartext, so it uses HTTP/1.1.
        assert_eq!(protocol, Protocol::Http11);

        let authority = format!("localhost:{}", origin.addr.port());
        let seen = proxy.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "GET");
        assert_eq!(
            seen[0].target,
            format!("http://{authority}/objects/ab/cd.filez")
        );
        assert_eq!(seen[0].header("host"), Some(authority.as_str()));
        // The origin got the request for the object in origin form, which a
        // server answers.
        assert_eq!(origin.seen()[0].path, "/objects/ab/cd.filez");
        assert_eq!(origin.seen()[0].target, "/objects/ab/cd.filez");

        // One proxy connection carries requests for each cleartext origin. A
        // fetch of the URL of another origin uses the connection that the first
        // fetch returned to the pool.
        let other = TestServer::start(Transport::Cleartext, always(b"other bytes")).await;
        let url = format!("{}/summary", other.url(false));
        let (bytes, _) = fetch_url_bytes(&fetcher, &url).await;
        assert_eq!(bytes, b"other bytes");
        assert_eq!(proxy.requests(), 2);
        assert_eq!(proxy.seen()[1].target, url);
        assert_eq!(proxy.connections(), 1);
        assert_eq!(other.seen()[0].path, "/summary");
    });
}

/// The fetcher reaches a TLS origin behind a proxy over a `CONNECT` tunnel. The
/// handshake in the tunnel is the same as on a direct connection. ALPN selects
/// HTTP/2 end to end, and the proxy carries the bytes and does not read them.
#[test]
fn a_tls_fetch_tunnels_through_the_proxy() {
    block_on(async {
        let origin = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"over h2"),
        )
        .await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.url()),
            ..direct_options(origin.url(true))
        })
        .await
        .unwrap();

        let (bytes, protocol) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"over h2");
        assert_eq!(protocol, Protocol::Http2);

        // The proxy saw the tunnel and no part of the request in it. The target
        // includes the port, and the `Host` header holds the same value.
        let authority = format!("localhost:{}", origin.addr.port());
        let seen = proxy.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "CONNECT");
        assert_eq!(seen[0].target, authority);
        assert_eq!(seen[0].header("host"), Some(authority.as_str()));
        assert_eq!(origin.seen()[0].path, "/summary");
    });
}

/// `no_proxy` exempts an origin from the proxy. These entries match:
///
/// - the exact host
/// - the same host with a leading `.`
/// - the host with the port of the origin
/// - `*`
///
/// An exempt fetch goes to the origin directly, and the proxy records nothing.
#[test]
fn no_proxy_exempts_the_origin_from_the_proxy() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"direct")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let port = origin.addr.port();
        let fetcher = |no_proxy: String| {
            let variables = vec![
                ("http_proxy".to_owned(), proxy.url()),
                ("no_proxy".to_owned(), no_proxy),
            ];
            Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Variables(variables),
                ..direct_options(origin.url(false))
            })
        };

        for no_proxy in [
            "localhost".to_owned(),
            ".localhost".to_owned(),
            format!("localhost:{port}"),
            "*".to_owned(),
            format!("other.example,localhost:{port}"),
        ] {
            let fetcher = fetcher(no_proxy.clone()).await.unwrap();
            let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"direct", "{no_proxy}");
            assert_eq!(proxy.requests(), 0, "{no_proxy}");
        }

        // An entry that exempts a different origin keeps the origin behind the
        // proxy. The test uses an unrelated host, and the same host at a
        // different port.
        for (asked, no_proxy) in [
            (1, "other.example".to_owned()),
            // The listener holds its own port, so the wrapped value names a
            // different port.
            (2, format!("localhost:{}", port.wrapping_add(1))),
        ] {
            let fetcher = fetcher(no_proxy.clone()).await.unwrap();
            let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"direct", "{no_proxy}");
            assert_eq!(proxy.requests(), asked, "{no_proxy}");
        }
    });
}

/// An entry exempts each host under the domain that it names.
///
/// Here the origin is a name that resolves to no address. The exemption decides
/// which endpoint the connect names. A request that is not exempt goes to the
/// proxy. The proxy records it and answers 502, because it has no destination
/// for the request.
///
/// For an exempt request, the fetch makes the connect itself, and the proxy
/// sees nothing more.
#[test]
fn no_proxy_exempts_a_host_under_a_listed_domain() {
    block_on(async {
        let proxy = TestProxy::start(Tunnel::Open).await;
        // Port 9 of a `.invalid` name, for which DNS gives no address.
        let mirror = "http://deep.host.example.invalid:9/repo";
        let fetcher = |no_proxy: &str| {
            let variables = vec![
                ("http_proxy".to_owned(), proxy.url()),
                ("no_proxy".to_owned(), no_proxy.to_owned()),
            ];
            Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Variables(variables),
                max_retries: 0,
                // The assertions read what reached the proxy. Both arms discard
                // the result of the fetch. This window is then the only limit
                // on the time spent on a name that has no answer.
                fetch_timeout: Some(Duration::from_secs(1)),
                ..direct_options(mirror)
            })
        };

        let not_exempt = fetcher("other.example").await.unwrap();
        let _ = not_exempt.fetch(FetchRequest::path("summary")).await;
        let seen = proxy.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].target,
            "http://deep.host.example.invalid:9/repo/summary"
        );

        for entry in ["host.example.invalid", ".host.example.invalid"] {
            let exempt = fetcher(entry).await.unwrap();
            let _ = exempt.fetch(FetchRequest::path("summary")).await;
            assert_eq!(proxy.requests(), 1, "{entry}");
        }
    });
}

/// [`Proxy::None`] reaches each origin directly. The other fetcher gets the
/// proxy variables as `Proxy::Variables`. Only one of the two fetchers reads
/// the variables, and this is the only difference between them.
#[test]
fn proxy_none_reaches_the_origin_directly() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"answered")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let variables = vec![("http_proxy".to_owned(), proxy.url())];

        let through = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Variables(variables),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();
        let (bytes, _) = fetch_bytes(&through, "summary").await;
        assert_eq!(bytes, b"answered");
        assert_eq!(proxy.requests(), 1);

        let direct = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::None,
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();
        let (bytes, _) = fetch_bytes(&direct, "summary").await;
        assert_eq!(bytes, b"answered");
        assert_eq!(proxy.requests(), 1);
        assert_eq!(origin.requests(), 2);
    });
}

/// The userinfo of a proxy URL is the credential of the proxy. It reaches the
/// proxy as `Proxy-Authorization`. It is not part of the merged header list,
/// which carries the credential of the caller next to it.
///
/// A proxied cleartext request is one request. The proxy records the header
/// list that the fetcher built, and the two credentials arrive there under
/// their own names.
///
/// On the tunnel path, nothing between the fetcher and the origin reads the
/// bytes. The origin records what the fetcher sent, and the only credential
/// that it gets is the credential of the caller.
#[test]
fn the_proxy_credential_reaches_the_proxy_and_no_origin() {
    block_on(async {
        // base64("alice:s3cret")
        let expected = Some("Basic YWxpY2U6czNjcmV0");

        let origin = TestServer::start(Transport::Cleartext, always(b"through")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.url_with("alice:s3cret")),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();
        let caller = basic_auth("bob", "origin");
        let fetched = fetcher
            .fetch(FetchRequest {
                basic_auth: Some(&caller),
                allow_cleartext_credentials: true,
                ..FetchRequest::path("summary")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"through");
        let seen = proxy.seen();
        assert_eq!(seen[0].header("proxy-authorization"), expected);
        // base64("bob:origin")
        assert_eq!(
            seen[0].header("authorization"),
            Some("Basic Ym9iOm9yaWdpbg==")
        );

        let tls_origin = TestServer::start(
            Transport::Tls {
                alpn: vec!["h2", "http/1.1"],
                client_auth: ClientAuth::None,
            },
            always(b"tunneled"),
        )
        .await;
        let tls_proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            basic_auth: Some(basic_auth("bob", "origin")),
            proxy: Proxy::Url(tls_proxy.url_with("alice:s3cret")),
            ..direct_options(tls_origin.url(true))
        })
        .await
        .unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"tunneled");
        let seen = tls_proxy.seen();
        assert_eq!(seen[0].method, "CONNECT");
        assert_eq!(seen[0].header("proxy-authorization"), expected);
        assert_eq!(tls_origin.seen()[0].header("proxy-authorization"), None);
        // The origin gets the credential of the caller. The tunnel carried it
        // past a proxy that read none of it.
        assert_eq!(
            tls_origin.seen()[0].header("authorization"),
            Some("Basic Ym9iOm9yaWdpbg==")
        );
    });
}

/// If a proxy refuses the tunnel, the failure names the proxy and the status. A
/// 407 refuses the credential of the fetcher, and a retry does not change that,
/// so the fetcher asks the proxy once. Each other status is retryable, and the
/// next round asks again.
#[test]
fn a_refused_connect_is_definitive_at_407_and_retried_at_502() {
    block_on(async {
        let refusing = |status: u16, max_retries: u32| async move {
            let proxy = TestProxy::start(Tunnel::Refuse(status)).await;
            let fetcher = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Url(proxy.url()),
                max_retries,
                // Nothing listens on port 1 of the loopback. If a fetch gets
                // past the proxy, it fails on the connect, with a different
                // error.
                ..direct_options("https://localhost:1/repo")
            })
            .await
            .unwrap();
            let err = fetch_error(&fetcher, "summary").await;
            (proxy, err)
        };

        let (proxy, err) = refusing(407, 3).await;
        let message = err.to_string();
        assert!(message.contains("407"), "{message}");
        assert!(message.contains(&proxy.url()), "{message}");
        assert!(message.contains("localhost:1"), "{message}");
        assert_eq!(proxy.requests(), 1);
        assert!(
            proxy.seen().iter().all(|seen| seen.method == "CONNECT"),
            "{:?}",
            proxy.seen()
        );

        let (proxy, err) = refusing(502, 1).await;
        let message = err.to_string();
        assert!(message.contains("502"), "{message}");
        assert!(message.contains(&proxy.url()), "{message}");
        // One round, then the round that the retry repeats.
        assert_eq!(proxy.requests(), 2);
    });
}

/// If the fetcher cannot connect through a proxy URL, the constructor fails and
/// names the value. The fetcher reads the environment forms in the same way, so
/// a variable that holds such a URL also fails the constructor.
#[test]
fn a_proxy_the_fetcher_cannot_reach_is_refused_at_construction() {
    block_on(async {
        for url in [
            "socks4://127.0.0.1:1080",
            "socks4a://127.0.0.1:1080",
            "https://127.0.0.1:3128",
        ] {
            let err = Fetcher::new(FetcherOptions {
                proxy: Proxy::Url(url.to_owned()),
                ..direct_options("http://origin.example/repo")
            })
            .await
            .unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)), "{url}: {err}");
            let message = err.to_string();
            assert!(message.contains(url), "{url}: {message}");

            let variables = vec![("all_proxy".to_owned(), url.to_owned())];
            let err = Fetcher::new(FetcherOptions {
                proxy: Proxy::Variables(variables),
                ..direct_options("http://origin.example/repo")
            })
            .await
            .unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)), "{url}: {err}");
        }
    });
}

/// The fetcher serves a redirect under a proxy in the same way as a route that
/// names the origin of the hop. The next hop carries the absolute form to the
/// same proxy, and one proxy connection carries both hops.
#[test]
fn a_redirect_under_the_proxy_travels_over_one_proxy_connection() {
    block_on(async {
        let second = TestServer::start(Transport::Cleartext, always(b"second hop")).await;
        let first = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/moved", second.url(false)), b"first hop"),
        )
        .await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.url()),
            ..direct_options(first.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"second hop");
        let seen = proxy.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].target, format!("{}/summary", first.url(false)));
        assert_eq!(seen[1].target, format!("{}/moved", second.url(false)));
        // Both hops are cleartext origins behind one proxy, and the redirect
        // carried an empty body. Its connection was then back in the pool for
        // the next hop.
        assert_eq!(proxy.connections(), 1);
        assert_eq!(second.seen()[0].target, "/moved");
    });
}

/// The fetcher decides on the proxy for each hop. If a proxied origin redirects
/// to an exempt origin, the fetcher goes to that origin directly. The hop opens
/// its own connection and carries the origin form, which a server answers.
#[test]
fn a_redirect_onto_an_exempt_origin_is_followed_directly() {
    block_on(async {
        let exempt = TestServer::start(Transport::Cleartext, always(b"direct hop")).await;
        let proxied = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/moved", exempt.url(false)), b"first hop"),
        )
        .await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        // The two origins are one host at two ports. An entry with a port tells
        // them apart.
        let variables = vec![
            ("http_proxy".to_owned(), proxy.url()),
            (
                "no_proxy".to_owned(),
                format!("localhost:{}", exempt.addr.port()),
            ),
        ];
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Variables(variables),
            ..direct_options(proxied.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"direct hop");
        let seen = proxy.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].target, format!("{}/summary", proxied.url(false)));
        assert_eq!(exempt.seen()[0].target, "/moved");
        assert_eq!(exempt.connections(), 1);
    });
}

/// A direct connection and a proxied connection to one endpoint are two
/// connections, and each carries its own request form. Here the endpoint is the
/// proxy itself. `no_proxy` exempts it, so the fetcher reaches a URL target
/// that names it directly. The proxy reads the absolute form of the proxied
/// request and the origin form of the direct request.
#[test]
fn a_proxied_connection_is_not_handed_to_a_direct_request() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"proxied")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let variables = vec![
            ("http_proxy".to_owned(), proxy.url()),
            (
                "no_proxy".to_owned(),
                format!("127.0.0.1:{}", proxy.addr.port()),
            ),
        ];
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Variables(variables),
            max_retries: 0,
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"proxied");
        assert_eq!(proxy.connections(), 1);

        // The test asks the same endpoint for its own path. The proxy has no
        // absolute-form target to forward, so it answers 502. A server gives
        // this answer to a form that it does not expect.
        let url = format!("{}/direct", proxy.url());
        let err = fetcher
            .fetch(FetchRequest::url(&url))
            .await
            .expect_err("the proxy forwards nothing for an origin-form target");
        assert!(err.to_string().contains("502"), "{err}");
        let seen = proxy.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].target, format!("{}/summary", origin.url(false)));
        assert_eq!(seen[1].target, "/direct");
        assert_eq!(proxy.connections(), 2);
    });
}

/// A byte after a `CONNECT` response fails the connect. No byte follows that
/// response before the client sends data. If the fetcher accepts these bytes,
/// the TLS handshake reads the stream from after them.
#[test]
fn a_connect_answered_with_trailing_bytes_fails_the_connect() {
    block_on(async {
        let addr = talkative_connect_proxy().await;
        let proxy = format!("http://127.0.0.1:{}", addr.port());
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.clone()),
            max_retries: 0,
            // Nothing listens on port 1 of the loopback. If the fetcher used
            // the tunnel, it fails on the handshake, with a different error.
            ..direct_options("https://localhost:1/repo")
        })
        .await
        .unwrap();

        let err = fetch_error(&fetcher, "summary").await;
        let message = err.to_string();
        assert!(message.contains(&proxy), "{message}");
        assert!(message.contains("after the connect"), "{message}");
        assert!(message.contains("localhost:1"), "{message}");
    });
}

/// If the connect window ends on a proxied hop, the error names the proxy. The
/// window covers the connection to the proxy. Nothing contacts the origin
/// behind the proxy before that connection is open.
#[test]
fn a_connect_timeout_on_a_proxied_hop_names_the_proxy() {
    block_on(async {
        // A peer that accepts the connection, reads the `CONNECT`, and sends no
        // answer.
        let addr = stalling_server(b"").await;
        let proxy = format!("http://127.0.0.1:{}", addr.port());
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.clone()),
            connect_timeout: Duration::from_millis(300),
            max_retries: 0,
            ..direct_options("https://localhost:1/repo")
        })
        .await
        .unwrap();

        let message = fetch_error(&fetcher, "summary").await.to_string();
        assert!(message.contains(&proxy), "{message}");
        assert!(message.contains("timed out"), "{message}");
        assert!(!message.contains("localhost:1"), "{message}");
    });
}

/// The fetcher reaches an origin behind a `socks5h://` proxy over a connection
/// that the proxy opens to the origin. The proxy gets the host name and
/// resolves it. The request has the origin form, as on a direct connection,
/// and a TLS origin selects its protocol over ALPN in the tunnel.
#[test]
fn a_fetch_reaches_the_origin_through_a_socks5h_proxy() {
    block_on(async {
        for (transport, tls, protocol) in [
            (Transport::Cleartext, false, Protocol::Http11),
            (tls_transport("http/1.1"), true, Protocol::Http11),
            (tls_transport("h2"), true, Protocol::Http2),
        ] {
            let origin = TestServer::start(transport, always(b"through socks")).await;
            let peer = TestSocks::start(Socks::OPEN);
            let fetcher = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Url(peer.url()),
                ..direct_options(origin.url(tls))
            })
            .await
            .unwrap();

            let (bytes, carried) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"through socks");
            assert_eq!(carried, protocol);
            let seen = peer.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].methods, [0x00]);
            assert_eq!(seen[0].atyp, Some(0x03));
            assert_eq!(seen[0].host, "localhost");
            assert_eq!(seen[0].port, origin.addr.port());
            assert_eq!(origin.seen()[0].path, "/summary");
            // An HTTP/2 server builds an absolute URI from the pseudo-headers,
            // so the target of an HTTP/1.1 request alone shows the form.
            if protocol == Protocol::Http11 {
                assert_eq!(origin.seen()[0].target, "/summary");
            }
        }
    });
}

/// An origin host that is an IP address goes to the proxy as an address,
/// under `socks5h://` and under `socks5://`.
#[test]
fn an_ip_origin_goes_to_the_socks_proxy_as_an_ipv4_address() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"by address")).await;
        for client_resolves in [false, true] {
            let peer = TestSocks::start(Socks::OPEN);
            let url = if client_resolves {
                peer.client_resolve_url()
            } else {
                peer.url()
            };
            let fetcher = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Url(url.clone()),
                ..direct_options(format!("http://127.0.0.1:{}", origin.addr.port()))
            })
            .await
            .unwrap();

            let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"by address", "{url}");
            let seen = peer.seen();
            assert_eq!(seen.len(), 1, "{url}");
            assert_eq!(seen[0].atyp, Some(0x01), "{url}");
            assert_eq!(seen[0].host, "127.0.0.1", "{url}");
            assert_eq!(seen[0].port, origin.addr.port(), "{url}");
        }
    });
}

/// Under `socks5://`, the fetcher resolves the origin name and sends each
/// address to the proxy, which never gets the name. The proxy refuses an
/// address that it cannot connect, and the fetcher then tries the next one
/// over a new connection. So the proxy sees one connection for each request.
#[test]
fn a_socks5_proxy_resolves_the_origin_name_on_the_client() {
    block_on(async {
        for (transport, tls, protocol) in [
            (Transport::Cleartext, false, Protocol::Http11),
            (tls_transport("h2"), true, Protocol::Http2),
        ] {
            let origin = TestServer::start(transport, always(b"resolved here")).await;
            let peer = TestSocks::start(Socks::OPEN);
            let url = origin.url(tls);
            assert!(url.contains("://localhost:"), "{url}");
            let fetcher = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Url(peer.client_resolve_url()),
                ..direct_options(url.clone())
            })
            .await
            .unwrap();

            let (bytes, carried) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"resolved here", "{url}");
            assert_eq!(carried, protocol, "{url}");
            let seen = peer.seen();
            assert!(!seen.is_empty(), "{url}");
            for record in &seen {
                assert!(
                    matches!(record.atyp, Some(0x01 | 0x04)),
                    "{url}: {record:?}"
                );
                assert_eq!(record.port, origin.addr.port(), "{url}: {record:?}");
            }
            assert!(
                seen.iter()
                    .any(|record| record.atyp == Some(0x01) && record.host == "127.0.0.1"),
                "{url}: {seen:?}"
            );
            assert_eq!(peer.connections(), seen.len(), "{url}");
        }
    });
}

/// The userinfo of a `socks5h://` URL goes to the proxy in the RFC 1929
/// exchange, and no header of the origin carries it.
#[test]
fn the_socks_credential_reaches_the_proxy_and_no_origin() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"authorized")).await;
        let peer = TestSocks::start(Socks {
            method: 0x02,
            ..Socks::OPEN
        });
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(peer.url_with("alice:s3cret")),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"authorized");
        let seen = peer.seen();
        assert_eq!(seen[0].methods, [0x00, 0x02]);
        assert_eq!(
            seen[0].credential,
            Some((b"alice".to_vec(), b"s3cret".to_vec()))
        );
        assert_eq!(origin.seen()[0].header("proxy-authorization"), None);
        assert_eq!(origin.seen()[0].header("authorization"), None);
    });
}

/// A proxy that accepts no offered method, or that refuses the user name and
/// the password, gives the same answer to a retry. So the fetcher asks the
/// proxy once.
#[test]
fn a_socks_authentication_refusal_is_definitive() {
    block_on(async {
        for (config, userinfo) in [
            (
                Socks {
                    method: 0x02,
                    auth_status: 0x01,
                    ..Socks::OPEN
                },
                Some("alice:s3cret"),
            ),
            (
                Socks {
                    method: 0xff,
                    ..Socks::OPEN
                },
                None,
            ),
        ] {
            let peer = TestSocks::start(config);
            let url = match userinfo {
                Some(userinfo) => peer.url_with(userinfo),
                None => peer.url(),
            };
            let fetcher = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                proxy: Proxy::Url(url),
                max_retries: 3,
                ..direct_options("http://localhost:1/repo")
            })
            .await
            .unwrap();

            let message = fetch_error(&fetcher, "summary").await.to_string();
            assert_eq!(peer.connections(), 1, "{config:?}: {message}");
            assert!(message.contains(&peer.url()), "{message}");
            assert!(message.contains("localhost:1"), "{message}");
            assert!(!message.contains("s3cret"), "{message}");
        }
    });
}

/// A host name that SOCKS5 cannot send is definitive, under `socks5h://` and
/// under `socks5://`. The fetcher checks the name before it resolves it. So it
/// resolves no name, opens no connection to the proxy, and runs no round of
/// retries.
#[test]
fn an_origin_name_that_socks5_cannot_send_opens_no_proxy_connection() {
    block_on(async {
        // Five labels of 50 bytes and the dots between them are 254 bytes, and
        // ".abc" makes the name 258 bytes.
        let label = "a".repeat(50);
        let long = format!("{label}.{label}.{label}.{label}.{label}.abc");
        assert_eq!(long.len(), 258);
        // The URL parse keeps the zone id of an IPv6 literal as `%25eth0`, so
        // the host that reaches the proxy step holds a `%`.
        for (host, reason) in [
            (long.as_str(), "1 to 255 bytes"),
            ("[fe80::1%25eth0]", "zone id"),
        ] {
            for client_resolves in [false, true] {
                let peer = TestSocks::start(Socks::OPEN);
                let url = if client_resolves {
                    peer.client_resolve_url()
                } else {
                    peer.url()
                };
                let fetcher = Fetcher::new(FetcherOptions {
                    tls: tls_options(None),
                    proxy: Proxy::Url(url.clone()),
                    max_retries: 3,
                    ..direct_options(format!("http://{host}:1/repo"))
                })
                .await
                .unwrap();
                let started = Instant::now();
                let message = fetch_error(&fetcher, "summary").await.to_string();
                // Three retries wait 250 ms, 500 ms, and 1 s first.
                assert!(
                    started.elapsed() < Duration::from_millis(1750),
                    "{url}: {message}"
                );
                assert_eq!(peer.connections(), 0, "{url}: {message}");
                assert!(message.contains(reason), "{url}: {message}");
                assert!(message.contains(&url), "{url}: {message}");
                assert!(!message.contains("cannot resolve"), "{url}: {message}");
            }
        }
    });
}

/// A reply code other than success is retryable. The next round opens a new
/// connection to the proxy and asks again.
#[test]
fn a_socks_reply_code_is_retried() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"second try")).await;
        let peer = TestSocks::start(Socks {
            reply: Reply::RefuseFirst(0x05),
            ..Socks::OPEN
        });
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(peer.url()),
            max_retries: 1,
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();
        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"second try");
        assert_eq!(peer.connections(), 2);
        assert_eq!(origin.requests(), 1);

        let peer = TestSocks::start(Socks {
            reply: Reply::Refuse(0x02),
            ..Socks::OPEN
        });
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(peer.url()),
            max_retries: 0,
            ..direct_options("https://localhost:1/repo")
        })
        .await
        .unwrap();
        let message = fetch_error(&fetcher, "summary").await.to_string();
        assert_eq!(peer.connections(), 1, "{message}");
        assert!(
            message.contains("code 02 (not allowed by ruleset)"),
            "{message}"
        );
        assert!(message.contains(&peer.url()), "{message}");
        assert!(message.contains("localhost:1"), "{message}");
    });
}

/// `no_proxy` exempts an origin from a SOCKS5 proxy, as from an HTTP proxy.
#[test]
fn no_proxy_exempts_an_origin_from_a_socks_proxy() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"direct")).await;
        let peer = TestSocks::start(Socks::OPEN);
        let variables = vec![
            ("all_proxy".to_owned(), peer.url()),
            ("no_proxy".to_owned(), "localhost".to_owned()),
        ];
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Variables(variables),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"direct");
        assert_eq!(peer.connections(), 0);
    });
}

/// A redirect to another origin goes through the SOCKS5 proxy. Each origin
/// gets its own connection through the proxy, because the proxy connects each
/// connection to one origin.
#[test]
fn a_redirect_to_another_origin_goes_through_the_socks_proxy() {
    block_on(async {
        let second = TestServer::start(Transport::Cleartext, always(b"second hop")).await;
        let first = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/moved", second.url(false)), b"first hop"),
        )
        .await;
        let peer = TestSocks::start(Socks::OPEN);
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(peer.url()),
            ..direct_options(first.url(false))
        })
        .await
        .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
        assert_eq!(bytes, b"second hop");
        let ports: Vec<u16> = peer.seen().iter().map(|seen| seen.port).collect();
        assert_eq!(ports, [first.addr.port(), second.addr.port()]);
        assert_eq!(peer.connections(), 2);
        assert_eq!(second.seen()[0].target, "/moved");
    });
}

/// If the connect window ends on a SOCKS5 hop, the error names the proxy.
#[test]
fn a_connect_timeout_on_a_socks_hop_names_the_proxy() {
    block_on(async {
        // A peer that accepts the connection, reads the greeting, and sends no
        // answer.
        let addr = stalling_server(b"").await;
        let proxy = format!("socks5h://127.0.0.1:{}", addr.port());
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(proxy.clone()),
            connect_timeout: Duration::from_millis(300),
            max_retries: 0,
            ..direct_options("https://localhost:1/repo")
        })
        .await
        .unwrap();

        let message = fetch_error(&fetcher, "summary").await.to_string();
        assert!(message.contains(&proxy), "{message}");
        assert!(message.contains("timed out"), "{message}");
        assert!(!message.contains("localhost:1"), "{message}");
    });
}

/// A SOCKS5 proxy in `https_proxy` serves TLS origins, and a cleartext origin
/// goes direct.
#[test]
fn https_proxy_names_a_socks_proxy_for_tls_origins_alone() {
    block_on(async {
        let tls_origin = TestServer::start(tls_transport("h2"), always(b"tls")).await;
        let cleartext = TestServer::start(Transport::Cleartext, always(b"cleartext")).await;
        let peer = TestSocks::start(Socks::OPEN);
        let fetcher = Fetcher::new(FetcherOptions {
            proxy: Proxy::Variables(vec![("https_proxy".to_owned(), peer.url())]),
            ..mirrorless_options()
        })
        .await
        .unwrap();

        let tls_url = format!("{}/summary", tls_origin.url(true));
        let (bytes, _) = fetch_url_bytes(&fetcher, &tls_url).await;
        assert_eq!(bytes, b"tls");
        let cleartext_url = format!("{}/summary", cleartext.url(false));
        let (bytes, _) = fetch_url_bytes(&fetcher, &cleartext_url).await;
        assert_eq!(bytes, b"cleartext");
        assert_eq!(peer.connections(), 1);
        assert_eq!(peer.seen()[0].port, tls_origin.addr.port());
        assert_eq!(cleartext.seen()[0].target, "/summary");
    });
}

/// The pool keeps a connection through a SOCKS5 proxy under the origin, so two
/// fetches to one origin share one connection.
#[test]
fn two_fetches_to_one_origin_share_one_socks_connection() {
    block_on(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"pooled")).await;
        let peer = TestSocks::start(Socks::OPEN);
        let fetcher = Fetcher::new(FetcherOptions {
            tls: tls_options(None),
            proxy: Proxy::Url(peer.url()),
            ..direct_options(origin.url(false))
        })
        .await
        .unwrap();

        for _ in 0..2 {
            let (bytes, _) = fetch_bytes(&fetcher, "summary").await;
            assert_eq!(bytes, b"pooled");
        }
        assert_eq!(origin.requests(), 2);
        assert_eq!(peer.connections(), 1);
        assert_eq!(origin.connections(), 1);
    });
}

/// A body that continues to deliver at a rate less than the low-speed limit
/// fails the read. The failure occurs when the rate stays less than the limit
/// for the time of the rule. This is long before the end of the progress
/// window, which the trickle keeps open, and long before the body can end.
#[test]
fn a_body_below_the_low_speed_rate_fails_the_read() {
    block_on(async {
        // 10 bytes each 50ms is 200 bytes per second. The rule is 1000 bytes
        // per second for one second.
        let (addr, requests) =
            trickling_server(true, &TRICKLED, 10, Duration::from_millis(50)).await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.low_speed = low_speed(1000, 1000);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("slow")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        let started = Instant::now();
        let mut out = Vec::new();
        let err = body.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            err.to_string()
                .contains("averaged below 1000 bytes per second"),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(out.len() < TRICKLED.len());
        // The failure latches, as each failure of a body does.
        let err = body.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    });
}

/// A body with a rate that stays more than the limit over several samples
/// completes.
#[test]
fn a_body_above_the_low_speed_rate_completes() {
    block_on(async {
        // 100 bytes each 50ms is about 2000 bytes per second, for about two
        // samples. The rule is 1000 bytes per second for one second.
        let (addr, _) = trickling_server(true, &TRICKLED, 100, Duration::from_millis(50)).await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.low_speed = low_speed(1000, 1000);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let started = Instant::now();
        let (bytes, _) = fetch_bytes(&fetcher, "steady").await;
        assert_eq!(bytes, TRICKLED);
        assert!(started.elapsed() >= Duration::from_millis(1500));
    });
}

/// A body that arrives in bursts completes while the rate over all samples so
/// far stays more than the limit. This is also true when a full second passes with
/// no byte. A check that applies the limit to each second alone fails this
/// body.
#[test]
fn a_bursty_body_above_the_low_speed_rate_completes() {
    block_on(async {
        // 2600 bytes, then the other 1496 bytes 2.5 seconds later. The second
        // second carries nothing. The rate over two seconds is 1300 bytes per
        // second, and the rule is 1000 bytes per second for one second.
        let (addr, requests) =
            trickling_server(true, &TRICKLED, 2600, Duration::from_millis(2500)).await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.low_speed = low_speed(1000, 1000);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let started = Instant::now();
        let (bytes, _) = fetch_bytes(&fetcher, "bursty").await;
        assert_eq!(bytes, TRICKLED);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    });
}

/// If a head never arrives, the attempt fails after the time of the rule,
/// rounded up to a full second. This is long before the end of the progress
/// window. The failure is retryable.
#[test]
fn a_head_that_never_arrives_fails_after_the_low_speed_time() {
    block_on(async {
        let (addr, requests) = trickling_server(false, &TRICKLED, 1, Duration::ZERO).await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        options.low_speed = low_speed(1000, 200);
        options.progress_timeout = Duration::from_secs(30);
        options.max_retries = 1;
        let fetcher = Fetcher::new(options).await.unwrap();

        let started = Instant::now();
        let err = fetch_error(&fetcher, "summary").await;
        assert!(
            err.to_string()
                .contains("transfer below 1000 bytes per second"),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    });
}

/// The low-speed rate of a body starts at its first read. If the consumer
/// leaves a body unread for longer than one sample, the body does not fail.
#[test]
fn the_low_speed_rate_is_measured_from_the_first_read() {
    block_on(async {
        let (addr, _) = trickling_server(true, &TRICKLED, TRICKLED.len(), Duration::ZERO).await;
        let mut options = direct_options(format!("http://127.0.0.1:{}", addr.port()));
        // The limit is more than the full body, so a sample during the reads
        // fails the body. The body completes only if the reads end before the
        // first sample, one second after the first read.
        options.low_speed = low_speed(1_000_000, 1000);
        options.max_retries = 0;
        let fetcher = Fetcher::new(options).await.unwrap();

        let fetched = fetcher.fetch(FetchRequest::path("parked")).await.unwrap();
        Timer::after(Duration::from_millis(1500)).await;
        assert_eq!(read_body(fetched).await, TRICKLED);
    });
}

/// A low-speed rule with a zero measures nothing, so the fetcher refuses it.
#[test]
fn a_low_speed_rule_with_a_zero_is_refused() {
    block_on(async {
        for rule in [low_speed(0, 100), low_speed(1000, 0)] {
            let mut options = direct_options("http://127.0.0.1:1");
            options.low_speed = rule;
            let err = Fetcher::new(options).await.unwrap_err();
            assert!(matches!(err, Error::Fetch(_)), "{err}");
        }
    });
}

// --- error responses -------------------------------------------------------

/// The body of the S3-shaped error that the error response tests send.
const ERROR_XML: &[u8] = b"<Error><Code>AccessDenied</Code><Message>no</Message></Error>";

/// The 100 KiB body of an error response that is longer than the drain limit
/// of a discarded response.
static LARGE_ERROR: [u8; 100 * 1024] = [b'e'; 100 * 1024];

/// Returns a response with `status`, the header `x-amz-request-id: 42`, and
/// `body` with a declared length.
fn error_answer(status: u16, body: &'static [u8]) -> Response<TestBody> {
    Response::builder()
        .status(status)
        .header("x-amz-request-id", "42")
        .body(TestBody::measured(body))
        .unwrap()
}

/// Fetches `path` with an error body cap of `cap`, and returns the status
/// and the kept response of the failed fetch.
async fn kept_error(fetcher: &Fetcher, path: &str, cap: u64) -> (u16, Option<Box<ErrorResponse>>) {
    let request = FetchRequest {
        max_error_body: Some(cap),
        ..FetchRequest::path(path)
    };
    match fetcher.fetch(request).await {
        Ok(_) => panic!("the fetch of {path} was expected to fail"),
        Err(Error::HttpStatus {
            status, response, ..
        }) => (status, response),
        Err(other) => panic!("unexpected error: {other}"),
    }
}

/// A request with an error body cap gets the headers and the body of the
/// unsuccessful response, over HTTP/1.1 and over HTTP/2.
#[test]
fn an_error_response_is_kept_when_the_request_asks_for_it() {
    block_on(async {
        let transports = [
            (Transport::Cleartext, false, Protocol::Http11),
            (
                Transport::Tls {
                    alpn: vec!["h2"],
                    client_auth: ClientAuth::None,
                },
                true,
                Protocol::Http2,
            ),
        ];
        for (transport, tls, protocol) in transports {
            let server = TestServer::start(
                transport,
                Arc::new(|_seen: &Seen, _count: usize| error_answer(403, ERROR_XML)),
            )
            .await;
            let mut options = direct_options(server.url(tls));
            options.tls = tls_options(None);
            let fetcher = Fetcher::new(options).await.unwrap();
            let (status, response) = kept_error(&fetcher, "config", 1024).await;
            assert_eq!(status, 403, "{protocol:?}");
            let response = response.expect("the response is kept");
            assert_eq!(response.headers()["x-amz-request-id"], "42", "{protocol:?}");
            assert_eq!(response.body(), Some(ERROR_XML), "{protocol:?}");
            assert_eq!(server.requests(), 1, "{protocol:?}");
        }
    });
}

/// A request with no error body cap keeps nothing of the response.
#[test]
fn an_error_response_is_not_kept_by_default() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| error_answer(403, ERROR_XML)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let err = fetch_error(&fetcher, "config").await;
        let Error::HttpStatus {
            status, response, ..
        } = &err
        else {
            panic!("{err}");
        };
        assert_eq!(*status, 403);
        assert!(response.is_none(), "{err:?}");
    });
}

/// A kept body that ends within the cap returns its HTTP/1.1 connection to
/// the pool. The body is longer than the drain limit of a discarded response,
/// so without the read each fetch opens a connection.
#[test]
fn a_kept_error_body_returns_its_connection_to_the_pool() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| error_answer(404, &LARGE_ERROR)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        for _ in 0..4 {
            let (status, response) = kept_error(&fetcher, "config", 1024 * 1024).await;
            assert_eq!(status, 404);
            assert_eq!(response.unwrap().body(), Some(&LARGE_ERROR[..]));
        }
        assert_eq!(server.requests(), 4);
        assert_eq!(server.connections(), 1);
    });
}

/// A declared length over the cap keeps the headers and no body. A cap of
/// zero keeps an empty body.
#[test]
fn a_declared_error_body_over_the_cap_keeps_the_headers_alone() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|seen: &Seen, _count: usize| {
                if seen.path == "/empty" {
                    error_answer(404, b"")
                } else {
                    error_answer(404, b"0123456789")
                }
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let (_, response) = kept_error(&fetcher, "config", 9).await;
        let response = response.unwrap();
        assert_eq!(response.headers()["x-amz-request-id"], "42");
        assert_eq!(response.body(), None);

        let (_, response) = kept_error(&fetcher, "config", 10).await;
        assert_eq!(response.unwrap().body(), Some(&b"0123456789"[..]));

        let (_, response) = kept_error(&fetcher, "config", 0).await;
        assert_eq!(response.unwrap().body(), None);

        let (_, response) = kept_error(&fetcher, "empty", 0).await;
        assert_eq!(response.unwrap().body(), Some(&b""[..]));
    });
}

/// A body with no declared length that grows past the cap gives no body and
/// closes its connection. Such a body within the cap is kept whole.
#[test]
fn an_undeclared_error_body_that_outgrows_the_cap_closes_its_connection() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| {
                Response::builder()
                    .status(404)
                    .body(TestBody::chunked(&[b'c'; 100], 4))
                    .unwrap()
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();

        let (_, response) = kept_error(&fetcher, "config", 50).await;
        assert_eq!(response.unwrap().body(), None);
        let (_, response) = kept_error(&fetcher, "config", 100).await;
        assert_eq!(response.unwrap().body(), Some(&[b'c'; 100][..]));
        // The first body stopped before its end, so its connection closed.
        // The second body ended, so its connection is idle in the pool.
        assert_eq!(server.connections(), 2);
        let (_, response) = kept_error(&fetcher, "config", 100).await;
        assert!(response.unwrap().body().is_some());
        assert_eq!(server.connections(), 2);
    });
}

/// With a redirect limit of zero, a 301 and a 307 are unsuccessful responses.
/// The error carries their headers, `Location` included, and their body. The
/// fetch sends nothing to the URL of the `Location`.
#[test]
fn with_a_redirect_limit_of_zero_a_redirect_keeps_its_headers() {
    block_on(async {
        let target = TestServer::start(Transport::Cleartext, always(b"elsewhere")).await;
        let location = format!("{}/config", target.url(false));
        for status in [301u16, 307] {
            let named = location.clone();
            let server = TestServer::start(
                Transport::Cleartext,
                Arc::new(move |_seen: &Seen, _count: usize| {
                    Response::builder()
                        .status(status)
                        .header("location", named.as_str())
                        .header("x-amz-bucket-region", "eu-central-1")
                        .body(TestBody::measured(ERROR_XML))
                        .unwrap()
                }),
            )
            .await;
            let mut options = direct_options(server.url(false));
            options.max_redirects = 0;
            let fetcher = Fetcher::new(options).await.unwrap();
            let (got, response) = kept_error(&fetcher, "config", 4096).await;
            assert_eq!(got, status);
            let response = response.unwrap();
            assert_eq!(response.headers()["location"], location.as_str());
            assert_eq!(response.headers()["x-amz-bucket-region"], "eu-central-1");
            assert_eq!(response.body(), Some(ERROR_XML));
            assert_eq!(server.requests(), 1);
        }
        assert_eq!(target.requests(), 0);
    });
}

/// A redirect with no `Location` reports its status at any limit, and the
/// error keeps its response.
#[test]
fn a_redirect_without_a_location_keeps_its_response() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| error_answer(302, ERROR_XML)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (status, response) = kept_error(&fetcher, "config", 4096).await;
        assert_eq!(status, 302);
        let response = response.unwrap();
        assert_eq!(response.headers()["x-amz-request-id"], "42");
        assert_eq!(response.body(), Some(ERROR_XML));
        assert_eq!(server.requests(), 1);
    });
}

/// A retryable status that ends the rounds reports the body of the first
/// attempt, because the fetch reports the first retryable failure.
#[test]
fn a_retried_status_reports_the_body_of_the_first_attempt() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| {
                let body: &'static [u8] = match count {
                    1 => b"attempt 1",
                    2 => b"attempt 2",
                    _ => b"attempt 3",
                };
                error_answer(503, body)
            }),
        )
        .await;
        let mut options = direct_options(server.url(false));
        options.max_retries = 2;
        let fetcher = Fetcher::new(options).await.unwrap();
        let (status, response) = kept_error(&fetcher, "config", 4096).await;
        assert_eq!(status, 503);
        assert_eq!(response.unwrap().body(), Some(&b"attempt 1"[..]));
        assert_eq!(server.requests(), 3);
    });
}

/// A definitive answer after a retryable failure is the reported failure, and
/// the error carries its own body.
#[test]
fn a_definitive_status_after_retries_reports_its_own_body() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, count: usize| {
                if count == 1 {
                    error_answer(503, b"busy")
                } else {
                    error_answer(404, b"absent")
                }
            }),
        )
        .await;
        let mut options = direct_options(server.url(false));
        options.max_retries = 3;
        let fetcher = Fetcher::new(options).await.unwrap();
        let (status, response) = kept_error(&fetcher, "config", 4096).await;
        assert_eq!(status, 404);
        assert_eq!(response.unwrap().body(), Some(&b"absent"[..]));
        assert_eq!(server.requests(), 2);
    });
}

/// A body that stops before its declared end gives the status and the
/// headers within one progress window, and no body.
#[test]
fn a_stalled_error_body_reports_the_status_without_a_body() {
    block_on(async {
        let addr = stalling_server(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 64\r\nx-amz-request-id: 42\r\n\r\nshort",
        )
        .await;
        let mut options = direct_options(format!("http://{addr}"));
        options.progress_timeout = Duration::from_millis(200);
        let fetcher = Fetcher::new(options).await.unwrap();
        let start = Instant::now();
        let (status, response) = kept_error(&fetcher, "config", 4096).await;
        assert_eq!(status, 404);
        let response = response.unwrap();
        assert_eq!(response.headers()["x-amz-request-id"], "42");
        assert_eq!(response.body(), None);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    });
}

/// A coded error body holds bytes other than the bytes that the server
/// means. So the fetch keeps the headers and no body.
#[test]
fn a_coded_error_response_keeps_the_headers_alone() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| {
                Response::builder()
                    .status(403)
                    .header("content-encoding", "gzip")
                    .body(TestBody::measured(b"\x1f\x8b coded"))
                    .unwrap()
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (status, response) = kept_error(&fetcher, "config", 4096).await;
        assert_eq!(status, 403);
        let response = response.unwrap();
        assert_eq!(response.headers()["content-encoding"], "gzip");
        assert_eq!(response.body(), None);
    });
}

/// A refetch carries the error body cap of its request.
#[test]
fn refetching_keeps_the_error_response() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| error_answer(404, ERROR_XML)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let mut refetch = fetcher.refetching(FetchRequest {
            max_error_body: Some(4096),
            ..FetchRequest::path("config")
        });
        let err = refetch.fetch().await.unwrap_err();
        let Error::HttpStatus {
            status, response, ..
        } = &err
        else {
            panic!("{err}");
        };
        assert_eq!(*status, 404);
        assert_eq!(response.as_ref().unwrap().body(), Some(ERROR_XML));
    });
}

/// The declared length of an error body is a claim of the server. With a cap
/// of `u64::MAX`, a response that declares 1 PiB and sends 7 bytes costs no
/// allocation of the declared length. The body fails in transit, so the
/// error keeps the headers alone.
#[test]
fn a_declared_error_body_length_is_not_reserved_before_the_body_arrives() {
    block_on(async {
        let addr = truncating_server(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 1125899906842624\r\n\r\n<Error>",
        )
        .await;
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 0,
            ..direct_options(format!("http://{addr}"))
        })
        .await
        .unwrap();
        let (status, response) = kept_error(&fetcher, "config", u64::MAX).await;
        assert_eq!(status, 404);
        assert_eq!(response.expect("the headers are kept").body(), None);
    });
}

/// The library error of a failed fetch has the same status, URL, and message
/// with and without a kept response.
#[test]
fn a_kept_response_does_not_change_the_converted_library_error() {
    block_on(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen: &Seen, _count: usize| error_answer(404, ERROR_XML)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let kept = fetcher
            .fetch(FetchRequest {
                max_error_body: Some(4096),
                ..FetchRequest::path("config")
            })
            .await
            .unwrap_err();
        let plain = fetch_error(&fetcher, "config").await;
        assert_eq!(kept.to_string(), plain.to_string());
        let kept = ostrya::Error::from(kept);
        let plain = ostrya::Error::from(plain);
        assert_eq!(kept.to_string(), plain.to_string());
        let ostrya::Error::HttpStatus { status, url } = &kept else {
            panic!("{kept}");
        };
        assert_eq!(*status, 404);
        assert_eq!(url, &format!("{}/config", server.url(false)));
    });
}

// --- uploads ---------------------------------------------------------------

/// The longest time that an upload test runs. Then the test fails, so it does
/// not hang.
const UPLOAD_TEST_LIMIT: Duration = Duration::from_secs(60);

/// The piece sizes in which a streamed upload writes, in turn. No size is a
/// frame size or a buffer size, so the pieces cross frame boundaries at each
/// offset.
const PIECES: [usize; 6] = [1, 7, 4096, 65_535, 100_003, 13];

/// Runs `future` and fails the test if it runs past [`UPLOAD_TEST_LIMIT`].
async fn bounded<F: Future>(future: F) -> F::Output {
    or(future, async {
        Timer::after(UPLOAD_TEST_LIMIT).await;
        panic!("the upload test did not finish within {UPLOAD_TEST_LIMIT:?}")
    })
    .await
}

/// Waits until `done` returns `true`, and fails the test after five seconds.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "{what}");
        Timer::after(Duration::from_millis(10)).await;
    }
}

/// Returns `len` bytes of a pattern. A lost, a repeated, or a moved piece
/// changes the digest of the pattern.
fn upload_data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ (i >> 12) as u8)
        .collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Asserts that the server read all of `data` as the body of `seen`.
fn assert_body(seen: &Seen, data: &[u8]) {
    assert!(seen.body_complete, "the body of {} ended short", seen.path);
    assert_eq!(seen.body_len, data.len() as u64);
    assert_eq!(seen.body_sha256, sha256(data));
}

/// Writes `data` into `writer` in the sizes of [`PIECES`], then closes it.
async fn write_in_pieces(mut writer: UploadWriter, data: &[u8]) -> io::Result<()> {
    let mut at = 0;
    for piece in PIECES.iter().cycle() {
        if at == data.len() {
            break;
        }
        let end = (at + piece).min(data.len());
        writer.write_all(&data[at..end]).await?;
        at = end;
    }
    writer.close().await
}

/// Runs `request`, whose body is the channel of `writer`, while it writes
/// `data` into `writer`. Returns the result of each.
async fn upload_streamed(
    fetcher: &Fetcher,
    request: UploadRequest<'_>,
    writer: UploadWriter,
    data: &[u8],
) -> (Result<Uploaded, Error>, io::Result<()>) {
    futures_lite::future::zip(fetcher.upload(request), write_in_pieces(writer, data)).await
}

/// Uploads `data` as a streamed `POST` to `path`. Returns the status, the
/// protocol, and the response body.
async fn post_streamed(fetcher: &Fetcher, path: &str, data: &[u8]) -> (u16, Protocol, Vec<u8>) {
    let (body, writer) = UploadBody::channel();
    let (uploaded, written) =
        upload_streamed(fetcher, UploadRequest::path(path, body), writer, data).await;
    written.unwrap();
    let uploaded = uploaded.unwrap();
    let (status, protocol) = (uploaded.status(), uploaded.protocol());
    (status, protocol, read_uploaded(uploaded).await)
}

/// Reads the response body of an upload to its end.
async fn read_uploaded(uploaded: Uploaded) -> Vec<u8> {
    let mut body = uploaded.into_body();
    let mut out = Vec::new();
    body.read_to_end(&mut out).await.unwrap();
    out
}

/// Runs `request` and returns the error of the failed upload.
async fn upload_error(fetcher: &Fetcher, request: UploadRequest<'_>) -> Error {
    match fetcher.upload(request).await {
        Ok(uploaded) => panic!("the upload was expected to fail, got {}", uploaded.status()),
        Err(err) => err,
    }
}

/// Returns the options of a fetcher at `url` that trusts the fixture authority
/// and connects to each origin directly.
fn upload_options(url: impl Into<String>) -> FetcherOptions {
    FetcherOptions {
        tls: tls_options(None),
        ..direct_options(url)
    }
}

/// Returns a TLS transport that offers only `alpn`.
fn tls_transport(alpn: &'static str) -> Transport {
    Transport::Tls {
        alpn: vec![alpn],
        client_auth: ClientAuth::None,
    }
}

/// A loopback port that a bound socket holds. The socket does not listen.
///
/// While the value exists, no IPv4 or dual-stack bind to port 0 gets the port
/// number. On Linux, a connect to the port is refused, and a server that sets
/// `SO_REUSEADDR` can still bind the port explicitly. Both runtime backends set
/// it. On macOS, a connect to the port can stay pending until its timeout or
/// until a listener binds the port, and a second bind needs `SO_REUSEPORT` on
/// both sockets. So a macOS test that later starts a server on the reserved
/// address drops the value before its first connect. The closed port refuses
/// each connect until the server binds it, and another process can take the
/// port in that window.
struct ReservedPort {
    port: u16,
    _socket: OwnedFd,
}

fn reserved_port() -> ReservedPort {
    #[cfg(target_os = "linux")]
    let socket = net::socket_with(
        net::AddressFamily::INET,
        net::SocketType::STREAM,
        net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    #[cfg(target_os = "macos")]
    let socket = {
        let socket = net::socket_with(
            net::AddressFamily::INET,
            net::SocketType::STREAM,
            net::SocketFlags::empty(),
            None,
        )
        .unwrap();
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC).unwrap();
        socket
    };
    net::sockopt::set_socket_reuseaddr(&socket, true).unwrap();
    net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let bound = SocketAddrV4::try_from(net::getsockname(&socket).unwrap()).unwrap();
    ReservedPort {
        port: bound.port(),
        _socket: socket,
    }
}

/// Reads `body` until at least `bytes` arrive or the body ends. Returns the
/// number of bytes that arrived.
async fn read_at_least(body: &mut Incoming, bytes: u64) -> u64 {
    let mut read = 0;
    while read < bytes {
        match std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    read += data.len() as u64;
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    read
}

/// Returns a handler that reads `bytes` of the request body and then ends the
/// exchange with no answer. An HTTP/1.1 connection closes, and an HTTP/2 stream
/// is reset.
fn cut_after(bytes: u64) -> StreamHandler {
    Arc::new(move |request| {
        Box::pin(async move {
            let mut body = request.into_body();
            read_at_least(&mut body, bytes).await;
            Err(io::Error::other("the server cut the body short"))
        })
    })
}

/// Returns a handler that reads the full request body and gives no answer. If
/// `close` is `true`, the handler ends the exchange. If not, it never answers.
fn no_answer_after_the_body(close: bool) -> StreamHandler {
    Arc::new(move |request| {
        Box::pin(async move {
            let mut body = request.into_body();
            read_at_least(&mut body, u64::MAX).await;
            if !close {
                futures_lite::future::pending::<()>().await;
            }
            Err(io::Error::other("the server gave no answer"))
        })
    })
}

/// Starts a peer that accepts connections and never reads from them. A client
/// that writes to one fills the socket buffers and then stalls.
async fn silent_reader() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    drop(spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _peer)) = listener.accept().await {
            held.push(stream);
        }
    }));
    addr
}

/// Starts a front that closes the first accepted connection before a byte
/// crosses it. It carries each later connection to `target`.
async fn dropping_front(target: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    drop(spawn(async move {
        let mut first = true;
        while let Ok((client, _peer)) = listener.accept().await {
            if std::mem::take(&mut first) {
                drop(client);
                continue;
            }
            drop(spawn(async move {
                let Ok(server) = TcpStream::connect("127.0.0.1", target.port()).await else {
                    return;
                };
                let (mut client_reader, mut client_writer) = futures_lite::io::split(client);
                let (mut server_reader, mut server_writer) = futures_lite::io::split(server);
                or(
                    async {
                        let _ =
                            futures_lite::io::copy(&mut client_reader, &mut server_writer).await;
                    },
                    async {
                        let _ =
                            futures_lite::io::copy(&mut server_reader, &mut client_writer).await;
                    },
                )
                .await;
            }));
        }
    }));
    addr
}

/// A streamed `POST` reaches the server complete: its method, its path, its
/// length, and its digest. The test uses three transports:
///
/// - cleartext HTTP/1.1, where the body travels chunked
/// - HTTP/1.1 on TLS
/// - HTTP/2, where the body is larger than the flow-control window
///
/// The fetcher sets no `Content-Type` and no `Expect`.
#[test]
fn a_streamed_post_arrives_intact_over_http1_tls_and_http2() {
    block_on(bounded(async {
        let data = upload_data(4 * 1024 * 1024 + 4097);
        for (transport, tls, protocol) in [
            (Transport::Cleartext, false, Protocol::Http11),
            (tls_transport("http/1.1"), true, Protocol::Http11),
            (tls_transport("h2"), true, Protocol::Http2),
        ] {
            let server = TestServer::start(transport, always(b"accepted")).await;
            let fetcher = Fetcher::new(upload_options(server.url(tls))).await.unwrap();

            let (status, carried, answer) =
                post_streamed(&fetcher, "_ostrya/receive/v1/session", &data).await;
            assert_eq!(status, 200);
            assert_eq!(carried, protocol);
            assert_eq!(answer, b"accepted");

            let seen = server.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].method, "POST");
            assert_eq!(seen[0].path, "/_ostrya/receive/v1/session");
            assert_body(&seen[0], &data);
            assert_eq!(seen[0].header("content-length"), None);
            if protocol == Protocol::Http11 {
                assert_eq!(seen[0].header("transfer-encoding"), Some("chunked"));
            }
            assert_eq!(seen[0].header("content-type"), None);
            assert_eq!(seen[0].header("expect"), None);
        }
    }));
}

/// The body streams. The server reads part of it while the writer still holds
/// it open.
#[test]
fn a_streamed_body_reaches_the_server_before_the_writer_closes_it() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let head = upload_data(512 * 1024);
        let tail = upload_data(1000);
        let (body, mut writer) = UploadBody::channel();
        let written = async {
            writer.write_all(&head).await?;
            writer.flush().await?;
            eventually("the server reads the body before its end", || {
                server.received() >= 256 * 1024
            })
            .await;
            writer.write_all(&tail).await?;
            writer.close().await
        };
        let (uploaded, written) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            written,
        )
        .await;
        written.unwrap();
        assert_eq!(uploaded.unwrap().status(), 200);
        assert_body(&server.seen()[0], &[head, tail].concat());
    }));
}

/// A body given whole declares its length, over HTTP/1.1 and over HTTP/2. An
/// empty `POST` declares a length of zero.
#[test]
fn a_whole_body_declares_its_length() {
    block_on(bounded(async {
        let data = upload_data(100_000);
        for alpn in ["http/1.1", "h2"] {
            let server = TestServer::start(tls_transport(alpn), always(b"accepted")).await;
            let fetcher = Fetcher::new(upload_options(server.url(true)))
                .await
                .unwrap();
            let uploaded = fetcher
                .upload(UploadRequest::path(
                    "objects",
                    UploadBody::bytes(data.clone()),
                ))
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);
            assert_eq!(read_uploaded(uploaded).await, b"accepted");
            let uploaded = fetcher
                .upload(UploadRequest::path("empty", Vec::new().into()))
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);

            let seen = server.seen();
            assert_eq!(seen[0].header("content-length"), Some("100000"));
            assert_eq!(seen[0].header("transfer-encoding"), None);
            assert_body(&seen[0], &data);
            assert_eq!(seen[1].method, "POST");
            assert_eq!(seen[1].header("content-length"), Some("0"));
            assert_body(&seen[1], b"");
        }
    }));
}

/// A streamed `POST` to a cleartext origin goes to the proxy in absolute form,
/// and the proxy forwards the complete body.
#[test]
fn a_streamed_post_travels_through_the_proxy() {
    block_on(bounded(async {
        let origin = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let proxy = TestProxy::start(Tunnel::Open).await;
        let fetcher = Fetcher::new(FetcherOptions {
            proxy: Proxy::Url(proxy.url()),
            ..upload_options(origin.url(false))
        })
        .await
        .unwrap();
        let data = upload_data(1024 * 1024 + 3);

        let (status, protocol, answer) = post_streamed(&fetcher, "objects", &data).await;
        assert_eq!((status, protocol), (200, Protocol::Http11));
        assert_eq!(answer, b"accepted");
        let seen = proxy.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "POST");
        assert_eq!(
            seen[0].target,
            format!("http://localhost:{}/objects", origin.addr.port())
        );
        assert_eq!(origin.seen()[0].method, "POST");
        assert_body(&origin.seen()[0], &data);
    }));
}

/// A streamed `POST` to a TLS origin travels over a `CONNECT` tunnel. In the
/// tunnel, ALPN selects HTTP/1.1 or HTTP/2.
#[test]
fn a_streamed_post_tunnels_through_the_proxy_over_http1_and_http2() {
    block_on(bounded(async {
        let data = upload_data(1024 * 1024 + 5);
        for (alpn, protocol) in [("http/1.1", Protocol::Http11), ("h2", Protocol::Http2)] {
            let origin = TestServer::start(tls_transport(alpn), always(b"accepted")).await;
            let proxy = TestProxy::start(Tunnel::Open).await;
            let fetcher = Fetcher::new(FetcherOptions {
                proxy: Proxy::Url(proxy.url()),
                ..upload_options(origin.url(true))
            })
            .await
            .unwrap();

            let (status, carried, _) = post_streamed(&fetcher, "objects", &data).await;
            assert_eq!((status, carried), (200, protocol));
            let seen = proxy.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].method, "CONNECT");
            assert_eq!(origin.seen()[0].method, "POST");
            assert_body(&origin.seen()[0], &data);
        }
    }));
}

/// A streamed `POST` reaches a cleartext origin and a TLS origin through a
/// `socks5h://` proxy, with the complete body.
#[test]
fn an_upload_reaches_the_origin_through_a_socks_proxy() {
    block_on(bounded(async {
        let data = upload_data(1024 * 1024 + 7);
        for (transport, tls, protocol) in [
            (Transport::Cleartext, false, Protocol::Http11),
            (tls_transport("h2"), true, Protocol::Http2),
        ] {
            let origin = TestServer::start(transport, always(b"accepted")).await;
            let peer = TestSocks::start(Socks::OPEN);
            let fetcher = Fetcher::new(FetcherOptions {
                proxy: Proxy::Url(peer.url()),
                ..upload_options(origin.url(tls))
            })
            .await
            .unwrap();

            let (status, carried, answer) = post_streamed(&fetcher, "objects", &data).await;
            assert_eq!((status, carried), (200, protocol));
            assert_eq!(answer, b"accepted");
            let seen = peer.seen();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].atyp, Some(0x03));
            assert_eq!(seen[0].host, "localhost");
            assert_eq!(origin.seen()[0].method, "POST");
            assert_body(&origin.seen()[0], &data);
        }
    }));
}

/// A bearer token and Basic credentials each reach the server as the
/// `Authorization` header of the upload.
#[test]
fn a_bearer_token_and_basic_credentials_reach_the_server() {
    block_on(bounded(async {
        let server = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let fetcher = Fetcher::new(upload_options(server.url(true)))
            .await
            .unwrap();
        let token = BearerToken {
            token: "abc.DEF-123~+/==".into(),
        };
        let uploaded = fetcher
            .upload(UploadRequest {
                bearer_token: Some(&token),
                ..UploadRequest::path("session", b"hello".to_vec().into())
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        let auth = basic_auth("u", "p");
        fetcher
            .upload(UploadRequest {
                basic_auth: Some(&auth),
                ..UploadRequest::path("session", b"hello".to_vec().into())
            })
            .await
            .unwrap();

        let seen = server.seen();
        assert_eq!(
            seen[0].header("authorization"),
            Some("Bearer abc.DEF-123~+/==")
        );
        // base64("u:p")
        assert_eq!(seen[1].header("authorization"), Some("Basic dTpw"));
    }));
}

/// The fetcher refuses two credentials for one header, and a token outside the
/// token68 syntax, before admission. It opens no connection, and the writer of
/// a streamed body gets a broken pipe.
#[test]
fn an_ambiguous_or_malformed_credential_reaches_no_server() {
    block_on(bounded(async {
        let server = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let fetcher = Fetcher::new(upload_options(server.url(true)))
            .await
            .unwrap();
        let token = BearerToken {
            token: "t0k3n".into(),
        };
        let malformed = BearerToken {
            token: "not a token".into(),
        };
        let auth = basic_auth("u", "p");
        let header = vec![("authorization".to_owned(), "Bearer other".to_owned())];

        let cases: [(UploadRequest<'_>, &str); 4] = [
            (
                UploadRequest {
                    basic_auth: Some(&auth),
                    bearer_token: Some(&token),
                    ..UploadRequest::path("session", Vec::new().into())
                },
                "pass one of them",
            ),
            (
                UploadRequest {
                    bearer_token: Some(&token),
                    headers: &header,
                    ..UploadRequest::path("session", Vec::new().into())
                },
                "pass one of them",
            ),
            (
                UploadRequest {
                    basic_auth: Some(&auth),
                    headers: &header,
                    ..UploadRequest::path("session", Vec::new().into())
                },
                "pass one of them",
            ),
            (
                UploadRequest {
                    bearer_token: Some(&malformed),
                    ..UploadRequest::path("session", Vec::new().into())
                },
                "token68",
            ),
        ];
        for (request, expected) in cases {
            let err = upload_error(&fetcher, request).await;
            assert!(matches!(err, Error::Fetch(_)), "{err}");
            let message = err.to_string();
            assert!(message.contains(expected), "{message}");
            assert!(!message.contains("not a token"), "{message}");
        }

        let (body, mut writer) = UploadBody::channel();
        let err = upload_error(
            &fetcher,
            UploadRequest {
                bearer_token: Some(&malformed),
                ..UploadRequest::path("session", body)
            },
        )
        .await;
        assert!(err.to_string().contains("token68"), "{err}");
        let err = writer.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(server.connections(), 0);
    }));
}

/// The fetcher refuses a credential for a cleartext origin, unless the request
/// allows it.
#[test]
fn an_upload_credential_to_a_cleartext_origin_is_refused_unless_allowed() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let token = BearerToken {
            token: "t0k3n".into(),
        };
        let err = upload_error(
            &fetcher,
            UploadRequest {
                bearer_token: Some(&token),
                ..UploadRequest::path("session", b"hello".to_vec().into())
            },
        )
        .await;
        assert!(err.to_string().contains("cleartext"), "{err}");
        assert_eq!(server.connections(), 0);

        fetcher
            .upload(UploadRequest {
                bearer_token: Some(&token),
                allow_cleartext_credentials: true,
                ..UploadRequest::path("session", b"hello".to_vec().into())
            })
            .await
            .unwrap();
        assert_eq!(
            server.seen()[0].header("authorization"),
            Some("Bearer t0k3n")
        );
    }));
}

/// The fetcher follows a 307 to another origin and sends the body again. The
/// credential stays with the origin that the route named.
#[test]
fn a_followed_upload_redirect_leaves_the_credentials_at_the_named_origin() {
    block_on(bounded(async {
        let hop = TestServer::start(Transport::Cleartext, always(b"landed")).await;
        let location = format!("{}/landed", hop.url(false));
        let named = TestServer::start(
            Transport::Cleartext,
            Arc::new(move |_seen, _count| redirect(307, &location)),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(named.url(false)))
            .await
            .unwrap();
        let token = BearerToken {
            token: "t0k3n".into(),
        };
        let data = upload_data(70_000);

        let uploaded = fetcher
            .upload(UploadRequest {
                bearer_token: Some(&token),
                allow_cleartext_credentials: true,
                ..UploadRequest::path("session", data.clone().into())
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        assert_eq!(uploaded.url(), format!("{}/landed", hop.url(false)));
        assert_eq!(read_uploaded(uploaded).await, b"landed");

        let first = &named.seen()[0];
        assert_eq!(first.header("authorization"), Some("Bearer t0k3n"));
        assert_body(first, &data);
        let second = &hop.seen()[0];
        assert_eq!(second.method, "POST");
        assert_eq!(second.header("authorization"), None);
        assert_body(second, &data);
    }));
}

/// A refused connection sends nothing, so the fetcher tries the upload again.
/// The streamed body arrives complete on the one request that reaches the
/// server.
#[test]
fn a_refused_connection_is_retried_with_the_body_intact() {
    block_on(bounded(async {
        let reserved = reserved_port();
        let port = reserved.port;
        #[cfg(target_os = "macos")]
        drop(reserved);
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 2,
            ..direct_options(format!("http://127.0.0.1:{port}"))
        })
        .await
        .unwrap();
        let late = spawn(async move {
            Timer::after(Duration::from_millis(100)).await;
            TestServer::start_on(
                format!("127.0.0.1:{port}").parse().unwrap(),
                Leaf::Fixture,
                Transport::Cleartext,
                always(b"accepted"),
            )
            .await
        });
        let data = upload_data(300_001);

        let (status, _, answer) = post_streamed(&fetcher, "objects", &data).await;
        assert_eq!(status, 200);
        assert_eq!(answer, b"accepted");
        let server = late.await;
        assert_eq!(server.requests(), 1);
        assert_body(&server.seen()[0], &data);
    }));
}

/// If the first mirror refuses an upload before it is sent, the upload goes to
/// the next mirror.
#[test]
fn an_unsent_upload_moves_on_to_the_next_mirror() {
    block_on(bounded(async {
        let reserved = reserved_port();
        let port = reserved.port;
        let live = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            mirrors: vec![format!("http://127.0.0.1:{port}"), live.url(false)],
            max_retries: 0,
            ..direct_options("unused")
        })
        .await
        .unwrap();
        let data = upload_data(200_000);

        let (body, writer) = UploadBody::channel();
        let (uploaded, written) = upload_streamed(
            &fetcher,
            UploadRequest::path("objects", body),
            writer,
            &data,
        )
        .await;
        written.unwrap();
        let uploaded = uploaded.unwrap();
        assert!(
            uploaded.url().starts_with(&live.url(false)),
            "{}",
            uploaded.url()
        );
        assert_eq!(live.requests(), 1);
        assert_body(&live.seen()[0], &data);
    }));
}

/// A connection that closes before the TLS handshake sends nothing, so the
/// fetcher tries the upload again over a new connection.
#[test]
fn a_tls_handshake_dropped_on_the_first_connection_is_retried() {
    block_on(bounded(async {
        let server = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let front = dropping_front(server.addr).await;
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 1,
            ..upload_options(format!("https://localhost:{}", front.port()))
        })
        .await
        .unwrap();
        let data = upload_data(200_000);

        let (status, protocol, _) = post_streamed(&fetcher, "objects", &data).await;
        assert_eq!((status, protocol), (200, Protocol::Http2));
        assert_eq!(server.connections(), 1);
        assert_eq!(server.requests(), 1);
        assert_body(&server.seen()[0], &data);
    }));
}

/// If the proxy refuses a tunnel with 503, the fetcher tries again, and the
/// upload succeeds on the next round. A 407 refuses the credential, so it is
/// final.
#[test]
fn a_refused_tunnel_is_retried_at_503_and_final_at_407() {
    block_on(bounded(async {
        let origin = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let proxy = TestProxy::start(Tunnel::RefuseFirst(503)).await;
        let fetcher = Fetcher::new(FetcherOptions {
            proxy: Proxy::Url(proxy.url()),
            max_retries: 1,
            ..upload_options(origin.url(true))
        })
        .await
        .unwrap();
        let data = upload_data(100_000);
        let (status, _, _) = post_streamed(&fetcher, "objects", &data).await;
        assert_eq!(status, 200);
        assert_eq!(proxy.requests(), 2);
        assert_eq!(origin.requests(), 1);
        assert_body(&origin.seen()[0], &data);

        let proxy = TestProxy::start(Tunnel::Refuse(407)).await;
        let fetcher = Fetcher::new(FetcherOptions {
            proxy: Proxy::Url(proxy.url()),
            max_retries: 3,
            ..upload_options("https://localhost:1/repo")
        })
        .await
        .unwrap();
        let err = upload_error(&fetcher, UploadRequest::path("objects", Vec::new().into())).await;
        assert!(matches!(err, Error::Fetch(_)), "{err}");
        assert!(err.to_string().contains("407"), "{err}");
        assert_eq!(proxy.requests(), 1);
    }));
}

/// If the rounds end before the request is sent, the upload reports the same
/// error as a fetch. The writer waits through the rounds with no stall window,
/// because nothing took the body. Then it gets a broken pipe.
#[test]
fn retries_that_run_out_before_sending_report_a_fetch_error() {
    block_on(bounded(async {
        let reserved = reserved_port();
        let port = reserved.port;
        let fetcher = Fetcher::new(FetcherOptions {
            progress_timeout: Duration::from_millis(100),
            max_retries: 1,
            ..direct_options(format!("http://127.0.0.1:{port}"))
        })
        .await
        .unwrap();
        let data = upload_data(300_000);
        let (body, writer) = UploadBody::channel();
        let (uploaded, written) = upload_streamed(
            &fetcher,
            UploadRequest::path("objects", body),
            writer,
            &data,
        )
        .await;
        let err = uploaded.unwrap_err();
        assert!(matches!(err, Error::Fetch(_)), "{err}");
        assert!(err.is_unsent());
        assert!(err.to_string().contains("connect to"), "{err}");
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }));
}

/// A writer with a full slot has no stall window while the upload waits for the
/// backoff between rounds. The window starts when the fetcher hands over the
/// request, so the body arrives complete when a round reaches the server.
#[test]
fn a_writer_waiting_through_the_retry_rounds_does_not_time_out() {
    block_on(bounded(async {
        let reserved = reserved_port();
        let port = reserved.port;
        #[cfg(target_os = "macos")]
        drop(reserved);
        let fetcher = Fetcher::new(FetcherOptions {
            progress_timeout: Duration::from_millis(200),
            max_retries: 4,
            ..direct_options(format!("http://127.0.0.1:{port}"))
        })
        .await
        .unwrap();
        let late = spawn(async move {
            Timer::after(Duration::from_millis(600)).await;
            TestServer::start_on(
                format!("127.0.0.1:{port}").parse().unwrap(),
                Leaf::Fixture,
                Transport::Cleartext,
                always(b"accepted"),
            )
            .await
        });
        let data = upload_data(300_000);

        let (status, _, answer) = post_streamed(&fetcher, "objects", &data).await;
        assert_eq!(status, 200);
        assert_eq!(answer, b"accepted");
        let server = late.await;
        assert_eq!(server.requests(), 1);
        assert_body(&server.seen()[0], &data);
    }));
}

/// A writer with a full slot also has no stall window while the upload waits at
/// the admission gate.
#[test]
fn a_writer_waiting_at_the_gate_does_not_time_out() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            progress_timeout: Duration::from_millis(200),
            max_outstanding: 1,
            ..direct_options(server.url(false))
        })
        .await
        .unwrap();
        let Fetched::Body(held) = fetcher.fetch(FetchRequest::path("config")).await.unwrap() else {
            panic!("a 200 carries a body");
        };
        let data = upload_data(300_000);
        let (body, writer) = UploadBody::channel();
        let released = async {
            Timer::after(Duration::from_millis(600)).await;
            drop(held);
        };
        let ((uploaded, written), ()) = futures_lite::future::zip(
            upload_streamed(
                &fetcher,
                UploadRequest::path("objects", body),
                writer,
                &data,
            ),
            released,
        )
        .await;
        written.unwrap();
        assert_eq!(uploaded.unwrap().status(), 200);
        assert_eq!(server.requests(), 2);
        assert_body(&server.seen()[1], &data);
    }));
}

/// If the writer is dropped before the upload hands over its request, the body
/// fails, so the fetcher never sends the request. The upload fails as unsent,
/// and the server sees no request from it.
#[test]
fn a_writer_dropped_before_the_hand_over_sends_nothing() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            max_outstanding: 1,
            ..direct_options(server.url(false))
        })
        .await
        .unwrap();
        let Fetched::Body(held) = fetcher.fetch(FetchRequest::path("config")).await.unwrap() else {
            panic!("a 200 carries a body");
        };
        let (body, mut writer) = UploadBody::channel();
        writer.write_all(&upload_data(1000)).await.unwrap();
        drop(writer);
        let released = async {
            Timer::after(Duration::from_millis(100)).await;
            drop(held);
        };
        let (uploaded, ()) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            released,
        )
        .await;
        let err = uploaded.unwrap_err();
        assert!(matches!(err, Error::Fetch(_)), "{err}");
        assert!(err.is_unsent());
        assert!(err.to_string().contains("dropped"), "{err}");
        assert_eq!(server.requests(), 1);
        assert_eq!(server.seen()[0].method, "GET");
    }));
}

/// The fetch timeout limits an upload that the fetcher never hands over. If a
/// peer takes the connection and never completes the TLS handshake, the upload
/// fails as unsent. The writer then gets a broken pipe.
#[test]
fn the_fetch_timeout_bounds_an_upload_before_the_hand_over() {
    block_on(bounded(async {
        let addr = silent_reader().await;
        let fetcher = Fetcher::new(FetcherOptions {
            fetch_timeout: Some(Duration::from_millis(300)),
            ..upload_options(format!("https://localhost:{}", addr.port()))
        })
        .await
        .unwrap();
        let (body, mut writer) = UploadBody::channel();
        let started = Instant::now();
        let err = upload_error(&fetcher, UploadRequest::path("objects", body)).await;
        assert!(matches!(err, Error::Fetch(_)), "{err}");
        assert!(err.is_unsent());
        assert!(err.to_string().contains("not sent within"), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(10));
        let err = writer.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }));
}

/// A body that the server cuts short was sent in part, so the upload fails as
/// interrupted. The fetcher asks no other round and no other mirror.
#[test]
fn a_body_cut_short_by_the_server_is_not_sent_again() {
    block_on(bounded(async {
        let cutting = TestServer::start_streamed(Transport::Cleartext, cut_after(100 * 1024)).await;
        let live = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            mirrors: vec![cutting.url(false), live.url(false)],
            max_retries: 3,
            ..direct_options("unused")
        })
        .await
        .unwrap();
        let data = upload_data(2 * 1024 * 1024);

        let (body, writer) = UploadBody::channel();
        let (uploaded, _) = upload_streamed(
            &fetcher,
            UploadRequest::path("objects", body),
            writer,
            &data,
        )
        .await;
        let err = uploaded.unwrap_err();
        assert!(
            matches!(&err, Error::UploadInterrupted { url, .. } if url.starts_with(&cutting.url(false))),
            "{err}"
        );
        assert_eq!(cutting.connections(), 1);
        assert_eq!(cutting.requests(), 1);
        assert_eq!(live.connections(), 0);
    }));
}

/// Each status after the full body is the answer for the caller. This includes
/// the statuses that are retryable for a fetch. The fetcher sends one request
/// and asks no other mirror.
#[test]
fn every_status_after_the_full_body_is_the_callers_answer() {
    block_on(bounded(async {
        let data = upload_data(200_000);
        for status in [500, 503, 408, 429, 422, 401] {
            let server = TestServer::start(Transport::Cleartext, always_status(status)).await;
            let live = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
            let fetcher = Fetcher::new(FetcherOptions {
                mirrors: vec![server.url(false), live.url(false)],
                max_retries: 3,
                ..direct_options("unused")
            })
            .await
            .unwrap();
            let (answered, _, _) = post_streamed(&fetcher, "objects", &data).await;
            assert_eq!(answered, status);
            assert_eq!(server.requests(), 1, "{status}");
            assert_body(&server.seen()[0], &data);
            assert_eq!(live.requests(), 0, "{status}");
        }
    }));
}

/// If a server takes the full body and closes with no answer, the outcome is
/// unknown. The upload is interrupted, and the fetcher asks nothing again.
#[test]
fn a_full_body_with_no_answer_is_interrupted() {
    block_on(bounded(async {
        let server =
            TestServer::start_streamed(Transport::Cleartext, no_answer_after_the_body(true)).await;
        let live = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            mirrors: vec![server.url(false), live.url(false)],
            max_retries: 3,
            ..direct_options("unused")
        })
        .await
        .unwrap();
        let err = upload_error(
            &fetcher,
            UploadRequest::path("commit", upload_data(10_000).into()),
        )
        .await;
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert!(!err.is_unsent());
        assert_eq!(server.requests(), 1);
        assert_eq!(live.requests(), 0);
    }));
}

/// The wait for the head starts when the body ends and lasts for the response
/// timeout. After that time, the upload is interrupted. The fetch timeout ends
/// at the hand-over, so a shorter fetch timeout does not cut the wait.
#[test]
fn a_head_that_stalls_past_the_response_timeout_is_interrupted() {
    block_on(bounded(async {
        let server =
            TestServer::start_streamed(Transport::Cleartext, no_answer_after_the_body(false)).await;
        let fetcher = Fetcher::new(FetcherOptions {
            fetch_timeout: Some(Duration::from_millis(150)),
            max_retries: 3,
            ..direct_options(server.url(false))
        })
        .await
        .unwrap();
        let started = Instant::now();
        let err = upload_error(
            &fetcher,
            UploadRequest {
                response_timeout: Some(Duration::from_millis(400)),
                ..UploadRequest::path("commit", upload_data(64 * 1024).into())
            },
        )
        .await;
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert!(err.to_string().contains("no response within"), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!(server.requests(), 1);
    }));
}

/// If the server resets an HTTP/2 stream after part of the body, the upload
/// ends as interrupted, with no other request.
#[test]
fn an_http2_stream_reset_after_part_of_the_body_is_interrupted() {
    block_on(bounded(async {
        let server = TestServer::start_streamed(tls_transport("h2"), cut_after(100 * 1024)).await;
        let live = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let fetcher = Fetcher::new(FetcherOptions {
            mirrors: vec![server.url(true), live.url(true)],
            max_retries: 3,
            ..upload_options("unused")
        })
        .await
        .unwrap();
        let data = upload_data(2 * 1024 * 1024);

        let (body, writer) = UploadBody::channel();
        let (uploaded, _) = upload_streamed(
            &fetcher,
            UploadRequest::path("objects", body),
            writer,
            &data,
        )
        .await;
        let err = uploaded.unwrap_err();
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert_eq!(server.requests(), 1);
        assert_eq!(live.connections(), 0);
    }));
}

/// The fetcher follows a 307 or a 308 for a body given whole. It keeps the
/// method and sends the bytes again. It does not follow a redirect for a
/// streamed body, and it does not follow a 302. The upload delivers each of
/// these as its status.
#[test]
fn an_upload_follows_307_and_308_for_a_whole_body_alone() {
    block_on(bounded(async {
        let data = upload_data(70_000);
        let redirecting = |status: u16| -> Handler {
            Arc::new(move |_seen, count| {
                if count == 1 {
                    redirect(status, "/moved")
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"landed"))
                        .unwrap()
                }
            })
        };
        for status in [307, 308] {
            let server = TestServer::start(Transport::Cleartext, redirecting(status)).await;
            let fetcher = Fetcher::new(direct_options(server.url(false)))
                .await
                .unwrap();
            let uploaded = fetcher
                .upload(UploadRequest::path("objects", data.clone().into()))
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);
            assert_eq!(uploaded.url(), format!("{}/moved", server.url(false)));
            assert_eq!(read_uploaded(uploaded).await, b"landed");
            let seen = server.seen();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[1].method, "POST");
            assert_eq!(seen[1].path, "/moved");
            assert_body(&seen[1], &data);

            let server = TestServer::start(Transport::Cleartext, redirecting(status)).await;
            let fetcher = Fetcher::new(direct_options(server.url(false)))
                .await
                .unwrap();
            let (answered, _, _) = post_streamed(&fetcher, "objects", &data).await;
            assert_eq!(answered, status);
            assert_eq!(server.requests(), 1);
        }

        let server = TestServer::start(Transport::Cleartext, redirecting(302)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let uploaded = fetcher
            .upload(UploadRequest::path("objects", data.clone().into()))
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 302);
        assert_eq!(server.requests(), 1);
    }));
}

/// If the declared length of a 2xx response is more than the cap, the upload
/// fails after its one request.
#[test]
fn a_declared_response_over_the_cap_fails_after_one_request() {
    block_on(bounded(async {
        static LARGE: [u8; 4096] = [b'r'; 4096];
        for status in [200, 201] {
            let server = TestServer::start(
                Transport::Cleartext,
                Arc::new(move |_seen, _count| {
                    Response::builder()
                        .status(status)
                        .body(TestBody::measured(&LARGE))
                        .unwrap()
                }),
            )
            .await;
            let live = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
            let fetcher = Fetcher::new(FetcherOptions {
                mirrors: vec![server.url(false), live.url(false)],
                ..direct_options("unused")
            })
            .await
            .unwrap();
            let err = upload_error(
                &fetcher,
                UploadRequest {
                    max_response: 1024,
                    ..UploadRequest::path("objects", b"hello".to_vec().into())
                },
            )
            .await;
            // The request was sent, so the upload is interrupted, and the
            // message names the cap.
            assert!(
                matches!(&err, Error::UploadInterrupted { message, .. } if message.contains("1024-byte cap")),
                "{err}"
            );
            assert!(!err.is_unsent());
            assert_eq!(server.requests(), 1);
            assert_eq!(live.requests(), 0);
        }
    }));
}

/// An answer other than 2xx keeps its status and headers when its body cannot
/// be delivered: a declared coding, or a declared length over the cap. The
/// body is withheld and reads as empty. The upload is not interrupted, so a
/// caller does not send a refused request again.
#[test]
fn an_error_answer_with_an_undeliverable_body_keeps_its_status() {
    block_on(bounded(async {
        static LARGE: [u8; 4096] = [b'r'; 4096];
        let answers: [(u16, bool); 3] = [(403, true), (404, true), (422, false)];
        for (status, coded) in answers {
            let server = TestServer::start(
                Transport::Cleartext,
                Arc::new(move |_seen, _count| {
                    let mut response = Response::builder()
                        .status(status)
                        .header("x-amz-request-id", "42");
                    if coded {
                        response = response.header("content-encoding", "gzip");
                    }
                    response.body(TestBody::measured(&LARGE)).unwrap()
                }),
            )
            .await;
            let fetcher = Fetcher::new(direct_options(server.url(false)))
                .await
                .unwrap();
            let max_response = if coded { 1 << 20 } else { 1024 };
            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Put,
                    max_response,
                    ..UploadRequest::path("objects", b"hello".to_vec().into())
                })
                .await
                .unwrap_or_else(|err| panic!("{status}: {err}"));
            assert_eq!(uploaded.status(), status);
            assert!(uploaded.body_withheld(), "{status}");
            assert_eq!(uploaded.headers()["x-amz-request-id"], "42");
            assert!(read_uploaded(uploaded).await.is_empty(), "{status}");
            assert_eq!(server.requests(), 1);
        }
    }));
}

/// If a response body grows past the cap while it streams, the read fails, and
/// each later read fails too.
#[test]
fn a_chunked_response_past_the_cap_fails_the_read_and_stays_failed() {
    block_on(bounded(async {
        static LARGE: [u8; 8192] = [b'r'; 8192];
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen, _count| {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(TestBody::chunked(&LARGE, 8))
                    .unwrap()
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let uploaded = fetcher
            .upload(UploadRequest {
                max_response: 1000,
                ..UploadRequest::path("objects", b"hello".to_vec().into())
            })
            .await
            .unwrap();
        let mut body = uploaded.into_body();
        let mut out = Vec::new();
        let err = body.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        let mut more = [0u8; 16];
        let err = body.read(&mut more).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
    }));
}

/// The fetcher refuses a response that declares a coding. The request was sent,
/// so the upload is interrupted, and the message names the coding.
#[test]
fn a_coded_response_to_an_upload_is_refused() {
    block_on(bounded(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen, _count| {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-encoding", "gzip")
                    .body(TestBody::measured(b"squeezed"))
                    .unwrap()
            }),
        )
        .await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let err = upload_error(
            &fetcher,
            UploadRequest::path("objects", b"hello".to_vec().into()),
        )
        .await;
        assert!(
            matches!(&err, Error::UploadInterrupted { message, .. } if message.contains("coding gzip")),
            "{err}"
        );
        assert!(!err.is_unsent());
        assert_eq!(server.requests(), 1);
    }));
}

/// A writer dropped before close fails the body. The upload is interrupted, and
/// the server reads a body that never gets to its end.
#[test]
fn a_writer_dropped_before_close_interrupts_the_upload() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let data = upload_data(200_000);
        let (body, mut writer) = UploadBody::channel();
        let written = async move {
            writer.write_all(&data).await.unwrap();
            writer.flush().await.unwrap();
            drop(writer);
        };
        let (uploaded, ()) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            written,
        )
        .await;
        let err = uploaded.unwrap_err();
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert!(err.to_string().contains("dropped"), "{err}");
        eventually("the server records the request", || server.requests() == 1).await;
        let seen = &server.seen()[0];
        assert!(!seen.body_complete);
        assert!(seen.body_len <= 200_000);
    }));
}

/// If a server never reads, the frame in the slot waits past the stall window.
/// The write fails with a timeout, and the upload is interrupted.
#[test]
fn a_writer_stalls_against_a_server_that_never_reads() {
    block_on(bounded(async {
        let addr = silent_reader().await;
        let fetcher = Fetcher::new(FetcherOptions {
            progress_timeout: Duration::from_millis(300),
            max_retries: 0,
            ..direct_options(format!("http://127.0.0.1:{}", addr.port()))
        })
        .await
        .unwrap();
        let (body, mut writer) = UploadBody::channel();
        // The writer makes the body as it writes it. The socket buffers fill
        // long before the bound of 1 GiB.
        let written = async move {
            let piece = vec![0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                if let Err(err) = writer.write_all(&piece).await {
                    return err;
                }
                total += piece.len() as u64;
                assert!(total < 1 << 30, "the writer never stalled");
            }
        };
        let (uploaded, err) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            written,
        )
        .await;
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let err = uploaded.unwrap_err();
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert!(err.to_string().contains("not taken"), "{err}");
    }));
}

/// When the upload no longer uses the body, a write fails with a broken pipe.
#[test]
fn a_write_after_the_upload_ended_is_a_broken_pipe() {
    block_on(bounded(async {
        let server = TestServer::start_streamed(Transport::Cleartext, cut_after(64 * 1024)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (body, mut writer) = UploadBody::channel();
        // One frame waits in the slot and one in the writer, so the server gets
        // its 64 KiB with no other write.
        writer.write_all(&upload_data(128 * 1024)).await.unwrap();
        let err = upload_error(&fetcher, UploadRequest::path("objects", body)).await;
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        let piece = vec![0u8; 64 * 1024];
        let err = loop {
            if let Err(err) = writer.write_all(&piece).await {
                break err;
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }));
}

/// A `DELETE` reaches the server with no body and no framing headers. The
/// fetcher refuses a `DELETE` that carries a body before admission.
#[test]
fn a_delete_reaches_the_server_with_no_body() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always_status(204)).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let uploaded = fetcher
            .upload(UploadRequest {
                method: UploadMethod::Delete,
                ..UploadRequest::path("_ostrya/receive/v1/session/abc", Vec::new().into())
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 204);
        let seen = &server.seen()[0];
        assert_eq!(seen.method, "DELETE");
        assert_eq!(seen.path, "/_ostrya/receive/v1/session/abc");
        assert_eq!(seen.header("content-length"), None);
        assert_eq!(seen.header("transfer-encoding"), None);
        assert_body(seen, b"");

        for body in [b"x".to_vec().into(), UploadBody::channel().0] {
            let err = upload_error(
                &fetcher,
                UploadRequest {
                    method: UploadMethod::Delete,
                    ..UploadRequest::path("session", body)
                },
            )
            .await;
            assert!(err.to_string().contains("carries a body"), "{err}");
        }
        assert_eq!(server.requests(), 1);
    }));
}

/// An upload takes an HTTP/1.1 connection that became idle a short time ago.
/// Its connection goes back to the pool when its response body ends, so a fetch
/// and the three sequential uploads after it use one connection. Two uploads
/// send a whole body, and one sends a streamed body. HTTP/2 connections are
/// shared.
#[test]
fn sequential_uploads_reuse_one_http1_connection_and_share_http2() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        fetch_bytes(&fetcher, "config").await;
        assert_eq!(server.connections(), 1);
        for _ in 0..2 {
            let uploaded = fetcher
                .upload(UploadRequest::path("objects", b"hello".to_vec().into()))
                .await
                .unwrap();
            assert_eq!(read_uploaded(uploaded).await, b"accepted");
        }
        let (body, writer) = UploadBody::channel();
        let (uploaded, written) = upload_streamed(
            &fetcher,
            UploadRequest::path("objects", body),
            writer,
            &upload_data(300_000),
        )
        .await;
        written.unwrap();
        read_uploaded(uploaded.unwrap()).await;
        assert_eq!(server.requests(), 4);
        assert_eq!(server.connections(), 1);
        // Two fetches in progress at the same time. The pool holds one
        // connection, so the second fetch opens another.
        let first = fetcher.fetch(FetchRequest::path("config")).await.unwrap();
        let second = fetcher.fetch(FetchRequest::path("config")).await.unwrap();
        assert_eq!(server.connections(), 2);
        drop((first, second));

        let server = TestServer::start(tls_transport("h2"), always(b"accepted")).await;
        let fetcher = Fetcher::new(upload_options(server.url(true)))
            .await
            .unwrap();
        fetch_bytes(&fetcher, "config").await;
        for _ in 0..2 {
            let uploaded = fetcher
                .upload(UploadRequest::path("objects", b"hello".to_vec().into()))
                .await
                .unwrap();
            read_uploaded(uploaded).await;
        }
        assert_eq!(server.requests(), 3);
        assert_eq!(server.connections(), 1);
    }));
}

/// A response head that arrives before the end of the request body is an early
/// answer. The connection of that upload does not go back to the pool. This is
/// also true when the writer then ends the body cleanly and the response is
/// read to its end. The next upload opens a new connection.
#[test]
fn an_early_answer_keeps_the_http1_connection_out_of_the_pool() {
    block_on(bounded(async {
        let early: StreamHandler = Arc::new(|request: Request<Incoming>| {
            Box::pin(async move {
                let mut body = request.into_body();
                read_at_least(&mut body, 1024).await;
                // The handler reads the rest of the body after the answer.
                drop(spawn(async move {
                    read_at_least(&mut body, u64::MAX).await;
                }));
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(TestBody::measured(b"early"))
                    .unwrap())
            })
        });
        let server = TestServer::start_streamed(Transport::Cleartext, early).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        let (body, mut writer) = UploadBody::channel();
        let first_part = async {
            writer.write_all(&[7u8; 1024]).await.unwrap();
            writer.flush().await.unwrap();
        };
        let (uploaded, ()) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            first_part,
        )
        .await;
        let uploaded = uploaded.unwrap();
        // The head arrived. Now the body ends cleanly, and the test reads the
        // response to its end.
        writer.write_all(&[7u8; 1024]).await.unwrap();
        writer.close().await.unwrap();
        assert_eq!(read_uploaded(uploaded).await, b"early");
        assert_eq!(server.connections(), 1);
        let (body, mut writer) = UploadBody::channel();
        let (uploaded, ()) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", body)),
            async {
                writer.write_all(&[7u8; 2048]).await.unwrap();
                writer.close().await.unwrap();
            },
        )
        .await;
        read_uploaded(uploaded.unwrap()).await;
        assert_eq!(server.connections(), 2);
    }));
}

/// If an HTTP/1.1 connection is idle for two seconds or more, an upload opens a
/// new connection. The idle connection stays in the pool for a fetch.
#[test]
fn an_upload_does_not_take_a_connection_idle_for_two_seconds() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap();
        fetch_bytes(&fetcher, "config").await;
        Timer::after(Duration::from_millis(2100)).await;
        let uploaded = fetcher
            .upload(UploadRequest::path("objects", b"hello".to_vec().into()))
            .await
            .unwrap();
        read_uploaded(uploaded).await;
        assert_eq!(server.connections(), 2);
        // The fetch takes the connection that the upload did not take.
        fetch_bytes(&fetcher, "config").await;
        assert_eq!(server.connections(), 2);
    }));
}

/// An upload does not use a pooled connection that the server closed while it
/// was idle. The upload uses a new connection and spends no round, so it
/// succeeds with no retry allowed.
#[test]
fn an_upload_does_not_use_an_idle_connection_the_server_closed() {
    block_on(bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        drop(spawn(async move {
            // Each connection carries one exchange. Then the server closes it
            // with no `Connection: close`.
            while let Ok((mut stream, _peer)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = stream.close().await;
            }
        }));
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 0,
            ..direct_options(format!("http://127.0.0.1:{}", addr.port()))
        })
        .await
        .unwrap();
        fetch_bytes(&fetcher, "config").await;
        Timer::after(Duration::from_millis(100)).await;
        let uploaded = fetcher
            .upload(UploadRequest::path("objects", b"hello".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(read_uploaded(uploaded).await, b"ok");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }));
}

/// The response body of an upload holds its admission permit until it ends. Its
/// bytes reach the counters of its handle.
#[test]
fn an_upload_response_holds_its_permit_and_is_counted() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"twelve bytes")).await;
        let counter = Arc::new(AtomicU64::new(0));
        let fetcher = Fetcher::new(FetcherOptions {
            max_outstanding: 1,
            ..direct_options(server.url(false))
        })
        .await
        .unwrap()
        .counted(vec![counter.clone()]);
        let uploaded = fetcher
            .upload(UploadRequest::path("objects", b"hello".to_vec().into()))
            .await
            .unwrap();
        let queued = or(
            async {
                fetch_bytes(&fetcher, "config").await;
                true
            },
            async {
                Timer::after(Duration::from_millis(200)).await;
                false
            },
        )
        .await;
        assert!(
            !queued,
            "a fetch was admitted beside the unread upload body"
        );
        assert_eq!(read_uploaded(uploaded).await, b"twelve bytes");
        assert_eq!(counter.load(Ordering::SeqCst), 12);
        fetch_bytes(&fetcher, "config").await;
    }));
}

/// The handles that `counted` makes from one fetcher share its connection. A
/// handle adds the bytes of its bodies to its own counters, and to no counter
/// of a sibling handle. A clone of a handle has the counters of that handle.
#[test]
fn handles_of_one_fetcher_share_a_connection_and_count_their_own_bodies() {
    block_on(bounded(async {
        for (transport, tls) in [(Transport::Cleartext, false), (tls_transport("h2"), true)] {
            let server = TestServer::start(transport, always(b"twelve bytes")).await;
            let [a, b, c] = [(); 3].map(|()| Arc::new(AtomicU64::new(0)));
            let plain = Fetcher::new(FetcherOptions {
                tls: tls_options(None),
                ..direct_options(server.url(tls))
            })
            .await
            .unwrap();
            let uncounted = plain.counted(vec![]);
            let base = plain.counted(vec![a.clone()]);
            let left = base.counted(vec![b.clone()]);
            let right = base.counted(vec![c.clone()]);
            let left_clone = left.clone();
            let counts = || [&a, &b, &c].map(|counter| counter.load(Ordering::SeqCst));
            for (handle, expected) in [
                (&plain, [0, 0, 0]),
                (&uncounted, [0, 0, 0]),
                (&base, [12, 0, 0]),
                (&left, [24, 12, 0]),
                (&right, [36, 12, 12]),
                (&left_clone, [48, 24, 12]),
            ] {
                let (bytes, _) = fetch_bytes(handle, "config").await;
                assert_eq!(bytes, b"twelve bytes");
                assert_eq!(counts(), expected);
            }
            assert_eq!(server.connections(), 1);
        }
    }));
}

/// A body that fails in transit adds the bytes that arrived to the counters of
/// its handle. The body of the refetch adds its bytes to the same counters. A
/// sibling handle counts none of these bytes.
#[test]
fn a_body_refetched_after_a_cut_reaches_the_counters_of_its_handle() {
    block_on(bounded(async {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        drop(spawn(async move {
            // The first answer declares 16 bytes, sends 8, and closes the
            // connection. Each later answer sends all 16 bytes.
            let mut cut = true;
            while let Ok((mut stream, _peer)) = listener.accept().await {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let answer: &[u8] = if cut {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n01234567"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef"
                };
                cut = false;
                let _ = stream.write_all(answer).await;
                let _ = stream.close().await;
            }
        }));
        let [source, own, sibling] = [(); 3].map(|()| Arc::new(AtomicU64::new(0)));
        let base = Fetcher::new(FetcherOptions {
            max_retries: 1,
            ..direct_options(format!("http://127.0.0.1:{}", addr.port()))
        })
        .await
        .unwrap()
        .counted(vec![source.clone()]);
        let left = base.counted(vec![own.clone()]);
        let _right = base.counted(vec![sibling.clone()]);

        let mut refetch = left.refetching(FetchRequest::path("object"));
        let Fetched::Body(mut body) = refetch.fetch().await.unwrap() else {
            panic!("unexpected 304");
        };
        let mut cut = Vec::new();
        let err = body.read_to_end(&mut cut).await.unwrap_err();
        drop(body);
        assert_eq!(cut, b"01234567");
        refetch.retry(err).await.unwrap();
        let whole = read_body(refetch.fetch().await.unwrap()).await;
        assert_eq!(whole, b"0123456789abcdef");
        // 8 bytes of the cut body and 16 bytes of the refetched body.
        assert_eq!(own.load(Ordering::SeqCst), 24);
        assert_eq!(source.load(Ordering::SeqCst), 24);
        assert_eq!(sibling.load(Ordering::SeqCst), 0);
    }));
}

/// A body that the caller drops before its end adds the bytes that it took
/// from the connection to the counters of its handle. The drop adds no more
/// bytes.
#[test]
fn an_abandoned_body_reaches_the_counters_of_its_handle() {
    block_on(bounded(async {
        let handler: Handler = Arc::new(|_seen, _count| {
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::chunked(&[b'z'; 64 * 1024], 16))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let counter = Arc::new(AtomicU64::new(0));
        let fetcher = Fetcher::new(direct_options(server.url(false)))
            .await
            .unwrap()
            .counted(vec![counter.clone()]);

        let Fetched::Body(mut body) = fetcher.fetch(FetchRequest::path("big")).await.unwrap()
        else {
            panic!("unexpected 304");
        };
        let mut head = [0u8; 16];
        body.read_exact(&mut head).await.unwrap();
        let taken = body.received();
        drop(body);
        assert_eq!(counter.load(Ordering::SeqCst), taken);
        Timer::after(Duration::from_millis(100)).await;
        assert_eq!(counter.load(Ordering::SeqCst), taken);
    }));
}

/// The upload future and its writer can move between threads.
#[test]
fn the_upload_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    block_on(async {
        let fetcher = Fetcher::new(direct_options("http://127.0.0.1:1"))
            .await
            .unwrap();
        let (body, writer) = UploadBody::channel();
        let future = fetcher.upload(UploadRequest::path("objects", body));
        assert_send(&future);
        assert_send(&writer);
    });
}

/// A body given whole travels in frames. The window for the response head
/// starts when hyper takes the last frame. If a server stops reading for longer
/// than the response timeout and then reads the rest at once, it answers within
/// the window.
#[test]
fn a_whole_body_streams_in_frames_before_the_response_window() {
    block_on(bounded(async {
        let data = upload_data(32 * 1024 * 1024);
        let read = Arc::new(AtomicU64::new(0));
        let pausing = {
            let read = read.clone();
            Arc::new(move |request: Request<Incoming>| {
                let read = read.clone();
                Box::pin(async move {
                    let mut body = request.into_body();
                    let first = read_at_least(&mut body, 64 * 1024).await;
                    Timer::after(Duration::from_secs(1)).await;
                    let rest = read_at_least(&mut body, u64::MAX).await;
                    read.store(first + rest, Ordering::SeqCst);
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"accepted"))
                        .unwrap())
                }) as Pin<Box<dyn Future<Output = _> + Send>>
            }) as StreamHandler
        };
        for (transport, tls) in [(Transport::Cleartext, false), (tls_transport("h2"), true)] {
            let server = TestServer::start_streamed(transport, pausing.clone()).await;
            let fetcher = Fetcher::new(FetcherOptions {
                progress_timeout: Duration::from_secs(5),
                ..upload_options(server.url(tls))
            })
            .await
            .unwrap();
            let uploaded = fetcher
                .upload(UploadRequest {
                    response_timeout: Some(Duration::from_millis(300)),
                    ..UploadRequest::path("objects", data.clone().into())
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);
            assert_eq!(read.load(Ordering::SeqCst), data.len() as u64);
            assert_eq!(
                server.seen()[0].header("content-length"),
                Some(data.len().to_string().as_str())
            );
        }
    }));
}

/// An HTTP/2 server that lets one stream open at a time on each connection.
///
/// A request for `/held` gets a response head and a body that never ends, which
/// keeps its stream open. The server reads and records the body of each other
/// request and answers it with a 200. When `cut` is set, the first connection
/// closes.
struct OneStreamServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    cut: Arc<std::sync::atomic::AtomicBool>,
}

impl OneStreamServer {
    async fn start() -> OneStreamServer {
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = OneStreamServer {
            addr,
            seen: Arc::new(Mutex::new(Vec::new())),
            connections: Arc::new(AtomicUsize::new(0)),
            cut: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let acceptor = futures_rustls::TlsAcceptor::from(Arc::new(server_config(
            &["h2"],
            ClientAuth::None,
            Leaf::Fixture,
        )));
        let (seen, connections, cut) = (
            server.seen.clone(),
            server.connections.clone(),
            server.cut.clone(),
        );
        drop(spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let first = connections.fetch_add(1, Ordering::SeqCst) == 0;
                let (acceptor, seen, cut) = (acceptor.clone(), seen.clone(), cut.clone());
                drop(spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |request: Request<Incoming>| {
                        let seen = seen.clone();
                        async move {
                            let mut record = Seen::head(&request);
                            if record.path == "/held" {
                                seen.lock().unwrap().push(record);
                                return Ok::<_, Infallible>(Response::new(TestBody::endless()));
                            }
                            record
                                .read_body(request.into_body(), &AtomicU64::new(0))
                                .await;
                            seen.lock().unwrap().push(record);
                            Ok(Response::new(TestBody::measured(b"accepted")))
                        }
                    });
                    let served = hyper::server::conn::http2::Builder::new(TestExecutor)
                        .max_concurrent_streams(1)
                        .serve_connection(
                            TestIo {
                                inner: tls,
                                scratch: Vec::new(),
                            },
                            service,
                        );
                    or(
                        async {
                            let _ = served.await;
                        },
                        async {
                            while !(first && cut.load(Ordering::SeqCst)) {
                                Timer::after(Duration::from_millis(10)).await;
                            }
                        },
                    )
                    .await;
                }));
            }
        }));
        server
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }
}

/// The stall window limits a body given whole on an HTTP/2 stream that never
/// opens, because the server has no free stream. The connection does not take
/// the first frame, and the upload is interrupted.
#[test]
fn a_whole_body_on_a_stream_that_never_opens_is_bounded() {
    block_on(bounded(async {
        let server = OneStreamServer::start().await;
        let fetcher = Fetcher::new(FetcherOptions {
            progress_timeout: Duration::from_millis(300),
            ..upload_options(server.url())
        })
        .await
        .unwrap();
        let held = fetcher.fetch(FetchRequest::path("held")).await.unwrap();
        let started = Instant::now();
        let err = or(
            upload_error(
                &fetcher,
                UploadRequest::path("objects", upload_data(100_000).into()),
            ),
            async {
                Timer::after(Duration::from_secs(5)).await;
                panic!("the upload waited on a stream that never opened")
            },
        )
        .await;
        assert!(matches!(err, Error::UploadInterrupted { .. }), "{err}");
        assert!(err.to_string().contains("not taken"), "{err}");
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(server.connections.load(Ordering::SeqCst), 1);
        assert_eq!(server.seen.lock().unwrap().len(), 1);
        drop(held);
    }));
}

/// If hyper gives back a request unsent, the request spends a round, and the
/// next round sends it. Here the upload waits in the queue of an HTTP/2
/// connection behind a stream that cannot open. Then the connection closes,
/// hyper returns the queued request, and the next round sends it over a new
/// connection.
#[test]
fn a_request_given_back_unsent_is_sent_on_the_next_round() {
    block_on(bounded(async {
        let server = OneStreamServer::start().await;
        let fetcher = Fetcher::new(FetcherOptions {
            max_retries: 1,
            ..upload_options(server.url())
        })
        .await
        .unwrap();
        let held = fetcher.fetch(FetchRequest::path("held")).await.unwrap();
        // A second fetch waits for a stream to open, so the connection takes no
        // other request from its queue.
        let blocked = spawn({
            let fetcher = fetcher.clone();
            async move {
                let _ = fetcher.fetch(FetchRequest::path("config")).await;
            }
        });
        Timer::after(Duration::from_millis(100)).await;
        let data = upload_data(100_000);
        let cut = async {
            Timer::after(Duration::from_millis(300)).await;
            server.cut.store(true, Ordering::SeqCst);
        };
        let (uploaded, ()) = futures_lite::future::zip(
            fetcher.upload(UploadRequest::path("objects", data.clone().into())),
            cut,
        )
        .await;
        let uploaded = uploaded.unwrap();
        assert_eq!(uploaded.status(), 200);
        assert!(server.connections.load(Ordering::SeqCst) >= 2);
        let seen = server.seen.lock().unwrap().clone();
        let posts = seen
            .iter()
            .filter(|seen| seen.method == "POST")
            .collect::<Vec<_>>();
        assert_eq!(posts.len(), 1);
        assert_body(posts[0], &data);
        drop(held);
        blocked.await;
    }));
}

/// If a server answers before it reads the streamed body and continues to read,
/// it does not get the rest of the body. When the response ends, the body
/// fails, and the writer gets a broken pipe.
#[test]
fn an_early_answer_ends_the_streamed_body() {
    block_on(bounded(async {
        const LIMIT: u64 = 64 * 1024 * 1024;
        for (transport, tls) in [(Transport::Cleartext, false), (tls_transport("h2"), true)] {
            let read = Arc::new(AtomicU64::new(0));
            let early = {
                let read = read.clone();
                Arc::new(move |request: Request<Incoming>| {
                    let read = read.clone();
                    Box::pin(async move {
                        let mut body = request.into_body();
                        drop(spawn(async move {
                            while let Some(Ok(frame)) =
                                std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
                            {
                                if let Ok(data) = frame.into_data() {
                                    read.fetch_add(data.len() as u64, Ordering::SeqCst);
                                }
                            }
                        }));
                        Ok(Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .body(TestBody::measured(b"too large"))
                            .unwrap())
                    }) as Pin<Box<dyn Future<Output = _> + Send>>
                }) as StreamHandler
            };
            let server = TestServer::start_streamed(transport, early).await;
            let fetcher = Fetcher::new(upload_options(server.url(tls))).await.unwrap();
            let (body, mut writer) = UploadBody::channel();
            let answered = async {
                let uploaded = fetcher
                    .upload(UploadRequest::path("objects", body))
                    .await
                    .unwrap();
                assert_eq!(uploaded.status(), 413);
                read_uploaded(uploaded).await
            };
            let written = async move {
                let piece = vec![0u8; 64 * 1024];
                let mut total = 0u64;
                while total < LIMIT {
                    writer.write_all(&piece).await?;
                    total += piece.len() as u64;
                }
                Ok::<_, io::Error>(total)
            };
            let (answer, written) = futures_lite::future::zip(answered, written).await;
            assert_eq!(answer, b"too large");
            let err = written.expect_err("the body was still taken after the answer");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            assert!(read.load(Ordering::SeqCst) < LIMIT);
        }
    }));
}

/// A `POST` whose streamed body is at its end at the hand-over declares a
/// length of zero, over HTTP/1.1 and over HTTP/2.
#[test]
fn an_empty_streamed_post_declares_a_length_of_zero() {
    block_on(bounded(async {
        for (transport, tls) in [(Transport::Cleartext, false), (tls_transport("h2"), true)] {
            let server = TestServer::start(transport, always(b"accepted")).await;
            let fetcher = Fetcher::new(upload_options(server.url(tls))).await.unwrap();
            let (body, writer) = UploadBody::channel();
            let (uploaded, written) =
                upload_streamed(&fetcher, UploadRequest::path("objects", body), writer, b"").await;
            written.unwrap();
            assert_eq!(uploaded.unwrap().status(), 200);
            let seen = &server.seen()[0];
            assert_eq!(seen.header("content-length"), Some("0"));
            assert_eq!(seen.header("transfer-encoding"), None);
            assert_body(seen, b"");
        }
    }));
}

// --- request signing -------------------------------------------------------

/// The body of a request that [`StampSigner`] signed.
#[derive(Clone, Debug, Eq, PartialEq)]
enum SignedBody {
    Empty,
    /// The length and the SHA-256 digest of a body given whole.
    Bytes(u64, [u8; 32]),
    /// The length of a body given whole, and the digest that the caller
    /// gave with it.
    Sha256(u64, [u8; 32]),
    Streamed,
}

/// A request that [`StampSigner`] signed, as the signer got it.
#[derive(Clone, Debug)]
struct Signed {
    method: String,
    authority: String,
    path: String,
    query: Option<String>,
    body: SignedBody,
}

/// A signer that records each request that it signs. Call `n` returns
/// `x-stamp: <n>` and `authorization: Stamp <n>`. If `fail` holds a message,
/// each call records the request and fails with that message.
#[derive(Debug, Default)]
struct StampSigner {
    signed: Mutex<Vec<Signed>>,
    fail: Option<&'static str>,
}

impl StampSigner {
    fn signed(&self) -> Vec<Signed> {
        self.signed.lock().unwrap().clone()
    }
}

impl RequestSigner for StampSigner {
    fn sign(&self, request: &SignRequest<'_>) -> Result<Vec<(String, String)>, Error> {
        let body = match request.payload {
            SignPayload::Empty => SignedBody::Empty,
            SignPayload::Bytes(bytes) => SignedBody::Bytes(bytes.len() as u64, sha256(bytes)),
            SignPayload::Sha256 { bytes, sha256 } => SignedBody::Sha256(bytes.len() as u64, sha256),
            SignPayload::Streamed => SignedBody::Streamed,
            other => panic!("unknown payload {other:?}"),
        };
        let mut signed = self.signed.lock().unwrap();
        signed.push(Signed {
            method: request.method.to_owned(),
            authority: request.authority.to_owned(),
            path: request.path.to_owned(),
            query: request.query.map(str::to_owned),
            body,
        });
        if let Some(message) = self.fail {
            return Err(Error::Fetch(message.to_owned()));
        }
        let n = signed.len();
        Ok(vec![
            ("x-stamp".to_owned(), n.to_string()),
            ("authorization".to_owned(), format!("Stamp {n}")),
        ])
    }
}

/// Returns `options` with `signer` and the permission to sign for a
/// cleartext origin.
fn signing(options: FetcherOptions, signer: &Arc<StampSigner>) -> FetcherOptions {
    FetcherOptions {
        signer: Some(signer.clone()),
        allow_cleartext_credentials: true,
        ..options
    }
}

/// Returns the values of `name` that `seen` carried.
fn values(seen: &Seen, name: &str) -> Vec<String> {
    seen.headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

/// Returns the authority of a request as the server got it: the `Host` header
/// of an HTTP/1.1 request, or the authority of the URI of an HTTP/2 request.
fn wire_authority(seen: &Seen) -> String {
    match seen.target.parse::<hyper::Uri>().unwrap().authority() {
        Some(authority) => authority.as_str().to_owned(),
        None => seen.header("host").unwrap().to_owned(),
    }
}

/// The signer signs each attempt, a retry included, with the method, the
/// authority of the `Host` header, the path, and the query of that attempt.
/// Its headers replace the headers of the same name.
#[test]
fn a_signer_stamps_each_attempt_and_each_retry() {
    block_on(bounded(async {
        let handler: Handler = Arc::new(|_seen, count| {
            if count == 1 {
                return Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(TestBody::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(TestBody::measured(b"signed"))
                .unwrap()
        });
        let server = TestServer::start(Transport::Cleartext, handler).await;
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(server.url(false)), &signer))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "objects/ab/cd.file").await;
        assert_eq!(bytes, b"signed");
        let seen = server.seen();
        assert_eq!(seen.len(), 2);
        let signed = signer.signed();
        assert_eq!(signed.len(), 2);
        for (n, (seen, signed)) in seen.iter().zip(&signed).enumerate() {
            let stamp = n + 1;
            assert_eq!(values(seen, "x-stamp"), [stamp.to_string()]);
            assert_eq!(values(seen, "authorization"), [format!("Stamp {stamp}")]);
            assert_eq!(signed.method, "GET");
            assert_eq!(signed.authority, seen.header("host").unwrap());
            assert_eq!(
                signed.authority,
                format!("localhost:{}", server.addr.port())
            );
            assert_eq!(signed.path, "/objects/ab/cd.file");
            assert_eq!(signed.query, None);
            assert_eq!(signed.body, SignedBody::Empty);
        }

        let headers = vec![("X-Stamp".to_owned(), "caller".to_owned())];
        let fetched = fetcher
            .fetch(FetchRequest {
                headers: &headers,
                ..FetchRequest::path_query("summary", "a=1&b=%2F")
            })
            .await
            .unwrap();
        assert_eq!(read_body(fetched).await, b"signed");
        let seen = &server.seen()[2];
        assert_eq!(seen.target, "/summary?a=1&b=%2F");
        assert_eq!(values(seen, "x-stamp"), ["3"]);
        let signed = &signer.signed()[2];
        assert_eq!(signed.path, "/summary");
        assert_eq!(signed.query.as_deref(), Some("a=1&b=%2F"));
    }));
}

/// The signer gets the bytes of a `PUT` body given whole, no bytes for a
/// streamed body, an empty body for a `DELETE`, and the digest of the caller
/// for a body given with its SHA-256, over HTTP/1.1 and over HTTP/2. The
/// authority is the authority that the request carries.
#[test]
fn a_signer_stamps_put_bytes_delete_and_streamed_over_http1_and_http2() {
    block_on(bounded(async {
        let data = upload_data(70_000);
        let streamed = upload_data(100_001);
        // The signer gets the digest as the caller gave it.
        let digest = [0x5a; 32];
        for alpn in ["http/1.1", "h2"] {
            let server = TestServer::start(tls_transport(alpn), always_status(204)).await;
            let signer = Arc::new(StampSigner::default());
            let fetcher = Fetcher::new(signing(upload_options(server.url(true)), &signer))
                .await
                .unwrap();

            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Put,
                    ..UploadRequest::path("objects/put", data.clone().into())
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 204);

            let (body, writer) = UploadBody::channel();
            let (uploaded, written) = upload_streamed(
                &fetcher,
                UploadRequest {
                    method: UploadMethod::Put,
                    ..UploadRequest::path("objects/streamed", body)
                },
                writer,
                &streamed,
            )
            .await;
            written.unwrap();
            assert_eq!(uploaded.unwrap().status(), 204);

            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Delete,
                    ..UploadRequest::path("objects/put", Vec::new().into())
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 204);

            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Put,
                    ..UploadRequest::path(
                        "objects/digest",
                        UploadBody::bytes_with_sha256(data.clone(), digest),
                    )
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 204);

            let seen = server.seen();
            let signed = signer.signed();
            assert_eq!(seen.len(), 4, "{alpn}");
            assert_eq!(signed.len(), 4, "{alpn}");
            assert_body(&seen[0], &data);
            assert_body(&seen[1], &streamed);
            assert_body(&seen[2], b"");
            assert_body(&seen[3], &data);
            let expected = [
                (
                    "PUT",
                    "/objects/put",
                    SignedBody::Bytes(data.len() as u64, sha256(&data)),
                ),
                ("PUT", "/objects/streamed", SignedBody::Streamed),
                ("DELETE", "/objects/put", SignedBody::Empty),
                (
                    "PUT",
                    "/objects/digest",
                    SignedBody::Sha256(data.len() as u64, digest),
                ),
            ];
            for (n, (method, path, body)) in expected.into_iter().enumerate() {
                assert_eq!(seen[n].method, method, "{alpn}");
                assert_eq!(seen[n].path, path, "{alpn}");
                assert_eq!(values(&seen[n], "x-stamp"), [(n + 1).to_string()]);
                assert_eq!(signed[n].method, method, "{alpn}");
                assert_eq!(signed[n].path, path, "{alpn}");
                assert_eq!(signed[n].query, None, "{alpn}");
                assert_eq!(signed[n].body, body, "{alpn}");
                assert_eq!(signed[n].authority, wire_authority(&seen[n]), "{alpn}");
                assert_eq!(
                    signed[n].authority,
                    format!("localhost:{}", server.addr.port())
                );
            }
        }
    }));
}

/// A hop at another origin gets no signature. A hop back to the named origin
/// in the same attempt gets none either. The same applies to a `PUT` that
/// follows a 307.
#[test]
fn a_cross_origin_hop_carries_no_signature() {
    block_on(bounded(async {
        let named_url = Arc::new(Mutex::new(String::new()));
        let back = named_url.clone();
        let hop = TestServer::start(
            Transport::Cleartext,
            Arc::new(move |_seen, _count| redirect(302, &format!("{}/back", back.lock().unwrap()))),
        )
        .await;
        let named = TestServer::start(
            Transport::Cleartext,
            redirect_once(format!("{}/hopped", hop.url(false)), b"back home"),
        )
        .await;
        *named_url.lock().unwrap() = named.url(false);
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(named.url(false)), &signer))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"back home");
        assert_eq!(signer.signed().len(), 1);
        let first = &named.seen()[0];
        assert_eq!(values(first, "x-stamp"), ["1"]);
        assert_eq!(values(first, "authorization"), ["Stamp 1"]);
        let hopped = &hop.seen()[0];
        assert_eq!(hopped.path, "/hopped");
        assert_eq!(hopped.header("x-stamp"), None);
        assert_eq!(hopped.header("authorization"), None);
        let back = &named.seen()[1];
        assert_eq!(back.path, "/back");
        assert_eq!(back.header("x-stamp"), None);
        assert_eq!(back.header("authorization"), None);

        let landing = TestServer::start(Transport::Cleartext, always(b"landed")).await;
        let location = format!("{}/landed", landing.url(false));
        let named = TestServer::start(
            Transport::Cleartext,
            Arc::new(move |_seen, _count| redirect(307, &location)),
        )
        .await;
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(named.url(false)), &signer))
            .await
            .unwrap();
        let data = upload_data(70_000);
        let uploaded = fetcher
            .upload(UploadRequest {
                method: UploadMethod::Put,
                ..UploadRequest::path("objects/put", data.clone().into())
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        assert_eq!(signer.signed().len(), 1);
        assert_eq!(values(&named.seen()[0], "x-stamp"), ["1"]);
        let landed = &landing.seen()[0];
        assert_eq!(landed.method, "PUT");
        assert_eq!(landed.header("x-stamp"), None);
        assert_eq!(landed.header("authorization"), None);
        assert_body(landed, &data);
    }));
}

/// A redirect hop at the named origin is signed again, with its own path and
/// query.
#[test]
fn a_same_origin_redirect_is_signed_again() {
    block_on(bounded(async {
        let server = TestServer::start(
            Transport::Cleartext,
            redirect_once("/moved?b=2".to_owned(), b"moved"),
        )
        .await;
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(server.url(false)), &signer))
            .await
            .unwrap();

        let (bytes, _) = fetch_bytes(&fetcher, "first").await;
        assert_eq!(bytes, b"moved");
        let signed = signer.signed();
        assert_eq!(signed.len(), 2);
        assert_eq!(signed[0].path, "/first");
        assert_eq!(signed[0].query, None);
        assert_eq!(signed[1].path, "/moved");
        assert_eq!(signed[1].query.as_deref(), Some("b=2"));
        let seen = server.seen();
        assert_eq!(values(&seen[0], "x-stamp"), ["1"]);
        assert_eq!(values(&seen[1], "x-stamp"), ["2"]);
    }));
}

/// A `PUT` that follows a 307 at the named origin is signed again, with the
/// digest that the caller gave with the body.
#[test]
fn a_same_origin_upload_redirect_signs_the_digest_again() {
    block_on(bounded(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen, count| {
                if count == 1 {
                    redirect(307, "/moved")
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"landed"))
                        .unwrap()
                }
            }),
        )
        .await;
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(server.url(false)), &signer))
            .await
            .unwrap();
        let data = upload_data(70_000);
        let digest = sha256(&data);
        let uploaded = fetcher
            .upload(UploadRequest {
                method: UploadMethod::Put,
                ..UploadRequest::path(
                    "objects",
                    UploadBody::bytes_with_sha256(data.clone(), digest),
                )
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status(), 200);
        assert_eq!(read_uploaded(uploaded).await, b"landed");
        let signed = signer.signed();
        assert_eq!(signed.len(), 2);
        assert_eq!(signed[0].path, "/objects");
        assert_eq!(signed[1].path, "/moved");
        for signed in &signed {
            assert_eq!(signed.method, "PUT");
            assert_eq!(signed.body, SignedBody::Sha256(data.len() as u64, digest));
        }
        let seen = server.seen();
        assert_eq!(values(&seen[0], "x-stamp"), ["1"]);
        assert_eq!(values(&seen[1], "x-stamp"), ["2"]);
        assert_body(&seen[0], &data);
        assert_body(&seen[1], &data);
    }));
}

/// An error of the signer ends the request with that error. The request
/// reaches no server, and the fetcher tries no other mirror and no other
/// round. An upload that fails this way is unsent.
#[test]
fn a_signer_error_fails_the_request_without_a_retry() {
    block_on(bounded(async {
        let first = TestServer::start(Transport::Cleartext, always(b"first")).await;
        let second = TestServer::start(Transport::Cleartext, always(b"second")).await;
        let signer = Arc::new(StampSigner {
            fail: Some("the signing key is locked"),
            ..StampSigner::default()
        });
        let options = FetcherOptions {
            mirrors: vec![first.url(false), second.url(false)],
            max_retries: 3,
            ..direct_options("unused")
        };
        let fetcher = Fetcher::new(signing(options, &signer)).await.unwrap();

        let err = fetch_error(&fetcher, "config").await;
        assert!(
            matches!(&err, Error::Fetch(message) if message == "the signing key is locked"),
            "{err}"
        );
        assert_eq!(signer.signed().len(), 1);

        let err = upload_error(
            &fetcher,
            UploadRequest {
                method: UploadMethod::Put,
                ..UploadRequest::path("objects/put", upload_data(1000).into())
            },
        )
        .await;
        assert!(
            matches!(&err, Error::Fetch(message) if message == "the signing key is locked"),
            "{err}"
        );
        assert!(err.is_unsent());
        assert_eq!(signer.signed().len(), 2);
        assert_eq!(first.requests(), 0);
        assert_eq!(second.requests(), 0);
    }));
}

/// A signer that fails call number `fail_on` and passes each other call to
/// `stamp`.
#[derive(Debug, Default)]
struct FailOnSigner {
    calls: AtomicUsize,
    fail_on: usize,
    stamp: StampSigner,
}

impl FailOnSigner {
    fn new(fail_on: usize) -> FailOnSigner {
        FailOnSigner {
            fail_on,
            ..FailOnSigner::default()
        }
    }
}

impl RequestSigner for FailOnSigner {
    fn sign(&self, request: &SignRequest<'_>) -> Result<Vec<(String, String)>, Error> {
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_on {
            return Err(Error::Fetch("the signing key is locked".to_owned()));
        }
        self.stamp.sign(request)
    }
}

/// Returns the options of a fetcher at `url` with `signer` and the
/// permission to sign for a cleartext origin.
fn failing_on(url: impl Into<String>, signer: &Arc<FailOnSigner>) -> FetcherOptions {
    FetcherOptions {
        signer: Some(signer.clone()),
        allow_cleartext_credentials: true,
        ..direct_options(url)
    }
}

/// A fetcher with a signer refuses a credential of a request before
/// admission: basic-auth credentials, a bearer token, or an `Authorization`
/// header. The signer is not called, and no request reaches the server.
#[test]
fn a_request_credential_beside_a_signer_is_refused() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"unused")).await;
        let signer = Arc::new(StampSigner::default());
        let fetcher = Fetcher::new(signing(direct_options(server.url(false)), &signer))
            .await
            .unwrap();
        let auth = basic_auth("u", "p");
        let token = BearerToken {
            token: "t0k3n".into(),
        };
        let header = vec![("Authorization".to_owned(), "Basic dTpw".to_owned())];
        let refused = |err: &Error, other: &str| {
            assert!(
                matches!(err, Error::Fetch(message)
                    if message.contains("request signer")
                        && message.contains(other)
                        && message.contains("pass one of them")),
                "{err}"
            );
            assert!(err.is_unsent());
        };

        for (request, other) in [
            (
                FetchRequest {
                    basic_auth: Some(&auth),
                    ..FetchRequest::path("config")
                },
                "basic-auth credentials",
            ),
            (
                FetchRequest {
                    headers: &header,
                    ..FetchRequest::path("config")
                },
                "an authorization header",
            ),
        ] {
            let Err(err) = fetcher.fetch(request).await else {
                panic!("the fetch was expected to fail");
            };
            refused(&err, other);
        }

        for (request, other) in [
            (
                UploadRequest {
                    basic_auth: Some(&auth),
                    ..UploadRequest::path("objects", b"hello".to_vec().into())
                },
                "basic-auth credentials",
            ),
            (
                UploadRequest {
                    bearer_token: Some(&token),
                    ..UploadRequest::path("objects", b"hello".to_vec().into())
                },
                "a bearer token",
            ),
            (
                UploadRequest {
                    headers: &header,
                    method: UploadMethod::Put,
                    ..UploadRequest::path("objects", b"hello".to_vec().into())
                },
                "an authorization header",
            ),
        ] {
            refused(&upload_error(&fetcher, request).await, other);
        }

        assert!(signer.signed().is_empty());
        assert_eq!(server.requests(), 0);
        assert_eq!(server.connections(), 0);
    }));
}

/// A header of the signer replaces a header of the same name that the fetcher
/// sets for each request. One value reaches the wire.
#[test]
fn a_signer_header_replaces_a_fetcher_header_of_the_same_name() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"signed")).await;
        let signer = Arc::new(StampSigner::default());
        let options = FetcherOptions {
            headers: vec![
                ("X-Stamp".to_owned(), "fetcher".to_owned()),
                ("X-Trace".to_owned(), "kept".to_owned()),
            ],
            ..direct_options(server.url(false))
        };
        let fetcher = Fetcher::new(signing(options, &signer)).await.unwrap();

        fetch_bytes(&fetcher, "config").await;
        let uploaded = fetcher
            .upload(UploadRequest {
                method: UploadMethod::Put,
                ..UploadRequest::path("objects", b"hello".to_vec().into())
            })
            .await
            .unwrap();
        read_uploaded(uploaded).await;

        let seen = server.seen();
        assert_eq!(seen.len(), 2);
        for (n, seen) in seen.iter().enumerate() {
            assert_eq!(values(seen, "x-stamp"), [(n + 1).to_string()]);
            assert_eq!(values(seen, "x-trace"), ["kept"]);
        }
    }));
}

/// An error of the signer leaves the HTTP/1.1 connection that the request
/// took unused, and the connection goes back to the pool. The next fetch, and
/// the next upload, send their requests over it.
#[test]
fn a_signer_error_returns_the_http1_connection_to_the_pool() {
    block_on(bounded(async {
        let server = TestServer::start(Transport::Cleartext, always(b"pooled")).await;
        let signer = Arc::new(FailOnSigner::new(1));
        let fetcher = Fetcher::new(failing_on(server.url(false), &signer))
            .await
            .unwrap();
        let err = fetch_error(&fetcher, "config").await;
        assert!(
            matches!(&err, Error::Fetch(message) if message == "the signing key is locked"),
            "{err}"
        );
        let (bytes, _) = fetch_bytes(&fetcher, "config").await;
        assert_eq!(bytes, b"pooled");
        assert_eq!(server.requests(), 1);
        assert_eq!(server.connections(), 1);

        let server = TestServer::start(Transport::Cleartext, always(b"pooled")).await;
        let signer = Arc::new(FailOnSigner::new(1));
        let fetcher = Fetcher::new(failing_on(server.url(false), &signer))
            .await
            .unwrap();
        let request = || UploadRequest {
            method: UploadMethod::Put,
            ..UploadRequest::path("objects", b"hello".to_vec().into())
        };
        let err = upload_error(&fetcher, request()).await;
        assert!(
            matches!(&err, Error::Fetch(message) if message == "the signing key is locked"),
            "{err}"
        );
        assert!(err.is_unsent());
        let uploaded = fetcher.upload(request()).await.unwrap();
        assert_eq!(read_uploaded(uploaded).await, b"pooled");
        assert_eq!(server.requests(), 1);
        assert_eq!(server.connections(), 1);
    }));
}

/// An error of the signer on a redirect hop of an upload comes after the
/// first hop sent the request. So it fails the upload with
/// [`Error::UploadInterrupted`] for the URL of that hop.
#[test]
fn a_signer_error_on_an_upload_redirect_hop_interrupts_the_upload() {
    block_on(bounded(async {
        let server = TestServer::start(
            Transport::Cleartext,
            Arc::new(|_seen, count| {
                if count == 1 {
                    redirect(307, "/moved")
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(TestBody::measured(b"landed"))
                        .unwrap()
                }
            }),
        )
        .await;
        let signer = Arc::new(FailOnSigner::new(2));
        let fetcher = Fetcher::new(failing_on(server.url(false), &signer))
            .await
            .unwrap();
        let err = upload_error(
            &fetcher,
            UploadRequest {
                method: UploadMethod::Put,
                ..UploadRequest::path("objects", upload_data(1000).into())
            },
        )
        .await;
        let moved = format!("{}/moved", server.url(false));
        assert!(
            matches!(&err, Error::UploadInterrupted { url, message }
                if *url == moved && message.contains("the signing key is locked")),
            "{err}"
        );
        assert!(!err.is_unsent());
        let seen = server.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(values(&seen[0], "x-stamp"), ["1"]);
    }));
}

/// A `PUT` of a body given whole declares its length, over cleartext, over
/// HTTP/1.1, and over HTTP/2. An empty `PUT` declares a length of zero.
#[test]
fn a_put_declares_its_length_over_http1_and_http2() {
    block_on(bounded(async {
        let data = upload_data(100_000);
        for (transport, tls) in [
            (Transport::Cleartext, false),
            (tls_transport("http/1.1"), true),
            (tls_transport("h2"), true),
        ] {
            let server = TestServer::start(transport, always(b"accepted")).await;
            let fetcher = Fetcher::new(upload_options(server.url(tls))).await.unwrap();
            for body in [data.clone(), Vec::new()] {
                let uploaded = fetcher
                    .upload(UploadRequest {
                        method: UploadMethod::Put,
                        ..UploadRequest::path("objects", body.into())
                    })
                    .await
                    .unwrap();
                assert_eq!(uploaded.status(), 200);
                assert_eq!(read_uploaded(uploaded).await, b"accepted");
            }

            let seen = server.seen();
            assert_eq!(seen[0].method, "PUT");
            assert_eq!(seen[0].header("content-length"), Some("100000"));
            assert_eq!(seen[0].header("transfer-encoding"), None);
            assert_body(&seen[0], &data);
            assert_eq!(seen[1].method, "PUT");
            assert_eq!(seen[1].header("content-length"), Some("0"));
            assert_eq!(seen[1].header("transfer-encoding"), None);
            assert_body(&seen[1], b"");
        }
    }));
}

/// A `PUT` of a body given whole follows a 307 or a 308. It keeps the method
/// and sends the bytes again.
#[test]
fn a_put_follows_307_and_308_for_a_whole_body() {
    block_on(bounded(async {
        let data = upload_data(70_000);
        for status in [307, 308] {
            let server = TestServer::start(
                Transport::Cleartext,
                Arc::new(move |_seen, count| {
                    if count == 1 {
                        redirect(status, "/moved")
                    } else {
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(TestBody::measured(b"landed"))
                            .unwrap()
                    }
                }),
            )
            .await;
            let fetcher = Fetcher::new(direct_options(server.url(false)))
                .await
                .unwrap();
            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Put,
                    ..UploadRequest::path("objects", data.clone().into())
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);
            assert_eq!(uploaded.url(), format!("{}/moved", server.url(false)));
            assert_eq!(read_uploaded(uploaded).await, b"landed");
            let seen = server.seen();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].method, "PUT");
            assert_body(&seen[0], &data);
            assert_eq!(seen[1].method, "PUT");
            assert_eq!(seen[1].path, "/moved");
            assert_body(&seen[1], &data);
        }
    }));
}

/// The copy of a body of bytes sends the same bytes in a second request. A
/// streamed body has no copy.
#[test]
fn a_cloned_body_sends_the_same_bytes() {
    block_on(bounded(async {
        let data = upload_data(100_000);
        let server = TestServer::start(Transport::Cleartext, always(b"accepted")).await;
        let fetcher = Fetcher::new(upload_options(server.url(false)))
            .await
            .unwrap();
        let body = UploadBody::bytes(data.clone());
        let copy = body.try_clone().unwrap();
        for body in [body, copy] {
            let uploaded = fetcher
                .upload(UploadRequest {
                    method: UploadMethod::Put,
                    ..UploadRequest::path("objects", body)
                })
                .await
                .unwrap();
            assert_eq!(uploaded.status(), 200);
            assert_eq!(read_uploaded(uploaded).await, b"accepted");
        }
        let seen = server.seen();
        assert_body(&seen[0], &data);
        assert_body(&seen[1], &data);
        let (channel, _writer) = UploadBody::channel();
        assert!(channel.try_clone().is_none());
    }));
}
