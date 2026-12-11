//! The HTTP transport of a push against `ostrya_server` in this process.
//! The tests cover:
//!
//! - each authentication method over HTTPS, with an endpoint built in memory
//! - a trust setting that verifies no certificate chain
//! - a credential over plain HTTP
//! - the tree push and its repeat
//! - the push of a repository
//! - the object streams of a session, through a proxy that counts them
//! - a commit whose response is lost or refused
//! - a source that fails
//! - an object whose bytes do not hash to its name
//!
//! The module `cli` runs `ostrya push` and `ostrya push-tree` against
//! `ostrya serve`. It checks the receiving repository with the `ostree`
//! command.

#![cfg(all(feature = "serve", feature = "push"))]

#[path = "../../ostrya/tests/common/socks.rs"]
mod socks;

use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use ostrya::endpoint::EndpointOverrides;
use ostrya::fetch::{BasicAuth, BearerToken, ClientIdentity, FetcherOptions, Proxy, TrustRoots};
use ostrya::remote::tree::{ScanOptions, TreeModel};
use ostrya::remote::{
    BoxFuture, Compression, Encoding, Endpoint, Error, ObjectData, ObjectSource, PushOutcome,
    PushSession, SessionOptions, TreePushOptions, push_tree,
};
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, MutableTree,
    ObjectName, ObjectType, ReceivePolicies, Ref, Repo, RepoMode, RepoPushOptions, Value,
};
use ostrya_rt::block_on;
use ostrya_server::{ServeOptions, ServerTls};

const ALICE: &str = "alice-token";
const BOB: &str = "bob-token";

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ostrya-push-http-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TmpDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tls")
        .join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

// ---------------------------------------------------------------------------
// Trees and repositories.
// ---------------------------------------------------------------------------

/// A tree under `base/name` of `files` files of `size` bytes each, in two
/// directories. The bytes come from a fixed generator, so no two files are
/// equal and no file compresses.
fn tree(base: &Path, name: &str, files: usize, size: usize) -> PathBuf {
    let root = base.join(name);
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(root.join("b")).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..files {
        let mut bytes = Vec::with_capacity(size);
        while bytes.len() < size {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(size);
        let dir = if i % 2 == 0 { "a" } else { "b" };
        std::fs::write(root.join(dir).join(format!("file-{i}")), bytes).unwrap();
    }
    root
}

/// A new `archive` repository at `base/name`.
fn repo(base: &Path, name: &str) -> Repo {
    block_on(Repo::create(
        &base.join(name),
        CreateOptions::new(RepoMode::Archive),
    ))
    .unwrap()
}

async fn tip(repo: &Repo, name: &str) -> Option<Checksum> {
    repo.resolve_rev(name, true).await.unwrap()
}

/// The staging directories left under `tmp/` of `repo`.
fn staging_entries(repo: &Repo) -> Vec<String> {
    std::fs::read_dir(repo.path().join("tmp"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("staging-"))
        .collect()
}

/// Wait until `done` holds, and fail the test after 30 seconds.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < deadline, "{what} did not happen");
        ostrya_rt::Timer::after(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------
// Futures.
// ---------------------------------------------------------------------------

/// Run `a` and `b` together, and give the output of the first that ends.
async fn race<T>(a: impl Future<Output = T>, b: impl Future<Output = T>) -> T {
    let mut a = pin!(a);
    let mut b = pin!(b);
    std::future::poll_fn(|cx| match a.as_mut().poll(cx) {
        Poll::Ready(v) => Poll::Ready(v),
        Poll::Pending => b.as_mut().poll(cx),
    })
    .await
}

/// Run `a` and `b` together, and give both outputs.
async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut from_a, mut from_b) = (None, None);
    std::future::poll_fn(|cx| {
        if from_a.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            from_a = Some(v);
        }
        if from_b.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            from_b = Some(v);
        }
        match (from_a.take(), from_b.take()) {
            (Some(x), Some(y)) => Poll::Ready((x, y)),
            (x, y) => {
                from_a = x;
                from_b = y;
                Poll::Pending
            }
        }
    })
    .await
}

// ---------------------------------------------------------------------------
// The server and the client.
// ---------------------------------------------------------------------------

/// A client group that lets each request with no credential write a commit
/// to each ref as a fast-forward.
const ANONYMOUS_PUSH: &str = "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=wc:**\n";

/// Writes the client groups `groups` into the config of `repo`, in place of
/// the groups of an earlier call, and returns their policies. The open
/// repository keeps the config that it read.
fn policies(repo: &Repo, groups: &str) -> Arc<ReceivePolicies> {
    let config = repo.path().join("config");
    let text = std::fs::read_to_string(&config).unwrap();
    let mut text = match text.find("[ex-ostrya client ") {
        Some(i) => text[..i].to_owned(),
        None => text,
    };
    text.push_str(groups);
    std::fs::write(&config, text).unwrap();
    block_on(async {
        let repo = Repo::open(repo.path()).await.unwrap();
        Arc::new(ReceivePolicies::from_config(&repo).await.unwrap())
    })
}

/// The options of a plain HTTP server over `repo` on a port the kernel
/// chooses, with the client groups `groups`.
fn serve_options_with(repo: &Repo, groups: &str) -> ServeOptions {
    let mut opts = ServeOptions::default();
    opts.listen = vec!["127.0.0.1:0".parse().unwrap()];
    opts.receive = Some(policies(repo, groups));
    opts
}

/// [`serve_options_with`] with the group of anonymous push.
fn serve_options(repo: &Repo) -> ServeOptions {
    serve_options_with(repo, ANONYMOUS_PUSH)
}

/// Sets the server TLS files of the fixtures on `opts`, with the fixture CA
/// as the client CA.
fn with_tls(opts: &mut ServeOptions) {
    opts.tls = Some(ServerTls {
        cert_chain_pem: read_fixture("server.pem"),
        key_pem: read_fixture("server.key.pem"),
        key_passphrase: None,
    });
    opts.client_ca_pem = Some(read_fixture("ca.pem"));
}

/// A client group with the bearer token `ALICE`, the Basic credential of
/// `bob` with the password `BOB`, and the fixture client certificate by its
/// subject CN.
fn credential_groups() -> String {
    let digest = |token: &str| Checksum::sha256(token.as_bytes()).to_hex();
    format!(
        "[ex-ostrya client \"builders\"]\n\
         auth=token-sha256:{};basic-sha256:bob:{};tls:ostrya test\nallow=wc:**\n",
        digest(ALICE),
        digest(BOB),
    )
}

/// Run `test` with the address of a server over `repo`, then drop the
/// server.
fn with_server<F, Fut>(repo: Repo, opts: ServeOptions, test: F)
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = ()>,
{
    block_on(async {
        let server = ostrya_server::bind(repo, opts).await.unwrap();
        let addr = server.local_addrs()[0];
        race(
            async {
                server.run().await.unwrap();
                unreachable!("the server runs until it is dropped");
            },
            test(addr),
        )
        .await
    });
}

/// The options of an HTTP client that reaches `url` directly, whatever proxy
/// the environment names.
fn direct(url: &str) -> FetcherOptions {
    let mut http = FetcherOptions::new(url);
    http.proxy = Proxy::None;
    http
}

/// The endpoint of `url` with the options of [`direct`].
fn endpoint(url: &str) -> Endpoint {
    Endpoint::Http(direct(url))
}

/// The options of [`direct`] that trust the fixture CA alone.
fn fixture_ca(url: &str) -> FetcherOptions {
    let mut http = direct(url);
    http.tls.roots = TrustRoots::Pem(read_fixture("ca.pem"));
    http
}

fn tree_options(branch: &str, timestamp: u64) -> TreePushOptions {
    TreePushOptions {
        onto: ostrya::Ref::local(branch),
        timestamp: Some(timestamp),
        ..Default::default()
    }
}

async fn push(
    endpoint: Endpoint,
    root: &Path,
    branch: &str,
) -> ostrya::remote::Result<PushOutcome> {
    push_tree(endpoint, root, tree_options(branch, 1_700_000_000)).await
}

/// The commit of `outcome`, which set the ref `name` of `server`.
async fn assert_pushed(server: &Repo, name: &str, outcome: &PushOutcome) {
    let commit = outcome.commit.unwrap();
    assert_eq!(outcome.refs.len(), 1);
    assert_eq!(outcome.refs[0].name, name);
    assert_eq!(outcome.refs[0].new, Some(commit));
    assert_eq!(tip(server, name).await, Some(commit));
}

// ---------------------------------------------------------------------------
// A proxy that counts the requests in flight.
// ---------------------------------------------------------------------------

const OTHER: u8 = 0;
const OBJECTS: u8 = 1;
const COMMIT: u8 = 2;

/// What the proxy does to the response to a `commit` request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommitResponse {
    /// It forwards the response.
    Forward,
    /// It closes the connection to the client at the start of the response.
    Drop,
    /// It adds `Content-Encoding: gzip` to the head of the response, which
    /// the client refuses after it sent the request.
    Gzip,
}

/// What the proxy saw.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: AtomicUsize,
    /// The `objects` requests whose response did not start yet.
    objects_in_flight: AtomicUsize,
    /// The most `objects` requests in flight at one time.
    max_objects: AtomicUsize,
    objects: AtomicUsize,
    commits: AtomicUsize,
    /// The body of each response to an `objects` request.
    objects_responses: Mutex<Vec<Vec<u8>>>,
}

/// A plain TCP proxy to a server. It reads the HTTP/1.1 messages on each
/// connection. If the client sends several requests over one connection, the
/// proxy counts each of them.
struct CountingProxy {
    url: String,
    seen: Arc<Seen>,
}

impl CountingProxy {
    fn start(target: SocketAddr, commit: CommitResponse) -> CountingProxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let seen = Arc::new(Seen::default());
        let shared = Arc::clone(&seen);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { return };
                let Ok(server) = TcpStream::connect(target) else {
                    return;
                };
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let seen = Arc::clone(&shared);
                std::thread::spawn(move || relay(client, server, seen, commit));
            }
        });
        CountingProxy { url, seen }
    }

    fn max_objects(&self) -> usize {
        self.seen.max_objects.load(Ordering::SeqCst)
    }
}

/// Read the head of one HTTP/1.1 message: the lines up to the empty line.
/// Give `None` at the end of the stream.
fn read_head(input: &mut BufReader<TcpStream>) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        match input.read_until(b'\n', &mut head) {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if &head[start..] == b"\r\n" {
            return Some(head);
        }
    }
}

/// The value of the header `name` in `head`, in lower case.
fn header(head: &[u8], name: &str) -> Option<String> {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_ascii_lowercase())
        })
}

/// Copy the body that `head` frames from `input` to `output`: a
/// `Content-Length` body, a chunked body, or no body. If `keep` is set, give
/// the bytes of the body. If the copy fails, give `None`.
fn copy_body(
    head: &[u8],
    no_body: bool,
    input: &mut BufReader<TcpStream>,
    output: &mut TcpStream,
    keep: bool,
) -> Option<Vec<u8>> {
    let mut kept = Vec::new();
    let mut copy = |n: usize, input: &mut BufReader<TcpStream>, output: &mut TcpStream| {
        let mut bytes = vec![0u8; n];
        input.read_exact(&mut bytes).ok()?;
        output.write_all(&bytes).ok()?;
        if keep {
            kept.extend_from_slice(&bytes);
        }
        Some(())
    };
    if no_body {
        return Some(kept);
    }
    if header(head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        loop {
            let mut line = Vec::new();
            input.read_until(b'\n', &mut line).ok()?;
            output.write_all(&line).ok()?;
            let text = String::from_utf8_lossy(&line);
            let size = usize::from_str_radix(text.trim().split(';').next()?, 16).ok()?;
            if size == 0 {
                // The trailers, up to the empty line.
                loop {
                    let mut line = Vec::new();
                    input.read_until(b'\n', &mut line).ok()?;
                    output.write_all(&line).ok()?;
                    if line == b"\r\n" {
                        return Some(kept);
                    }
                }
            }
            copy(size, input, output)?;
            let mut crlf = [0u8; 2];
            input.read_exact(&mut crlf).ok()?;
            output.write_all(&crlf).ok()?;
        }
    }
    let length = header(head, "content-length").map_or(0, |v| v.parse().unwrap());
    copy(length, input, output)?;
    Some(kept)
}

/// Relay one connection, and count each request on it.
fn relay(client: TcpStream, server: TcpStream, seen: Arc<Seen>, commit: CommitResponse) {
    let (kinds, requests) = std::sync::mpsc::channel::<u8>();
    let (from_client, mut to_server) = (client.try_clone().unwrap(), server.try_clone().unwrap());
    let request_seen = Arc::clone(&seen);
    let upstream = std::thread::spawn(move || {
        let mut input = BufReader::with_capacity(64 * 1024, from_client);
        while let Some(head) = read_head(&mut input) {
            let line = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or("")
                .to_owned();
            let path = line.split(' ').nth(1).unwrap_or("");
            let kind = if path.ends_with("/objects") {
                OBJECTS
            } else if path.ends_with("/commit") {
                COMMIT
            } else {
                OTHER
            };
            request_seen.requests.fetch_add(1, Ordering::SeqCst);
            match kind {
                OBJECTS => {
                    request_seen.objects.fetch_add(1, Ordering::SeqCst);
                    let now = request_seen
                        .objects_in_flight
                        .fetch_add(1, Ordering::SeqCst)
                        + 1;
                    request_seen.max_objects.fetch_max(now, Ordering::SeqCst);
                }
                COMMIT => {
                    request_seen.commits.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            if kinds.send(kind).is_err() || to_server.write_all(&head).is_err() {
                break;
            }
            if copy_body(&head, false, &mut input, &mut to_server, false).is_none() {
                break;
            }
        }
        let _ = to_server.shutdown(Shutdown::Write);
    });
    let mut to_client = client;
    let mut input = BufReader::with_capacity(64 * 1024, server);
    while let Some(mut head) = read_head(&mut input) {
        let Ok(kind) = requests.recv() else { break };
        match kind {
            OBJECTS => {
                seen.objects_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
            COMMIT if commit == CommitResponse::Drop => {
                let _ = to_client.shutdown(Shutdown::Both);
                let _ = input.get_ref().shutdown(Shutdown::Both);
                break;
            }
            COMMIT if commit == CommitResponse::Gzip => {
                let end = head.len() - 2;
                head.splice(end..end, b"content-encoding: gzip\r\n".iter().copied());
            }
            _ => {}
        }
        if to_client.write_all(&head).is_err() {
            break;
        }
        let status = String::from_utf8_lossy(&head)
            .split(' ')
            .nth(1)
            .unwrap_or("")
            .to_owned();
        let no_body = matches!(status.as_str(), "204" | "304");
        match copy_body(&head, no_body, &mut input, &mut to_client, kind == OBJECTS) {
            Some(body) if kind == OBJECTS => seen.objects_responses.lock().unwrap().push(body),
            Some(_) => {}
            None => break,
        }
    }
    let _ = to_client.shutdown(Shutdown::Write);
    let _ = upstream.join();
}

// ---------------------------------------------------------------------------
// Sources that change one object of a tree.
// ---------------------------------------------------------------------------

/// What [`Altered`] does to its one object.
enum Change {
    /// The open of the object fails.
    Fail,
    /// The object gets the data of another object.
    Swap(ObjectName),
}

/// The objects of a tree model, with one object changed.
struct Altered<'a> {
    model: &'a TreeModel,
    target: ObjectName,
    change: Change,
}

impl ObjectSource for Altered<'_> {
    fn objects<'a>(
        &'a self,
        commit: &'a Checksum,
    ) -> BoxFuture<'a, ostrya::remote::Result<Vec<ObjectName>>> {
        self.model.objects(commit)
    }

    fn open<'a>(
        &'a self,
        name: &'a ObjectName,
        encoding: Encoding,
    ) -> BoxFuture<'a, ostrya::remote::Result<ObjectData>> {
        if *name != self.target {
            return self.model.open(name, encoding);
        }
        match &self.change {
            Change::Fail => Box::pin(async {
                Err(Error::Source(Box::new(std::io::Error::other(
                    "the source failed on purpose",
                ))))
            }),
            Change::Swap(other) => self.model.open(other, encoding),
        }
    }

    fn detached_metadata<'a>(
        &'a self,
        commit: &'a Checksum,
    ) -> BoxFuture<'a, ostrya::remote::Result<Option<Value>>> {
        self.model.detached_metadata(commit)
    }
}

/// Scan `root` into a tree model.
async fn scan(root: &Path) -> TreeModel {
    TreeModel::scan(root, ScanOptions::default()).await.unwrap()
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

/// Over HTTPS, a push with a bearer token, with Basic, and with a client
/// certificate sets its ref. A push with no credential is
/// `unauthorized`. Each credential and each key is in memory. One client key
/// is an encrypted PKCS#8 key, with its passphrase in memory. A server with
/// a client group of anonymous push takes a push with no credential.
#[test]
fn each_method_pushes_over_https_and_no_credential_is_refused() {
    let tmp = TmpDir::new("methods");
    let root = tree(tmp.path(), "tree", 4, 1000);
    let server = repo(tmp.path(), "server");
    let mut opts = serve_options_with(&server, &credential_groups());
    with_tls(&mut opts);
    let (first_server, first_root) = (server.clone(), root.clone());
    with_server(server.clone(), opts, |addr| async move {
        let (server, root) = (first_server, first_root);
        let url = format!("https://127.0.0.1:{}/", addr.port());
        let mut by_bearer = fixture_ca(&url);
        by_bearer.bearer_token = Some(BearerToken {
            token: ALICE.into(),
        });
        let mut by_basic = fixture_ca(&url);
        by_basic.basic_auth = Some(BasicAuth {
            user: "bob".into(),
            password: BOB.into(),
        });
        let mut by_cert = fixture_ca(&url);
        by_cert.tls.client_identity = Some(ClientIdentity {
            cert_chain_pem: read_fixture("client.pem"),
            key_pem: read_fixture("client.key.pem"),
            key_passphrase: None,
        });
        let mut by_encrypted_key = fixture_ca(&url);
        by_encrypted_key.tls.client_identity = Some(ClientIdentity {
            cert_chain_pem: read_fixture("client.pem"),
            key_pem: read_fixture("client.key.enc.pem"),
            key_passphrase: Some("ostrya test passphrase".into()),
        });
        for (name, http) in [
            ("bearer", by_bearer),
            ("basic", by_basic),
            ("cert", by_cert),
            ("encrypted-key", by_encrypted_key),
        ] {
            let outcome = push(Endpoint::Http(http), &root, name).await.unwrap();
            assert_pushed(&server, name, &outcome).await;
        }
        match push(Endpoint::Http(fixture_ca(&url)), &root, "nobody").await {
            Err(Error::Unauthorized(_)) => {}
            other => panic!("expected unauthorized, got {other:?}"),
        }
        assert_eq!(tip(&server, "nobody").await, None);
    });

    let mut opts = serve_options(&server);
    with_tls(&mut opts);
    with_server(server.clone(), opts, |addr| async move {
        let url = format!("https://127.0.0.1:{}/", addr.port());
        let outcome = push(Endpoint::Http(fixture_ca(&url)), &root, "anonymous")
            .await
            .unwrap();
        assert_pushed(&server, "anonymous", &outcome).await;
    });
}

/// The transport accepts a trust setting that verifies no certificate chain.
/// A server whose certificate chains to an authority that the client does not
/// trust takes the push with `DangerousAcceptAnyChain`. The fixture CA alone
/// refuses the same server.
#[test]
fn a_trust_setting_of_the_caller_that_accepts_any_chain_pushes() {
    let tmp = TmpDir::new("any-chain");
    let root = tree(tmp.path(), "tree", 2, 100);
    let server = repo(tmp.path(), "server");
    let mut opts = serve_options(&server);
    opts.tls = Some(ServerTls {
        cert_chain_pem: read_fixture("server-untrusted.pem"),
        key_pem: read_fixture("server-untrusted.key.pem"),
        key_passphrase: None,
    });
    with_server(server.clone(), opts, |addr| async move {
        let url = format!("https://127.0.0.1:{}/", addr.port());
        let mut trusted = fixture_ca(&url);
        trusted.max_retries = 0;
        match push(Endpoint::Http(trusted), &root, "trusted").await {
            Err(Error::Fetch(e)) if e.to_string().contains("UnknownIssuer") => {}
            other => panic!("expected a failure of the chain, got {other:?}"),
        }
        assert_eq!(tip(&server, "trusted").await, None);
        let mut http = direct(&url);
        http.tls.roots = TrustRoots::DangerousAcceptAnyChain;
        let outcome = push(Endpoint::Http(http), &root, "any-chain")
            .await
            .unwrap();
        assert_pushed(&server, "any-chain", &outcome).await;
    });
}

/// If the cleartext permission is not set, a token to an `http://` address
/// is refused before any request. The resolver refuses a token file, and
/// the HTTP client refuses a token in memory. With the permission, the push
/// succeeds against a server that takes cleartext credentials.
#[test]
fn a_cleartext_credential_needs_the_switch() {
    let tmp = TmpDir::new("cleartext");
    let root = tree(tmp.path(), "tree", 2, 100);
    let server = repo(tmp.path(), "server");
    let alice = tmp.file("alice", format!("{ALICE}\n").as_bytes());
    // Plain HTTP has no client CA, so a `tls:` item matches no request, and
    // the group carries none.
    let groups = format!(
        "[ex-ostrya client \"builders\"]\nauth=token-sha256:{}\nallow=wc:**\n",
        Checksum::sha256(ALICE.as_bytes()).to_hex()
    );
    let mut opts = serve_options_with(&server, &groups);
    opts.allow_cleartext_credentials = true;
    with_server(server.clone(), opts, |addr| async move {
        let proxy = CountingProxy::start(addr, CommitResponse::Forward);
        let overrides = EndpointOverrides {
            push_token_file: Some(alice.clone()),
            ..Default::default()
        };
        match ostrya::endpoint::resolve_push(None, &proxy.url, overrides).await {
            Err(ostrya::Error::Remote(Error::InvalidInput(m))) => {
                assert!(m.contains("cleartext"), "{m}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        let mut http = direct(&proxy.url);
        http.bearer_token = Some(BearerToken {
            token: ALICE.into(),
        });
        match push(Endpoint::Http(http), &root, "main").await {
            Err(Error::Fetch(e)) => assert!(e.to_string().contains("cleartext"), "{e}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(proxy.seen.connections.load(Ordering::SeqCst), 0);
        let overrides = EndpointOverrides {
            push_token_file: Some(alice),
            allow_cleartext_credentials: true,
            ..Default::default()
        };
        let mut endpoint = ostrya::endpoint::resolve_push(None, &proxy.url, overrides)
            .await
            .unwrap();
        if let Endpoint::Http(http) = &mut endpoint {
            http.proxy = Proxy::None;
        }
        let outcome = push(endpoint, &root, "main").await.unwrap();
        assert_pushed(&server, "main", &outcome).await;
    });
}

/// A tree push over HTTP sets the ref. A repeat push of the same tree with
/// a new timestamp sends no object, and the server makes the new commit.
#[test]
fn a_tree_push_and_its_repeat_over_http() {
    let tmp = TmpDir::new("tree");
    let root = tree(tmp.path(), "tree", 6, 5000);
    let server = repo(tmp.path(), "server");
    with_server(server.clone(), serve_options(&server), |addr| async move {
        let url = format!("http://{addr}/");
        let first = push(endpoint(&url), &root, "main").await.unwrap();
        assert_pushed(&server, "main", &first).await;
        // The server holds nothing, so each object of the tree goes.
        assert_eq!(
            first.stats.objects_sent, first.stats.objects_total,
            "{:?}",
            first.stats
        );
        assert!(first.stats.objects_sent > 6, "{:?}", first.stats);
        assert!(first.stats.bytes_sent > 30_000, "{:?}", first.stats);

        let opts = tree_options("main", 1_700_000_001);
        let second = push_tree(endpoint(&url), &root, opts).await.unwrap();
        assert_pushed(&server, "main", &second).await;
        assert_eq!(second.refs[0].old, first.commit);
        assert_eq!(second.stats.objects_sent, 0, "{:?}", second.stats);
        assert_eq!(second.stats.objects_needed, 0, "{:?}", second.stats);
    });
}

/// `Repo::push` to an HTTP address sends the commit of a local branch.
#[test]
fn a_repository_push_over_http() {
    let tmp = TmpDir::new("repo");
    let src = tree(tmp.path(), "tree", 3, 2000);
    let local = repo(tmp.path(), "local");
    let commit = block_on(async {
        let txn = local.transaction().await.unwrap();
        let dfd = std::fs::File::open(&src).unwrap();
        let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
        let mut mtree = MutableTree::new();
        txn.write_dfd_to_mtree(dfd.as_fd(), Path::new("."), &mut mtree, Some(&mut modifier))
            .await
            .unwrap();
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let options = CommitOptions {
            timestamp: Some(1_700_000_000),
            ..CommitOptions::default()
        };
        let commit = txn.write_commit(options, &root).await.unwrap();
        txn.set_ref(&Ref::local("main"), Some(&commit));
        txn.commit().await.unwrap();
        commit
    });
    let server = repo(tmp.path(), "server");
    with_server(server.clone(), serve_options(&server), |addr| async move {
        let opts = RepoPushOptions {
            refspecs: vec!["main".into()],
            ..Default::default()
        };
        let outcome = local
            .push(endpoint(&format!("http://{addr}/")), opts)
            .await
            .unwrap();
        assert_eq!(outcome.refs[0].new, Some(commit));
        assert_eq!(tip(&server, "main").await, Some(commit));
    });
}

/// The `objects` requests of a session stay within `parallel-uploads`. If
/// the limit is more than one, several requests run at the same time. Two
/// `send` calls of one session at the same time share the limit.
#[test]
fn the_object_streams_stay_within_parallel_uploads() {
    let tmp = TmpDir::new("parallel");
    let root = tree(tmp.path(), "tree", 96, 48 * 1024);
    for parallel in [1, 3] {
        let server = repo(tmp.path(), &format!("server-{parallel}"));
        let mut opts = serve_options(&server);
        opts.parallel_uploads = parallel;
        let root = root.clone();
        with_server(server.clone(), opts, |addr| async move {
            let proxy = CountingProxy::start(addr, CommitResponse::Forward);
            let name = format!("p{parallel}");
            let outcome = push(endpoint(&proxy.url), &root, &name).await.unwrap();
            assert_pushed(&server, &name, &outcome).await;
            let max = proxy.max_objects();
            assert!(max <= parallel as usize, "{max} streams, limit {parallel}");
            if parallel > 1 {
                assert!(max > 1, "the {parallel} streams did not overlap");
            } else {
                // One request at a time: the requests of the session share
                // the connections that went back to the pool.
                let requests = proxy.seen.requests.load(Ordering::SeqCst);
                let connections = proxy.seen.connections.load(Ordering::SeqCst);
                assert!(requests >= 4, "{requests} requests");
                assert!(connections < requests, "{connections} connections");
            }

            // Two calls at the same time, each with half of the objects.
            let proxy = CountingProxy::start(addr, CommitResponse::Forward);
            let model = scan(&root).await;
            let names = model.object_names();
            let (a, b) = names.split_at(names.len() / 2);
            let session = PushSession::connect(
                endpoint(&proxy.url),
                &["concurrent".to_owned()],
                SessionOptions::default(),
            )
            .await
            .unwrap();
            let (first, second) = both(
                session.send(&model, a, &[], Compression::None),
                session.send(&model, b, &[], Compression::None),
            )
            .await;
            first.unwrap();
            second.unwrap();
            let max = proxy.max_objects();
            assert!(max <= parallel as usize, "{max} streams, limit {parallel}");
            assert!(proxy.seen.objects.load(Ordering::SeqCst) >= 2);
            session.abort().await.unwrap();
        });
    }
}

/// The commit that a push of `root` to the ref `main` of a server with no
/// refs builds: a push to a new repository under `base`. A push to any
/// other server with no refs builds the same commit.
fn expected_commit(base: &Path, root: &Path) -> Checksum {
    let server = repo(base, "expected");
    let mut commit = None;
    with_server(server.clone(), serve_options(&server), |addr| {
        let commit = &mut commit;
        async move {
            let url = format!("http://{addr}/");
            *commit = push(endpoint(&url), root, "main").await.unwrap().commit;
        }
    });
    commit.unwrap()
}

/// A commit whose response the proxy drops gives `CommitOutcomeUnknown`
/// with the ref names, and the client sends the commit once. The server
/// applied the commit.
#[test]
fn a_lost_commit_response_leaves_the_outcome_unknown() {
    let tmp = TmpDir::new("lost");
    let root = tree(tmp.path(), "tree", 2, 100);
    let expected = expected_commit(tmp.path(), &root);
    let server = repo(tmp.path(), "server");
    with_server(server.clone(), serve_options(&server), |addr| async move {
        let proxy = CountingProxy::start(addr, CommitResponse::Drop);
        match push(endpoint(&proxy.url), &root, "main").await {
            Err(Error::CommitOutcomeUnknown { refs, .. }) => assert_eq!(refs, ["main"]),
            other => panic!("expected an unknown outcome, got {other:?}"),
        }
        assert_eq!(proxy.seen.commits.load(Ordering::SeqCst), 1);
        assert_eq!(tip(&server, "main").await, Some(expected));
    });
}

/// A commit whose response the client refuses after it sent the request
/// gives `CommitOutcomeUnknown`, and no definite failure. Here the client
/// refuses a coding that the response declares. The server applied the
/// commit.
#[test]
fn a_refused_commit_response_leaves_the_outcome_unknown() {
    let tmp = TmpDir::new("coded");
    let root = tree(tmp.path(), "tree", 2, 100);
    let expected = expected_commit(tmp.path(), &root);
    let server = repo(tmp.path(), "server");
    with_server(server.clone(), serve_options(&server), |addr| async move {
        let proxy = CountingProxy::start(addr, CommitResponse::Gzip);
        match push(endpoint(&proxy.url), &root, "main").await {
            Err(Error::CommitOutcomeUnknown { refs, message }) => {
                assert_eq!(refs, ["main"]);
                assert!(message.contains("gzip"), "{message}");
            }
            other => panic!("expected an unknown outcome, got {other:?}"),
        }
        assert_eq!(proxy.seen.commits.load(Ordering::SeqCst), 1);
        assert_eq!(tip(&server, "main").await, Some(expected));
    });
}

/// A source that fails in one object stream fails the call with
/// `Error::Source`. The server aborts the session, so its staging
/// directory goes, and no ref changes. `abort` then succeeds.
#[test]
fn a_failed_source_aborts_the_session() {
    let tmp = TmpDir::new("source");
    let root = tree(tmp.path(), "tree", 40, 16 * 1024);
    let server = repo(tmp.path(), "server");
    let mut opts = serve_options(&server);
    opts.parallel_uploads = 3;
    with_server(server.clone(), opts, |addr| async move {
        let model = scan(&root).await;
        let names = model.object_names();
        let source = Altered {
            model: &model,
            target: names[names.len() / 2],
            change: Change::Fail,
        };
        let session = PushSession::connect(
            endpoint(&format!("http://{addr}/")),
            &["main".to_owned()],
            SessionOptions::default(),
        )
        .await
        .unwrap();
        match session.send(&source, &names, &[], Compression::None).await {
            Err(Error::Source(e)) => assert!(e.to_string().contains("on purpose"), "{e}"),
            other => panic!("expected a source error, got {other:?}"),
        }
        // The session is broken: abort still ends it on the server.
        match session.abort().await {
            Err(Error::InvalidInput(m)) => assert!(m.contains("broken"), "{m}"),
            other => panic!("expected a broken session, got {other:?}"),
        }
        eventually("the removal of the staging directory", || {
            staging_entries(&server).is_empty()
        })
        .await;
        assert_eq!(tip(&server, "main").await, None);
    });
}

/// An object whose bytes do not hash to its name gives `checksum-mismatch`
/// from the server. Other streams of the call can run at the same time and
/// fail because the server aborted the session. In that case too, the call
/// returns the error that the server gave for the cause of the abort.
#[test]
fn a_checksum_mismatch_over_http() {
    let tmp = TmpDir::new("mismatch");
    let root = tree(tmp.path(), "tree", 40, 16 * 1024);
    let server = repo(tmp.path(), "server");
    let mut opts = serve_options(&server);
    opts.parallel_uploads = 3;
    with_server(server.clone(), opts, |addr| async move {
        let proxy = CountingProxy::start(addr, CommitResponse::Forward);
        let model = scan(&root).await;
        let names = model.object_names();
        let files: Vec<ObjectName> = names
            .iter()
            .filter(|n| n.ty == ObjectType::File)
            .copied()
            .collect();
        let source = Altered {
            model: &model,
            target: files[files.len() / 2],
            change: Change::Swap(files[0]),
        };
        let session = PushSession::connect(
            endpoint(&proxy.url),
            &["main".to_owned()],
            SessionOptions::default(),
        )
        .await
        .unwrap();
        match session.send(&source, &names, &[], Compression::None).await {
            Err(Error::ChecksumMismatch(_)) => {}
            other => panic!("expected checksum-mismatch, got {other:?}"),
        }
        let _ = session.abort().await;
        assert_eq!(tip(&server, "main").await, None);
        // The streams of the call ran at the same time. One stream got the
        // error of the object, and another stream got the error of the
        // session that the server aborted for it.
        assert!(proxy.max_objects() > 1, "the streams did not overlap");
        let responses = proxy.seen.objects_responses.lock().unwrap();
        let holds =
            |body: &[u8], text: &str| body.windows(text.len()).any(|w| w == text.as_bytes());
        let cascade = responses
            .iter()
            .filter(|b| holds(b, "the session was aborted"))
            .count();
        let cause = responses
            .iter()
            .filter(|b| holds(b, "checksum-mismatch") && !holds(b, "the session was aborted"))
            .count();
        assert_eq!(cause, 1, "{} responses", responses.len());
        assert!(cascade >= 1, "no stream failed with the aborted session");
    });
}

/// `ostrya push` and `ostrya push-tree` against `ostrya serve`, and the
/// checks of the `ostree` command on the receiving repository.
mod cli {
    use super::*;
    use std::process::{Child, Command, Output, Stdio};

    #[cfg(target_os = "linux")]
    const REQUIRE_OSTREE: &str = "OSTRYA_REQUIRE_OSTREE";

    /// The variables that name a proxy to the HTTP client of ostrya or of
    /// the `ostree` command.
    const PROXY_VARIABLES: [&str; 8] = [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ];

    fn ostrya_bin() -> &'static str {
        env!("CARGO_BIN_EXE_ostrya")
    }

    /// A command of `program` with no proxy variable in its environment and
    /// no standard input.
    fn command(program: &str) -> Command {
        let mut command = Command::new(program);
        command.stdin(Stdio::null());
        for name in PROXY_VARIABLES {
            command.env_remove(name);
        }
        command
    }

    /// A run of the built `ostrya` with `args`, with no proxy, no ssh
    /// command, and no repository from the environment.
    fn ostrya(args: &[&str]) -> Output {
        command(ostrya_bin())
            .args(args)
            .env_remove("OSTREE_REPO")
            .env("OSTRYA_SSH_COMMAND", "false")
            .output()
            .unwrap()
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8(out.stdout.clone()).unwrap()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8(out.stderr.clone()).unwrap()
    }

    /// Run `program` with `args`, with no proxy, and return its standard
    /// output. If the program fails, fail the test.
    fn ok(program: &str, args: &[&str]) -> String {
        let out = if program == "ostrya" {
            ostrya(args)
        } else {
            command(program).args(args).output().unwrap()
        };
        assert!(
            out.status.success(),
            "{program} {args:?} failed: {}{}",
            stdout(&out),
            stderr(&out)
        );
        stdout(&out)
    }

    /// Assert that `out` is a failure at exit 1 with no standard output, and
    /// that its error line holds `needle`.
    fn assert_refused(out: &Output, needle: &str) {
        let err = stderr(out);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(out.stdout.is_empty(), "{}", stdout(out));
        assert!(err.starts_with("error: "), "{err}");
        assert!(err.contains(needle), "{err:?} lacks {needle:?}");
    }

    /// A listener that accepts nothing, to show that a refused push made no
    /// connection.
    struct Silent {
        listener: TcpListener,
    }

    impl Silent {
        fn new() -> Silent {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            Silent { listener }
        }

        fn url(&self, scheme: &str) -> String {
            format!("{scheme}://{}/", self.listener.local_addr().unwrap())
        }

        fn assert_untouched(&self) {
            match self.listener.accept() {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                other => panic!("the push made a connection: {other:?}"),
            }
        }
    }

    /// A running `ostrya serve`, killed when it drops.
    struct Serving {
        child: Child,
        url: String,
    }

    impl Serving {
        /// Start the server over `repo` with `args`, on a port the kernel
        /// chooses, and read the URL it writes.
        fn start(repo: &Path, args: &[&str]) -> Serving {
            let mut child = Command::new(ostrya_bin())
                .arg(format!("--repo={}", repo.display()))
                .args(["serve", "--listen=127.0.0.1:0"])
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let mut line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert!(line.ends_with("/\n"), "serve wrote {line:?}");
            Serving {
                child,
                url: line.trim_end().to_owned(),
            }
        }
    }

    impl Drop for Serving {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The paths of one test: the base, a token file of `alice` and `bob`,
    /// and a token file that no item names.
    struct Setup {
        tmp: TmpDir,
        alice: PathBuf,
        bob: PathBuf,
        wrong: PathBuf,
    }

    impl Setup {
        fn new(tag: &str) -> Setup {
            let tmp = TmpDir::new(tag);
            let alice = tmp.file("alice", format!("{ALICE}\n").as_bytes());
            let bob = tmp.file("bob", format!("{BOB}\n").as_bytes());
            let wrong = tmp.file("wrong", b"wrong-token\n");
            Setup {
                tmp,
                alice,
                bob,
                wrong,
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.tmp.path().join(name)
        }

        /// A new repository `name` of `mode` that `ostrya init` creates.
        fn init(&self, name: &str, mode: &str) -> PathBuf {
            let path = self.path(name);
            ok(
                "ostrya",
                &[
                    &format!("--repo={}", path.display()),
                    "init",
                    &format!("--mode={mode}"),
                ],
            );
            path
        }

        /// A client repository with a commit of the tree under `src` on
        /// `main`, and the commit. The commit binds no ref, so the server
        /// takes it under any name.
        fn client(&self, src: &Path) -> (PathBuf, String) {
            let client = self.init("client", "archive");
            let commit = ok(
                "ostrya",
                &[
                    &format!("--repo={}", client.display()),
                    "commit",
                    "-b",
                    "main",
                    "-s",
                    "subject",
                    "--no-xattrs",
                    "--no-bindings",
                    src.to_str().unwrap(),
                ],
            );
            (client, commit.trim().to_owned())
        }
    }

    /// Adds a client group to the config of `server` with the bearer tokens
    /// of `alice` and `bob`, and with their Basic credentials, whose
    /// passwords are their tokens.
    fn add_credential_group(server: &Path) {
        let digest = |token: &str| Checksum::sha256(token.as_bytes()).to_hex();
        add_config(
            server,
            &format!(
                "[ex-ostrya client \"builders\"]\n\
                 auth=token-sha256:{a};token-sha256:{b};basic-sha256:alice:{a};\
                 basic-sha256:bob:{b}\nallow=wc:**\n",
                a = digest(ALICE),
                b = digest(BOB),
            ),
        );
    }

    /// Add `sections` to the config of `repo`.
    fn add_config(repo: &Path, sections: &str) {
        let path = repo.join("config");
        let mut config = std::fs::read_to_string(&path).unwrap();
        config.push('\n');
        config.push_str(sections);
        std::fs::write(&path, config).unwrap();
    }

    /// The commit of the ref `name` of `repo`.
    fn rev_parse(repo: &Path, name: &str) -> String {
        ok(
            "ostrya",
            &[&format!("--repo={}", repo.display()), "rev-parse", name],
        )
        .trim()
        .to_owned()
    }

    /// `ostrya push` from `repo` with `args`.
    fn push_from(repo: &Path, args: &[&str]) -> Output {
        let repo = format!("--repo={}", repo.display());
        ostrya(&[&[repo.as_str(), "push"], args].concat())
    }

    /// The `--tls-` options of the fixture CA. If `cert` is set, also the
    /// options of the fixture client certificate.
    fn tls_args(cert: bool) -> Vec<String> {
        let mut args = vec![format!("--tls-ca-path={}", fixture("ca.pem").display())];
        if cert {
            args.push(format!(
                "--tls-client-cert-path={}",
                fixture("client.pem").display()
            ));
            args.push(format!(
                "--tls-client-key-path={}",
                fixture("client.key.pem").display()
            ));
        }
        args
    }

    /// The `serve` options of HTTPS with the fixture server certificate.
    fn server_tls_args() -> Vec<String> {
        vec![
            format!("--tls-cert={}", fixture("server.pem").display()),
            format!("--tls-key={}", fixture("server.key.pem").display()),
        ]
    }

    fn strs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    /// `ostrya push` to an HTTPS remote of the config takes the address from
    /// `url`. If the section has a `push-url`, the push takes the address
    /// from `push-url`. The push takes the token file, the user, and the CA
    /// from the keys of the section. The push does not read the ssh keys of
    /// a section with an HTTP address. Each option wins over the key of its
    /// name, and each key resolves on its own.
    #[test]
    fn push_takes_the_http_keys_of_the_remote_and_the_options_win() {
        let setup = Setup::new("cli-keys");
        let src = tree(setup.tmp.path(), "tree", 3, 1000);
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "archive");
        add_credential_group(&server);
        let serving = Serving::start(&server, &strs(&server_tls_args()));
        let ca = fixture("ca.pem");
        let absent = setup.path("absent-ca");
        add_config(
            &client,
            &format!(
                "[remote \"origin\"]\nurl={url}\ntls-ca-path={ca}\npush-token-file={alice}\n\
                 ssh-command=false\nreceive-command=/nonexistent\n\n\
                 [remote \"by-push-url\"]\nurl=https://example.invalid/repo\n\
                 push-url={url}\ntls-ca-path={ca}\npush-token-file={bob}\npush-user=bob\n\n\
                 [remote \"override\"]\nurl={url}\ntls-ca-path={absent}\n\
                 push-token-file={wrong}\npush-user=bob\n",
                url = serving.url,
                ca = ca.display(),
                alice = setup.alice.display(),
                bob = setup.bob.display(),
                wrong = setup.wrong.display(),
                absent = absent.display(),
            ),
        );

        // A bearer token from the keys of `origin`.
        let out = push_from(&client, &["origin", "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {commit}\n"));
        // Basic from the keys of `by-push-url`, at its `push-url`.
        let out = push_from(&client, &["by-push-url", "main:basic"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("basic (new) {commit}\n"));

        // The CA key of `override` names no file.
        assert_refused(&push_from(&client, &["override", "main:o"]), "absent-ca");
        // The option wins over the CA key, and the token key, which no item
        // names, is sent.
        let ca_arg = format!("--tls-ca-path={}", ca.display());
        assert_refused(
            &push_from(&client, &[&ca_arg, "override", "main:o"]),
            "error: unauthorized: ",
        );
        // The token option wins over its key, and the user key stays.
        let bob = format!("--push-token-file={}", setup.bob.display());
        let out = push_from(&client, &[&ca_arg, &bob, "override", "main:o"]);
        assert!(out.status.success(), "{}", stderr(&out));
        // The user option wins over its key.
        let alice = format!("--push-token-file={}", setup.alice.display());
        let out = push_from(
            &client,
            &[&ca_arg, &alice, "--push-user=alice", "override", "main:o2"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        // The server refuses a user whose item has another password.
        assert_refused(
            &push_from(
                &client,
                &[&ca_arg, &alice, "--push-user=bob", "override", "main:o3"],
            ),
            "error: unauthorized: ",
        );

        for name in ["main", "basic", "o", "o2"] {
            assert_eq!(rev_parse(&server, name), commit, "{name}");
        }
        let refs = ok("ostrya", &[&format!("--repo={}", server.display()), "refs"]);
        assert!(!refs.lines().any(|l| l == "o3"), "{refs}");
    }

    /// A relative `push-token-file` and `tls-ca-path` in the config of the
    /// client are relative to the repository root, and not to the working
    /// directory. A relative option is relative to the working directory, and
    /// a `..` component of the option stays in its path. A FIFO at the token
    /// path fails the push with no hang.
    #[test]
    fn push_reads_relative_key_paths_from_the_repository_root() {
        let setup = Setup::new("cli-relative-keys");
        let src = tree(setup.tmp.path(), "tree", 3, 1000);
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "archive");
        add_credential_group(&server);
        let serving = Serving::start(&server, &strs(&server_tls_args()));
        std::fs::create_dir(client.join("keys")).unwrap();
        std::fs::copy(fixture("ca.pem"), client.join("keys/ca.pem")).unwrap();
        std::fs::copy(&setup.alice, client.join("keys/token")).unwrap();
        let fifo = client.join("keys/fifo");
        let fifo_made = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|status| status.success());
        add_config(
            &client,
            &format!(
                "[remote \"origin\"]\nurl={url}\ntls-ca-path=keys/ca.pem\n\
                 push-token-file=keys/token\n\n\
                 [remote \"fifo\"]\nurl={url}\ntls-ca-path=keys/ca.pem\n\
                 push-token-file=keys/fifo\n",
                url = serving.url,
            ),
        );
        // The working directory holds no `keys` directory, so the push reads
        // each key from the repository root.
        let work = setup.path("work");
        std::fs::create_dir(&work).unwrap();
        let push_command = |args: &[&str]| {
            let mut push = command(ostrya_bin());
            push.current_dir(&work)
                .args([&format!("--repo={}", client.display()), "push"])
                .args(args)
                .env_remove("OSTREE_REPO");
            push
        };
        let push_in = |args: &[&str]| push_command(args).output().unwrap();
        let out = push_in(&["origin", "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {commit}\n"));
        // The option `../alice` is relative to the working directory.
        let out = push_in(&["--push-token-file=../alice", "origin", "main:opt"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(rev_parse(&server, "opt"), commit);
        if fifo_made {
            // The read of the FIFO does not wait for a writer. A push that
            // runs past the limit is killed, and the test fails.
            let mut child = push_command(&["fifo", "main:f"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.try_wait().unwrap().is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the push with a FIFO token file ran for more than 10 seconds");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let out = child.wait_with_output().unwrap();
            assert_refused(&out, "push-token-file 'keys/fifo' is not a regular file");
        }
    }

    /// `ostrya push` to `ostrya serve` sends the attachment that field 2 of
    /// the pushed commit names. The server holds the attachment complete,
    /// and writes no ref for it.
    #[test]
    fn push_sends_an_attachment() {
        let setup = Setup::new("cli-dependency");
        let src = tree(setup.tmp.path(), "tree", 3, 1000);
        let uki = tree(setup.tmp.path(), "uki", 2, 500);
        let client = setup.init("client", "archive");
        let commit = |args: &[&str]| {
            let repo = format!("--repo={}", client.display());
            let mut all = vec![repo.as_str(), "commit", "-s", "subject", "--no-bindings"];
            all.extend_from_slice(args);
            ok("ostrya", &all).trim().to_owned()
        };
        let att = commit(&["-b", "dep/uki", uki.to_str().unwrap()]);
        let related = format!("--related=boot/uki={att}");
        let tip = commit(&["-b", "main", &related, src.to_str().unwrap()]);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"anyone\"]\nauth=anonymous\nallow=w:**\n",
        );
        let serving = Serving::start(&server, &[]);

        let out = push_from(&client, &[&serving.url, "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {tip}\n"));

        let object = server.join(format!("objects/{}/{}.commit", &att[..2], &att[2..]));
        assert!(object.is_file(), "attachment {att} was not sent");
        let refs = ok("ostrya", &[&format!("--repo={}", server.display()), "refs"]);
        assert_eq!(refs, "main\n");
        ok("ostrya", &[&format!("--repo={}", server.display()), "fsck"]);
    }

    /// `ostrya push-tree` over HTTPS with a client certificate that the
    /// client CA of the server signed sets the ref. The client group names
    /// the certificate by its subject CN. With no credential, the server
    /// refuses the push as `unauthorized`, and the command exits 1.
    #[test]
    fn push_tree_over_https_with_a_client_certificate() {
        let setup = Setup::new("cli-cert");
        let src = tree(setup.tmp.path(), "tree", 4, 3000);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"certs\"]\nauth=tls:ostrya test\nallow=wc:**\n",
        );
        let mut args = server_tls_args();
        args.push(format!("--tls-client-ca={}", fixture("ca.pem").display()));
        let serving = Serving::start(&server, &strs(&args));
        let src_arg = src.to_str().unwrap();
        let push_tree = |extra: &[String], branch: &str| {
            let mut all = vec![
                "push-tree",
                serving.url.as_str(),
                src_arg,
                "--onto",
                branch,
                "--timestamp=@1700000000",
            ];
            all.extend(strs(extra));
            ostrya(&all)
        };
        let out = push_tree(&tls_args(true), "main");
        assert!(out.status.success(), "{}", stderr(&out));
        let commit = stdout(&out);
        assert_eq!(commit.len(), 65, "{commit:?}");
        assert_eq!(rev_parse(&server, "main"), commit.trim());

        assert_refused(
            &push_tree(&tls_args(false), "other"),
            "error: unauthorized: ",
        );
        let refs = ok("ostrya", &[&format!("--repo={}", server.display()), "refs"]);
        assert_eq!(refs, "main\n");
    }

    /// With `tls-cert`, `tls-key`, and `tls-client-ca` from the keys of
    /// `[ex-ostrya server]` and no option of `ostrya serve`, the server
    /// verifies the client certificate against the CA of the key, and a
    /// `tls:NAME` item identifies the client. `ostrya push-tree` sets the ref.
    #[test]
    fn push_tree_with_a_client_certificate_and_the_tls_keys_of_the_server() {
        let setup = Setup::new("cli-cert-keys");
        let src = tree(setup.tmp.path(), "tree", 2, 1000);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            &format!(
                "[ex-ostrya server]\ntls-cert={}\ntls-key={}\ntls-client-ca={}\n\
                 [ex-ostrya client \"certs\"]\nauth=tls:ostrya test\nallow=wc:**\n",
                fixture("server.pem").display(),
                fixture("server.key.pem").display(),
                fixture("ca.pem").display(),
            ),
        );
        let serving = Serving::start(&server, &[]);
        assert!(serving.url.starts_with("https://"), "{}", serving.url);
        let mut args = vec![
            "push-tree",
            serving.url.as_str(),
            src.to_str().unwrap(),
            "--onto",
            "main",
        ];
        let tls = tls_args(true);
        args.extend(strs(&tls));
        let out = ostrya(&args);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(rev_parse(&server, "main"), stdout(&out).trim());
    }

    /// Without `--allow-cleartext-credentials`, the push refuses a token to
    /// an `http://` address before any connection. With the switch, the push
    /// succeeds against a server that takes credentials over plain HTTP.
    #[test]
    fn a_cleartext_token_needs_the_switch() {
        let setup = Setup::new("cli-cleartext");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let silent = Silent::new();
        let token = format!("--push-token-file={}", setup.alice.display());
        let src_arg = src.to_str().unwrap();
        let out = ostrya(&[
            "push-tree",
            &silent.url("http"),
            src_arg,
            "--onto",
            "main",
            &token,
        ]);
        assert_refused(&out, "cleartext");
        silent.assert_untouched();

        let server = setup.init("server", "archive");
        add_credential_group(&server);
        let serving = Serving::start(&server, &["--allow-cleartext-credentials"]);
        assert!(serving.url.starts_with("http://"), "{}", serving.url);
        let out = ostrya(&[
            "push-tree",
            &serving.url,
            src_arg,
            "--onto",
            "main",
            &token,
            "--allow-cleartext-credentials",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(rev_parse(&server, "main"), stdout(&out).trim());
    }

    /// `ostrya push` and `ostrya push-tree` refuse `tls-permissive=true` on a
    /// remote with an `https://` push address before any connection. They
    /// also refuse an option of the other transport, for an HTTP address and
    /// for an ssh address.
    #[test]
    fn tls_permissive_and_an_option_of_the_other_transport_are_refused() {
        let setup = Setup::new("cli-refusals");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, _) = setup.client(&src);
        let silent = Silent::new();
        let https = silent.url("https");
        add_config(
            &client,
            &format!(
                "[remote \"permissive\"]\nurl={https}\ntls-permissive=true\n\n\
                 [remote \"permissive-ssh\"]\npush-url=ssh://localhost/srv/repo\n\
                 tls-permissive=true\npush-token-file=/nonexistent\n"
            ),
        );
        assert_refused(
            &push_from(&client, &["permissive", "main"]),
            "remote 'permissive' sets tls-permissive=true",
        );
        assert_refused(
            &ostrya(&[
                &format!("--repo={}", client.display()),
                "push-tree",
                "permissive",
                src.to_str().unwrap(),
                "--onto",
                "main",
            ]),
            "remote 'permissive' sets tls-permissive=true",
        );
        assert_refused(
            &push_from(&client, &["--ssh-command=ssh", &https, "main"]),
            &format!(
                "error: invalid input: ssh-command applies to an ssh address, and '{https}' is an HTTP"
            ),
        );
        assert_refused(
            &push_from(&client, &["--receive-command=receiver", &https, "main"]),
            "error: invalid input: receive-command applies to an ssh address",
        );
        silent.assert_untouched();
        // The push does not read the HTTP keys of a remote with an ssh
        // address, so the push reaches the ssh client. `OSTRYA_SSH_COMMAND`
        // sets the ssh client to `false`.
        let out = push_from(&client, &["permissive-ssh", "main"]);
        assert_refused(&out, "transport: 'false'");
        assert!(!stderr(&out).contains("tls-permissive"), "{}", stderr(&out));
        assert!(
            !stderr(&out).contains("push-token-file"),
            "{}",
            stderr(&out)
        );
        let token = format!("--push-token-file={}", setup.alice.display());
        for option in [
            token.as_str(),
            "--push-user=alice",
            "--allow-cleartext-credentials",
        ] {
            let out = push_from(&client, &[option, "permissive-ssh", "main"]);
            let name = option.trim_start_matches("--");
            let name = name.split('=').next().unwrap();
            assert_refused(
                &out,
                &format!("error: invalid input: {name} applies to an HTTP address, and 'ssh://"),
            );
        }
        let ca = format!("--tls-ca-path={}", fixture("ca.pem").display());
        let out = ostrya(&[
            "push-tree",
            "ssh://localhost/srv/repo",
            src.to_str().unwrap(),
            "--onto",
            "main",
            &ca,
        ]);
        assert_refused(
            &out,
            "error: invalid input: tls-ca-path applies to an HTTP address",
        );
    }

    /// An HTTP push reads the `proxy` key of the remote. If the value starts
    /// with white space, the push refuses it before any connection.
    #[test]
    fn a_padded_proxy_key_is_refused() {
        let setup = Setup::new("cli-proxy");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, _) = setup.client(&src);
        let silent = Silent::new();
        add_config(
            &client,
            &format!(
                "[remote \"padded\"]\nurl={}\nproxy=\\shttp://proxy.invalid:3128\n",
                silent.url("https")
            ),
        );
        assert_refused(
            &push_from(&client, &["padded", "main"]),
            "error: unsupported: remote 'padded': the proxy key has white space",
        );
        silent.assert_untouched();
    }

    /// With no ref that `push-branches` selects, an HTTP push refuses an
    /// empty `--push-user` with the error of a push of a refspec. It reads
    /// no token file and makes no connection.
    #[test]
    fn push_branches_with_no_match_refuses_an_empty_push_user() {
        let setup = Setup::new("cli-push-branches-nomatch");
        let client = setup.init("client", "archive");
        let silent = Silent::new();
        add_config(
            &client,
            &format!(
                "[remote \"origin\"]\nurl={}\npush-branches=nomatch/**\n",
                silent.url("https")
            ),
        );
        let token = format!("--push-token-file={}", setup.path("absent").display());
        let args = [token.as_str(), "--push-user=", "origin"];
        let out = push_from(&client, &args);
        let refspec = push_from(&client, &[&args[..], &["main"]].concat());
        for out in [&out, &refspec] {
            assert_eq!(
                stderr(out),
                "error: invalid input: push-user is empty or holds ':', which a Basic \
                 credential cannot carry\n"
            );
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(stdout(out), "");
        }
        // The token file is absent, so a read of it would fail the push.
        let out = push_from(&client, &[token.as_str(), "--push-user=u", "origin"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stdout(&out), "");
        assert_eq!(
            stderr(&out),
            "no ref matches [remote \"origin\"] push-branches\n"
        );
        silent.assert_untouched();
    }

    /// With no ref that `push-branches` selects, an HTTP push refuses the
    /// push address and a proxy URL that the HTTP client refuses, from the
    /// key `proxy` and from the proxy variables, with the error of a push of
    /// a refspec. A refused address comes before a refused proxy. The push
    /// makes no connection.
    #[test]
    fn push_branches_with_no_match_refuses_the_options_of_the_http_client() {
        let setup = Setup::new("cli-push-branches-nomatch-proxy");
        let client = setup.init("client", "archive");
        let silent = Silent::new();
        let url = silent.url("http");
        add_config(
            &client,
            &format!(
                "[remote \"keyed\"]\nurl={url}\nproxy=ftp://proxy:3128\n\
                 push-branches=nomatch/**\n\n\
                 [remote \"plain\"]\nurl={url}\npush-branches=nomatch/**\n\n\
                 [remote \"query\"]\nurl={url}?x=1\npush-branches=nomatch/**\n\n\
                 [remote \"both\"]\nurl={url}?x=1\nproxy=ftp://proxy:3128\n\
                 push-branches=nomatch/**\n",
            ),
        );
        let run = |args: &[&str], variable: Option<(&str, &str)>| {
            let mut command = command(ostrya_bin());
            command
                .arg(format!("--repo={}", client.display()))
                .arg("push")
                .args(args)
                .env_remove("OSTREE_REPO");
            if let Some((name, value)) = variable {
                command.env(name, value);
            }
            command.output().unwrap()
        };
        let proxy = |proxy: &str| {
            format!(
                "error: unsupported: proxy url {proxy}: a proxy is reached over \
                 http://host[:port], socks5://host[:port], or socks5h://host[:port] alone\n"
            )
        };
        let query = format!(
            "error: invalid input: address: fetch: mirror url {url}?x=1 carries a query \
             string, which the fetcher does not send\n"
        );
        for (remote, variable, expected) in [
            ("keyed", None, proxy("ftp://proxy:3128")),
            ("plain", Some(("http_proxy", "ftp://x")), proxy("ftp://x")),
            ("query", None, query.clone()),
            ("both", None, query.clone()),
            ("query", Some(("http_proxy", "ftp://x")), query.clone()),
        ] {
            for args in [&[remote][..], &[remote, "main"]] {
                let out = run(args, variable);
                assert_eq!(stderr(&out), expected, "{args:?} {variable:?}");
                assert_eq!(out.status.code(), Some(1), "{args:?}");
                assert_eq!(stdout(&out), "", "{args:?}");
            }
        }
        let out = run(&["plain"], None);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stdout(&out), "");
        assert_eq!(
            stderr(&out),
            "no ref matches [remote \"plain\"] push-branches\n"
        );
        silent.assert_untouched();
    }

    /// The push ignores `tls-permissive=true` on a remote whose push address
    /// is `http://`. The push uses no TLS, and it succeeds.
    #[test]
    fn tls_permissive_is_ignored_for_an_http_address() {
        let setup = Setup::new("cli-permissive-http");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "archive");
        add_config(&server, ANONYMOUS_PUSH);
        let serving = Serving::start(&server, &[]);
        assert!(serving.url.starts_with("http://"), "{}", serving.url);
        add_config(
            &client,
            &format!(
                "[remote \"permissive-http\"]\nurl={}\ntls-permissive=true\n",
                serving.url
            ),
        );
        let out = push_from(&client, &["permissive-http", "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {commit}\n"));
        assert_eq!(rev_parse(&server, "main"), commit);
    }

    /// An HTTP push reaches `ostrya serve` through the `socks5h://` proxy of
    /// the `proxy` key. The remote names the server by `localhost`, so the
    /// proxy gets the host name.
    #[test]
    fn a_push_goes_through_a_socks5h_proxy_key() {
        let setup = Setup::new("cli-proxy-socks");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "archive");
        add_config(&server, ANONYMOUS_PUSH);
        let serving = Serving::start(&server, &[]);
        let url = serving.url.replace("127.0.0.1", "localhost");
        assert!(url.starts_with("http://localhost:"), "{url}");
        let port: u16 = url
            .trim_end_matches('/')
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let peer = socks::TestSocks::start(socks::Socks::OPEN);
        add_config(
            &client,
            &format!("[remote \"socks\"]\nurl={url}\nproxy={}\n", peer.url()),
        );
        let out = push_from(&client, &["socks", "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {commit}\n"));
        assert_eq!(rev_parse(&server, "main"), commit);
        let seen = peer.seen();
        assert!(!seen.is_empty());
        for record in &seen {
            assert_eq!(record.atyp, Some(0x03), "{record:?}");
            assert_eq!(record.host, "localhost", "{record:?}");
            assert_eq!(record.port, port, "{record:?}");
        }
    }

    /// With no client group, the implicit group `anonymous` reads each ref
    /// and opens no push session. An anonymous push gets 403, the command
    /// exits 1, and the server ref stays absent.
    #[test]
    fn serve_refuses_a_push_of_a_read_only_group_with_403() {
        let setup = Setup::new("cli-serve-403");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, _) = setup.client(&src);
        let server = setup.init("server", "archive");
        let serving = Serving::start(&server, &[]);
        let out = push_from(&client, &[&serving.url, "main"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(stdout(&out), "");
        assert_eq!(
            stderr(&out),
            "error: unauthorized: client group 'anonymous' opens no push session\n"
        );
        assert!(!server.join("refs/heads/main").exists());
    }

    /// `--collection` sends the plain DST as `@ID:NAME`, and the items of the
    /// collection write `refs/mirrors/ID/NAME`. A ref of a collection with no
    /// item of the group gets `ref-denied`.
    #[test]
    fn a_collection_push_over_http_takes_the_items_of_the_collection() {
        let setup = Setup::new("cli-collection");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let client = setup.init("client", "archive");
        let config = client.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        let text = text.replacen("[core]\n", "[core]\ncollection-id=org.example.Os\n", 1);
        std::fs::write(&config, text).unwrap();
        let commit_to = |branch: &str| {
            let repo = format!("--repo={}", client.display());
            let args = [
                repo.as_str(),
                "commit",
                "-b",
                branch,
                "-s",
                "subject",
                src.to_str().unwrap(),
            ];
            ok("ostrya", &args).trim().to_owned()
        };
        let commit = commit_to("main");
        commit_to("@org.example.Other:other");
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"os\"]\nauth=anonymous\nallow=w:@org.example.Os:**\n",
        );
        let serving = Serving::start(&server, &[]);

        let out = push_from(
            &client,
            &[&serving.url, "--collection=org.example.Os", "main"],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out),
            format!("@org.example.Os:main (new) {commit}\n")
        );
        assert_eq!(
            std::fs::read_to_string(server.join("refs/mirrors/org.example.Os/main")).unwrap(),
            format!("{commit}\n")
        );
        assert!(!server.join("refs/heads/main").exists());

        let out = push_from(&client, &[&serving.url, "@org.example.Other:other"]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert_eq!(stdout(&out), "");
        assert_eq!(
            stderr(&out),
            "error: ref-denied: the policy gives no r on ref '@org.example.Other:other'\n"
        );
        assert!(!server.join("refs/mirrors/org.example.Other").exists());
    }

    /// The push checks the remote and makes the transport ready before its
    /// own local work. `ostrya push` refuses an HTTP option that is not
    /// valid before it reads a refspec. `ostrya push-tree` refuses an option
    /// of the other transport before it reads the body file.
    #[test]
    fn the_transport_checks_come_before_the_local_work() {
        let setup = Setup::new("cli-order");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let (client, _) = setup.client(&src);
        let silent = Silent::new();
        let https = silent.url("https");
        // The refspec names no ref, and the push-user has no token file.
        let out = push_from(&client, &["--push-user=bob", &https, "nosuchref"]);
        assert_refused(
            &out,
            "error: invalid input: push-user needs push-token-file",
        );
        // A token file that does not exist, beside the same refspec.
        let absent = setup.path("absent-token");
        let token = format!("--push-token-file={}", absent.display());
        let out = push_from(&client, &[&token, &https, "nosuchref"]);
        assert_refused(
            &out,
            &format!("error: i/o error: push-token-file '{}': ", absent.display()),
        );
        // A depth of less than -1 is a check of the local work too.
        let out = push_from(&client, &["--push-user=bob", "--depth=-2", &https, "main"]);
        assert_refused(
            &out,
            "error: invalid input: push-user needs push-token-file",
        );
        silent.assert_untouched();

        let ca = format!("--tls-ca-path={}", fixture("ca.pem").display());
        let body = format!("--body-file={}", setup.path("absent-body").display());
        let out = ostrya(&[
            "push-tree",
            "ssh://localhost/srv/repo",
            src.to_str().unwrap(),
            "--onto",
            "main",
            &ca,
            &body,
        ]);
        assert_refused(
            &out,
            "error: invalid input: tls-ca-path applies to an HTTP address",
        );
        // Without the option of the other transport, the command reads the
        // body file.
        let out = ostrya(&[
            "push-tree",
            "ssh://localhost/srv/repo",
            src.to_str().unwrap(),
            "--onto",
            "main",
            &body,
        ]);
        assert_refused(&out, "absent-body");
        // The command also refuses an HTTP option before it reads the body
        // file.
        let out = ostrya(&[
            "push-tree",
            &https,
            src.to_str().unwrap(),
            "--onto",
            "main",
            "--push-user=bob",
            &body,
        ]);
        assert_refused(
            &out,
            "error: invalid input: push-user needs push-token-file",
        );
        silent.assert_untouched();
    }

    /// The commit of `name` in `repo`, parsed by the library.
    fn load_commit(repo: &Path, name: &str) -> ostrya::Commit {
        block_on(async {
            let repo = Repo::open(repo).await.unwrap();
            let checksum = repo.resolve_rev(name, false).await.unwrap().unwrap();
            repo.load_commit(&checksum).await.unwrap().0
        })
    }

    /// `ostrya push --onto` over HTTP prints the commit of the server alone.
    /// The commit takes the subject and the timestamp of the local commit, or
    /// `--timestamp`. A second push moves the branch, with the first commit
    /// of the server as the parent. `--tag` creates the tag, and `--bind-ref`
    /// binds a name with no ref. `--orphan` on a present branch needs `d`. A
    /// client group with no `c` gets `ref-denied`.
    #[test]
    fn push_onto_over_http_makes_a_server_commit() {
        let setup = Setup::new("cli-onto");
        let src = tree(setup.tmp.path(), "tree", 3, 1000);
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=c:srv/**;t:**\n",
        );
        let serving = Serving::start(&server, &[]);
        let url = serving.url.as_str();
        let local = load_commit(&client, "main");

        let out = push_from(&client, &["--onto=srv/main", url, "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let first = stdout(&out);
        assert_eq!(first.len(), 65, "{first:?}");
        let first = first.trim();
        assert_ne!(first, commit);
        assert_eq!(rev_parse(&server, "srv/main"), first);
        let made = load_commit(&server, "srv/main");
        assert_eq!(made.parent, None);
        assert_eq!(made.subject, local.subject);
        assert_eq!(made.timestamp, local.timestamp);
        assert_eq!(made.ref_bindings(), ["srv/main"]);
        assert_eq!(made.root_dirtree, local.root_dirtree);

        let out = push_from(
            &client,
            &[
                "--onto=srv/main",
                "--tag=v1",
                "--bind-ref=srv/bound",
                "--timestamp=@1600000000",
                url,
                "main",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        let second = stdout(&out).trim().to_owned();
        assert_eq!(rev_parse(&server, "srv/main"), second);
        assert_eq!(rev_parse(&server, "v1"), second);
        let made = load_commit(&server, "srv/main");
        assert_eq!(made.parent.map(|p| p.to_hex()).as_deref(), Some(first));
        assert_eq!(made.timestamp, 1_600_000_000);
        assert_eq!(made.ref_bindings(), ["srv/bound", "srv/main", "v1"]);

        // A tag that exists and `--orphan` without `d` change no ref.
        let out = push_from(&client, &["--onto=srv/main", "--tag=v1", url, "main"]);
        assert_refused(&out, "error: ref-mismatch: ");
        let out = push_from(&client, &["--onto=srv/main", "--orphan", url, "main"]);
        assert_refused(&out, "error: non-fast-forward: ");
        let out = push_from(&client, &["--onto=other", url, "main"]);
        assert_refused(&out, "error: ref-denied: ");
        assert_eq!(rev_parse(&server, "srv/main"), second);
    }

    /// `ostrya push --onto` over HTTP of a commit with two attachments, of
    /// which one has the other as its own attachment, gives a commit with
    /// field 2 of the local commit. The server holds each attachment complete
    /// with no ref, and passes `fsck`.
    #[test]
    fn push_onto_over_http_keeps_the_attachments() {
        let setup = Setup::new("cli-onto-attachments");
        let client = setup.init("client", "archive");
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=c:srv/**\n",
        );
        let client_arg = format!("--repo={}", client.display());
        let commit = |branch: &str, files: usize, related: &[String]| {
            let src = tree(setup.tmp.path(), branch, files, 100 * files);
            let mut args = vec![
                client_arg.as_str(),
                "commit",
                "-b",
                branch,
                "-s",
                branch,
                "--no-xattrs",
                src.to_str().unwrap(),
            ];
            args.extend(related.iter().map(String::as_str));
            let out = ok("ostrya", &args);
            Checksum::from_hex(out.trim()).unwrap()
        };
        let inner = commit("inner", 1, &[]);
        let outer = commit("outer", 2, &[format!("--related=boot/inner={inner}")]);
        commit(
            "main",
            3,
            &[
                format!("--related=boot/outer={outer}"),
                format!("--related=boot/inner={inner}"),
            ],
        );
        let serving = Serving::start(&server, &[]);

        let out = push_from(&client, &["--onto=srv/main", &serving.url, "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        let made = stdout(&out).trim().to_owned();
        assert_eq!(rev_parse(&server, "srv/main"), made);
        assert_eq!(
            load_commit(&server, "srv/main").related,
            load_commit(&client, "main").related
        );
        let out = ok(
            "ostrya",
            &[
                &format!("--repo={}", server.display()),
                "show",
                "--print-related",
                &made,
            ],
        );
        assert_eq!(out, format!("boot/inner {inner}\nboot/outer {outer}\n"));
        block_on(async {
            let client = Repo::open(&client).await.unwrap();
            let server = Repo::open(&server).await.unwrap();
            for attachment in [outer, inner] {
                assert_eq!(
                    server.commit_state(&attachment).await.unwrap(),
                    ostrya::CommitState::Normal,
                    "{attachment}"
                );
                for name in client.traverse_commit(&attachment, 0).await.unwrap() {
                    assert!(
                        server.has_object(name.ty, &name.checksum).await.unwrap(),
                        "{attachment}: {name:?}"
                    );
                }
            }
            assert_eq!(
                server.list_refs(None).await.unwrap(),
                [("srv/main".to_owned(), Checksum::from_hex(&made).unwrap())]
            );
            let fsck = server.fsck(&ostrya::FsckOptions::default()).await.unwrap();
            assert!(fsck.is_ok(), "{fsck:?}");
        });
    }

    /// `ostrya push-tree` over HTTP takes `--tag`, `--bind-ref`, and
    /// `--collection`, and refuses a binding key of `--add-metadata-string`
    /// before any connection.
    #[test]
    fn push_tree_over_http_takes_the_options_of_a_server_commit() {
        let setup = Setup::new("cli-tree-options");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=c:**;t:**;c:@org.example.Os:**\n",
        );
        let serving = Serving::start(&server, &[]);
        let src_arg = src.to_str().unwrap();
        let out = ostrya(&[
            "push-tree",
            &serving.url,
            src_arg,
            "--onto=main",
            "--tag=v1",
            "--bind-ref=bound",
            "--timestamp=@1700000000",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        let commit = stdout(&out).trim().to_owned();
        assert_eq!(rev_parse(&server, "main"), commit);
        assert_eq!(rev_parse(&server, "v1"), commit);
        let made = load_commit(&server, "main");
        assert_eq!(made.ref_bindings(), ["bound", "main", "v1"]);
        assert_eq!(made.timestamp, 1_700_000_000);

        let out = ostrya(&[
            "push-tree",
            &serving.url,
            src_arg,
            "--onto=main",
            "--collection=org.example.Os",
            "--timestamp=@1700000000",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        let mirrored = stdout(&out).trim().to_owned();
        let mirror = server.join("refs/mirrors/org.example.Os/main");
        assert_eq!(
            std::fs::read_to_string(mirror).unwrap(),
            format!("{mirrored}\n")
        );
        let made = load_commit(&server, &mirrored);
        assert_eq!(made.collection_binding(), Some("org.example.Os"));
        assert_eq!(made.parent, None);

        let silent = Silent::new();
        for key in ["ostree.ref-binding", "ostree.collection-binding"] {
            let out = ostrya(&[
                "push-tree",
                &silent.url("http"),
                src_arg,
                "--onto=main",
                &format!("--add-metadata-string={key}=x"),
            ]);
            assert_refused(&out, &format!("'{key}', which the server writes"));
        }
        silent.assert_untouched();
    }

    /// The regular files under `root`, with their contents, in path order.
    fn files_of(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    let content = std::fs::read(&path).unwrap();
                    files.push((path.strip_prefix(root).unwrap().to_owned(), content));
                }
            }
        }
        files.sort();
        files
    }

    /// `ostrya push-tree --consume` over HTTP prints the commit, moves the
    /// branch to it, and removes DIR.
    #[test]
    fn push_tree_over_http_with_consume_removes_dir() {
        let setup = Setup::new("cli-tree-consume");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=c:**\n",
        );
        let serving = Serving::start(&server, &[]);
        let out = ostrya(&[
            "push-tree",
            &serving.url,
            src.to_str().unwrap(),
            "--onto=main",
            "--consume",
        ]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stderr(&out), "");
        let commit = stdout(&out).trim().to_owned();
        assert_eq!(rev_parse(&server, "main"), commit);
        assert!(!src.exists(), "the push kept DIR");
    }

    /// If the response to the commit is lost, the outcome of the push is
    /// unknown. `push-tree --consume` then keeps DIR, writes the error line
    /// and a line that states that DIR is kept, and exits 1. The server
    /// applied the commit.
    #[test]
    fn a_lost_commit_response_with_consume_keeps_dir_and_says_so() {
        let setup = Setup::new("cli-tree-consume-lost");
        let src = tree(setup.tmp.path(), "tree", 2, 100);
        let before = files_of(&src);
        let server = setup.init("server", "archive");
        add_config(
            &server,
            "[ex-ostrya client \"push\"]\nauth=anonymous\nallow=c:**\n",
        );
        let serving = Serving::start(&server, &[]);
        let addr: SocketAddr = serving
            .url
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .parse()
            .unwrap();
        let proxy = CountingProxy::start(addr, CommitResponse::Drop);
        let out = ostrya(&[
            "push-tree",
            &proxy.url,
            src.to_str().unwrap(),
            "--onto=main",
            "--consume",
        ]);
        let err = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert_eq!(stdout(&out), "");
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 2, "{err}");
        assert!(
            lines[0].starts_with("error: the outcome of the commit of [\"main\"] is unknown: "),
            "{err}"
        );
        assert_eq!(
            lines[1],
            format!(
                "warning: {}: kept, because the push can have written the refs",
                src.display()
            )
        );
        assert_eq!(proxy.seen.commits.load(Ordering::SeqCst), 1);
        assert_eq!(files_of(&src), before);
        assert_eq!(rev_parse(&server, "main").len(), 64);
    }

    /// Returns `true` if the `ostree` command and `openssl` are installed.
    /// `openssl` makes the certificates of the check. If [`REQUIRE_OSTREE`]
    /// is set and either program is absent, the test fails. If it is not
    /// set, the test skips and says so.
    #[cfg(target_os = "linux")]
    fn tools_available() -> bool {
        let runs = |program: &str, arg: &str| {
            command(program)
                .arg(arg)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        for (program, arg) in [("ostree", "--version"), ("openssl", "version")] {
            let found = runs(program, arg);
            assert!(
                found || std::env::var_os(REQUIRE_OSTREE).is_none(),
                "{REQUIRE_OSTREE} is set and `{program}` is not installed"
            );
            if !found {
                eprintln!("skipped: `{program}` is not installed");
                return false;
            }
        }
        true
    }

    /// A CA and a server certificate for `127.0.0.1` that it signed, for the
    /// HTTPS pull of the `ostree` command. The TLS fixtures name one subject
    /// for the CA and for the server certificate. An OpenSSL client reads
    /// that server certificate as a self-signed leaf, so `ostree` needs a
    /// pair of its own.
    #[cfg(target_os = "linux")]
    struct Pki {
        ca: PathBuf,
        cert: PathBuf,
        key: PathBuf,
    }

    /// Generate a [`Pki`] under `dir` with `openssl`. Each certificate takes
    /// a config file of its own, and `OPENSSL_CONF` names no file, so no
    /// distinguished-name section of a host config replaces the subject.
    #[cfg(target_os = "linux")]
    fn make_pki(dir: &Path) -> Pki {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("ca.cnf"),
            "[req]\ndistinguished_name = dn\nx509_extensions = v3\n[dn]\n[v3]\n\
             basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("leaf.cnf"),
            "[req]\ndistinguished_name = dn\n[dn]\n[v3]\nbasicConstraints = critical,CA:FALSE\n\
             keyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n\
             subjectAltName = IP:127.0.0.1\n",
        )
        .unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let openssl = |args: &[&str]| {
            let out = command("openssl")
                .args(args)
                .env("OPENSSL_CONF", "/dev/null")
                .output()
                .expect("run openssl");
            assert!(
                out.status.success(),
                "openssl {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        let p256 = [
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ];
        openssl(&[&p256[..], &["-out", &at("ca.key")]].concat());
        openssl(&[
            "req",
            "-x509",
            "-new",
            "-sha256",
            "-key",
            &at("ca.key"),
            "-subj",
            "/CN=ostrya push test ca",
            "-days",
            "2",
            "-config",
            &at("ca.cnf"),
            "-out",
            &at("ca.pem"),
        ]);
        openssl(&[&p256[..], &["-out", &at("server.key")]].concat());
        openssl(&[
            "req",
            "-new",
            "-sha256",
            "-key",
            &at("server.key"),
            "-subj",
            "/CN=127.0.0.1",
            "-config",
            &at("leaf.cnf"),
            "-out",
            &at("server.csr"),
        ]);
        openssl(&[
            "x509",
            "-req",
            "-sha256",
            "-in",
            &at("server.csr"),
            "-CA",
            &at("ca.pem"),
            "-CAkey",
            &at("ca.key"),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            &at("leaf.cnf"),
            "-extensions",
            "v3",
            "-out",
            &at("server.pem"),
        ]);
        Pki {
            ca: dir.join("ca.pem"),
            cert: dir.join("server.pem"),
            key: dir.join("server.key"),
        }
    }

    /// After `ostrya push` over HTTPS to `ostrya serve`, the receiving
    /// `bare-user` repository passes `ostree fsck`. `ostree pull` over
    /// HTTPS from the archive view of the same server gives the pushed commit
    /// in a new archive repository. The pull sends no credential, so the
    /// server has a group of anonymous readers. This repository passes
    /// `ostree fsck` too.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_tool_checks_and_pulls_a_push_over_https() {
        if !tools_available() {
            return;
        }
        let setup = Setup::new("cli-tool");
        let src = tree(setup.tmp.path(), "tree", 6, 70_000);
        std::os::unix::fs::symlink("a/file-0", src.join("link")).unwrap();
        let (client, commit) = setup.client(&src);
        let server = setup.init("server", "bare-user");
        add_credential_group(&server);
        add_config(
            &server,
            "[ex-ostrya client \"readers\"]\nauth=anonymous\nallow=r:**\n",
        );
        let pki = make_pki(&setup.path("pki"));
        let serving = Serving::start(
            &server,
            &[
                &format!("--tls-cert={}", pki.cert.display()),
                &format!("--tls-key={}", pki.key.display()),
            ],
        );
        assert!(serving.url.starts_with("https://"), "{}", serving.url);
        let out = push_from(
            &client,
            &[
                &format!("--tls-ca-path={}", pki.ca.display()),
                &format!("--push-token-file={}", setup.alice.display()),
                &serving.url,
                "main",
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), format!("main (new) {commit}\n"));
        let server_arg = format!("--repo={}", server.display());
        ok("ostree", &[&server_arg, "fsck"]);

        let pulled = setup.path("pulled");
        let pulled_arg = format!("--repo={}", pulled.display());
        ok("ostree", &[&pulled_arg, "init", "--mode=archive"]);
        ok(
            "ostree",
            &[
                &pulled_arg,
                "remote",
                "add",
                "--no-gpg-verify",
                &format!("--set=tls-ca-path={}", pki.ca.display()),
                "origin",
                &serving.url,
            ],
        );
        ok("ostree", &[&pulled_arg, "pull", "origin", "main"]);
        ok("ostree", &[&pulled_arg, "fsck"]);
        let tip = ok("ostree", &[&pulled_arg, "rev-parse", "origin:main"]);
        assert_eq!(tip.trim(), commit);
    }
}
