//! The TLS configuration of the fetcher.
//!
//! Each [`Fetcher`](crate::Fetcher) builds two rustls [`ClientConfig`]s. One
//! presents the configured client certificate, and one presents none. Both
//! hold the same crypto provider, protocol versions, trust anchors, and ALPN
//! offer. With no client certificate, the two are one `Arc`.
//!
//! ALPN offers `h2` before `http/1.1` unless HTTP/2 is off. The server picks
//! the protocol from the offer during the handshake.
//!
//! The read of the host trust store and the key derivation of an encrypted
//! key run on the blocking pool, so the build is async. All other work
//! decodes bytes that are already in memory. Under a bypass variant, no store
//! is read, and [`ClientConfigs::has_trust_anchors`] is `true`.
//!
//! [`server_config`] builds the configuration of an HTTP server with the same
//! provider and the same key loaders. [`client_cert_verifier`] builds the
//! verifier of a client certificate that the server configuration takes.

use std::io::BufReader;
use std::sync::Arc;

use ostrya_rt as rt;
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use super::{Error, Result};

/// The trust setting that a fetcher verifies a server certificate with.
///
/// The default is [`System`](TrustRoots::System). No variant checks
/// revocation, because the anchored path configures no CRL.
///
/// All TLS connections use the `graviola` crypto provider of rustls. The
/// provider is Rust and assembly, with formally verified assembly where it is
/// available. It adds no C code and no `cc` build dependency.
///
/// # Bypass variants
///
/// [`DangerousAcceptAnyChain`](TrustRoots::DangerousAcceptAnyChain) and
/// [`DangerousAcceptAny`](TrustRoots::DangerousAcceptAny) bypass the
/// verification of the server certificate. They are for an origin whose
/// certificate the operator does not want to check. Under a bypass variant,
/// the fetcher reads no trust store.
///
/// Both variants verify the handshake signature, so the peer proves that it
/// holds the private key of the certificate that it presents. Nobody vouches
/// for that certificate, so the peer is not authenticated.
///
/// An active attacker on the path can present a certificate of its own, and
/// the handshake completes. A credential sent to such an origin goes to the
/// party that answers the connection.
///
/// The cleartext credential checks of the fetcher read the scheme alone, so a
/// credential goes to a bypass origin. The `ostree` command and `curl -k` also
/// send it. The operator who selects a bypass accepts this risk.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum TrustRoots {
    /// The certificates that the host system trusts.
    #[default]
    System,
    /// The PEM-encoded certificates in this blob, and no other certificates.
    ///
    /// If the blob does not decode as PEM, holds no certificate, or holds a
    /// certificate that the root store refuses, [`Fetcher::new`] returns
    /// [`Error::Fetch`].
    ///
    /// [`Fetcher::new`]: crate::Fetcher::new
    Pem(Vec<u8>),
    /// A bypass that accepts any server chain and keeps the host name check.
    ///
    /// The chain needs no trust anchor. The fetcher checks no expiry and no
    /// key usage, so a client certificate or a CA certificate passes as a
    /// server leaf. The certificate must carry the host name that the request
    /// names. [`TrustRoots`](TrustRoots#bypass-variants) states the risk.
    DangerousAcceptAnyChain,
    /// A bypass that accepts any server certificate, with no host name check.
    ///
    /// This variant is
    /// [`DangerousAcceptAnyChain`](TrustRoots::DangerousAcceptAnyChain) with
    /// the host name check removed. The certificate can carry any name.
    /// [`TrustRoots`](TrustRoots#bypass-variants) states the risk.
    DangerousAcceptAny,
}

/// A client certificate and its private key, for TLS client authentication.
///
/// Both are PEM-encoded. A remote that authenticates its clients with TLS
/// needs an identity.
#[derive(Clone, Eq, PartialEq)]
pub struct ClientIdentity {
    /// The client certificate, followed by any intermediate certificates.
    ///
    /// If the blob holds no certificate, [`Fetcher::new`] returns
    /// [`Error::Fetch`].
    ///
    /// [`Fetcher::new`]: crate::Fetcher::new
    pub cert_chain_pem: Vec<u8>,
    /// The private key of the client certificate.
    ///
    /// The blob holds one section or more. The fetcher reads the first
    /// section whose armor label names a private key, and that section
    /// selects the path:
    ///
    /// - A `PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY` section is
    ///   read as it is.
    /// - An `ENCRYPTED PRIVATE KEY` section is PKCS#8 under PBES2.
    ///   [`key_passphrase`](ClientIdentity::key_passphrase) decrypts it.
    ///
    /// If the blob holds no private key section, [`Fetcher::new`] returns
    /// [`Error::Fetch`].
    ///
    /// [`Fetcher::new`]: crate::Fetcher::new
    pub key_pem: Vec<u8>,
    /// The passphrase of an encrypted PKCS#8 private key.
    ///
    /// If this is set and the key section carries no encryption, the fetcher
    /// refuses the key. A passphrase that decrypts nothing hides a
    /// configuration mistake.
    ///
    /// # Algorithms
    ///
    /// - Ciphers: AES-128-CBC, AES-192-CBC, AES-256-CBC, AES-128-GCM, and
    ///   AES-256-GCM.
    /// - GCM parameters: a 12-byte nonce as a bare OCTET STRING. The 16-byte
    ///   tag is at the end of the ciphertext.
    /// - Key derivation functions: PBKDF2 with an HMAC-SHA-2 pseudorandom
    ///   function, and scrypt.
    ///
    /// # Key derivation cost
    ///
    /// The key file sets the cost of the key derivation. The iteration count
    /// of PBKDF2 and the cost parameter of scrypt come from the file. A file
    /// with an extreme parameter uses that much processor time or memory. The
    /// operator supplies the key file, so ostrya applies no bound to either
    /// parameter.
    ///
    /// # Refusals
    ///
    /// [`Fetcher::new`] returns [`Error::Fetch`], with a message of its own,
    /// in each of these cases:
    ///
    /// - The key is encrypted, and no passphrase is set.
    /// - A passphrase is set, and the key section carries no encryption.
    /// - The passphrase does not decrypt the key.
    /// - This build has no implementation of the PBES2 cipher or key
    ///   derivation function. The message names the OID. DES, 3DES, and
    ///   PBKDF2 with an HMAC-SHA-1 pseudorandom function get this refusal.
    /// - The key is under PKCS#5 PBES1, which the `pkcs5` crate parses and
    ///   does not decrypt. The message names PBES1. `pkcs5` recognizes six
    ///   PBES1 OIDs, and an OID outside that set gives a DER decoding failure.
    ///   A corrupted document gives the same failure, so the two cases look
    ///   the same.
    /// - The parameters of a GCM cipher are the RFC 5084 `GCMParameters`
    ///   SEQUENCE. The message is a DER decoding failure.
    /// - The salt of PBKDF2 or scrypt is longer than 32 bytes. The message is
    ///   a DER decoding failure. The OpenSSL default salt is 16 bytes.
    /// - The key is in the legacy OpenSSL traditional PEM format, with a
    ///   `Proc-Type: 4,ENCRYPTED` header line in the section. The message
    ///   names the `openssl pkcs8 -topk8` conversion, which gives a PKCS#8
    ///   key. This refusal applies with or without a passphrase.
    ///
    /// [`Fetcher::new`]: crate::Fetcher::new
    pub key_passphrase: Option<String>,
}

/// Redacts the private key and the passphrase.
///
/// A logged configuration holds neither. The key shows as its length in
/// bytes, and the passphrase shows as `"<redacted>"` if it is set. The
/// certificate chain is public material and shows in full.
impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("cert_chain_pem", &self.cert_chain_pem)
            .field(
                "key_pem",
                &format!("<{} bytes redacted>", self.key_pem.len()),
            )
            .field(
                "key_passphrase",
                &self.key_passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The TLS options of a fetcher.
///
/// The default trusts the host system store, [`TrustRoots::System`], and
/// presents no client certificate.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsOptions {
    /// The trust setting for the server certificate.
    pub roots: TrustRoots,
    /// The client certificate to present, for a remote that requires one.
    ///
    /// The fetcher presents the certificate to the origin that a request
    /// names, the origin of a mirror or of a URL target. A redirect hop at
    /// another origin gets no certificate. [`Fetcher::fetch`] states the
    /// redirect rules.
    ///
    /// [`Fetcher::fetch`]: crate::Fetcher::fetch
    pub client_identity: Option<ClientIdentity>,
}

/// The client configurations one fetcher opens its connections with.
#[derive(Debug)]
pub(crate) struct ClientConfigs {
    /// What a connection to the origin a route named is opened with. It
    /// presents the configured client certificate.
    pub(crate) with_identity: Arc<ClientConfig>,
    /// What a connection to a redirect hop at any other origin is opened with.
    /// It presents no client certificate. With none configured this is the
    /// other field's own `Arc`.
    pub(crate) without_identity: Arc<ClientConfig>,
    /// `true` if a handshake has what it needs to verify the peer. A store
    /// with no anchor reaches here for a fetcher whose mirrors are all
    /// cleartext, which opens no handshake to reach them. The caller refuses
    /// a fetch that opens one, from the origin of the route or from a redirect
    /// hop. A bypass variant of [`TrustRoots`] reads no store and reports
    /// `true`, because its handshake consults no anchor and completes.
    pub(crate) has_trust_anchors: bool,
}

/// Builds the shared client configurations.
///
/// `http2` selects whether ALPN offers `h2`. `https` tells whether any mirror
/// is reached over TLS, which makes an empty system trust store fatal.
/// `reaches_tls` tells whether any fetch can open a handshake, through a
/// mirror, a URL target, or a redirect. Without it, [`TrustRoots::System`]
/// reads no store and gives the empty one. `https` implies `reaches_tls`.
pub(crate) async fn client_config(
    options: &TlsOptions,
    http2: bool,
    https: bool,
    reaches_tls: bool,
) -> Result<ClientConfigs> {
    let provider = Arc::new(rustls_graviola::default_provider());
    let verification = verification(&options.roots, https, reaches_tls, &provider).await?;
    let has_trust_anchors = match &verification {
        Verification::Anchors(store) => !store.is_empty(),
        Verification::Bypass(_) => true,
    };
    let alpn = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let mut plain = shared(&provider, &verification)?.with_no_client_auth();
    plain.alpn_protocols = alpn.clone();
    let without_identity = Arc::new(plain);
    // The certificate half is built only where a certificate is configured, so
    // a fetcher without one holds one configuration under two names.
    let with_identity = match &options.client_identity {
        Some(identity) => {
            let chain = parse_certs(&identity.cert_chain_pem)?;
            if chain.is_empty() {
                return Err(Error::Fetch(
                    "client certificate holds no certificate".into(),
                ));
            }
            let key = parse_key(&identity.key_pem, identity.key_passphrase.as_deref()).await?;
            let mut config = shared(&provider, &verification)?
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::Fetch(format!("client certificate rejected: {e}")))?;
            config.alpn_protocols = alpn;
            Arc::new(config)
        }
        None => without_identity.clone(),
    };
    Ok(ClientConfigs {
        with_identity,
        without_identity,
        has_trust_anchors,
    })
}

/// Builds the verifier of a client certificate from the PEM CA certificates
/// `client_ca_pem`.
///
/// The verifier is the WebPKI verifier of rustls with the `graviola` crypto
/// provider. It verifies a certificate chain against the CA certificates as
/// trust anchors, the validity period of each certificate, and the
/// `clientAuth` extended key usage of the end-entity certificate. It checks
/// no revocation. A TLS handshake with this verifier also serves a client
/// that presents no certificate.
///
/// A server builds one verifier, and gives it to [`server_config`] and to
/// each other check of a client certificate, for example of a certificate
/// that a proxy forwards.
///
/// # Errors
///
/// - [`Error::Fetch`] if `client_ca_pem` does not decode as PEM, holds no
///   certificate, or holds a certificate that the root store refuses.
/// - [`Error::Fetch`] if rustls refuses the verifier that it builds from the
///   certificates.
pub fn client_cert_verifier(
    client_ca_pem: &[u8],
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let provider = Arc::new(rustls_graviola::default_provider());
    rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(pem_store(client_ca_pem)?),
        provider,
    )
    .allow_unauthenticated()
    .build()
    .map_err(|e| Error::Fetch(format!("client ca rejected: {e}")))
}

/// Builds the TLS configuration of an HTTP server from PEM bytes.
///
/// The inputs are the certificate chain, the private key, and the passphrase
/// of an encrypted key. With `client_verifier`, the server verifies a client
/// certificate with that verifier, which [`client_cert_verifier`] builds. A
/// client that presents a certificate must present one that the verifier
/// accepts. A client that presents none completes the handshake.
///
/// The key is read as the key of a [`ClientIdentity`] is read, with the same
/// refusals. ALPN offers `h2`, then `http/1.1`.
///
/// # Errors
///
/// - [`Error::Fetch`] if `cert_chain_pem` does not decode as PEM, or holds no
///   certificate.
/// - [`Error::Fetch`] if `key_pem` holds no private key that decodes, or if a
///   refusal of [`ClientIdentity::key_passphrase`] applies.
/// - [`Error::Fetch`] if the crypto provider supports no default protocol
///   version.
/// - [`Error::Fetch`] if rustls refuses the certificate chain with the key,
///   for example a key of another certificate.
pub async fn server_config(
    cert_chain_pem: &[u8],
    key_pem: &[u8],
    key_passphrase: Option<&str>,
    client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls_graviola::default_provider());
    let chain = parse_certs(cert_chain_pem)?;
    if chain.is_empty() {
        return Err(Error::Fetch(
            "server certificate holds no certificate".into(),
        ));
    }
    let key = parse_key(key_pem, key_passphrase).await?;
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Fetch(format!("tls setup: {e}")))?;
    let builder = match client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(chain, key)
        .map_err(|e| Error::Fetch(format!("server certificate rejected: {e}")))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Returns the builder state that both client configurations hold.
///
/// The state is the crypto provider, the protocol versions, and the
/// verification of the server certificate. Both share the store and the
/// bypass verifier by `Arc`, so the store is parsed once and held once.
fn shared(
    provider: &Arc<rustls::crypto::CryptoProvider>,
    verification: &Verification,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Fetch(format!("tls setup: {e}")))?;
    Ok(match verification {
        Verification::Anchors(store) => builder.with_root_certificates(store.clone()),
        Verification::Bypass(verifier) => builder
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone()),
    })
}

/// How the client configurations verify the server certificate.
enum Verification {
    /// Against these trust anchors, which is the full check.
    Anchors(Arc<rustls::RootCertStore>),
    /// Against this verifier, which drops part of the check.
    Bypass(Arc<dyn ServerCertVerifier>),
}

/// Resolves the trust setting into what the configurations verify with.
///
/// `https` tells whether a handshake will consult the anchors, and
/// `reaches_tls` tells whether any handshake can open. A bypass variant and
/// [`TrustRoots::System`] without `reaches_tls` read nothing, so they touch no
/// file system and no blocking pool.
async fn verification(
    roots: &TrustRoots,
    https: bool,
    reaches_tls: bool,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Verification> {
    Ok(match roots {
        TrustRoots::System if !reaches_tls => {
            Verification::Anchors(Arc::new(rustls::RootCertStore::empty()))
        }
        TrustRoots::System => Verification::Anchors(Arc::new(system_store(https).await?)),
        TrustRoots::Pem(pem) => Verification::Anchors(Arc::new(pem_store(pem)?)),
        TrustRoots::DangerousAcceptAnyChain => Verification::Bypass(Arc::new(AcceptAnyChain {
            provider: provider.clone(),
            check_name: true,
        })),
        TrustRoots::DangerousAcceptAny => Verification::Bypass(Arc::new(AcceptAnyChain {
            provider: provider.clone(),
            check_name: false,
        })),
    })
}

/// The verifier that the bypass variants of [`TrustRoots`] install.
///
/// It accepts the chain that the server presents with no trust anchor, no
/// expiry check, and no key-usage check. The anchored path holds the leaf to
/// webpki's `KeyUsage::server_auth`, and this verifier holds it to nothing. So
/// a client certificate or a CA certificate passes as a server leaf. Neither
/// path checks revocation.
///
/// `check_name` selects whether the end-entity certificate must carry the name
/// that the request names. That is the one difference between
/// [`TrustRoots::DangerousAcceptAnyChain`] and [`TrustRoots::DangerousAcceptAny`].
///
/// The three signature members delegate to the crypto provider, so the
/// handshake signature is verified as under the full check. That proves
/// possession of the private key of a certificate that nobody vouches for, so
/// it authenticates no peer.
#[derive(Debug)]
struct AcceptAnyChain {
    provider: Arc<rustls::crypto::CryptoProvider>,
    check_name: bool,
}

impl ServerCertVerifier for AcceptAnyChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if self.check_name {
            let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
            rustls::client::verify_server_name(&cert, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
thread_local! {
    /// The reads of the host trust store that this thread started.
    pub(crate) static SYSTEM_STORE_READS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Assembles the trust anchors that the host system holds. `https` tells
/// whether a handshake will consult them.
async fn system_store(https: bool) -> Result<rustls::RootCertStore> {
    #[cfg(test)]
    SYSTEM_STORE_READS.with(|reads| reads.set(reads.get() + 1));
    let mut store = rustls::RootCertStore::empty();
    // The read and the parse of the host store are file system work, so they
    // run on the blocking pool, away from the executor thread of the caller.
    // The certificates come back as bytes. The add to the store does no I/O.
    let (certs, detail) = rt::unblock(|| {
        let loaded = rustls_native_certs::load_native_certs();
        let detail = loaded.errors.first().map(|e| e.to_string());
        (loaded.certs, detail)
    })
    .await;
    for cert in certs {
        // The loop skips a malformed certificate in the system store, as other
        // consumers of that store do.
        let _ = store.add(cert);
    }
    // A host without a CA bundle holds no anchors. That fails a fetcher with
    // an `https` mirror, because its handshake needs them. A cleartext-only
    // fetcher opens no handshake, so it keeps the empty store.
    if store.is_empty() && https {
        let detail = detail.unwrap_or_else(|| "the system trust store is empty".to_string());
        return Err(Error::Fetch(format!("no trusted certificates: {detail}")));
    }
    Ok(store)
}

/// Assembles the trust anchors that a PEM blob holds.
fn pem_store(pem: &[u8]) -> Result<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    for cert in parse_certs(pem)? {
        store
            .add(cert)
            .map_err(|e| Error::Fetch(format!("trust anchor rejected: {e}")))?;
    }
    if store.is_empty() {
        return Err(Error::Fetch("trust anchors hold no certificate".into()));
    }
    Ok(store)
}

/// Decodes each certificate in a PEM blob.
fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    rustls_pemfile::certs(&mut BufReader::new(pem))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::Fetch(format!("certificate pem: {e}")))
}

/// The armor label of an encrypted PKCS#8 section, which this module
/// decrypts.
const ENCRYPTED_KEY_LABEL: &[u8] = b"ENCRYPTED PRIVATE KEY";

/// The armor labels `rustls_pemfile` reads a private key out of.
const PLAIN_KEY_LABELS: [&[u8]; 3] = [b"PRIVATE KEY", b"RSA PRIVATE KEY", b"EC PRIVATE KEY"];

/// The header that a legacy OpenSSL traditional encrypted PEM carries on a
/// line of its own inside the section.
///
/// RFC 7468 allows no header, so the PEM readers here stop on such a section.
/// The fetcher finds the line first and names the conversion. RFC 1421 makes
/// the space after the colon optional.
const LEGACY_ENCRYPTED_HEADER: &[u8] = b"Proc-Type:";

/// The value of that header in an encrypted section.
const LEGACY_ENCRYPTED_VALUE: &[u8] = b"4,ENCRYPTED";

/// The first section of a PEM blob whose armor label names a private key.
enum KeySection<'a> {
    /// An `ENCRYPTED PRIVATE KEY` section, cut out of the blob, so the
    /// decoder sees that section and nothing around it.
    Encrypted(&'a [u8]),
    /// A section under a label that `rustls_pemfile` reads a key from.
    Plain(&'a [u8]),
}

/// Decodes the private key that a PEM blob holds.
///
/// The first section whose armor label names a private key selects the path.
/// So a blob with a certificate and a key, or with two plain keys, reads as
/// `rustls_pemfile` reads it. An `ENCRYPTED PRIVATE KEY` section in front of a
/// plain key is a difference: that reader does not know the label and skips
/// to the plain key.
///
/// `passphrase` decrypts an `ENCRYPTED PRIVATE KEY` section. A passphrase on a
/// section that carries no encryption is refused, because a passphrase that
/// decrypts nothing hides a configuration mistake.
async fn parse_key(pem: &[u8], passphrase: Option<&str>) -> Result<PrivateKeyDer<'static>> {
    match first_key_section(pem) {
        Some(KeySection::Encrypted(section)) => decrypt_key(section, passphrase).await,
        Some(KeySection::Plain(section)) => {
            if is_legacy_encrypted(section) {
                return Err(Error::Fetch(
                    "private key pem is in the legacy openssl encrypted format. \
                     convert the key to pkcs#8 with `openssl pkcs8 -topk8`"
                        .into(),
                ));
            }
            if passphrase.is_some() {
                return Err(Error::Fetch(
                    "a passphrase is set for a private key pem that carries no encryption".into(),
                ));
            }
            read_plain_key(pem)
        }
        // A blob with no private-key section holds no key, whatever else it
        // carries. `rustls_pemfile` reports that.
        None => read_plain_key(pem),
    }
}

/// Reads the key that `rustls_pemfile` finds first. The section scan selects
/// that section before this call.
fn read_plain_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut BufReader::new(pem))
        .map_err(|e| Error::Fetch(format!("private key pem: {e}")))?
        .ok_or_else(|| Error::Fetch("private key pem holds no key".into()))
}

/// Finds the first section whose armor label names a private key.
///
/// A key blob is a small configuration buffer, so this walks its lines. The
/// walk skips a certificate section and a section under any other label.
fn first_key_section(pem: &[u8]) -> Option<KeySection<'_>> {
    for (start, end) in line_ranges(pem, 0) {
        let Some(label) = armor_label(pem[start..end].trim_ascii(), b"BEGIN") else {
            continue;
        };
        if label == ENCRYPTED_KEY_LABEL {
            return Some(KeySection::Encrypted(section_at(pem, start, label)));
        }
        if PLAIN_KEY_LABELS.contains(&label) {
            return Some(KeySection::Plain(section_at(pem, start, label)));
        }
    }
    None
}

/// Returns the bytes of the section that opens at `begin`.
///
/// The bytes run from that line through the end of the matching end line. A
/// section with no end line runs to the end of the blob, and the decoder
/// reports it as no key.
fn section_at<'a>(pem: &'a [u8], begin: usize, label: &[u8]) -> &'a [u8] {
    for (start, end) in line_ranges(pem, begin) {
        if armor_label(pem[start..end].trim_ascii(), b"END") == Some(label) {
            return &pem[begin..end];
        }
    }
    &pem[begin..]
}

/// Returns the label of a PEM armor line.
///
/// The line is `-----BEGIN <label>-----` for the keyword `BEGIN` and
/// `-----END <label>-----` for `END`. A line that is neither gives `None`.
fn armor_label<'a>(line: &'a [u8], keyword: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(b"-----".as_slice())?
        .strip_prefix(keyword)?
        .strip_prefix(b" ".as_slice())?
        .strip_suffix(b"-----".as_slice())
}

/// Returns `true` if a section carries the header of the legacy OpenSSL
/// traditional encrypted PEM.
///
/// The header opens a line of its own, so the same text in the free space
/// around a section reads as free text.
fn is_legacy_encrypted(section: &[u8]) -> bool {
    line_ranges(section, 0).any(|(start, end)| {
        section[start..end]
            .trim_ascii()
            .strip_prefix(LEGACY_ENCRYPTED_HEADER)
            .is_some_and(|value| value.trim_ascii_start() == LEGACY_ENCRYPTED_VALUE)
    })
}

/// Returns the byte range of each line of `pem` from `from`. Each range holds
/// the newline that ends its line.
fn line_ranges(pem: &[u8], from: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut offset = from;
    std::iter::from_fn(move || {
        let start = offset;
        if start >= pem.len() {
            return None;
        }
        offset = pem[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(pem.len(), |index| start + index + 1);
        Some((start, offset))
    })
}

/// Decrypts an encrypted PKCS#8 section with `passphrase`.
///
/// PBKDF2 and scrypt are slow by design, and the key file sets how slow, so
/// the work runs on the blocking pool, away from the executor thread of the
/// caller. The closure owns its inputs, which costs one copy of the section
/// and one of the passphrase for each fetcher.
async fn decrypt_key(section: &[u8], passphrase: Option<&str>) -> Result<PrivateKeyDer<'static>> {
    let Some(passphrase) = passphrase else {
        return Err(Error::Fetch(
            "private key pem is encrypted, and no passphrase is set".into(),
        ));
    };
    let section = section.to_vec();
    let passphrase = passphrase.to_string();
    rt::unblock(move || decrypt_pkcs8(&section, &passphrase)).await
}

/// Decodes an encrypted PKCS#8 section and decrypts it.
///
/// If the decoder reads no document from the section, the error is the error
/// of an empty blob, because neither holds a key.
fn decrypt_pkcs8(section: &[u8], passphrase: &str) -> Result<PrivateKeyDer<'static>> {
    let no_key = || Error::Fetch("private key pem holds no key".into());
    let text = std::str::from_utf8(section).map_err(|_| no_key())?;
    let (_, document) = pkcs8::SecretDocument::from_pem(text).map_err(|_| no_key())?;
    // The document names the cipher and the key derivation function by OID.
    // The decoder refuses an OID that it has no implementation for. DES and
    // 3DES are compiled out, so a PBES2 key under either stops here.
    let info = document
        .decode_msg::<pkcs8::EncryptedPrivateKeyInfoRef<'_>>()
        .map_err(|e| match e.kind() {
            pkcs8::der::ErrorKind::OidUnknown { oid } => unsupported_algorithm(&oid),
            _ => Error::Fetch(format!("encrypted private key pem: {e}")),
        })?;
    // `pkcs5` panics on a scrypt cost parameter of 0 when it computes the
    // base-2 logarithm of the parameter. The check gives the refusal of an
    // invalid scrypt parameter first.
    let scrypt = info
        .encryption_algorithm
        .pbes2()
        .and_then(|parameters| parameters.kdf.scrypt());
    if scrypt.is_some_and(|scrypt| scrypt.cost_parameter == 0) {
        let invalid = pkcs8::pkcs5::Error::AlgorithmParametersInvalid {
            oid: pkcs8::pkcs5::pbes2::SCRYPT_OID,
        };
        return Err(Error::Fetch(format!("encrypted private key: {invalid}")));
    }
    let key = info.decrypt(passphrase).map_err(|e| match e {
        // A wrong passphrase derives a wrong key. Under CBC the plaintext of
        // that key carries invalid padding, and under GCM the tag does not
        // match. `pkcs5` reports both failures as `DecryptFailed`.
        pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::DecryptFailed) => {
            Error::Fetch("the passphrase does not decrypt the private key".into())
        }
        // A PBES2 pseudorandom function that is compiled out gives this
        // error. An unknown cipher OID gives the decoder error.
        pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::UnsupportedAlgorithm { oid }) => {
            unsupported_algorithm(&oid)
        }
        // `pkcs5` parses PBES1 and decrypts none of it.
        pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::NoPbes1CryptSupport) => {
            Error::Fetch(
                "private key pem is encrypted under pkcs#5 pbes1, \
                 which this build does not decrypt"
                    .into(),
            )
        }
        other => Error::Fetch(format!("encrypted private key: {other}")),
    })?;
    Ok(PrivateKeyDer::Pkcs8(key.as_bytes().to_vec().into()))
}

/// Returns the refusal for an algorithm that this build has no implementation
/// of. The document names the algorithm by OID, and the message does too.
fn unsupported_algorithm(oid: &pkcs8::ObjectIdentifier) -> Error {
    Error::Fetch(format!(
        "private key pem is encrypted with algorithm {oid}, \
         which this build does not decrypt"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ostrya_rt::block_on;

    const CA_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/ca.pem");
    const CLIENT_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/client.pem");
    const CLIENT_KEY_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/client.key.pem");
    /// The same key, in PKCS#8 under PBES2 with AES-256-CBC.
    const CLIENT_KEY_ENC_PEM: &[u8] =
        include_bytes!("../../../tests/fixtures/tls/client.key.enc.pem");
    /// The same key, in the legacy OpenSSL traditional encrypted PEM.
    const CLIENT_KEY_LEGACY_PEM: &[u8] =
        include_bytes!("../../../tests/fixtures/tls/client.key.legacy.pem");
    /// The same key, in PKCS#8 under PBES1 with pbeWithMD5AndDES-CBC.
    const CLIENT_KEY_PBES1_PEM: &[u8] =
        include_bytes!("../../../tests/fixtures/tls/client.key.pbes1.pem");
    /// The same key, in PKCS#8 under PBES2 with AES-256-CBC and a PBKDF2 salt
    /// of 64 bytes.
    const CLIENT_KEY_SALT64_PEM: &[u8] =
        include_bytes!("../../../tests/fixtures/tls/client.key.salt64.pem");
    /// The passphrase that `tests/fixtures/tls/generate.sh` encrypts all
    /// four with.
    const KEY_PASSPHRASE: &str = "ostrya test passphrase";

    /// Builds the configurations from a client key and its passphrase, so a
    /// test states the one pair that it checks.
    fn configs_for_key(key_pem: &[u8], passphrase: Option<&str>) -> Result<ClientConfigs> {
        block_on(client_config(
            &TlsOptions {
                roots: TrustRoots::Pem(CA_PEM.to_vec()),
                client_identity: Some(ClientIdentity {
                    cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
                    key_pem: key_pem.to_vec(),
                    key_passphrase: passphrase.map(str::to_string),
                }),
            },
            true,
            true,
            true,
        ))
    }

    #[test]
    fn alpn_offers_h2_first_unless_disabled() {
        let options = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: None,
        };
        let with_h2 = block_on(client_config(&options, true, true, true)).unwrap();
        assert_eq!(
            with_h2.without_identity.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let without = block_on(client_config(&options, false, true, true)).unwrap();
        assert_eq!(
            without.without_identity.alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );
    }

    /// A configuration built from its own anchors reports that it holds them,
    /// for each scheme of the mirrors.
    #[test]
    fn pem_anchors_are_reported_as_held() {
        let options = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: None,
        };
        for (https, reaches_tls) in [(true, true), (false, true), (false, false)] {
            let configs = block_on(client_config(&options, true, https, reaches_tls)).unwrap();
            assert!(configs.has_trust_anchors, "https={https} {reaches_tls}");
        }
    }

    /// A configured client certificate makes two separate configurations
    /// with the same ALPN offer. With no certificate, the two are one `Arc`.
    #[test]
    fn a_client_identity_is_accepted() {
        let options = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: Some(ClientIdentity {
                cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
                key_pem: CLIENT_KEY_PEM.to_vec(),
                key_passphrase: None,
            }),
        };
        let configs = block_on(client_config(&options, true, true, true)).unwrap();
        assert!(!Arc::ptr_eq(
            &configs.with_identity,
            &configs.without_identity
        ));
        assert_eq!(
            configs.with_identity.alpn_protocols,
            configs.without_identity.alpn_protocols
        );

        let options = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: None,
        };
        let configs = block_on(client_config(&options, true, true, true)).unwrap();
        assert!(Arc::ptr_eq(
            &configs.with_identity,
            &configs.without_identity
        ));
    }

    /// A bypass variant builds with no anchors and reports that a handshake
    /// can proceed. With no client identity, the two configurations are one
    /// `Arc`. `tests/fetch_no_trust_store.rs` checks that the host store is
    /// not read. It runs the constructor in a child process with an empty
    /// store.
    #[test]
    fn a_bypass_needs_no_trust_store() {
        for roots in [
            TrustRoots::DangerousAcceptAnyChain,
            TrustRoots::DangerousAcceptAny,
        ] {
            let options = TlsOptions {
                roots: roots.clone(),
                client_identity: None,
            };
            for (https, reaches_tls) in [(true, true), (false, true), (false, false)] {
                let configs = block_on(client_config(&options, true, https, reaches_tls)).unwrap();
                assert!(configs.has_trust_anchors, "{roots:?} https={https}");
                assert!(Arc::ptr_eq(
                    &configs.with_identity,
                    &configs.without_identity
                ));
            }
        }
    }

    /// A client identity with a bypass builds two configurations. Both verify
    /// with the one bypass verifier.
    #[test]
    fn a_bypass_carries_a_client_identity() {
        for roots in [
            TrustRoots::DangerousAcceptAnyChain,
            TrustRoots::DangerousAcceptAny,
        ] {
            let options = TlsOptions {
                roots,
                client_identity: Some(ClientIdentity {
                    cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
                    key_pem: CLIENT_KEY_PEM.to_vec(),
                    key_passphrase: None,
                }),
            };
            let configs = block_on(client_config(&options, true, true, true)).unwrap();
            assert!(!Arc::ptr_eq(
                &configs.with_identity,
                &configs.without_identity
            ));
            assert!(configs.has_trust_anchors);
        }
    }

    #[test]
    fn empty_trust_anchors_and_bad_keys_are_rejected() {
        let no_roots = TlsOptions {
            roots: TrustRoots::Pem(b"not a certificate\n".to_vec()),
            client_identity: None,
        };
        let err = block_on(client_config(&no_roots, true, true, true)).unwrap_err();
        assert!(err.to_string().contains("no certificate"), "{err}");

        // A well-formed PEM blob that holds a certificate and no key.
        let no_key = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: Some(ClientIdentity {
                cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
                key_pem: CA_PEM.to_vec(),
                key_passphrase: None,
            }),
        };
        let err = block_on(client_config(&no_key, true, true, true)).unwrap_err();
        assert!(err.to_string().contains("no key"), "{err}");

        let unparsable_key = TlsOptions {
            roots: TrustRoots::Pem(CA_PEM.to_vec()),
            client_identity: Some(ClientIdentity {
                cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
                key_pem: b"-----BEGIN PRIVATE KEY-----\n".to_vec(),
                key_passphrase: None,
            }),
        };
        let err = block_on(client_config(&unparsable_key, true, true, true)).unwrap_err();
        assert!(err.to_string().contains("private key pem"), "{err}");
    }

    /// An encrypted PKCS#8 key with its passphrase builds the two
    /// configurations, the same as the key that carries no encryption.
    #[test]
    fn an_encrypted_client_key_is_decrypted() {
        let configs = configs_for_key(CLIENT_KEY_ENC_PEM, Some(KEY_PASSPHRASE)).unwrap();
        assert!(!Arc::ptr_eq(
            &configs.with_identity,
            &configs.without_identity
        ));
    }

    /// Each refusal of the encrypted-key path names its own case:
    ///
    /// - a wrong passphrase
    /// - an encrypted key with no passphrase
    /// - a passphrase on a key that carries no encryption
    /// - the legacy OpenSSL format
    #[test]
    fn the_encrypted_key_refusals_name_their_case() {
        let err = configs_for_key(CLIENT_KEY_ENC_PEM, Some("not the passphrase")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: the passphrase does not decrypt the private key"
        );

        let err = configs_for_key(CLIENT_KEY_ENC_PEM, None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: private key pem is encrypted, and no passphrase is set"
        );

        let err = configs_for_key(CLIENT_KEY_PEM, Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: a passphrase is set for a private key pem that carries no \
             encryption"
        );

        // The legacy form is refused with or without a passphrase. The message
        // names the conversion that gives a readable key.
        for passphrase in [Some(KEY_PASSPHRASE), None] {
            let err = configs_for_key(CLIENT_KEY_LEGACY_PEM, passphrase).unwrap_err();
            assert_eq!(
                err.to_string(),
                "fetch: private key pem is in the legacy openssl encrypted \
                 format. convert the key to pkcs#8 with `openssl pkcs8 -topk8`"
            );
        }
    }

    /// A PKCS#8 key under PBES2 with AES-128-GCM or AES-256-GCM is decrypted,
    /// and a wrong passphrase gives the refusal of the CBC path. OpenSSL
    /// writes no PKCS#8 key under an AEAD cipher, so the test encrypts the
    /// plain client key with `pkcs5`.
    #[test]
    fn a_gcm_encrypted_client_key_is_decrypted() {
        use pkcs8::pkcs5::pbes2::{EncryptionScheme, Parameters, Pbkdf2Params};

        let text = std::str::from_utf8(CLIENT_KEY_PEM).unwrap();
        let (_, plain) = pkcs8::SecretDocument::from_pem(text).unwrap();
        let info: pkcs8::PrivateKeyInfoRef<'_> = plain.decode_msg().unwrap();
        for encryption in [
            EncryptionScheme::Aes128Gcm { nonce: [7; 12] },
            EncryptionScheme::Aes256Gcm { nonce: [7; 12] },
        ] {
            let parameters = Parameters {
                kdf: Pbkdf2Params::hmac_sha256(1000, b"ostrya test salt")
                    .unwrap()
                    .into(),
                encryption,
            };
            let pem = info
                .encrypt_with_params(parameters, KEY_PASSPHRASE)
                .unwrap()
                .to_pem("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF)
                .unwrap();

            let configs = configs_for_key(pem.as_bytes(), Some(KEY_PASSPHRASE)).unwrap();
            assert!(!Arc::ptr_eq(
                &configs.with_identity,
                &configs.without_identity
            ));

            let err = configs_for_key(pem.as_bytes(), Some("not the passphrase")).unwrap_err();
            assert_eq!(
                err.to_string(),
                "fetch: the passphrase does not decrypt the private key"
            );
        }
    }

    /// A PBKDF2 salt longer than 32 bytes gives a DER decoding failure. The
    /// decoder of `pkcs5` holds a salt of at most 32 bytes.
    #[test]
    fn a_salt_longer_than_32_bytes_is_refused() {
        let err = configs_for_key(CLIENT_KEY_SALT64_PEM, Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: encrypted private key pem: incorrect length for OCTET STRING \
             at DER byte 2"
        );
    }

    /// A scrypt cost parameter of 0 is refused before the key derivation, and
    /// the refusal names the scrypt OID. `pkcs5` encodes the parameter and
    /// does not derive a key from it, so the test writes the document with an
    /// encrypted part that is never read.
    #[test]
    fn a_scrypt_cost_of_zero_is_refused() {
        use pkcs8::pkcs5::pbes2::{EncryptionScheme, Parameters, Salt, ScryptParams};

        let kdf = ScryptParams {
            salt: Salt::new(b"ostrya test salt").unwrap(),
            cost_parameter: 0,
            block_size: 8,
            parallelization: 1,
            key_length: None,
        };
        let info = pkcs8::EncryptedPrivateKeyInfoRef {
            encryption_algorithm: pkcs8::pkcs5::EncryptionScheme::Pbes2(Parameters {
                kdf: kdf.into(),
                encryption: EncryptionScheme::Aes256Cbc { iv: [7; 16] },
            }),
            encrypted_data: pkcs8::der::asn1::OctetStringRef::new(&[0; 32]).unwrap(),
        };
        let pem = pkcs8::SecretDocument::encode_msg(&info)
            .unwrap()
            .to_pem("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF)
            .unwrap();

        let err = configs_for_key(pem.as_bytes(), Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: encrypted private key: PKCS#5 parameters for algorithm \
             1.3.6.1.4.1.11591.4.11 are invalid"
        );
    }

    /// The formatted identity carries neither the private key nor the
    /// passphrase, so a logged fetcher configuration carries neither. The key
    /// is stated by its length. The certificate chain is public material and
    /// is formatted in full.
    #[test]
    fn debug_redacts_the_key_and_the_passphrase() {
        // A `Debug` leak costs most for a key that carries no encryption. A
        // pull configures that case.
        let identity = ClientIdentity {
            cert_chain_pem: CLIENT_CERT_PEM.to_vec(),
            key_pem: CLIENT_KEY_PEM.to_vec(),
            key_passphrase: Some(KEY_PASSPHRASE.to_string()),
        };
        let text = format!("{identity:?}");
        assert!(!text.contains(KEY_PASSPHRASE), "{text}");
        assert!(
            text.contains("key_passphrase: Some(\"<redacted>\")"),
            "{text}"
        );
        for line in std::str::from_utf8(CLIENT_KEY_PEM)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("-----"))
        {
            assert!(!text.contains(line), "{line} in {text}");
        }
        assert!(
            text.contains(&format!("<{} bytes redacted>", CLIENT_KEY_PEM.len())),
            "{text}"
        );
        assert!(text.contains("cert_chain_pem: ["), "{text}");

        let without = ClientIdentity {
            key_passphrase: None,
            ..identity
        };
        let text = format!("{without:?}");
        assert!(text.contains("key_passphrase: None"), "{text}");
        assert!(!text.contains(KEY_PASSPHRASE), "{text}");
    }

    /// The encrypted section is read whatever is around it: a trailing blank
    /// line, or the certificate that the usual bundle carries in front of the
    /// key. The decoder sees that one section, cut out of the blob.
    #[test]
    fn an_encrypted_key_is_read_out_of_a_longer_blob() {
        let blobs = [
            [CLIENT_KEY_ENC_PEM, b"\n"].concat(),
            [CLIENT_CERT_PEM, CLIENT_KEY_ENC_PEM].concat(),
            [CLIENT_KEY_ENC_PEM, CLIENT_CERT_PEM].concat(),
        ];
        for blob in blobs {
            let configs = configs_for_key(&blob, Some(KEY_PASSPHRASE)).unwrap();
            assert!(!Arc::ptr_eq(
                &configs.with_identity,
                &configs.without_identity
            ));
        }
    }

    /// The first section whose label names a private key selects the path. So
    /// a blob with an encrypted key and a plain key is read as the first one.
    #[test]
    fn the_first_key_section_decides_the_path() {
        // Encrypted first: the passphrase decrypts it. With no passphrase, the
        // key is refused, and the plain key behind it is not read.
        let encrypted_first = [CLIENT_KEY_ENC_PEM, CLIENT_KEY_PEM].concat();
        configs_for_key(&encrypted_first, Some(KEY_PASSPHRASE)).unwrap();
        let err = configs_for_key(&encrypted_first, None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: private key pem is encrypted, and no passphrase is set"
        );

        // Plain first: it is read as it is. A passphrase is refused, although
        // an encrypted section is behind it.
        let plain_first = [CLIENT_KEY_PEM, CLIENT_KEY_ENC_PEM].concat();
        configs_for_key(&plain_first, None).unwrap();
        let err = configs_for_key(&plain_first, Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: a passphrase is set for a private key pem that carries no \
             encryption"
        );
    }

    /// The legacy header is read inside the section that carries it. A plain
    /// key in front of a legacy key is read. The same text in the free space
    /// around a plain key reads as free text.
    #[test]
    fn the_legacy_header_is_read_inside_its_own_section() {
        let plain_first = [CLIENT_KEY_PEM, CLIENT_KEY_LEGACY_PEM].concat();
        configs_for_key(&plain_first, None).unwrap();

        let with_note = [
            b"Proc-Type: 4,ENCRYPTED\n".as_slice(),
            b"# Proc-Type: 4,ENCRYPTED\n".as_slice(),
            CLIENT_KEY_PEM,
        ]
        .concat();
        configs_for_key(&with_note, None).unwrap();
    }

    /// RFC 1421 makes the space after the colon optional. The header is
    /// found with or without the space.
    #[test]
    fn the_legacy_header_is_named_without_the_space() {
        let text = std::str::from_utf8(CLIENT_KEY_LEGACY_PEM)
            .unwrap()
            .replace("Proc-Type: 4,ENCRYPTED", "Proc-Type:4,ENCRYPTED");
        let err = configs_for_key(text.as_bytes(), Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: private key pem is in the legacy openssl encrypted \
             format. convert the key to pkcs#8 with `openssl pkcs8 -topk8`"
        );
    }

    /// A key under PKCS#5 PBES1 is refused, and the message names PBES1.
    #[test]
    fn a_pbes1_key_is_refused_by_name() {
        let err = configs_for_key(CLIENT_KEY_PBES1_PEM, Some(KEY_PASSPHRASE)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "fetch: private key pem is encrypted under pkcs#5 pbes1, \
             which this build does not decrypt"
        );
    }

    const SERVER_CERT_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.pem");
    const SERVER_KEY_PEM: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.key.pem");

    /// A server configuration offers `h2` then `http/1.1`, with and without a
    /// client CA.
    #[test]
    fn a_server_config_offers_h2_and_http1() {
        for ca in [None, Some(client_cert_verifier(CA_PEM).unwrap())] {
            let config =
                block_on(server_config(SERVER_CERT_PEM, SERVER_KEY_PEM, None, ca)).unwrap();
            assert_eq!(
                config.alpn_protocols,
                [b"h2".to_vec(), b"http/1.1".to_vec()]
            );
        }
    }

    /// The key loaders of the client identity read the server key. So an
    /// encrypted key is decrypted with its passphrase and refused without
    /// one.
    #[test]
    fn a_server_config_reads_an_encrypted_key() {
        block_on(server_config(
            CLIENT_CERT_PEM,
            CLIENT_KEY_ENC_PEM,
            Some(KEY_PASSPHRASE),
            None,
        ))
        .unwrap();
        let err = block_on(server_config(
            CLIENT_CERT_PEM,
            CLIENT_KEY_ENC_PEM,
            None,
            None,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("passphrase"), "{err}");
    }

    /// An empty chain and a key of another certificate are each refused.
    #[test]
    fn a_server_config_refuses_bad_material() {
        let refused = |cert: &[u8], key: &[u8]| {
            block_on(server_config(cert, key, None, None))
                .unwrap_err()
                .to_string()
        };
        assert!(refused(b"", SERVER_KEY_PEM).contains("no certificate"));
        assert!(refused(SERVER_CERT_PEM, CLIENT_KEY_PEM).contains("rejected"));
    }

    /// The DER bytes of the one certificate of `pem`.
    fn der(pem: &[u8]) -> CertificateDer<'static> {
        let mut certs = parse_certs(pem).unwrap();
        assert_eq!(certs.len(), 1);
        certs.remove(0)
    }

    /// The verifier of the fixture CA accepts the fixture client certificate
    /// with no intermediate. It refuses a certificate that another CA
    /// signed, and a certificate of the CA with no `clientAuth` extended key
    /// usage.
    #[test]
    fn the_client_verifier_checks_the_ca_and_the_key_usage() {
        let verifier = client_cert_verifier(CA_PEM).unwrap();
        assert!(!verifier.client_auth_mandatory());
        verifier
            .verify_client_cert(&der(CLIENT_CERT_PEM), &[], UnixTime::now())
            .unwrap();
        let untrusted = include_bytes!("../../../tests/fixtures/tls/server-untrusted.pem");
        for pem in [&untrusted[..], SERVER_CERT_PEM] {
            assert!(
                verifier
                    .verify_client_cert(&der(pem), &[], UnixTime::now())
                    .is_err()
            );
        }
    }

    /// A CA blob with no certificate and a blob that is not PEM are refused.
    #[test]
    fn the_client_verifier_refuses_a_bad_ca() {
        for pem in [
            &b""[..],
            b"no certificate here",
            b"-----BEGIN CERTIFICATE-----\n!\n",
        ] {
            let err = client_cert_verifier(pem).unwrap_err().to_string();
            assert!(
                err.contains("no certificate") || err.contains("certificate pem"),
                "{err}"
            );
        }
    }
}
