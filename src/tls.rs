//! Pure-Rust TLS 1.3 / 1.2 connector for `tokio-postgres` backed by `rustls` (`ring`).

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use docklet_driver_api::DatabaseError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::TlsConnector;

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Accepts self-signed and private-CA certificates (matching `sslMode = prefer | require`)
/// while still verifying TLS 1.2 / 1.3 handshake signatures via `ring`.
#[derive(Debug)]
pub struct NoVerifyServerCertVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl NoVerifyServerCertVerifier {
    pub fn new() -> Self {
        Self { supported: ring_provider().signature_verification_algorithms }
    }
}

impl Default for NoVerifyServerCertVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for NoVerifyServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Converts a Postgres host string (DNS name, IPv4, IPv6, bracketed IPv6, or non-RFC local name)
/// into a `rustls` `ServerName` without panicking or sending IP literals in SNI.
pub fn server_name_for_domain(domain: &str) -> ServerName<'static> {
    let trimmed = domain.trim();
    let candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if !candidate.is_empty() {
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            return ServerName::IpAddress(ip.into());
        }
        if let Ok(name) = ServerName::try_from(candidate.to_owned()) {
            return name;
        }
    }
    // Fallback for non-RFC local hostnames (e.g. Docker service names with underscores):
    // IP ServerName omits SNI cleanly instead of failing the handshake.
    ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into())
}

/// Computes the RFC 5929 `tls-server-end-point` channel-binding digest of a leaf X.509 DER cert.
/// Uses SHA-384/SHA-512 when the cert's `signatureAlgorithm` is SHA-384/SHA-512, and SHA-256 otherwise
/// (including SHA-256, SHA-1, MD5, Ed25519, RSASSA-PSS, or raw DER fixtures).
pub fn tls_server_end_point_hash(cert_der: &[u8]) -> Vec<u8> {
    const SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    const SHA512_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    const SHA384_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    const SHA512_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

    match extract_x509_sig_alg_oid(cert_der) {
        Some(SHA384_RSA | SHA384_ECDSA) => Sha384::digest(cert_der).to_vec(),
        Some(SHA512_RSA | SHA512_ECDSA) => Sha512::digest(cert_der).to_vec(),
        _ => Sha256::digest(cert_der).to_vec(),
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len & 0x80 == 0 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn extract_x509_sig_alg_oid(cert_der: &[u8]) -> Option<&[u8]> {
    let (0x30, cert_body, _) = read_der_tlv(cert_der)? else { return None };
    let (0x30, _tbs, after_tbs) = read_der_tlv(cert_body)? else { return None };
    let (0x30, sig_alg_body, _) = read_der_tlv(after_tbs)? else { return None };
    let (0x06, oid, _) = read_der_tlv(sig_alg_body)? else { return None };
    Some(oid)
}

#[derive(Clone)]
pub struct MakeRustlsConnect {
    config: Arc<ClientConfig>,
}

impl MakeRustlsConnect {
    pub fn new(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }
}

pub fn build_rustls_connector() -> Result<MakeRustlsConnect, DatabaseError> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let cfg = CONFIG.get_or_init(|| {
        let provider = Arc::new(ring_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败：{e}"))?;
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyServerCertVerifier::new()))
            .with_no_client_auth();
        Ok(Arc::new(config))
    });
    match cfg {
        Ok(c) => Ok(MakeRustlsConnect::new(Arc::clone(c))),
        Err(msg) => Err(DatabaseError::ConnectionFailed { message: msg.clone() }),
    }
}

pub struct RustlsConnect {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

pub struct RustlsConnectFuture<S> {
    inner: tokio_rustls::Connect<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for RustlsConnectFuture<S> {
    type Output = Result<RustlsStream<S>, io::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner).poll(cx).map_ok(RustlsStream)
    }
}

pub struct RustlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RustlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        let (_, session) = self.0.get_ref();
        match session.peer_certificates().and_then(|certs| certs.first()) {
            Some(leaf) => ChannelBinding::tls_server_end_point(tls_server_end_point_hash(leaf.as_ref())),
            None => ChannelBinding::none(),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> MakeTlsConnect<S> for MakeRustlsConnect {
    type Stream = RustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        Ok(RustlsConnect {
            connector: TlsConnector::from(Arc::clone(&self.config)),
            server_name: server_name_for_domain(domain),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for RustlsConnect {
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future = RustlsConnectFuture<S>;

    fn connect(self, stream: S) -> Self::Future {
        RustlsConnectFuture {
            inner: self.connector.connect(self.server_name, stream),
        }
    }
}
