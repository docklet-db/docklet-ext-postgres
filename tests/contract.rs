use std::error::Error as StdError;
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use docklet_driver_api::protocol::{self, Hello, Response};
use docklet_driver_api::{
    ConnectionConfig, ConnectionId, DatabaseDriver, DatabaseError, DatabaseKind, QueryId,
    QueryRequest, Secret, SslMode, Value,
};
use docklet_ext_postgres::tls::{
    build_rustls_connector, server_name_for_domain, tls_server_end_point_hash,
};
use docklet_ext_postgres::{
    PostgresDriver, decode_pg_binary, format_error_chain, format_pg_server_version,
    is_auth_error_text, is_known_binary_type, is_plsql_block, strip_terminator,
};
use futures_executor::block_on;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::TlsAcceptor;

/// Ephemeral self-signed ECDSA P-256 (SHA-256) test certificate & PKCS#8 private key (test-only).
const TEST_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0x5e, 0x30, 0x82, 0x01, 0x04, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x11,
    0x63, 0x92, 0x94, 0x61, 0x81, 0x35, 0xa0, 0x88, 0x7c, 0x7a, 0x7d, 0xda, 0x8d, 0xd3, 0x8f, 0xff,
    0x14, 0x07, 0x7c, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61,
    0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x31, 0x35, 0x30,
    0x39, 0x33, 0x35, 0x32, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x32, 0x31,
    0x30, 0x39, 0x33, 0x35, 0x32, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xa1, 0x83, 0xe2, 0x53, 0xb8, 0x88, 0xe3, 0x02,
    0x9e, 0x38, 0x29, 0x36, 0xc8, 0xc7, 0x5a, 0x4d, 0x97, 0xbf, 0xc2, 0x46, 0x8f, 0x5f, 0xa2, 0xe3,
    0xb4, 0xf2, 0x29, 0x91, 0x93, 0xbe, 0x35, 0xd1, 0xa1, 0x20, 0xae, 0x6d, 0xc2, 0xb4, 0xaa, 0xa9,
    0xd0, 0xa7, 0x1f, 0xbc, 0x4e, 0x70, 0xc0, 0xb3, 0xc2, 0x2b, 0xaf, 0xa7, 0x31, 0xce, 0x3b, 0xfd,
    0x32, 0x97, 0x47, 0x57, 0x94, 0xe2, 0x79, 0x31, 0xa3, 0x32, 0x30, 0x30, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xd8, 0x93, 0xaa, 0xd1, 0x58, 0x93, 0xb7, 0x1d, 0x4b,
    0x01, 0x1f, 0x6b, 0x3f, 0x2b, 0xb0, 0xb7, 0xdf, 0x97, 0x05, 0xae, 0x30, 0x0f, 0x06, 0x03, 0x55,
    0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x38,
    0x08, 0xdd, 0x2a, 0xec, 0x04, 0x75, 0x7a, 0xfe, 0x2b, 0xf2, 0x56, 0x2e, 0x3d, 0x2f, 0x30, 0xdb,
    0x69, 0x50, 0x3f, 0x4e, 0x87, 0xda, 0x96, 0xad, 0x62, 0x7c, 0xe7, 0x82, 0xe2, 0x9e, 0xe4, 0x02,
    0x21, 0x00, 0x84, 0x9b, 0x20, 0xa5, 0x18, 0x67, 0x56, 0xaf, 0x35, 0x3d, 0x83, 0xc2, 0x04, 0x2f,
    0xaf, 0xb2, 0xbe, 0xa0, 0x99, 0x4e, 0x19, 0xd0, 0x4b, 0xcb, 0x3e, 0x08, 0x1a, 0xa6, 0x98, 0x92,
    0x1d, 0x9c,
];

const TEST_KEY_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x4b, 0x71, 0x19, 0x28, 0x0e, 0xf6, 0x03, 0xcd, 0x91, 0xef, 0x6a, 0x62,
    0xfc, 0x36, 0x97, 0x5a, 0x20, 0x9e, 0xc3, 0x16, 0x12, 0x21, 0xbc, 0x60, 0x01, 0xba, 0x4c, 0xe0,
    0xe3, 0x16, 0x1b, 0x3c, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xa1, 0x83, 0xe2, 0x53, 0xb8, 0x88,
    0xe3, 0x02, 0x9e, 0x38, 0x29, 0x36, 0xc8, 0xc7, 0x5a, 0x4d, 0x97, 0xbf, 0xc2, 0x46, 0x8f, 0x5f,
    0xa2, 0xe3, 0xb4, 0xf2, 0x29, 0x91, 0x93, 0xbe, 0x35, 0xd1, 0xa1, 0x20, 0xae, 0x6d, 0xc2, 0xb4,
    0xaa, 0xa9, 0xd0, 0xa7, 0x1f, 0xbc, 0x4e, 0x70, 0xc0, 0xb3, 0xc2, 0x2b, 0xaf, 0xa7, 0x31, 0xce,
    0x3b, 0xfd, 0x32, 0x97, 0x47, 0x57, 0x94, 0xe2, 0x79, 0x31,
];

#[allow(deprecated)]
fn make_test_tls_acceptor(versions: &[&'static rustls::SupportedProtocolVersion]) -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = CertificateDer::from(TEST_CERT_DER.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

fn pg_cfg(port: u16, ssl_mode: Option<SslMode>) -> ConnectionConfig {
    ConnectionConfig::Postgres {
        host: "127.0.0.1".into(),
        port,
        database: "testdb".into(),
        user: "tester".into(),
        ssl_mode,
    }
}

fn pg_msg(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn pg_error_response(code: &str, msg: &str, detail: Option<&str>, hint: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(code.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(msg.as_bytes());
    body.push(0);
    if let Some(d) = detail {
        body.push(b'D');
        body.extend_from_slice(d.as_bytes());
        body.push(0);
    }
    if let Some(h) = hint {
        body.push(b'H');
        body.extend_from_slice(h.as_bytes());
        body.push(0);
    }
    body.push(0);
    pg_msg(b'E', &body)
}

fn pg_row_description(cols: &[(&str, u32, i16)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for &(name, oid, format) in cols {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&0u32.to_be_bytes()); // table oid
        body.extend_from_slice(&0u16.to_be_bytes()); // attr num
        body.extend_from_slice(&oid.to_be_bytes()); // type oid
        body.extend_from_slice(&(-1i16).to_be_bytes()); // type size
        body.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
        body.extend_from_slice(&format.to_be_bytes()); // 0=text, 1=binary
    }
    pg_msg(b'T', &body)
}

fn pg_data_row(fields: &[Option<&[u8]>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(fields.len() as u16).to_be_bytes());
    for f in fields {
        match f {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                body.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                body.extend_from_slice(bytes);
            }
        }
    }
    pg_msg(b'D', &body)
}

fn pg_command_complete(tag: &str) -> Vec<u8> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    pg_msg(b'C', &body)
}

fn pg_ready(status: u8) -> Vec<u8> {
    pg_msg(b'Z', &[status])
}

async fn write_startup_ok<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S) {
    // AuthenticationOk
    stream.write_all(&pg_msg(b'R', &0u32.to_be_bytes())).await.unwrap();
    // ParameterStatus server_version
    let ps = b"server_version\x0016.4 (mock)\x00";
    stream.write_all(&pg_msg(b'S', ps)).await.unwrap();
    // BackendKeyData (pid=1234, secret=5678)
    let mut bkd = Vec::new();
    bkd.extend_from_slice(&1234i32.to_be_bytes());
    bkd.extend_from_slice(&5678i32.to_be_bytes());
    stream.write_all(&pg_msg(b'K', &bkd)).await.unwrap();
    // ReadyForQuery
    stream.write_all(&pg_ready(b'I')).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_startup_packet<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<(u32, Vec<u8>)> {
    let mut hdr = [0u8; 8];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let len = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let code = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    let rest_len = len.saturating_sub(8);
    let mut rest = vec![0u8; rest_len];
    if rest_len > 0 && stream.read_exact(&mut rest).await.is_err() {
        return None;
    }
    Some((code, rest))
}

#[test]
fn kind_and_config_validation() {
    let driver = PostgresDriver::new();
    assert_eq!(driver.kind(), DatabaseKind::Postgres);
    let check = block_on(driver.check()).unwrap();
    assert!(check.contains("TLS 1.3"));

    let wrong = ConnectionConfig::Mysql {
        host: "localhost".into(),
        port: 3306,
        database: None,
        user: "root".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(wrong, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    let empty_host = ConnectionConfig::Postgres {
        host: " ".into(),
        port: 5432,
        database: "postgres".into(),
        user: "postgres".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(empty_host, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    let zero_port = ConnectionConfig::Postgres {
        host: "127.0.0.1".into(),
        port: 0,
        database: "postgres".into(),
        user: "postgres".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(zero_port, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    let empty_user = ConnectionConfig::Postgres {
        host: "127.0.0.1".into(),
        port: 5432,
        database: "postgres".into(),
        user: " ".into(),
        ssl_mode: None,
    };
    assert!(matches!(
        block_on(driver.connect(empty_user, None)),
        Err(DatabaseError::InvalidConfig { .. })
    ));

    assert!(matches!(
        block_on(driver.disconnect(&ConnectionId("nope".into()))),
        Err(DatabaseError::UnknownConnection { .. })
    ));
}

#[test]
fn protocol_hello_reports_synced_versions() {
    struct SharedWriter(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let driver = Arc::new(PostgresDriver::new());
    let input = Cursor::new(b"{\"id\":1,\"op\":\"hello\"}\n".to_vec());
    let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
    protocol::serve_io(driver, env!("CARGO_PKG_VERSION"), input, SharedWriter(Arc::clone(&buf)))
        .unwrap();
    let bytes = buf.lock().unwrap();
    let resp: Response = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resp.id, 1);
    assert!(resp.error.is_none());
    let hello: Hello = serde_json::from_value(resp.ok.unwrap()).unwrap();
    assert_eq!(hello.kind, DatabaseKind::Postgres);
    assert_eq!(hello.api_version, "0.1.6");
    assert_eq!(hello.driver_version, "0.1.4");
}

#[test]
fn rustls_handshake_tls13_and_tls12_dns_and_ip_and_channel_binding() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        for (label, versions) in [
            ("TLS1.3", &[&rustls::version::TLS13][..]),
            ("TLS1.2", &[&rustls::version::TLS12][..]),
        ] {
            for domain in ["localhost", "db.example.com", "127.0.0.1", "::1", "[::1]", "pg_primary"] {
                let acceptor = make_test_tls_acceptor(versions);
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);

                let server_task = tokio::spawn(async move {
                    let mut tls = acceptor.accept(server_io).await.expect("server TLS accept");
                    let mut buf = [0u8; 4];
                    tls.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"ping");
                    tls.write_all(b"pong").await.unwrap();
                    tls.shutdown().await.unwrap();
                });

                let mut make_tls = build_rustls_connector().unwrap();
                let connector =
                    <docklet_ext_postgres::tls::MakeRustlsConnect as MakeTlsConnect<
                        tokio::io::DuplexStream,
                    >>::make_tls_connect(&mut make_tls, domain)
                    .unwrap();
                let mut stream = connector
                    .connect(client_io)
                    .await
                    .unwrap_or_else(|e| panic!("{label} handshake failed for {domain}: {e}"));

                // Verify RFC 5929 channel binding is produced without panicking.
                let _cb = stream.channel_binding();

                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = [0u8; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
                server_task.await.unwrap();
            }
        }
    });

    // Verify ServerName mapping for DNS vs IP literals vs non-DNS paths/empty.
    assert!(matches!(server_name_for_domain("db.example.com"), ServerName::DnsName(_)));
    assert!(matches!(server_name_for_domain("pg_primary"), ServerName::DnsName(_)));
    assert!(matches!(server_name_for_domain("192.168.1.10"), ServerName::IpAddress(_)));
    assert!(matches!(server_name_for_domain("::1"), ServerName::IpAddress(_)));
    assert!(matches!(server_name_for_domain("[::1]"), ServerName::IpAddress(_)));
    assert!(matches!(server_name_for_domain("/var/run/postgresql"), ServerName::IpAddress(_)));
    assert!(matches!(server_name_for_domain(""), ServerName::IpAddress(_)));

    // Verify leaf cert SHA-256 matches RFC 5929 channel binding digest for our ECDSA-SHA256 cert.
    assert_eq!(
        tls_server_end_point_hash(TEST_CERT_DER),
        Sha256::digest(TEST_CERT_DER).to_vec()
    );
}

#[test]
fn mock_pg_tls13_require_and_disable_and_prefer_eof_retry() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // 1. SslMode::Require over real TLS 1.3
    let port_tls = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = make_test_tls_acceptor(&[&rustls::version::TLS13]);
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (code, _) = read_startup_packet(&mut sock).await.unwrap();
            assert_eq!(code, 80877103, "expected SSLRequest");
            sock.write_all(b"S").await.unwrap();
            sock.flush().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let (proto, _) = read_startup_packet(&mut tls).await.unwrap();
            assert_eq!(proto, 196608, "expected PG v3.0 StartupMessage");
            write_startup_ok(&mut tls).await;
            let _ = tls.read(&mut [0u8; 64]).await;
        });
        port
    });
    let driver = PostgresDriver::new();
    let summary = block_on(driver.test_connection(pg_cfg(port_tls, Some(SslMode::Require)), None))
        .expect("TLS 1.3 Require connection should succeed");
    assert_eq!(summary.server_version.as_deref(), Some("PostgreSQL 16.4 (mock)"));

    // 2. ssl_mode: None defaults to SslMode::Disable (no SSLRequest sent)
    let saw_ssl_req = Arc::new(AtomicBool::new(false));
    let saw_ssl_req_srv = Arc::clone(&saw_ssl_req);
    let port_plain = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (code, _) = read_startup_packet(&mut sock).await.unwrap();
            if code == 80877103 {
                saw_ssl_req_srv.store(true, Ordering::SeqCst);
            }
            assert_eq!(code, 196608, "ssl_mode None must default to Disable without SSLRequest");
            write_startup_ok(&mut sock).await;
            let _ = sock.read(&mut [0u8; 64]).await;
        });
        port
    });
    let summary_plain = block_on(driver.test_connection(pg_cfg(port_plain, None), None)).unwrap();
    assert!(!saw_ssl_req.load(Ordering::SeqCst));
    assert_eq!(summary_plain.server_version.as_deref(), Some("PostgreSQL 16.4 (mock)"));

    // 3. SslMode::Prefer retries plaintext when server drops connection with EOF on SSLRequest
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);
    let port_prefer_eof = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                let (code, _) = read_startup_packet(&mut sock).await.unwrap();
                if n == 0 {
                    assert_eq!(code, 80877103, "first attempt should send SSLRequest");
                    drop(sock); // Immediate EOF on SSLRequest!
                } else {
                    assert_eq!(code, 196608, "plaintext retry should send StartupMessage");
                    write_startup_ok(&mut sock).await;
                    let _ = sock.read(&mut [0u8; 64]).await;
                }
            }
        });
        port
    });
    let summary_retry = block_on(driver.test_connection(pg_cfg(port_prefer_eof, Some(SslMode::Prefer)), None))
        .expect("Prefer should retry plaintext after SSLRequest EOF");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(summary_retry.server_version.as_deref(), Some("PostgreSQL 16.4 (mock)"));

    // 4. SslMode::Prefer must NEVER swallow auth errors (missing password -> AuthenticationFailed)
    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let auth_attempts_srv = Arc::clone(&auth_attempts);
    let port_auth = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            auth_attempts_srv.fetch_add(1, Ordering::SeqCst);
            let (code, _) = read_startup_packet(&mut sock).await.unwrap();
            assert_eq!(code, 80877103);
            sock.write_all(b"N").await.unwrap();
            sock.flush().await.unwrap();
            let (proto, _) = read_startup_packet(&mut sock).await.unwrap();
            assert_eq!(proto, 196608);
            // Request cleartext password (3); client has no password -> tokio-postgres returns
            // Error(Config, "password missing").
            sock.write_all(&pg_msg(b'R', &3u32.to_be_bytes())).await.unwrap();
            sock.flush().await.unwrap();
        });
        port
    });
    let err = block_on(driver.test_connection(pg_cfg(port_auth, Some(SslMode::Prefer)), None)).unwrap_err();
    assert_eq!(err, DatabaseError::AuthenticationFailed);
    assert_eq!(auth_attempts.load(Ordering::SeqCst), 1, "auth error must not trigger plaintext retry");

    // 5. SslMode::Require fails with descriptive error chain (not bare "error performing TLS handshake")
    let port_no_tls = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_startup_packet(&mut sock).await;
            sock.write_all(b"N").await.unwrap();
            sock.flush().await.unwrap();
        });
        port
    });
    let err = block_on(driver.test_connection(pg_cfg(port_no_tls, Some(SslMode::Require)), None)).unwrap_err();
    match err {
        DatabaseError::ConnectionFailed { message } => {
            assert!(
                message.contains("server does not support TLS"),
                "expected full TLS error cause in message, got: {message}"
            );
        }
        other => panic!("expected ConnectionFailed, got {other:?}"),
    }
    rt.shutdown_background();
}

/// Spawns a stateful mock PG v3.0 server that supports both Extended Query (`Parse("")`/Bind/Describe/Execute/Sync)
/// and Simple Query (`Q`), plus out-of-band `CancelRequest`.
async fn spawn_mock_pg_server(
    named_stmt_seen: Arc<AtomicBool>,
    cancel_received: Arc<AtomicBool>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let named_stmt_seen = Arc::clone(&named_stmt_seen);
            let cancel_received = Arc::clone(&cancel_received);
            tokio::spawn(async move {
                let Some((code, _)) = read_startup_packet(&mut sock).await else {
                    return;
                };
                if code == 80877102 {
                    // CancelRequest
                    cancel_received.store(true, Ordering::SeqCst);
                    return;
                }
                if code != 196608 {
                    return;
                }
                write_startup_ok(&mut sock).await;
                handle_mock_pg_session(&mut sock, named_stmt_seen, cancel_received).await;
            });
        }
    });
    port
}

async fn handle_mock_pg_session(
    sock: &mut TcpStream,
    named_stmt_seen: Arc<AtomicBool>,
    cancel_received: Arc<AtomicBool>,
) {
    let mut last_parse_sql = String::new();
    loop {
        let mut hdr = [0u8; 5];
        if sock.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let tag = hdr[0];
        let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        if !body.is_empty() && sock.read_exact(&mut body).await.is_err() {
            return;
        }
        match tag {
            b'X' => return,
            b'P' => {
                // Parse: stmt_name\0query\0num_params...
                let z1 = body.iter().position(|&b| b == 0).unwrap_or(0);
                let stmt_name = std::str::from_utf8(&body[..z1]).unwrap_or("");
                if !stmt_name.is_empty() {
                    named_stmt_seen.store(true, Ordering::SeqCst);
                }
                let rest = &body[z1 + 1..];
                let z2 = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                last_parse_sql = std::str::from_utf8(&rest[..z2]).unwrap_or("").to_owned();
            }
            b'B' | b'D' | b'E' => {}
            b'S' => {
                // Execute the last parsed unnamed statement!
                let sql = last_parse_sql.trim();
                if sql.contains("pg_sleep") {
                    // Wait until cancelled or 10 seconds
                    for _ in 0..200 {
                        if cancel_received.load(Ordering::SeqCst) {
                            let mut resp = Vec::new();
                            resp.extend_from_slice(&pg_error_response(
                                "57014",
                                "canceling statement due to user request",
                                None,
                                None,
                            ));
                            resp.extend_from_slice(&pg_ready(b'I'));
                            let _ = sock.write_all(&resp).await;
                            let _ = sock.flush().await;
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    return;
                } else if sql.contains("FAIL_DETAIL") {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&pg_error_response(
                        "23505",
                        "duplicate key value violates unique constraint",
                        Some("Key (id)=(1) already exists."),
                        Some("Use ON CONFLICT to handle duplicates."),
                    ));
                    resp.extend_from_slice(&pg_ready(b'I'));
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                } else if sql.contains("CANCEL_57014") {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&pg_error_response(
                        "57014",
                        "canceling statement due to statement timeout",
                        None,
                        None,
                    ));
                    resp.extend_from_slice(&pg_ready(b'I'));
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                } else if sql.starts_with("INSERT") && sql.contains("RETURNING") {
                    // Extended query returning typed binary columns + CommandComplete("INSERT 0 2")
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&pg_msg(b'1', &[])); // ParseComplete
                    resp.extend_from_slice(&pg_msg(b'2', &[])); // BindComplete
                    resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes())); // ParameterDescription
                    // OID 23 = int4, OID 16 = bool, OID 25 = text
                    resp.extend_from_slice(&pg_row_description(&[
                        ("id", 23, 1),
                        ("ok", 16, 1),
                        ("label", 25, 1),
                    ]));
                    resp.extend_from_slice(&pg_data_row(&[
                        Some(&10i32.to_be_bytes()),
                        Some(&[1u8]),
                        Some(b"alpha"),
                    ]));
                    resp.extend_from_slice(&pg_data_row(&[
                        Some(&20i32.to_be_bytes()),
                        Some(&[0u8]),
                        Some(b"beta"),
                    ]));
                    resp.extend_from_slice(&pg_command_complete("INSERT 0 2"));
                    resp.extend_from_slice(&pg_ready(b'I'));
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                } else if sql.contains("MANY_ROWS") {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&pg_msg(b'1', &[]));
                    resp.extend_from_slice(&pg_msg(b'2', &[]));
                    resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                    resp.extend_from_slice(&pg_row_description(&[("n", 23, 1)]));
                    for i in 1i32..=50 {
                        resp.extend_from_slice(&pg_data_row(&[Some(&i.to_be_bytes())]));
                    }
                    resp.extend_from_slice(&pg_command_complete("SELECT 50"));
                    resp.extend_from_slice(&pg_ready(b'I'));
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                } else {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&pg_msg(b'1', &[]));
                    resp.extend_from_slice(&pg_msg(b'2', &[]));
                    resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                    resp.extend_from_slice(&pg_row_description(&[("v", 23, 1)]));
                    resp.extend_from_slice(&pg_data_row(&[Some(&42i32.to_be_bytes())]));
                    resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                    resp.extend_from_slice(&pg_ready(b'I'));
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                }
            }
            b'Q' => {
                // Simple Query
                let sql = std::str::from_utf8(&body).unwrap_or("").trim_end_matches('\0').trim();
                let mut resp = Vec::new();
                if sql.eq_ignore_ascii_case("COMMIT") && last_parse_sql.contains("DEFER_FAIL") {
                    // Simulate deferred constraint violation on COMMIT!
                    last_parse_sql.clear();
                    resp.extend_from_slice(&pg_error_response(
                        "23503",
                        "insert or update on table violates foreign key constraint",
                        Some("Key (parent_id)=(999) is not present."),
                        None,
                    ));
                    resp.extend_from_slice(&pg_ready(b'I'));
                } else if sql.contains("MULTI_RESET") {
                    // Two consecutive result sets; RowDescription must reset columns/rows
                    resp.extend_from_slice(&pg_row_description(&[("first", 25, 0)]));
                    resp.extend_from_slice(&pg_data_row(&[Some(b"old")]));
                    resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                    resp.extend_from_slice(&pg_row_description(&[("second", 25, 0)]));
                    resp.extend_from_slice(&pg_data_row(&[Some(b"new_a")]));
                    resp.extend_from_slice(&pg_data_row(&[Some(b"new_b")]));
                    resp.extend_from_slice(&pg_command_complete("UPDATE 2"));
                    resp.extend_from_slice(&pg_ready(b'I'));
                } else {
                    resp.extend_from_slice(&pg_command_complete("OK"));
                    resp.extend_from_slice(&pg_ready(b'I'));
                }
                let _ = sock.write_all(&resp).await;
                let _ = sock.flush().await;
            }
            _ => {}
        }
    }
}

#[test]
fn mock_pg_extended_streaming_returning_errors_tx_and_nonblocking_disconnect() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let named_stmt_seen = Arc::new(AtomicBool::new(false));
    let cancel_received = Arc::new(AtomicBool::new(false));
    let port = rt.block_on(spawn_mock_pg_server(
        Arc::clone(&named_stmt_seen),
        Arc::clone(&cancel_received),
    ));

    let driver = Arc::new(PostgresDriver::new());
    let conn = block_on(driver.connect(pg_cfg(port, Some(SslMode::Disable)), None)).unwrap();

    // 1. Empty / comment-only SQL succeeds cleanly WITHOUT MutationNotConfirmed
    for empty_sql in ["", "   \n\t ", "-- only comment", "/* a /* b */ c */ ; "] {
        let r = block_on(driver.execute_query(
            &conn.id,
            QueryRequest {
                query_id: QueryId("q-empty".into()),
                sql: empty_sql.into(),
                max_rows: 100,
                allow_mutation: false,
            },
        ))
        .unwrap_or_else(|e| panic!("empty SQL {empty_sql:?} failed: {e:?}"));
        assert!(r.columns.is_empty() && r.rows.is_empty() && !r.truncated);
    }

    // 2. Manual transaction + INSERT ... RETURNING preserves exact column OIDs AND rows_affected
    let b = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-begin".into()),
            sql: "BEGIN".into(),
            max_rows: 100,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(b.in_transaction);

    let ret = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-ret".into()),
            sql: "INSERT INTO t VALUES (10), (20) RETURNING id, ok, label".into(),
            max_rows: 100,
            allow_mutation: true,
        },
    ))
    .unwrap();
    assert!(ret.in_transaction, "must remain in manual transaction");
    assert_eq!(ret.rows_affected, Some(2), "RETURNING must still record rows_affected");
    assert_eq!(ret.columns.len(), 3);
    assert_eq!((ret.columns[0].name.as_str(), ret.columns[0].data_type.as_str()), ("id", "int4"));
    assert_eq!((ret.columns[1].name.as_str(), ret.columns[1].data_type.as_str()), ("ok", "bool"));
    assert_eq!((ret.columns[2].name.as_str(), ret.columns[2].data_type.as_str()), ("label", "text"));
    assert_eq!(ret.rows[0].0, vec![Value::Int(10), Value::Bool(true), Value::Text("alpha".into())]);
    assert_eq!(ret.rows[1].0, vec![Value::Int(20), Value::Bool(false), Value::Text("beta".into())]);

    // 3. Failed COMMIT (deferred constraint violation) MUST clear in_tx = false!
    let _ = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-defer".into()),
            sql: "SELECT 1 -- DEFER_FAIL".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    let commit_err = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-commit-fail".into()),
            sql: "COMMIT".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap_err();
    match commit_err {
        DatabaseError::Query { message, sql_state } => {
            assert_eq!(sql_state.as_deref(), Some("23503"));
            assert!(message.contains("DETAIL: Key (parent_id)=(999)"));
        }
        other => panic!("expected Query error 23503, got {other:?}"),
    }
    let after = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-after".into()),
            sql: "SELECT 1".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(!after.in_transaction, "failed COMMIT must clear in_tx");

    // 4. START TRANSACTION -> COMMIT AND CHAIN -> ROLLBACK AND CHAIN -> ABORT
    let st = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-st".into()),
            sql: "START TRANSACTION READ ONLY".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(st.in_transaction);
    let cc = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-cc".into()),
            sql: "COMMIT AND CHAIN".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(cc.in_transaction, "COMMIT AND CHAIN starts a new transaction");
    let rc = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-rc".into()),
            sql: "ROLLBACK AND CHAIN".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(rc.in_transaction, "ROLLBACK AND CHAIN starts a new transaction");
    let ab = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-ab".into()),
            sql: "ABORT".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(!ab.in_transaction, "ABORT ends the transaction");

    // 5. Streaming truncation stops at max_rows (with +1 lookahead setting truncated = true)
    let trunc = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-many".into()),
            sql: "SELECT n FROM MANY_ROWS".into(),
            max_rows: 5,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(trunc.truncated);
    assert_eq!(trunc.rows.len(), 5);
    assert_eq!(trunc.rows[4].0, vec![Value::Int(5)]);

    // 6. simple_query_raw resets columns/rows on RowDescription and keeps CommandComplete rows_affected
    let multi = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-multi".into()),
            sql: "SELECT 1; UPDATE t SET x = 1 RETURNING second -- MULTI_RESET".into(),
            max_rows: 10,
            allow_mutation: true,
        },
    ))
    .unwrap();
    assert_eq!(multi.columns.len(), 1);
    assert_eq!(multi.columns[0].name, "second");
    assert_eq!(multi.rows.len(), 2);
    assert_eq!(multi.rows_affected, Some(2));

    // 7. Full DbError formatting (DETAIL + HINT + SQLSTATE) and 57014 -> Cancelled (never swallowed)
    let detail_err = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-err".into()),
            sql: "SELECT FAIL_DETAIL".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap_err();
    match detail_err {
        DatabaseError::Query { message, sql_state } => {
            assert_eq!(sql_state.as_deref(), Some("23505"));
            assert!(message.contains("duplicate key"));
            assert!(message.contains("DETAIL: Key (id)=(1) already exists."));
            assert!(message.contains("HINT: Use ON CONFLICT"));
        }
        other => panic!("expected detailed Query error, got {other:?}"),
    }

    let cancel_err = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-57014".into()),
            sql: "SELECT CANCEL_57014".into(),
            max_rows: 10,
            allow_mutation: false,
        },
    ))
    .unwrap_err();
    assert_eq!(cancel_err, DatabaseError::Cancelled { query: QueryId("q-57014".into()) });

    // Verify ZERO named prepared statements were issued across all queries (PgBouncer safe!).
    assert!(!named_stmt_seen.load(Ordering::SeqCst), "named prepared statement detected!");

    // 8. Non-blocking disconnect() during a slow query invokes cancel_query and finishes promptly
    let d_slow = Arc::clone(&driver);
    let cid_slow = conn.id.clone();
    let slow_thread = std::thread::spawn(move || {
        block_on(d_slow.execute_query(
            &cid_slow,
            QueryRequest {
                query_id: QueryId("q-slow".into()),
                sql: "SELECT pg_sleep(60)".into(),
                max_rows: 10,
                allow_mutation: false,
            },
        ))
    });
    std::thread::sleep(Duration::from_millis(80));
    let t0 = Instant::now();
    block_on(driver.disconnect(&conn.id)).expect("disconnect during slow query must succeed");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "disconnect hung during slow query: {:?}",
        t0.elapsed()
    );
    assert!(
        cancel_received.load(Ordering::SeqCst),
        "disconnect must send best-effort CancelRequest during slow query"
    );
    let slow_res = slow_thread.join().unwrap();
    assert!(slow_res.is_err(), "cancelled/disconnected slow query must return error");
    rt.shutdown_background();
}

#[test]
fn error_chain_formatting_and_auth_detection() {
    #[derive(Debug)]
    struct Inner(&'static str);
    impl fmt::Display for Inner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl StdError for Inner {}

    #[derive(Debug)]
    struct Outer {
        msg: &'static str,
        src: Option<Inner>,
    }
    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.msg)
        }
    }
    impl StdError for Outer {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            self.src.as_ref().map(|e| e as &(dyn StdError + 'static))
        }
    }

    let missing_pw = Outer { msg: "invalid configuration", src: Some(Inner("password missing")) };
    let chain = format_error_chain(&missing_pw);
    assert_eq!(chain, "invalid configuration: password missing");
    assert!(is_auth_error_text(&chain));

    let dedup = Outer { msg: "same error", src: Some(Inner("same error")) };
    assert_eq!(format_error_chain(&dedup), "same error");
    assert!(!is_auth_error_text("error connecting to server: Connection refused"));
    assert!(is_auth_error_text("authentication error: unsupported SASL mechanism"));
    assert!(is_auth_error_text("password authentication failed for user \"postgres\""));
}

#[test]
fn mock_pg_connect_with_password_works() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let port = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_startup_packet(&mut sock).await;
            // Request cleartext password
            sock.write_all(&pg_msg(b'R', &3u32.to_be_bytes())).await.unwrap();
            sock.flush().await.unwrap();
            // Read password message 'p'
            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'p');
            let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
            let mut pw = vec![0u8; len - 4];
            sock.read_exact(&mut pw).await.unwrap();
            assert_eq!(pw, b"s3cr3t\0");
            write_startup_ok(&mut sock).await;
            let _ = sock.read(&mut [0u8; 64]).await;
        });
        port
    });
    let driver = PostgresDriver::new();
    let summary = block_on(driver.test_connection(
        pg_cfg(port, Some(SslMode::Disable)),
        Some(Secret::new("s3cr3t")),
    ))
    .unwrap();
    assert_eq!(summary.server_version.as_deref(), Some("PostgreSQL 16.4 (mock)"));
    rt.shutdown_background();
}

#[test]
fn mock_pg_metadata_ddl_fallbacks_and_view_triggers() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let saw_named_stmt = Arc::new(AtomicBool::new(false));
    let saw_named_srv = Arc::clone(&saw_named_stmt);
    let saw_view_trigger_query = Arc::new(AtomicBool::new(false));
    let saw_view_trigger_srv = Arc::clone(&saw_view_trigger_query);
    let saw_conindid_fix = Arc::new(AtomicBool::new(false));
    let saw_conindid_srv = Arc::clone(&saw_conindid_fix);
    let saw_list_objects_foreign = Arc::new(AtomicBool::new(false));
    let saw_list_objects_srv = Arc::clone(&saw_list_objects_foreign);
    let saw_col_fallback = Arc::new(AtomicBool::new(false));
    let saw_col_fallback_srv = Arc::clone(&saw_col_fallback);

    let port = rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_startup_packet(&mut sock).await;
            write_startup_ok(&mut sock).await;
            let mut last_sql = String::new();
            let mut lookup_count = 0usize;
            loop {
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let tag = hdr[0];
                let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len.saturating_sub(4)];
                if !body.is_empty() && sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                match tag {
                    b'X' => return,
                    b'P' => {
                        let z1 = body.iter().position(|&b| b == 0).unwrap_or(0);
                        if z1 > 0 {
                            saw_named_srv.store(true, Ordering::SeqCst);
                        }
                        let rest = &body[z1 + 1..];
                        let z2 = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        last_sql = std::str::from_utf8(&rest[..z2]).unwrap_or("").to_owned();
                    }
                    b'B' | b'D' | b'E' => {}
                    b'S' => {
                        let mut resp = Vec::new();
                        let sql = last_sql.as_str();
                        if sql.contains("a.attgenerated") {
                            // Simulate PG 11 server lacking attgenerated -> 42703!
                            resp.extend_from_slice(&pg_error_response(
                                "42703",
                                "column a.attgenerated does not exist",
                                None,
                                None,
                            ));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("FROM pg_attribute a") {
                            // Fallback PG 10-11 query succeeds!
                            saw_col_fallback_srv.store(true, Ordering::SeqCst);
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("attname", 25, 1),
                                ("fmt", 25, 1),
                                ("nullable", 16, 1),
                                ("expr", 25, 1),
                                ("comment", 25, 1),
                                ("pk", 16, 1),
                                ("attidentity", 25, 1),
                                ("attgenerated", 25, 1),
                            ]));
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(b"id"),
                                Some(b"bigint"),
                                Some(&[0u8]),
                                None,
                                None,
                                Some(&[1u8]),
                                Some(b"a"),
                                Some(b""),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("FROM pg_sequences") {
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("data_type", 25, 1),
                                ("start_value", 20, 1),
                                ("min_value", 20, 1),
                                ("max_value", 20, 1),
                                ("increment_by", 20, 1),
                                ("cycle", 16, 1),
                                ("cache_size", 20, 1),
                            ]));
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(b"bigint"),
                                Some(&1i64.to_be_bytes()),
                                Some(&1i64.to_be_bytes()),
                                Some(&9999i64.to_be_bytes()),
                                Some(&1i64.to_be_bytes()),
                                Some(&[0u8]),
                                Some(&1i64.to_be_bytes()),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("FROM pg_trigger t") {
                            saw_view_trigger_srv.store(true, Ordering::SeqCst);
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("tgname", 25, 1),
                                ("tgenabled", 25, 1),
                                ("tgtype", 21, 1),
                                ("def", 25, 1),
                            ]));
                            // tgtype: 64 (INSTEAD OF) | 4 (INSERT) = 68
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(b"v_ins_trg"),
                                Some(b"O"),
                                Some(&68i16.to_be_bytes()),
                                Some(b"CREATE TRIGGER v_ins_trg INSTEAD OF INSERT ON public.v EXECUTE FUNCTION f()"),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("FROM pg_index i") {
                            if sql.contains("con.conrelid = i.indrelid")
                                && sql.contains("con.contype IN ('p', 'u', 'x')")
                            {
                                saw_conindid_srv.store(true, Ordering::SeqCst);
                            }
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[("idx", 25, 1)]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 0"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("WHEN 'f' THEN 'TABLE'")
                            && sql.contains("IN ('r', 'p', 'f', 'v', 'm', 'S')")
                        {
                            saw_list_objects_srv.store(true, Ordering::SeqCst);
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("kind", 25, 1),
                                ("relname", 25, 1),
                                ("refs", 1009, 1), // text[]
                            ]));
                            let mut empty_arr = Vec::new();
                            empty_arr.extend_from_slice(&0i32.to_be_bytes());
                            empty_arr.extend_from_slice(&0i32.to_be_bytes());
                            empty_arr.extend_from_slice(&25u32.to_be_bytes());
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(b"TABLE"),
                                Some(b"ext_fdw_tbl"),
                                Some(&empty_arr),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("pg_get_viewdef(c.oid, true)") {
                            // describe_details for view `v`
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("oid", 26, 1),
                                ("relkind", 25, 1),
                                ("comment", 25, 1),
                                ("reltuples", 20, 1),
                                ("size", 20, 1),
                                ("ts", 25, 1),
                                ("pers", 25, 1),
                                ("analyzed", 25, 1),
                                ("viewdef", 25, 1),
                            ]));
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(&100u32.to_be_bytes()),
                                Some(b"v"),
                                Some(b"view comment"),
                                Some(&(-1i64).to_be_bytes()),
                                None,
                                None,
                                Some(b"p"),
                                None,
                                Some(b"SELECT 1"),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else if sql.contains("SELECT c.oid, c.relkind::text") {
                            // lookup_relation: return 'S' for `my_seq` (when kind = AUTO / 'S' present)
                            // and 'r' when looking up table (`my_tbl` / no 'S' or `export_ddl` TABLE).
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[
                                ("oid", 26, 1),
                                ("relkind", 25, 1),
                            ]));
                            let rk: &[u8] = if lookup_count == 1 { b"S" } else { b"r" };
                            lookup_count += 1;
                            resp.extend_from_slice(&pg_data_row(&[
                                Some(&200u32.to_be_bytes()),
                                Some(rk),
                            ]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        } else {
                            resp.extend_from_slice(&pg_msg(b'1', &[]));
                            resp.extend_from_slice(&pg_msg(b'2', &[]));
                            resp.extend_from_slice(&pg_msg(b't', &0u16.to_be_bytes()));
                            resp.extend_from_slice(&pg_row_description(&[("x", 25, 1)]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 0"));
                            resp.extend_from_slice(&pg_ready(b'I'));
                        }
                        let _ = sock.write_all(&resp).await;
                        let _ = sock.flush().await;
                    }
                    _ => {}
                }
            }
        });
        port
    });

    let driver = PostgresDriver::new();
    let conn = block_on(driver.connect(pg_cfg(port, Some(SslMode::Disable)), None)).unwrap();

    // 1. describe_details on a view ('v') MUST still load INSTEAD OF triggers!
    let details = block_on(driver.describe_details(&conn.id, "public", "v")).unwrap();
    assert!(saw_view_trigger_query.load(Ordering::SeqCst));
    assert_eq!(details.triggers.len(), 1);
    assert_eq!(details.triggers[0].name, "v_ins_trg");
    assert_eq!(details.triggers[0].timing, "INSTEAD OF");
    assert_eq!(details.triggers[0].event, "INSERT");

    // 2. describe_table falls back cleanly on 42703 (missing attgenerated) and formats identity!
    let desc = block_on(driver.describe_table(&conn.id, "public", "my_tbl")).unwrap();
    assert!(saw_col_fallback.load(Ordering::SeqCst));
    assert_eq!(desc.columns.len(), 1);
    assert_eq!(
        desc.columns[0].default_value.as_deref(),
        Some("GENERATED ALWAYS AS IDENTITY")
    );

    // 3. list_objects includes foreign tables ('f')
    let objs = block_on(driver.list_objects(&conn.id, "public")).unwrap();
    assert!(saw_list_objects_foreign.load(Ordering::SeqCst));
    assert_eq!(objs.len(), 1);
    assert_eq!((objs[0].kind.as_str(), objs[0].name.as_str()), ("TABLE", "ext_fdw_tbl"));

    // 4. object_ddl (kind = "AUTO") supports sequences ('S') via pg_sequences!
    let seq_ddl = block_on(driver.object_ddl(&conn.id, "public", "my_seq")).unwrap();
    assert!(seq_ddl.contains("CREATE SEQUENCE \"public\".\"my_seq\""));
    assert!(seq_ddl.contains("AS bigint"));
    assert!(seq_ddl.contains("MAXVALUE 9999"));
    assert!(seq_ddl.contains("NO CYCLE;"));

    // 5. Verify export_ddl for a table uses fixed conindid join AND formats identity column DDL!
    let tbl_ddl = block_on(driver.export_ddl(&conn.id, "public", "TABLE", "my_tbl")).unwrap();
    assert!(
        tbl_ddl.ddl.contains("\"id\" bigint GENERATED ALWAYS AS IDENTITY NOT NULL"),
        "unexpected table DDL: {}",
        tbl_ddl.ddl
    );
    assert!(
        saw_conindid_fix.load(Ordering::SeqCst),
        "export_ddl pg_index query must filter con.conrelid = i.indrelid AND con.contype IN ('p', 'u', 'x')"
    );
    assert!(!saw_named_stmt.load(Ordering::SeqCst), "catalog queries must never use named statements");
    block_on(driver.disconnect(&conn.id)).unwrap();
    rt.shutdown_background();
}

#[test]
fn compat_server_version_formatting_plsql_and_binary_decoders() {
    // 1. Server version formatting across vanilla PG and major PG-protocol derivatives
    assert_eq!(
        format_pg_server_version(
            Some("15.17"),
            Some("PostgreSQL 15.17 (PolarDB 15.17.5.0 build abc123) on x86_64-pc-linux-gnu"),
            &[],
        )
        .as_deref(),
        Some("PolarDB-PG 15.17.5.0 (PG 15.17)")
    );
    assert_eq!(
        format_pg_server_version(
            Some("15.17"),
            Some("PostgreSQL 15.17 (PolarDB 15.17.5.0 build abc123) on x86_64-pc-linux-gnu"),
            &[
                ("polar_comp_oracle_mode".into(), "on".into()),
                ("polar_version".into(), "15.17.5.0".into()),
            ],
        )
        .as_deref(),
        Some("PolarDB-O 15.17.5.0 (Oracle 兼容 · PG 15.17)")
    );
    assert_eq!(
        format_pg_server_version(
            Some("9.2.4"),
            Some("(openGauss 5.0.1 build 33b035fd) compiled at 2023-12-15 on x86_64"),
            &[("sql_compatibility".into(), "A".into())],
        )
        .as_deref(),
        Some("openGauss 5.0.1 (Oracle 兼容 (A))")
    );
    assert_eq!(
        format_pg_server_version(
            Some("12.0"),
            Some("KingbaseES V008R006C008B0014 on x86_64-pc-linux-gnu"),
            &[("database_mode".into(), "oracle".into())],
        )
        .as_deref(),
        Some("KingbaseES V008R006C008B0014 (Oracle 兼容)")
    );
    assert_eq!(
        format_pg_server_version(
            Some("13.0.0"),
            Some("CockroachDB CCL v24.1.2 (x86_64-pc-linux-gnu, built 2024/07/01)"),
            &[],
        )
        .as_deref(),
        Some("CockroachDB CCL v24.1.2")
    );
    assert_eq!(
        format_pg_server_version(
            Some("16.4"),
            Some("PostgreSQL 16.4 (Debian 16.4-1.pgdg120+1) on x86_64-pc-linux-gnu"),
            &[],
        )
        .as_deref(),
        Some("PostgreSQL 16.4")
    );

    // 2. PL/SQL block terminator preservation vs standard SQL stripping
    assert!(is_plsql_block("BEGIN NULL; END;"));
    assert_eq!(strip_terminator("  BEGIN NULL; END;  "), "BEGIN NULL; END;");
    assert!(is_plsql_block("DECLARE v_n NUMBER := 1; BEGIN v_n := v_n + 1; END;"));
    assert_eq!(
        strip_terminator("CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;"),
        "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END p;"
    );
    assert!(!is_plsql_block("BEGIN;"));
    assert_eq!(strip_terminator("BEGIN;"), "BEGIN");
    assert!(!is_plsql_block("SELECT 1;"));
    assert_eq!(strip_terminator("SELECT 1;"), "SELECT 1");

    // 3. 8-byte Oracle DATE payload on OID 1082 + custom OID detection
    // PG epoch 2000-01-01 + 1 day + 3h 4m 5s = 86400 + 11045 = 97445s = 97_445_000_000 usec
    let usec: i64 = 97_445_000_000;
    assert_eq!(
        decode_pg_binary(&tokio_postgres::types::Type::DATE, &usec.to_be_bytes()),
        Value::Text("2000-01-02 03:04:05".into())
    );
    assert!(is_known_binary_type(&tokio_postgres::types::Type::INT4));
    let custom_ty = tokio_postgres::types::Type::new(
        "oradate".into(),
        90001,
        tokio_postgres::types::Kind::Simple,
        "oracle".into(),
    );
    assert!(!is_known_binary_type(&custom_ty));
    let raw_ty = tokio_postgres::types::Type::new(
        "raw".into(),
        90002,
        tokio_postgres::types::Kind::Simple,
        "oracle".into(),
    );
    assert_eq!(decode_pg_binary(&raw_ty, &[0xca, 0xfe]), Value::Bytes(vec![0xca, 0xfe]));
}

#[test]
fn mock_polardb_o_probe_custom_oid_fallback_plsql_and_degraded_metadata() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let saw_plsql_semicolon = Arc::new(AtomicBool::new(false));
    let saw_plsql_semicolon_srv = Arc::clone(&saw_plsql_semicolon);
    let saw_text_fallback = Arc::new(AtomicBool::new(false));
    let saw_text_fallback_srv = Arc::clone(&saw_text_fallback);

    let port = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (proto, _) = read_startup_packet(&mut sock).await.unwrap();
            assert_eq!(proto, 196608);
            write_startup_ok(&mut sock).await;

            let mut stmts: std::collections::HashMap<String, String> = std::collections::HashMap::new();
            let mut active_sql = String::new();
            let mut saw_parse = false;
            let mut saw_describe = false;
            let mut saw_bind = false;
            let mut saw_execute = false;
            loop {
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let tag = hdr[0];
                let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
                let mut body = vec![0u8; len.saturating_sub(4)];
                if !body.is_empty() && sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                match tag {
                    b'X' => return,
                    b'Q' => {
                        let sql = std::str::from_utf8(&body).unwrap_or("").trim_end_matches('\0').trim();
                        let mut resp = Vec::new();
                        if sql.contains("CUSTOM_OID_QUERY") {
                            saw_text_fallback_srv.store(true, Ordering::SeqCst);
                            resp.extend_from_slice(&pg_row_description(&[("created_at", 90001, 0)]));
                            resp.extend_from_slice(&pg_data_row(&[Some(b"2026-12-29 13:50:00")]));
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                        } else if sql.starts_with("BEGIN") && sql.contains("NULL;") {
                            if sql.ends_with("END;") {
                                saw_plsql_semicolon_srv.store(true, Ordering::SeqCst);
                            }
                            resp.extend_from_slice(&pg_command_complete("DO"));
                        } else {
                            resp.extend_from_slice(&pg_command_complete("OK"));
                        }
                        resp.extend_from_slice(&pg_ready(b'I'));
                        let _ = sock.write_all(&resp).await;
                        let _ = sock.flush().await;
                    }
                    b'P' => {
                        let z1 = body.iter().position(|&b| b == 0).unwrap_or(0);
                        let stmt_name = std::str::from_utf8(&body[..z1]).unwrap_or("").to_owned();
                        let rest = &body[z1 + 1..];
                        let z2 = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        let sql = std::str::from_utf8(&rest[..z2]).unwrap_or("").to_owned();
                        stmts.insert(stmt_name, sql.clone());
                        active_sql = sql;
                        saw_parse = true;
                    }
                    b'D' => {
                        saw_describe = true;
                    }
                    b'B' => {
                        // Bind: portal\0stmt_name\0...
                        let z1 = body.iter().position(|&b| b == 0).unwrap_or(0);
                        let rest = &body[z1 + 1..];
                        let z2 = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        let stmt_name = std::str::from_utf8(&rest[..z2]).unwrap_or("");
                        if let Some(s) = stmts.get(stmt_name) {
                            active_sql = s.clone();
                        }
                        saw_bind = true;
                    }
                    b'E' => {
                        saw_execute = true;
                    }
                    b'S' => {
                        let sql = active_sql.trim();
                        let mut resp = Vec::new();
                        let emit_preamble = |resp: &mut Vec<u8>, param_oids: &[u32], cols: &[(&str, u32, i16)]| {
                            if saw_parse {
                                resp.extend_from_slice(&pg_msg(b'1', &[]));
                            }
                            if saw_bind {
                                resp.extend_from_slice(&pg_msg(b'2', &[]));
                            }
                            if saw_describe {
                                let mut pd = Vec::new();
                                pd.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
                                for &oid in param_oids {
                                    pd.extend_from_slice(&oid.to_be_bytes());
                                }
                                resp.extend_from_slice(&pg_msg(b't', &pd));
                                resp.extend_from_slice(&pg_row_description(cols));
                            }
                        };

                        if sql.eq_ignore_ascii_case("SELECT version()") {
                            emit_preamble(&mut resp, &[], &[("version", 25, 1)]);
                            if saw_execute {
                                resp.extend_from_slice(&pg_data_row(&[Some(
                                    b"PostgreSQL 15.17 (PolarDB 15.17.5.0 build 2026) on x86_64-pc-linux-gnu",
                                )]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            }
                        } else if sql.contains("FROM pg_settings") {
                            emit_preamble(&mut resp, &[], &[("name", 25, 1), ("setting", 25, 1)]);
                            if saw_execute {
                                resp.extend_from_slice(&pg_data_row(&[
                                    Some(b"polar_comp_oracle_mode"),
                                    Some(b"on"),
                                ]));
                                resp.extend_from_slice(&pg_data_row(&[
                                    Some(b"polar_version"),
                                    Some(b"15.17.5.0"),
                                ]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 2"));
                            }
                        } else if sql.contains("pg_catalog.pg_type") {
                            // Answer tokio-postgres's internal custom OID type lookup for OID 90001
                            let cols = [
                                ("typname", 25, 1),
                                ("typtype", 18, 1),
                                ("typelem", 26, 1),
                                ("rngsubtype", 26, 1),
                                ("typbasetype", 26, 1),
                                ("nspname", 25, 1),
                                ("typrelid", 26, 1),
                            ];
                            emit_preamble(&mut resp, &[26], &cols);
                            if saw_execute {
                                resp.extend_from_slice(&pg_data_row(&[
                                    Some(b"oradate"),
                                    Some(b"b"),
                                    Some(&0u32.to_be_bytes()),
                                    None,
                                    Some(&0u32.to_be_bytes()),
                                    Some(b"oracle"),
                                    Some(&0u32.to_be_bytes()),
                                ]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            }
                        } else if sql.contains("CUSTOM_OID_QUERY") {
                            emit_preamble(&mut resp, &[], &[("created_at", 90001, 1)]);
                            if saw_execute {
                                // Opaque proprietary binary bytes (would look like \x01020304 without text fallback)
                                resp.extend_from_slice(&pg_data_row(&[Some(&[0x01, 0x02, 0x03, 0x04])]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            }
                        } else if sql.contains("ERR_WITH_WHERE") {
                            let mut err_body = Vec::new();
                            err_body.extend_from_slice(b"SERROR\0C42601\0Msyntax error at or near \"FROM\"\0");
                            err_body.extend_from_slice(b"WPL/SQL function demo_fn() line 3\0P14\0\0");
                            resp.extend_from_slice(&pg_msg(b'E', &err_body));
                        } else if sql.contains("pg_total_relation_size")
                            || sql.contains("FROM pg_index")
                            || sql.contains("FROM pg_constraint")
                            || sql.contains("FROM pg_trigger")
                        {
                            resp.extend_from_slice(&pg_error_response(
                                "42883",
                                "function pg_total_relation_size(oid) does not exist",
                                None,
                                None,
                            ));
                        } else if sql.contains("SELECT c.oid, c.relkind::text") {
                            emit_preamble(&mut resp, &[25, 25], &[("oid", 26, 1), ("relkind", 25, 1)]);
                            if saw_execute {
                                resp.extend_from_slice(&pg_data_row(&[
                                    Some(&777u32.to_be_bytes()),
                                    Some(b"r"),
                                ]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            }
                        } else if sql.contains("ARRAY_AGG") {
                            resp.extend_from_slice(&pg_error_response(
                                "0A000",
                                "FILTER clause is not supported",
                                None,
                                None,
                            ));
                        } else if sql.contains("WHEN 'S' THEN 'SEQUENCE'") {
                            emit_preamble(&mut resp, &[25], &[("kind", 25, 1), ("relname", 25, 1)]);
                            if saw_execute {
                                resp.extend_from_slice(&pg_data_row(&[Some(b"TABLE"), Some(b"orders")]));
                                resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            }
                        } else {
                            emit_preamble(&mut resp, &[], &[("v", 23, 1)]);
                            if saw_execute {
                                resp.extend_from_slice(&pg_command_complete("SELECT 0"));
                            }
                        }
                        resp.extend_from_slice(&pg_ready(b'I'));
                        let _ = sock.write_all(&resp).await;
                        let _ = sock.flush().await;
                        saw_parse = false;
                        saw_describe = false;
                        saw_bind = false;
                        saw_execute = false;
                    }
                    _ => {}
                }
            }
        });
        port
    });

    let driver = PostgresDriver::new();
    let conn = block_on(driver.connect(pg_cfg(port, Some(SslMode::Disable)), None)).unwrap();
    assert_eq!(
        conn.server_version.as_deref(),
        Some("PolarDB-O 15.17.5.0 (Oracle 兼容 · PG 15.17)")
    );

    // 1. Custom OID read query automatically falls back to server text formatting while keeping column type name
    let custom_res = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-custom-oid".into()),
            sql: "SELECT created_at FROM CUSTOM_OID_QUERY".into(),
            max_rows: 100,
            allow_mutation: false,
        },
    ))
    .unwrap();
    assert!(saw_text_fallback.load(Ordering::SeqCst));
    assert_eq!(custom_res.columns[0].data_type, "oradate");
    assert_eq!(custom_res.rows[0].0[0], Value::Text("2026-12-29 13:50:00".into()));

    // 2. PL/SQL block preserves trailing semicolon
    block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-plsql".into()),
            sql: "BEGIN NULL; END;".into(),
            max_rows: 100,
            allow_mutation: true,
        },
    ))
    .unwrap();
    assert!(saw_plsql_semicolon.load(Ordering::SeqCst));

    // 3. Error diagnostics include WHERE, POSITION, server banner, and SQLSTATE
    let err = block_on(driver.execute_query(
        &conn.id,
        QueryRequest {
            query_id: QueryId("q-err".into()),
            sql: "SELECT ERR_WITH_WHERE".into(),
            max_rows: 100,
            allow_mutation: false,
        },
    ))
    .unwrap_err();
    match err {
        DatabaseError::Query { message, sql_state } => {
            assert_eq!(sql_state.as_deref(), Some("42601"));
            assert!(message.contains("WHERE: PL/SQL function demo_fn() line 3"), "got: {message}");
            assert!(message.contains("POSITION: 14"), "got: {message}");
            assert!(
                message.contains("server: PolarDB-O 15.17.5.0 (Oracle 兼容 · PG 15.17)"),
                "got: {message}"
            );
            assert!(message.contains("SQLSTATE: 42601"), "got: {message}");
        }
        other => panic!("expected Query error, got {other:?}"),
    }

    // 4. describe_details degrades cleanly when optional catalog functions are missing
    let details = block_on(driver.describe_details(&conn.id, "public", "orders")).unwrap();
    assert!(details.indexes.is_empty());
    assert!(details.constraints.is_empty());
    assert!(details.triggers.is_empty());

    // 5. list_objects degrades cleanly when ARRAY_AGG ... FILTER is unsupported
    let objs = block_on(driver.list_objects(&conn.id, "public")).unwrap();
    assert_eq!(objs.len(), 1);
    assert_eq!((objs[0].kind.as_str(), objs[0].name.as_str()), ("TABLE", "orders"));

    block_on(driver.disconnect(&conn.id)).unwrap();
    rt.shutdown_background();
}
