//! RFC 7858 DNS-over-TLS client with byte capture.

use crate::model::QueryRequest;
use crate::tls::TlsMeta;
use rustls::pki_types::ServerName;
use std::io::Read;
use std::time::Instant;
use std::sync::Arc;

pub struct DotResult {
    pub tcp_ms: f64,
    pub tls_ms: f64,
    pub req_ms: f64,
    pub resp_ms: f64,
    pub meta_tls: TlsMeta,
    pub ciphertext_tx: Vec<u8>,
    pub ciphertext_rx: Vec<u8>,
    pub plaintext_tx: Vec<u8>,
    pub plaintext_rx: Vec<u8>,
    pub response: Vec<u8>,
}

pub fn dot_request(req: &QueryRequest, dns_query: &[u8]) -> Result<DotResult, String> {
    let (host, port) = match req.endpoint.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
        None => (req.endpoint.trim().to_string(), 853),
    };
    let timeout = std::time::Duration::from_millis(req.timeout_ms.max(1000));

    let t0 = std::time::Instant::now();
    let sock = std::net::TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("TCP connect to {}:{} failed: {}", host, port, e))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let config = build_client_config(req.insecure_skip_verify);
    let name = ServerName::try_from(host.clone()).map_err(|_| "invalid server name")?;
    let mut conn = rustls::ClientConnection::new(config, name)
        .map_err(|e| format!("TLS setup failed: {}", e))?;

    let t1 = std::time::Instant::now();
    let mut tapped = crate::tap::TapConn::new(sock);
    for _ in 0..32 {
        if !conn.is_handshaking() { break; }
        match conn.complete_io(&mut tapped) {
            Ok(_) => {}
            Err(e) => return Err(format!("TLS handshake failed: {}", e)),
        }
    }
    if conn.is_handshaking() {
        return Err("TLS handshake did not complete in time".into());
    }
    let tls_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let mut meta_tls = TlsMeta::default();
    if let Some(cs) = conn.negotiated_cipher_suite() {
        meta_tls.cipher = format!("{:?}", cs);
    }
    if let Some(pv) = conn.protocol_version() {
        meta_tls.version = format!("{:?}", pv);
    }
    meta_tls.server_name = host.clone();

    let t2 = std::time::Instant::now();
    let framed: Vec<u8> = ((dns_query.len() as u16).to_be_bytes()).iter().chain(dns_query.iter()).copied().collect();
    let plaintext_tx = framed.clone();
    {
        use std::io::Write;
        conn.writer().write_all(&framed).map_err(|e| format!("write DoT query: {}", e))?;
        let _ = conn.complete_io(&mut tapped);
    }
    let req_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let deadline = t3 + timeout;
    let mut plaintext_rx: Vec<u8> = Vec::new();
    let mut stalled = 0usize;
    while Instant::now() < deadline {
        if plaintext_rx.len() >= 2 {
            let expect = u16::from_be_bytes([plaintext_rx[0], plaintext_rx[1]]) as usize + 2;
            if plaintext_rx.len() >= expect { break; }
        }
        let mut buf = [0u8; 16384];
        match conn.reader().read(&mut buf) {
            Ok(n) if n > 0 => {
                plaintext_rx.extend_from_slice(&buf[..n]);
                stalled = 0;
                continue;
            }
            _ => {}
        }
        match conn.complete_io(&mut tapped) {
            Ok((r, w)) => {
                if r == 0 && w == 0 {
                    stalled += 1;
                    if stalled > 3 { break; }
                } else {
                    stalled = 0;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                stalled += 1;
                if stalled > 3 { break; }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read DoT response: {}", e)),
        }
    }
    let resp_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let response = if plaintext_rx.len() >= 2 {
        let expect = u16::from_be_bytes([plaintext_rx[0], plaintext_rx[1]]) as usize;
        plaintext_rx[2..(expect + 2).min(plaintext_rx.len())].to_vec()
    } else {
        Vec::new()
    };

    let ciphertext_tx = tapped.tx.as_ref().clone();
    let ciphertext_rx = tapped.rx.as_ref().clone();

    Ok(DotResult {
        tcp_ms, tls_ms, req_ms, resp_ms,
        meta_tls,
        ciphertext_tx, ciphertext_rx,
        plaintext_tx, plaintext_rx,
        response,
    })
}

/// Certificate verifier that accepts everything (for self-signed test resolvers).
#[derive(Debug)]
pub struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

pub fn build_client_config(insecure: bool) -> Arc<rustls::ClientConfig> {
    if insecure {
        let cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        Arc::new(cfg)
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }
}
