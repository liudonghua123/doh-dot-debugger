//! Minimal HTTP/2 client over rustls for RFC 8484 DoH and Google JSON,
//! with ciphertext + plaintext byte capture.

use crate::model::QueryRequest;
use crate::tls::TlsMeta;
use std::io::Read;
use std::time::Instant;
use std::sync::Arc;

use rustls::pki_types::ServerName;

pub struct H2Result {
    pub tcp_ms: f64,
    pub tls_ms: f64,
    pub req_ms: f64,
    pub resp_ms: f64,
    pub meta_tls: TlsMeta,
    pub ciphertext_tx: Vec<u8>,
    pub ciphertext_rx: Vec<u8>,
    pub plaintext_tx: Vec<u8>,
    pub plaintext_rx: Vec<u8>,
}

pub enum H2Path<'a> {
    /// RFC 8484: POST with application/dns-message body.
    Post { url: &'a str, body: &'a [u8] },
    /// RFC 8484: GET with ?dns=base64url.
    GetDns { url: &'a str, query_b64: &'a str },
    /// Google JSON: GET /resolve?name=&type=
    GetJson { url: &'a str, query: &'a str },
}

fn split_endpoint(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url.strip_prefix("https://").ok_or("only https:// endpoints are supported")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
        None => (hostport.to_string(), 443),
    };
    Ok((host.clone(), port, host, path))
}

fn hpack_encode(headers: &[(&str, String)]) -> Vec<u8> {
    // Literal-without-indexing, no Huffman: minimal, always valid HPACK.
    let mut out = Vec::new();
    for (name, value) in headers {
        out.push(0x00); // literal, no indexing, literal name
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        if value.len() < 127 {
            out.push(value.len() as u8);
        } else {
            let mut v = value.len();
            let mut stack = Vec::new();
            while v >= 128 {
                stack.push((v & 0x7f) as u8);
                v >>= 7;
            }
            out.push(v as u8);
            while let Some(mut b) = stack.pop() {
                if !stack.is_empty() { b |= 0x80; }
                out.push(b);
            }
        }
        out.extend_from_slice(value.as_bytes());
    }
    out
}

fn frame(ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let l = payload.len();
    let mut f = Vec::with_capacity(9 + l);
    f.push((l >> 16) as u8);
    f.push((l >> 8) as u8);
    f.push(l as u8);
    f.push(ftype);
    f.push(flags);
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

pub fn h2_request(req: &QueryRequest, path: H2Path<'_>) -> Result<H2Result, String> {
    let (host, port, server_name, url_path) = match &path {
        H2Path::Post { url, .. } | H2Path::GetDns { url, .. } | H2Path::GetJson { url, .. } => split_endpoint(url)?,
    };
    let timeout = std::time::Duration::from_millis(req.timeout_ms.max(1000));

    let t0 = std::time::Instant::now();
    let sock = std::net::TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("TCP connect to {}:{} failed: {}", host, port, e))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let config = build_client_config(req.insecure_skip_verify);
    // HTTP/2 requires ALPN negotiation — without advertising "h2" the server
    // (e.g. Go net/http) will treat the connection as plain HTTP/1.1 and abort.
    let mut config = config;
    let cfg = Arc::make_mut(&mut config);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let name = ServerName::try_from(server_name.clone()).map_err(|_| "invalid server name")?;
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
    meta_tls.server_name = server_name;
    meta_tls.alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_default();

    // Assemble the request: preface + SETTINGS + HEADERS + DATA.
    let t2 = std::time::Instant::now();
    let path_str = match &path {
        H2Path::Post { .. } => url_path.clone(),
        H2Path::GetDns { query_b64, .. } => format!("{}?dns={}", url_path, query_b64),
        H2Path::GetJson { query, .. } => format!("{}?{}", url_path, query),
    };
    let mut headers: Vec<(&str, String)> = Vec::new();
    headers.push((":method", match &path { H2Path::Post { .. } => "POST".into(), _ => "GET".into() }));
    headers.push((":scheme", "https".into()));
    headers.push((":path", path_str));
    headers.push((":authority", host.clone()));
    let (ct, accept) = match &path {
        H2Path::Post { .. } | H2Path::GetDns { .. } => ("application/dns-message", "application/dns-message"),
        H2Path::GetJson { .. } => ("application/json", "application/json"),
    };
    headers.push(("content-type", ct.into()));
    headers.push(("accept", accept.into()));
    if let H2Path::Post { body, .. } = &path {
        headers.push(("content-length", body.len().to_string()));
    }
    headers.push(("user-agent", "doh-dot-debugger-gpui/1.0".into()));

    let mut frame_bytes: Vec<u8> = Vec::new();
    frame_bytes.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    frame_bytes.extend_from_slice(&frame(0x04, 0x00, 0, &[]));
    let hb = hpack_encode(&headers);
    frame_bytes.extend_from_slice(&frame(0x01, 0x04, 1, &hb));
    if let H2Path::Post { body, .. } = &path {
        frame_bytes.extend_from_slice(&frame(0x00, 0x01, 1, body));
    }

    let plaintext_tx = frame_bytes.clone();
    {
        use std::io::Write;
        conn.writer().write_all(&frame_bytes).map_err(|e| format!("write request: {}", e))?;
        let _ = conn.complete_io(&mut tapped);
    }
    let req_ms = t2.elapsed().as_secs_f64() * 1000.0;

    // Read the response. Drain decrypted plaintext first, then pump the
    // socket: rustls buffers decrypted records internally and defers socket
    // reads while plaintext is pending (back-pressure), so a naive
    // complete_io loop can starve. Reading via reader() before every pull
    // guarantees nothing gets stranded.
    let t3 = Instant::now();
    let deadline = t3 + timeout;
    let mut plaintext_rx: Vec<u8> = Vec::new();
    let mut peer_closed = false;
    while Instant::now() < deadline {
        // 1. Drain all currently available plaintext.
        let mut buf = [0u8; 16384];
        loop {
            match conn.reader().read(&mut buf) {
                Ok(n) if n > 0 => plaintext_rx.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        if http2_stream_ended(&plaintext_rx) {
            break;
        }
        if peer_closed {
            break;
        }
        // 2. Flush pending writes (e.g. SETTINGS ACK queued by rustls).
        {
            use std::io::Write;
            while conn.wants_write() {
                match conn.write_tls(&mut tapped) {
                    Ok(0) => break,
                    Ok(_) => {
                        let _ = tapped.flush();
                    }
                    Err(e) => return Err(format!("write during response: {}", e)),
                }
            }
        }
        // 3. Pull ciphertext when rustls wants more, then process it.
        if conn.wants_read() {
            match conn.read_tls(&mut tapped) {
                Ok(0) => {
                    peer_closed = true;
                }
                Ok(_) => {
                    if let Err(e) = conn.process_new_packets() {
                        return Err(format!("TLS processing: {}", e));
                    }
                }
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => return Err(format!("read response: {}", e)),
            }
        } else if !conn.wants_write() {
            // No plaintext pending (drained above), nothing to write, and
            // rustls refuses to read — the peer sent close_notify.
            peer_closed = true;
        } else {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }
    let resp_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let ciphertext_tx = tapped.tx.as_ref().clone();
    let ciphertext_rx = tapped.rx.as_ref().clone();

    Ok(H2Result {
        tcp_ms, tls_ms, req_ms, resp_ms,
        meta_tls,
        ciphertext_tx, ciphertext_rx,
        plaintext_tx, plaintext_rx,
    })
}

fn http2_stream_ended(rx: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 9 <= rx.len() {
        let flen = (rx[off] as usize) << 16 | (rx[off + 1] as usize) << 8 | rx[off + 2] as usize;
        let ftype = rx[off + 3];
        let flags = rx[off + 4];
        let sid = u32::from_be_bytes([rx[off + 5] & 0x7f, rx[off + 6], rx[off + 7], rx[off + 8]]);
        if sid == 1 && (ftype == 0 || ftype == 1) && flags & 0x1 != 0 {
            return true;
        }
        off += 9 + flen;
    }
    false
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
