//! Query orchestration: builds the wire query, runs the transport,
//! dissects every layer into packets with byte spans, and records stage logs.

use crate::client::{dot, h2};
use crate::http2::H2Meta;
use crate::model::{field_layer, Direction, LogEntry, Packet, QueryRequest, Segment, SegmentKind, Session, Timing};
use crate::{dns, http2, json, tls};
use crate::tap::time_util::now_log_time;

/// Context threaded through the pipeline to collect stage logs.
#[derive(Default)]
pub struct LogSink {
    pub logs: Vec<LogEntry>,
}

impl LogSink {
    pub fn stage(&mut self, stage: &str, level: &str, msg: impl Into<String>) {
        self.logs.push(LogEntry {
            time: now_log_time(),
            stage: stage.to_string(),
            level: level.to_string(),
            message: msg.into(),
        });
    }
}

pub fn run_query(req: &QueryRequest) -> Session {
    let mut s = Session {
        mode: req.mode.clone(),
        endpoint: req.endpoint.clone(),
        query_name: req.name.clone(),
        query_type: req.qtype.clone(),
        status: "ok".into(),
        started_at: now_iso(),
        ..Default::default()
    };
    let mut logs = LogSink::default();

    let qtype = match dns::string_to_type(&req.qtype) {
        Some(t) => t,
        None => {
            return fail(&mut s, &mut logs, &format!("unknown query type {}", req.qtype));
        }
    };
    logs.stage("dns", "info", format!("Building DNS query: {} {} (RD={}, CD={}, DO={}, EDNS={})", req.name, req.qtype, req.rd, req.cd, req.do_bit, req.edns));

    let query = match dns::encode_query(&req.name, qtype, req.rd, req.cd, req.do_bit, req.edns, &req.edns_subnet) {
        Ok(q) => q,
        Err(e) => return fail(&mut s, &mut logs, &format!("encode DNS query: {}", e)),
    };

    match req.mode.as_str() {
        "doh-rfc8484" => run_doh_rfc8484(req, &query, &mut s, &mut logs),
        "doh-google" => run_doh_google(req, &query, &mut s, &mut logs),
        "dot" => run_dot(req, &query, &mut s, &mut logs),
        other => return fail(&mut s, &mut logs, &format!("unknown mode {}", other)),
    }
}

fn fail(s: &mut Session, logs: &mut LogSink, msg: &str) -> Session {
    logs.stage("error", "error", msg.to_string());
    s.status = "error".into();
    s.error = msg.to_string();
    s.summary = format!("Query failed: {}", msg);
    s.logs = logs.logs.clone();
    s.clone()
}

fn run_doh_rfc8484(req: &QueryRequest, query: &[u8], s: &mut Session, logs: &mut LogSink) -> Session {
    let use_get = req.method.eq_ignore_ascii_case("GET");
    let b64 = base64url(query);
    let path = if use_get {
        logs.stage("request", "info", format!("GET {} (RFC 8484, dns={} param)", req.endpoint, b64));
        h2::H2Path::GetDns { url: req.endpoint.as_str(), query_b64: b64.as_str() }
    } else {
        logs.stage("request", "info", format!("POST {} (RFC 8484, application/dns-message, {} bytes)", req.endpoint, query.len()));
        h2::H2Path::Post { url: req.endpoint.as_str(), body: query }
    };
    let res = match h2::h2_request(req, path) {
        Ok(r) => r,
        Err(e) => return fail(s, logs, &e),
    };
    logs.stage("tcp", "info", format!("Connected in {:.1} ms", res.tcp_ms));
    logs.stage("tls", "info", format!("TLS handshake in {:.1} ms ({} {})", res.tls_ms, res.meta_tls.version, res.meta_tls.cipher));
    logs.stage("http2", "info", format!("HTTP/2 request sent in {:.1} ms", res.req_ms));
    logs.stage("http2", "info", format!("HTTP/2 response captured in {:.1} ms ({} bytes plaintext)", res.resp_ms, res.plaintext_rx.len()));

    // Ciphertext packet (TX + RX combined stream).
    let mut counter: u64 = 0;
    let mut meta = tls::TlsMeta::default();
    let mut tx_fields = tls::parse_records(&res.ciphertext_tx, 0, "p", &mut counter, &mut meta);
    let rx_fields = tls::parse_records(&res.ciphertext_rx, res.ciphertext_tx.len(), "p", &mut counter, &mut meta);
    tx_fields.extend(rx_fields);
    let mut all_cipher: Vec<u8> = Vec::new();
    all_cipher.extend_from_slice(&res.ciphertext_tx);
    all_cipher.extend_from_slice(&res.ciphertext_rx);
    let cipher_packet = Packet {
        id: 1,
        direction: Direction::Tx,
        protocol: "TLS".into(),
        offset: 0,
        len: all_cipher.len(),
        summary: format!("TLS {} ciphertext — ClientHello → ServerHello", meta.version),
        bytes: all_cipher.clone(),
        segments: vec![
            Segment { kind: SegmentKind::Ciphertext, start: 0, len: res.ciphertext_tx.len() },
            Segment { kind: SegmentKind::Ciphertext, start: res.ciphertext_tx.len(), len: res.ciphertext_rx.len() },
        ],
        fields: tx_fields,
    };

    // Plaintext HTTP/2 packet.
    let mut counter2: u64 = 100000;
    let mut h2meta = H2Meta::default();
    let mut dec = Some(fluke_hpack::Decoder::new());
    let mut pt_all: Vec<u8> = Vec::new();
    pt_all.extend_from_slice(&res.plaintext_tx);
    pt_all.extend_from_slice(&res.plaintext_rx);
    let mut pt_fields = http2::parse_stream(&res.plaintext_tx, 0, "h", &mut counter2, &mut h2meta, &mut dec);
    let rx_pt = http2::parse_stream(&res.plaintext_rx, res.plaintext_tx.len(), "h", &mut counter2, &mut h2meta, &mut dec);
    pt_fields.extend(rx_pt);

    let dns_msg = http2::extract_dns_message(&res.plaintext_rx);
    let plain_packet = Packet {
        id: 2,
        direction: Direction::Rx,
        protocol: "HTTP2".into(),
        offset: 0,
        len: pt_all.len(),
        summary: format!("HTTP/2 plaintext — {} frames", pt_fields.len()),
        segments: vec![
            Segment { kind: SegmentKind::Decrypted, start: 0, len: res.plaintext_tx.len() },
            Segment { kind: SegmentKind::Decrypted, start: res.plaintext_tx.len(), len: res.plaintext_rx.len() },
        ],
        fields: pt_fields,
        bytes: pt_all.clone(),
    };

    let status = h2meta.status;
    s.packets = vec![cipher_packet, plain_packet];
    s.timings = vec![
        Timing { label: "TCP connect".into(), ms: res.tcp_ms },
        Timing { label: "TLS handshake".into(), ms: res.tls_ms },
        Timing { label: "Request".into(), ms: res.req_ms },
        Timing { label: "Response".into(), ms: res.resp_ms },
    ];
    s.total_ms = (res.tcp_ms + res.tls_ms + res.req_ms + res.resp_ms).round();
    s.tls_version = res.meta_tls.version.clone();
    s.cipher = res.meta_tls.cipher.clone();
    s.alpn = if res.meta_tls.alpn.is_empty() { "h2".into() } else { res.meta_tls.alpn.clone() };
    s.tls_server = res.meta_tls.server_name.clone();
    s.http_status = status;
    logs.stage("http2", if status == 200 { "info" } else { "error" }, format!("HTTP status {}", status));

    let dns_start = res.plaintext_tx.len(); // DNS payload lives in plaintext RX; its absolute span is resolved in the DNS packet.
    let _ = dns_start;
    let mut counter3: u64 = 200000;
    if !dns_msg.is_empty() {
        // Parse DNS and append its fields to the plaintext packet as well.
        let info = dns::parse_message(&dns_msg, res.plaintext_tx.len(), "d", &mut counter3);
        if let Some(packet) = s.packets.last_mut() {
            for f in info.fields.clone() {
                packet.fields.push(f);
            }
        }
        logs.stage("dns", "info", format!("DNS response: {} ({} answers)", info.summary, info.answers.len()));
        s.dns_status = info.rcode.clone();
        s.answers = info.answers.clone();
        s.summary = format!("HTTP {} · DNS {} · {} answers", status, info.rcode, info.answers.len());
    } else {
        s.summary = format!("HTTP {} · no DNS payload extracted", status);
        logs.stage("dns", "error", "Could not extract DNS message from HTTP/2 DATA frames");
    }
    s.logs = logs.logs.clone();
    s.clone()
}

fn run_doh_google(req: &QueryRequest, _query: &[u8], s: &mut Session, logs: &mut LogSink) -> Session {
    let query = format!("name={}&type={}", urlencode(&req.name), urlencode(&req.qtype));
    logs.stage("request", "info", format!("GET {}?{}", req.endpoint, query));
    let path = h2::H2Path::GetJson { url: req.endpoint.as_str(), query: query.as_str() };
    let res = match h2::h2_request(req, path) {
        Ok(r) => r,
        Err(e) => return fail(s, logs, &e),
    };
    logs.stage("tcp", "info", format!("Connected in {:.1} ms", res.tcp_ms));
    logs.stage("tls", "info", format!("TLS handshake in {:.1} ms", res.tls_ms));
    logs.stage("http2", "info", format!("HTTP/2 exchange in {:.1} + {:.1} ms", res.req_ms, res.resp_ms));

    // Build packets: TLS ciphertext, HTTP/2 plaintext, JSON body.
    let mut counter: u64 = 0;
    let mut meta = tls::TlsMeta::default();
    let mut tx_fields = tls::parse_records(&res.ciphertext_tx, 0, "p", &mut counter, &mut meta);
    let rx_fields = tls::parse_records(&res.ciphertext_rx, res.ciphertext_tx.len(), "p", &mut counter, &mut meta);
    tx_fields.extend(rx_fields);
    let mut all_cipher: Vec<u8> = Vec::new();
    all_cipher.extend_from_slice(&res.ciphertext_tx);
    all_cipher.extend_from_slice(&res.ciphertext_rx);
    let cipher_packet = Packet {
        id: 1,
        direction: Direction::Tx,
        protocol: "TLS".into(),
        offset: 0,
        len: all_cipher.len(),
        summary: format!("TLS {} ciphertext", meta.version),
        segments: vec![
            Segment { kind: SegmentKind::Ciphertext, start: 0, len: res.ciphertext_tx.len() },
            Segment { kind: SegmentKind::Ciphertext, start: res.ciphertext_tx.len(), len: res.ciphertext_rx.len() },
        ],
        fields: tx_fields,
        bytes: all_cipher.clone(),
    };

    // HTTP/2 plaintext
    let mut counter2: u64 = 100000;
    let mut h2meta = H2Meta::default();
    let mut dec = Some(fluke_hpack::Decoder::new());
    let mut pt_fields = http2::parse_stream(&res.plaintext_tx, 0, "h", &mut counter2, &mut h2meta, &mut dec);
    let rx_pt = http2::parse_stream(&res.plaintext_rx, res.plaintext_tx.len(), "h", &mut counter2, &mut h2meta, &mut dec);
    pt_fields.extend(rx_pt);
    let mut pt_all: Vec<u8> = Vec::new();
    pt_all.extend_from_slice(&res.plaintext_tx);
    pt_all.extend_from_slice(&res.plaintext_rx);
    let plain_packet = Packet {
        id: 2,
        direction: Direction::Rx,
        protocol: "HTTP2".into(),
        offset: 0,
        len: pt_all.len(),
        summary: format!("HTTP/2 plaintext — {} frames", pt_fields.len()),
        segments: vec![
            Segment { kind: SegmentKind::Decrypted, start: 0, len: res.plaintext_tx.len() },
            Segment { kind: SegmentKind::Decrypted, start: res.plaintext_tx.len(), len: res.plaintext_rx.len() },
        ],
        fields: pt_fields,
        bytes: pt_all.clone(),
    };

    // JSON body: the DATA frame payload of stream 1 in plaintext RX.
    let body_offset = find_stream1_data(&res.plaintext_rx);
    let json_body = extract_json_body(&res.plaintext_rx);
    s.packets = vec![cipher_packet, plain_packet];
    s.timings = vec![
        Timing { label: "TCP connect".into(), ms: res.tcp_ms },
        Timing { label: "TLS handshake".into(), ms: res.tls_ms },
        Timing { label: "Request".into(), ms: res.req_ms },
        Timing { label: "Response".into(), ms: res.resp_ms },
    ];
    s.total_ms = (res.tcp_ms + res.tls_ms + res.req_ms + res.resp_ms).round();
    s.tls_version = res.meta_tls.version.clone();
    s.cipher = res.meta_tls.cipher.clone();
    s.alpn = if res.meta_tls.alpn.is_empty() { "h2".into() } else { res.meta_tls.alpn.clone() };
    s.tls_server = res.meta_tls.server_name.clone();
    s.http_status = h2meta.status;
    logs.stage("http2", if h2meta.status == 200 { "info" } else { "error" }, format!("HTTP status {}", h2meta.status));

    if !json_body.is_empty() {
        let mut counter3: u64 = 200000;
        let jf = json::parse_json(&json_body, body_offset, "j", &mut counter3);
        if let Some(packet) = s.packets.last_mut() {
            packet.fields.extend(jf);
        }
        s.json_text = String::from_utf8_lossy(&json_body).into_owned();
        logs.stage("json", "info", format!("Google DoH JSON response ({} bytes)", json_body.len()));
        s.summary = format!("HTTP {} · Google JSON · {} bytes", h2meta.status, json_body.len());
    } else {
        s.summary = format!("HTTP {} · no JSON body extracted", h2meta.status);
        logs.stage("json", "error", "Could not extract JSON body from HTTP/2 DATA frames");
    }
    s.logs = logs.logs.clone();
    s.clone()
}

fn find_stream1_data(rx: &[u8]) -> usize {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut off = if rx.starts_with(PREFACE) { PREFACE.len() } else { 0 };
    while off + 9 <= rx.len() {
        let flen = (rx[off] as usize) << 16 | (rx[off + 1] as usize) << 8 | rx[off + 2] as usize;
        let ftype = rx[off + 3];
        let sid = u32::from_be_bytes([rx[off + 5] & 0x7f, rx[off + 6], rx[off + 7], rx[off + 8]]);
        if ftype == 0 && sid == 1 && flen > 0 {
            return off + 9;
        }
        off += 9 + flen;
    }
    0
}

fn extract_json_body(rx: &[u8]) -> Vec<u8> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let start = if rx.starts_with(PREFACE) { PREFACE.len() } else { 0 };
    let mut out = Vec::new();
    let mut off = start;
    while off + 9 <= rx.len() {
        let flen = (rx[off] as usize) << 16 | (rx[off + 1] as usize) << 8 | rx[off + 2] as usize;
        let ftype = rx[off + 3];
        let sid = u32::from_be_bytes([rx[off + 5] & 0x7f, rx[off + 6], rx[off + 7], rx[off + 8]]);
        let pstart = off + 9;
        if pstart + flen > rx.len() { break; }
        if ftype == 0 && sid == 1 {
            out.extend_from_slice(&rx[pstart..pstart + flen]);
        }
        off = pstart + flen;
    }
    out
}

fn run_dot(req: &QueryRequest, query: &[u8], s: &mut Session, logs: &mut LogSink) -> Session {
    logs.stage("request", "info", format!("DoT {} ({} bytes framed)", req.endpoint, query.len()));
    let res = match dot::dot_request(req, query) {
        Ok(r) => r,
        Err(e) => return fail(s, logs, &e),
    };
    logs.stage("tcp", "info", format!("Connected in {:.1} ms", res.tcp_ms));
    logs.stage("tls", "info", format!("TLS handshake in {:.1} ms ({} {})", res.tls_ms, res.meta_tls.version, res.meta_tls.cipher));
    logs.stage("dot", "info", format!("DoT exchange in {:.1} + {:.1} ms", res.req_ms, res.resp_ms));

    let mut counter: u64 = 0;
    let mut meta = tls::TlsMeta::default();
    let mut tx_fields = tls::parse_records(&res.ciphertext_tx, 0, "p", &mut counter, &mut meta);
    let rx_fields = tls::parse_records(&res.ciphertext_rx, res.ciphertext_tx.len(), "p", &mut counter, &mut meta);
    tx_fields.extend(rx_fields);
    let mut all_cipher: Vec<u8> = Vec::new();
    all_cipher.extend_from_slice(&res.ciphertext_tx);
    all_cipher.extend_from_slice(&res.ciphertext_rx);
    let cipher_packet = Packet {
        id: 1,
        direction: Direction::Tx,
        protocol: "TLS".into(),
        offset: 0,
        len: all_cipher.len(),
        summary: format!("TLS {} ciphertext", meta.version),
        segments: vec![
            Segment { kind: SegmentKind::Ciphertext, start: 0, len: res.ciphertext_tx.len() },
            Segment { kind: SegmentKind::Ciphertext, start: res.ciphertext_tx.len(), len: res.ciphertext_rx.len() },
        ],
        fields: tx_fields,
        bytes: all_cipher.clone(),
    };

    // Plaintext: 2-byte framing + DNS
    let mut counter2: u64 = 100000;
    let mut pt_tx_fields = vec![];
    {
        let mut f = crate::model::Field::new("Length Prefix", field_layer::DNS, 0, 2, format!("{} bytes", query.len()));
        f.id = format!("p{}", counter2);
        pt_tx_fields.push(f);
    }
    let info_q = dns::parse_message(query, 2, "d", &mut counter2);
    pt_tx_fields.extend(info_q.fields);

    let mut pt_rx_fields: Vec<crate::model::Field> = Vec::new();
    if res.plaintext_rx.len() >= 2 {
        let expect = u16::from_be_bytes([res.plaintext_rx[0], res.plaintext_rx[1]]) as usize;
        let mut f = crate::model::Field::new("Length Prefix", field_layer::DNS, res.plaintext_tx.len(), 2, format!("{} bytes", expect));
        f.id = format!("p{}", counter2);
        pt_rx_fields.push(f);
    }
    let info = dns::parse_message(&res.response, res.plaintext_tx.len() + 2, "d", &mut counter2);
    pt_rx_fields.extend(info.fields);

    let mut pt_all: Vec<u8> = Vec::new();
    pt_all.extend_from_slice(&res.plaintext_tx);
    pt_all.extend_from_slice(&res.plaintext_rx);
    let plain_packet = Packet {
        id: 2,
        direction: Direction::Rx,
        protocol: "DNS".into(),
        offset: 0,
        len: pt_all.len(),
        summary: format!("DoT plaintext — query {} B + response {} B", res.plaintext_tx.len(), res.plaintext_rx.len()),
        bytes: pt_all.clone(),
        segments: vec![
            Segment { kind: SegmentKind::Decrypted, start: 0, len: res.plaintext_tx.len() },
            Segment { kind: SegmentKind::Decrypted, start: res.plaintext_tx.len(), len: res.plaintext_rx.len() },
        ],
        fields: {
            let mut v = pt_tx_fields;
            v.extend(pt_rx_fields);
            v
        },
    };

    s.packets = vec![cipher_packet, plain_packet];
    s.timings = vec![
        Timing { label: "TCP connect".into(), ms: res.tcp_ms },
        Timing { label: "TLS handshake".into(), ms: res.tls_ms },
        Timing { label: "Request".into(), ms: res.req_ms },
        Timing { label: "Response".into(), ms: res.resp_ms },
    ];
    s.total_ms = (res.tcp_ms + res.tls_ms + res.req_ms + res.resp_ms).round();
    s.tls_version = res.meta_tls.version.clone();
    s.cipher = res.meta_tls.cipher.clone();
    s.tls_server = res.meta_tls.server_name.clone();
    s.dns_status = info.rcode.clone();
    s.answers = info.answers.clone();
    logs.stage("dns", "info", format!("DNS response: {} ({} answers)", info.summary, info.answers.len()));
    s.summary = format!("DoT · DNS {} · {} answers", info.rcode, info.answers.len());
    s.logs = logs.logs.clone();
    s.clone()
}

pub fn base64url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn now_iso() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs();
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}Z", h, m, s)
}

