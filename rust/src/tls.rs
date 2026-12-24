//! TLS record & handshake dissection over captured ciphertext streams.

use crate::model::{field_layer, Field};

fn id(label: &str, prefix: &str, counter: &mut u64) -> Field {
    *counter += 1;
    let mut f = Field::new(label, field_layer::TLS, 0, 0, "");
    f.id = format!("{}.{}", prefix, counter);
    f
}

fn tls_version_name(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        _ => format!("0x{:04x}", v),
    }
}

fn cipher_suite_name(cs: u16) -> &'static str {
    match cs {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0x002f => "RSA-AES128-CBC-SHA",
        0x0035 => "RSA-AES256-CBC-SHA",
        _ => "Unknown",
    }
}

fn extension_name(code: u16) -> &'static str {
    match code {
        0 => "server_name (SNI)",
        1 => "max_fragment_length",
        5 => "status_request",
        10 => "supported_groups",
        11 => "ec_point_formats",
        13 => "signature_algorithms",
        14 => "use_srtp",
        16 => "ALPN",
        17 => "status_request_v2",
        22 => "encrypt_then_mac",
        23 => "extended_master_secret",
        25 => "supported_versions",
        27 => "compress_certificate",
        31 => "padding",
        33 => "session_ticket",
        35 => "SessionTicket",
        41 => "pre_shared_key",
        43 => "psk_key_exchange_modes",
        45 => "signature_algorithms_cert",
        51 => "key_share",
        52 => "early_data",
        57 => "quic_transport_parameters",
        0xff01 => "renegotiation_info",
        _ => "unknown",
    }
}

#[derive(Debug, Default, Clone)]
pub struct TlsMeta {
    pub version: String,
    pub cipher: String,
    pub server_name: String,
    pub alpn: String,
}

/// Dissect a TLS ciphertext stream into record-level fields with byte spans.
pub fn parse_records(data: &[u8], base: usize, prefix: &str, counter: &mut u64, meta: &mut TlsMeta) -> Vec<Field> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut record_no = 0usize;
    while off + 5 <= data.len() {
        let start = off;
        let rtype = data[off];
        let ver = u16::from_be_bytes([data[off + 1], data[off + 2]]);
        let rlen = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if off + 5 + rlen > data.len() { break; }
        record_no += 1;
        let type_name = match rtype {
            20 => "ChangeCipherSpec",
            21 => "Alert",
            22 => "Handshake",
            23 => "ApplicationData",
            _ => "Unknown",
        };
        let mut rec = id(&format!("Record [{}]", type_name), prefix, counter);
        rec.start = base + start;
        rec.len = 5 + rlen;
        rec.value = format!("{} bytes, {}", rlen, tls_version_name(ver));
        rec.children = vec![
            id("Content Type", prefix, counter).set(base + start, 1, type_name),
            id("Legacy Version", prefix, counter).set(base + start + 1, 2, &tls_version_name(ver)),
            id("Length", prefix, counter).set(base + start + 3, 2, &format!("{} bytes", rlen)),
        ];
        if rtype == 22 {
            rec.children.extend(parse_handshake(
                &data[off + 5..off + 5 + rlen],
                base + off + 5,
                prefix,
                counter,
                meta,
            ));
        } else if rtype == 23 {
            let mut body = id("Encrypted Payload", prefix, counter);
            body.start = base + off + 5;
            body.len = rlen;
            body.value = format!("{} bytes of ciphertext", rlen);
            rec.children.push(body);
        }
        out.push(rec);
        off += 5 + rlen;
    }
    let _ = record_no;
    out
}

// Tiny helper trait to set span+value fluently.
trait FieldInit: Sized {
    fn set(self, start: usize, len: usize, value: &str) -> Field;
}
impl FieldInit for Field {
    fn set(mut self, start: usize, len: usize, value: &str) -> Field {
        self.start = start;
        self.len = len;
        self.value = value.to_string();
        self
    }
}

fn parse_handshake(data: &[u8], base: usize, prefix: &str, counter: &mut u64, meta: &mut TlsMeta) -> Vec<Field> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let htype = data[off];
        let hlen = (data[off + 1] as usize) << 16 | (data[off + 2] as usize) << 8 | data[off + 3] as usize;
        if off + 4 + hlen > data.len() { break; }
        let body = &data[off + 4..off + 4 + hlen];
        let bstart = base + off + 4;
        match htype {
            1 => {
                let mut f = id("Handshake: ClientHello", prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = format!("{} bytes", hlen);
                f.children = parse_client_hello(body, bstart, prefix, counter, meta);
                out.push(f);
            }
            2 => {
                let mut f = id("Handshake: ServerHello", prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = format!("{} bytes", hlen);
                f.children = parse_server_hello(body, bstart, prefix, counter, meta);
                out.push(f);
            }
            8 => {
                let mut f = id("Handshake: EncryptedExtensions", prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = "TLS 1.3 encrypted extensions".into();
                out.push(f);
            }
            11 => {
                let mut f = id("Handshake: Certificate", prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = format!("{} bytes of certificates (encrypted in TLS 1.3)", hlen);
                out.push(f);
            }
            20 => {
                let mut f = id("Handshake: Finished", prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = "verify_data".into();
                out.push(f);
            }
            _ => {
                let name = match htype { 0 => "HelloRequest", 4 => "NewSessionTicket", 12 => "ServerKeyExchange", 14 => "ServerHelloDone", 16 => "ClientKeyExchange", _ => "Unknown" };
                let mut f = id(&format!("Handshake: {}", name), prefix, counter);
                f.start = base + off;
                f.len = 4 + hlen;
                f.value = format!("{} bytes", hlen);
                out.push(f);
            }
        }
        off += 4 + hlen;
    }
    out
}

fn parse_client_hello(body: &[u8], base: usize, prefix: &str, counter: &mut u64, meta: &mut TlsMeta) -> Vec<Field> {
    let mut out = Vec::new();
    if body.len() < 34 { return out; }
    let ver = u16::from_be_bytes([body[0], body[1]]);
    out.push(id("Client Version", prefix, counter).set(base, 2, &tls_version_name(ver)));
    out.push(id("Random", prefix, counter).set(base + 2, 32, &hex_short(&body[2..34])));
    let sid_len = body[34] as usize;
    let mut off = 35;
    if off + sid_len <= body.len() {
        out.push(id("Session ID", prefix, counter).set(base + off - 1, 1 + sid_len, &format!("{} bytes", sid_len)));
        off += sid_len;
    }
    if off + 2 <= body.len() {
        let cs_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let ciphers: Vec<String> = (0..cs_len / 2)
            .filter_map(|i| {
                let o = off + 2 + i * 2;
                let cs = u16::from_be_bytes([*body.get(o)?, *body.get(o + 1)?]);
                Some(format!("{:04x} {}", cs, cipher_suite_name(cs)))
            })
            .collect();
        out.push(id("Cipher Suites", prefix, counter).set(base + off, 2 + cs_len, &ciphers.join(", ")));
        off += 2 + cs_len;
    }
    if off < body.len() {
        let comp_len = body[off] as usize;
        off += 1 + comp_len;
    }
    // Extensions
    if off + 2 <= body.len() {
        let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let exts = parse_extensions(&body[off + 2..(off + 2 + ext_len).min(body.len())], base + off + 2, prefix, counter, meta, true);
        out.extend(exts);
    }
    out
}

fn parse_server_hello(body: &[u8], base: usize, prefix: &str, counter: &mut u64, meta: &mut TlsMeta) -> Vec<Field> {
    let mut out = Vec::new();
    if body.len() < 35 { return out; }
    let ver = u16::from_be_bytes([body[0], body[1]]);
    out.push(id("Server Version", prefix, counter).set(base, 2, &tls_version_name(ver)));
    out.push(id("Random", prefix, counter).set(base + 2, 32, &hex_short(&body[2..34])));
    let sid_len = body[34] as usize;
    let mut off = 35 + sid_len;
    if off + 3 <= body.len() {
        let cs = u16::from_be_bytes([body[off + 1], body[off + 2]]);
        meta.cipher = format!("{:04x} {}", cs, cipher_suite_name(cs));
        out.push(id("Selected Cipher Suite", prefix, counter).set(base + off, 3, meta.cipher.as_str()));
        off += 3;
    }
    if off < body.len() {
        off += 1; // compression method
    }
    if off + 2 <= body.len() {
        let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let exts = parse_extensions(&body[off + 2..(off + 2 + ext_len).min(body.len())], base + off + 2, prefix, counter, meta, false);
        out.extend(exts);
    }
    out
}

fn parse_extensions(data: &[u8], base: usize, prefix: &str, counter: &mut u64, meta: &mut TlsMeta, is_client: bool) -> Vec<Field> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let code = u16::from_be_bytes([data[off], data[off + 1]]);
        let elen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if off + 4 + elen > data.len() { break; }
        let payload = &data[off + 4..off + 4 + elen];
        let pstart = base + off + 4;
        let mut ext = id(extension_name(code), prefix, counter);
        ext.start = base + off;
        ext.len = 4 + elen;
        ext.value = format!("{} bytes", elen);
        match code {
            0 => {
                if payload.len() >= 5 {
                    let sni_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
                    if payload.len() >= 5 + sni_len {
                        let sni = String::from_utf8_lossy(&payload[5..5 + sni_len]).into_owned();
                        if !is_client { meta.server_name = sni.clone(); }
                        ext.children = vec![id("Server Name", prefix, counter).set(pstart + 5, sni_len, sni.as_str())];
                    }
                }
            }
            16 => {
                let mut p = 0usize;
                while p + 2 <= payload.len() {
                    let l = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
                    if p + 2 + l > payload.len() { break; }
                    let proto = String::from_utf8_lossy(&payload[p + 2..p + 2 + l]).into_owned();
                    if proto == "h2" || proto == "http/1.1" {
                        if !is_client && meta.alpn.is_empty() { meta.alpn = proto.clone(); }
                    }
                    ext.children.push(id("Protocol", prefix, counter).set(pstart + p + 2, l, proto.as_str()));
                    p += 2 + l;
                }
            }
            25 => {
                let mut p = 0usize;
                while p + 2 <= payload.len() {
                    let v = u16::from_be_bytes([payload[p], payload[p + 1]]);
                    if v == 0x0304 {
                        if meta.version.is_empty() { meta.version = "TLS 1.3".into(); }
                    }
                    ext.children.push(id("Version", prefix, counter).set(pstart + p, 2, tls_version_name(v).as_str()));
                    p += 2;
                }
            }
            10 => {
                let mut p = 2usize;
                while p + 2 <= payload.len() {
                    let g = u16::from_be_bytes([payload[p], payload[p + 1]]);
                    let gname = match g { 0x001d => "x25519", 0x001e => "x448", 0x0017 => "secp256r1", 0x0018 => "secp384r1", 0x0019 => "secp521r1", _ => "group" };
                    ext.children.push(id("Supported Group", prefix, counter).set(pstart + p, 2, gname));
                    p += 2;
                }
            }
            _ => {}
        }
        out.push(ext);
        off += 4 + elen;
    }
    out
}

fn hex_short(b: &[u8]) -> String {
    let n = b.len().min(8);
    let mut s: String = b[..n].iter().map(|x| format!("{:02x}", x)).collect();
    if b.len() > n { s.push_str("…"); }
    s
}
