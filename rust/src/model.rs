//! Data model shared by the capture pipeline and the UI.

pub mod field_layer {
    pub const TLS: &str = "tls";
    pub const HTTP2: &str = "http2";
    pub const DNS: &str = "dns";
    pub const JSON: &str = "json";
    pub const INFO: &str = "info";
    pub const ERROR: &str = "error";
    pub const NOTICE: &str = "notice";
}

#[derive(Debug, Clone)]
pub struct Field {
    /// Unique id used for selection and tree expansion tracking.
    pub id: String,
    pub label: String,
    pub layer: String,
    /// Byte offset within the packet's byte stream.
    pub start: usize,
    pub len: usize,
    pub value: String,
    pub children: Vec<Field>,
}

impl Field {
    pub fn new(label: &str, layer: &str, start: usize, len: usize, value: impl Into<String>) -> Self {
        Field {
            id: String::new(),
            label: label.to_string(),
            layer: layer.to_string(),
            start,
            len,
            value: value.into(),
            children: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentKind {
    Ciphertext,
    Decrypted,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct Segment {
    pub kind: SegmentKind,
    pub start: usize,
    pub len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Tx,
    Rx,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Tx => "TX",
            Direction::Rx => "RX",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub id: usize,
    pub direction: Direction,
    pub protocol: String,
    /// Offset of the packet inside its stream (ciphertext or plaintext).
    pub offset: usize,
    pub len: usize,
    pub summary: String,
    pub segments: Vec<Segment>,
    pub fields: Vec<Field>,
    /// Raw captured bytes (ciphertext or plaintext) backing the hex view.
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Timing {
    pub label: String,
    pub ms: f64,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub time: String,
    pub stage: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Answer {
    pub name: String,
    pub r#type: String,
    pub class: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Default)]
pub struct Session {
    pub mode: String,
    pub endpoint: String,
    pub query_name: String,
    pub query_type: String,
    pub status: String,
    pub error: String,
    pub started_at: String,
    pub total_ms: f64,
    pub packets: Vec<Packet>,
    pub timings: Vec<Timing>,
    pub summary: String,
    pub json_text: String,
    pub tls_server: String,
    pub alpn: String,
    pub tls_version: String,
    pub cipher: String,
    pub http_status: u16,
    pub dns_status: String,
    pub answers: Vec<Answer>,
    pub logs: Vec<LogEntry>,
}

#[derive(Debug, Clone)]
pub struct QueryRequest {
    pub mode: String,
    pub endpoint: String,
    pub name: String,
    pub qtype: String,
    pub method: String,
    pub rd: bool,
    pub cd: bool,
    pub do_bit: bool,
    pub edns: bool,
    pub edns_subnet: String,
    pub insecure_skip_verify: bool,
    pub timeout_ms: u64,
}

impl Default for QueryRequest {
    fn default() -> Self {
        QueryRequest {
            mode: "doh-rfc8484".into(),
            endpoint: "https://dns.google/dns-query".into(),
            name: "example.com".into(),
            qtype: "A".into(),
            method: "POST".into(),
            rd: true,
            cd: false,
            do_bit: false,
            edns: true,
            edns_subnet: String::new(),
            insecure_skip_verify: false,
            timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub mode: String,
    pub note: String,
}

pub fn builtin_presets() -> Vec<Preset> {
    vec![
        Preset { id: "google-doh-rfc8484".into(), name: "Google DNS (RFC 8484)".into(), endpoint: "https://dns.google/dns-query".into(), mode: "doh-rfc8484".into(), note: "HTTP/2 application/dns-message".into() },
        Preset { id: "google-doh-json".into(), name: "Google DNS (JSON API)".into(), endpoint: "https://dns.google/resolve".into(), mode: "doh-google".into(), note: "Google DNS-over-HTTPS JSON".into() },
        Preset { id: "scholar-doh".into(), name: "Scholar DNS (RFC 8484)".into(), endpoint: "https://doh.scholar.work/dns-query".into(), mode: "doh-rfc8484".into(), note: "HTTP/2 application/dns-message".into() },
        Preset { id: "cloudflare-doh".into(), name: "Cloudflare DNS (RFC 8484)".into(), endpoint: "https://cloudflare-dns.com/dns-query".into(), mode: "doh-rfc8484".into(), note: "HTTP/2 application/dns-message".into() },
        Preset { id: "adguard-doh".into(), name: "AdGuard DNS (RFC 8484)".into(), endpoint: "https://dns.adguard-dns.com/dns-query".into(), mode: "doh-rfc8484".into(), note: "HTTP/2 application/dns-message".into() },
        Preset { id: "quad9-doh".into(), name: "Quad9 DNS (RFC 8484)".into(), endpoint: "https://dns.quad9.net/dns-query".into(), mode: "doh-rfc8484".into(), note: "HTTP/2 application/dns-message".into() },
        Preset { id: "google-dot".into(), name: "Google DNS (DoT)".into(), endpoint: "dns.google:853".into(), mode: "dot".into(), note: "RFC 7858 DNS-over-TLS".into() },
        Preset { id: "cloudflare-dot".into(), name: "Cloudflare DNS (DoT)".into(), endpoint: "1.1.1.1:853".into(), mode: "dot".into(), note: "RFC 7858 DNS-over-TLS".into() },
        Preset { id: "quad9-dot".into(), name: "Quad9 DNS (DoT)".into(), endpoint: "9.9.9.9:853".into(), mode: "dot".into(), note: "RFC 7858 DNS-over-TLS".into() },
    ]
}
