//! HTTP/2 frame dissection over captured plaintext streams.

use crate::model::{field_layer, Field};

fn field(label: &str, layer: &str, start: usize, len: usize, value: impl Into<String>, prefix: &str, counter: &mut u64) -> Field {
    *counter += 1;
    let mut f = Field::new(label, layer, start, len, value);
    f.id = format!("{}.{}", prefix, counter);
    f
}

fn frame_name(ftype: u8) -> &'static str {
    match ftype {
        0 => "DATA",
        1 => "HEADERS",
        2 => "PRIORITY",
        3 => "RST_STREAM",
        4 => "SETTINGS",
        5 => "PUSH_PROMISE",
        6 => "PING",
        7 => "GOAWAY",
        8 => "WINDOW_UPDATE",
        9 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

fn settings_id(id: u16) -> &'static str {
    match id {
        1 => "HEADER_TABLE_SIZE",
        2 => "ENABLE_PUSH",
        3 => "MAX_CONCURRENT_STREAMS",
        4 => "INITIAL_WINDOW_SIZE",
        5 => "MAX_FRAME_SIZE",
        6 => "MAX_HEADER_LIST_SIZE",
        _ => "UNKNOWN_SETTING",
    }
}

#[derive(Debug, Default, Clone)]
pub struct H2Meta {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// Dissect an HTTP/2 plaintext stream into frames with byte spans.
/// `dec` carries HPACK decoder state across frames.
pub fn parse_stream(
    data: &[u8],
    base: usize,
    prefix: &str,
    counter: &mut u64,
    meta: &mut H2Meta,
    dec: &mut Option<fluke_hpack::Decoder>,
) -> Vec<Field> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut data_payload_spans: Vec<(usize, usize)> = Vec::new();

    // Skip the HTTP/2 client connection preface if present.
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if data.starts_with(PREFACE) {
        off = PREFACE.len();
    }

    while off + 9 <= data.len() {
        let start = off;
        let flen = (data[off] as usize) << 16 | (data[off + 1] as usize) << 8 | data[off + 2] as usize;
        let ftype = data[off + 3];
        let flags = data[off + 4];
        let sid = u32::from_be_bytes([data[off + 5] & 0x7f, data[off + 6], data[off + 7], data[off + 8]]);
        let payload_start = off + 9;
        if payload_start + flen > data.len() { break; }
        let payload = &data[payload_start..payload_start + flen];

        let mut flag_names: Vec<&str> = Vec::new();
        match ftype {
            0 => { if flags & 0x1 != 0 { flag_names.push("END_STREAM"); } }
            1 | 9 => {
                if flags & 0x1 != 0 { flag_names.push("END_STREAM"); }
                if flags & 0x4 != 0 { flag_names.push("END_HEADERS"); }
                if flags & 0x8 != 0 { flag_names.push("PADDED"); }
                if flags & 0x20 != 0 { flag_names.push("PRIORITY"); }
            }
            4 => { if flags & 0x1 != 0 { flag_names.push("ACK"); } }
            6 => { if flags & 0x1 != 0 { flag_names.push("ACK"); } }
            _ => {}
        }

        let mut frame = field(
            &format!("Frame: {}", frame_name(ftype)),
            field_layer::HTTP2,
            base + start,
            9 + flen,
            format!("stream {} ({} bytes)", sid, flen),
            prefix,
            counter,
        );
        frame.children = vec![
            field("Length", field_layer::HTTP2, base + start, 3, format!("{} bytes", flen), prefix, counter),
            field("Type", field_layer::HTTP2, base + start + 3, 1, frame_name(ftype), prefix, counter),
            field("Flags", field_layer::HTTP2, base + start + 4, 1, if flag_names.is_empty() { "0x00".to_string() } else { flag_names.join(" | ") }, prefix, counter),
            field("Stream ID", field_layer::HTTP2, base + start + 5, 4, sid.to_string(), prefix, counter),
        ];

        match ftype {
            4 => {
                let mut p = 0usize;
                while p + 6 <= payload.len() && flags & 0x1 == 0 {
                    let s_id = u16::from_be_bytes([payload[p], payload[p + 1]]);
                    let s_val = u32::from_be_bytes([0, payload[p + 2], payload[p + 3], payload[p + 4]]);
                    frame.children.push(field(settings_id(s_id), field_layer::HTTP2, base + payload_start + p, 6, s_val.to_string(), prefix, counter));
                    p += 6;
                }
                if flags & 0x1 != 0 {
                    frame.children.push(field("Acknowledgement", field_layer::HTTP2, base + payload_start, flen, "SETTINGS ACK".to_string(), prefix, counter));
                }
            }
            1 | 9 => {
                let mut p = 0usize;
                let mut payload_view = payload;
                if flags & 0x8 != 0 && !payload_view.is_empty() {
                    let pad = payload_view[0] as usize;
                    frame.children.push(field("Pad Length", field_layer::HTTP2, base + payload_start, 1, pad.to_string(), prefix, counter));
                    p += 1;
                    let end = payload_view.len().saturating_sub(pad);
                    payload_view = &payload_view[p.min(end)..end];
                } else {
                    payload_view = &payload_view[p..];
                }
                if ftype == 1 && flags & 0x20 != 0 && payload_view.len() >= 5 {
                    let dep = u32::from_be_bytes([payload_view[0] & 0x7f, payload_view[1], payload_view[2], payload_view[3]]);
                    frame.children.push(field("Stream Dependency", field_layer::HTTP2, base + payload_start + p, 4, dep.to_string(), prefix, counter));
                    frame.children.push(field("Weight", field_layer::HTTP2, base + payload_start + p + 4, 1, payload_view[4].to_string(), prefix, counter));
                    payload_view = &payload_view[5..];
                }
                let frag_start = payload_start + (payload.len() - payload_view.len().min(payload.len()));
                if !payload_view.is_empty() {
                    let mut hfrag = field("HPACK Header Block", field_layer::HTTP2, base + frag_start, payload_view.len(), format!("{} bytes", payload_view.len()), prefix, counter);
                    if flags & 0x4 != 0 || ftype == 1 {
                        // Decode when the header block ends here (HEADERS w/o CONTINUATION).
                        let d = dec.get_or_insert_with(|| fluke_hpack::Decoder::new());
                        match d.decode(payload_view) {
                            Ok(headers) => {
                                for (name, value) in headers {
                                    let name = String::from_utf8_lossy(&name).into_owned();
                                    let value = String::from_utf8_lossy(&value).into_owned();
                                    meta.headers.push((name.clone(), value.clone()));
                                    if name == ":status" {
                                        meta.status = value.parse().unwrap_or(0);
                                    }
                                    hfrag.children.push(field(
                                        &format!("{}: {}", name, value),
                                        field_layer::HTTP2,
                                        base + frag_start,
                                        payload_view.len(),
                                        String::new(),
                                        prefix,
                                        counter,
                                    ));
                                }
                            }
                            Err(e) => {
                                hfrag.children.push(field("Decode Error", field_layer::ERROR, base + frag_start, payload_view.len(), format!("{:?}", e), prefix, counter));
                            }
                        }
                    }
                    frame.children.push(hfrag);
                }
            }
            0 => {
                if flen > 0 {
                    data_payload_spans.push((payload_start, flen));
                    let is_dns_body = flags & 0x1 != 0 && sid == 1;
                    frame.children.push(field(
                        if is_dns_body { "DNS Response Payload" } else { "Data Payload" },
                        if is_dns_body { field_layer::DNS } else { field_layer::HTTP2 },
                        base + payload_start,
                        flen,
                        format!("{} bytes{}", flen, if is_dns_body { " (application/dns-message)" } else { "" }),
                        prefix,
                        counter,
                    ));
                }
            }
            8 => {
                if flen == 4 {
                    let inc = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                    frame.children.push(field("Increment", field_layer::HTTP2, base + payload_start, 4, inc.to_string(), prefix, counter));
                }
            }
            6 => {
                frame.children.push(field("Ping Data", field_layer::HTTP2, base + payload_start, flen, hex_short(payload), prefix, counter));
            }
            7 => {
                if flen >= 8 {
                    let last_sid = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                    let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    frame.children.push(field("Last Stream ID", field_layer::HTTP2, base + payload_start, 4, last_sid.to_string(), prefix, counter));
                    frame.children.push(field("Error Code", field_layer::HTTP2, base + payload_start + 4, 4, code.to_string(), prefix, counter));
                }
            }
            _ => {}
        }
        out.push(frame);
        off = payload_start + flen;
    }
    out
}

pub fn extract_dns_message(data: &[u8]) -> Vec<u8> {
    // Concatenate DATA frame payloads of stream 1.
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let start = if data.starts_with(PREFACE) { PREFACE.len() } else { 0 };
    let mut out = Vec::new();
    let mut off = start;
    while off + 0 <= data.len() && off + 9 <= data.len() {
        let flen = (data[off] as usize) << 16 | (data[off + 1] as usize) << 8 | data[off + 2] as usize;
        let ftype = data[off + 3];
        let sid = u32::from_be_bytes([data[off + 5] & 0x7f, data[off + 6], data[off + 7], data[off + 8]]);
        let payload_start = off + 9;
        if payload_start + flen > data.len() { break; }
        if ftype == 0 && sid == 1 {
            out.extend_from_slice(&data[payload_start..payload_start + flen]);
        }
        off = payload_start + flen;
    }
    out
}

fn hex_short(b: &[u8]) -> String {
    let n = b.len().min(6);
    let mut s: String = b[..n].iter().map(|x| format!("{:02x}", x)).collect();
    if b.len() > n { s.push_str("…"); }
    s
}
