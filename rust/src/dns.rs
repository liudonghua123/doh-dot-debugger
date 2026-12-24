//! DNS wire format: query building and offset-aware response parsing.

use super::model::{field_layer, Answer, Field};

pub fn type_to_string(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        257 => "CAA",
        _ => "TYPE?",
    }
}

pub fn string_to_type(s: &str) -> Option<u16> {
    let s = s.trim().to_uppercase();
    Some(match s.as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "CAA" => 257,
        "HTTPS" => 65,
        "SVCB" => 64,
        _ => s.parse::<u16>().ok()?,
    })
}

pub fn rcode_to_string(rc: u8) -> &'static str {
    match rc {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "RCODE?",
    }
}

fn be16(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(off)?, *d.get(off + 1)?]))
}
fn be32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*d.get(off)?, *d.get(off+1)?, *d.get(off+2)?, *d.get(off+3)?]))
}

/// Encode a DNS query message.
pub fn encode_query(
    name: &str,
    qtype: u16,
    rd: bool,
    cd: bool,
    do_bit: bool,
    edns: bool,
    ecs: &str,
) -> Result<Vec<u8>, String> {
    let norm = normalize_name(name);
    if norm.len() > 253 {
        return Err("domain name too long".into());
    }
    let mut out = Vec::with_capacity(64);
    let id: u16 = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0)) ^ (std::process::id() as u16);
    out.extend_from_slice(&id.to_be_bytes());
    let mut flags: u16 = 0;
    if rd { flags |= 0x0100; }
    if cd { flags |= 0x0010; }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // QNAME
    for label in norm.split('.') {
        if !label.is_empty() {
            if label.len() > 63 { return Err("label too long".into()); }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qclass IN

    if edns {
        // OPT pseudo-record
        out.extend_from_slice(&[0]); // root name
        out.extend_from_slice(&41u16.to_be_bytes());
        out.extend_from_slice(&4096u16.to_be_bytes()); // UDP size
        let mut ttl = 0u32; // ext-rcode(0) version(0) flags
        if do_bit { ttl |= 0x8000; }
        out.extend_from_slice(&ttl.to_be_bytes());
        // options
        if !ecs.is_empty() {
            if let Some(bytes) = encode_ecs(ecs)? {
                out.extend_from_slice(&8u16.to_be_bytes()); // OPTION_CODE ECS
                out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                out.extend_from_slice(&bytes);
            }
        } else {
            out.extend_from_slice(&0u16.to_be_bytes()); // rdlen = 0
        }
    }
    Ok(out)
}

fn encode_ecs(ecs: &str) -> Result<Option<Vec<u8>>, String> {
    let (addr, plen) = match ecs.split_once('/') {
        Some((a, p)) => (a.trim().to_string(), p.trim().parse::<u8>().map_err(|_| "bad prefix length")?),
        None => (ecs.trim().to_string(), 0),
    };
    let ip: std::net::IpAddr = addr.parse().map_err(|_| "bad ECS address")?;
    let (family, addr_bytes) = match ip {
        std::net::IpAddr::V4(v4) => (1u16, v4.octets().to_vec()),
        std::net::IpAddr::V6(v6) => (2u16, v6.octets().to_vec()),
    };
    let max_bits = addr_bytes.len() * 8;
    if plen as usize > max_bits {
        return Err("ECS prefix length exceeds address size".into());
    }
    let scope = 0u8;
    let mut opt = Vec::with_capacity(4 + addr_bytes.len());
    opt.extend_from_slice(&family.to_be_bytes());
    opt.push(scope);
    opt.push(plen);
    let nbytes = (plen as usize).div_ceil(8);
    let mut addr = addr_bytes;
    addr.truncate(nbytes);
    if plen % 8 != 0 {
        if let Some(last) = addr.last_mut() {
            let keep = plen % 8;
            let mask = !(0xffu32 >> keep) as u8;
            *last &= mask;
        }
    }
    opt.extend_from_slice(&addr);
    Ok(Some(opt))
}

pub fn normalize_name(name: &str) -> String {
    let n = name.trim().trim_end_matches('.').to_lowercase();
    if n.is_empty() { ".".to_string() } else { n }
}

#[derive(Debug, Clone, Default)]
pub struct DnsInfo {
    pub fields: Vec<Field>,
    pub rcode: String,
    pub answers: Vec<Answer>,
    pub summary: String,
    pub has_edns: bool,
    pub response_bytes: Vec<u8>,
}

/// Parse a DNS message; `base` is the offset of `data` inside the packet stream
/// so every emitted field carries absolute byte spans.
pub fn parse_message(data: &[u8], base: usize, id_prefix: &str, id_counter: &mut u64) -> DnsInfo {
    let mut info = DnsInfo::default();
    let f = |label: &str, start: usize, len: usize, value: String, idc: &mut u64| {
        *idc += 1;
        let mut field = Field::new(label, field_layer::DNS, base + start, len, value);
        field.id = format!("{}.{}", id_prefix, *idc);
        field
    };

    if data.len() < 12 {
        return info;
    }
    let id = be16(data, 0).unwrap();
    let flags = be16(data, 2).unwrap();
    let qd = be16(data, 4).unwrap();
    let an = be16(data, 6).unwrap();
    let ns = be16(data, 8).unwrap();
    let ar = be16(data, 10).unwrap();

    let qr = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    let aa = flags & 0x0400 != 0;
    let tc = flags & 0x0200 != 0;
    let rd_flag = flags & 0x0100 != 0;
    let ra = flags & 0x0080 != 0;
    let ad = flags & 0x0020 != 0;
    let cd_flag = flags & 0x0010 != 0;
    let rcode = (flags & 0x000f) as u8;
    let opname = match opcode { 0 => "QUERY", 1 => "IQUERY", 2 => "STATUS", 4 => "NOTIFY", 5 => "UPDATE", _ => "?" };

    let mut header = f("Header", 0, 12, format!("id 0x{:04x}", id), id_counter);
    header.children = vec![
        f("Transaction ID", 0, 2, format!("0x{:04x}", id), id_counter),
        f("QR", 2, 2, if qr { "Response" } else { "Query" }.to_string(), id_counter),
        f("Opcode", 2, 2, opname.to_string(), id_counter),
        f("Authoritative (AA)", 2, 2, aa.to_string(), id_counter),
        f("Truncated (TC)", 2, 2, tc.to_string(), id_counter),
        f("Recursion Desired (RD)", 2, 2, rd_flag.to_string(), id_counter),
        f("Recursion Available (RA)", 2, 2, ra.to_string(), id_counter),
        f("Authentic Data (AD)", 2, 2, ad.to_string(), id_counter),
        f("Checking Disabled (CD)", 2, 2, cd_flag.to_string(), id_counter),
        f("Response Code", 3, 2, rcode_to_string(rcode).to_string(), id_counter),
        f("Questions", 4, 2, qd.to_string(), id_counter),
        f("Answer RRs", 6, 2, an.to_string(), id_counter),
        f("Authority RRs", 8, 2, ns.to_string(), id_counter),
        f("Additional RRs", 10, 2, ar.to_string(), id_counter),
    ];
    info.fields.push(header);

    let mut off = 12usize;
    for _ in 0..qd {
        let start = off;
        let (name, end) = match decode_name(data, off) { Some(v) => v, None => return info };
        off = end;
        if off + 4 > data.len() { return info; }
        let qt = be16(data, off).unwrap_or(0);
        let qc = be16(data, off + 2).unwrap_or(0);
        let mut q = f("Question", start, off + 4 - start, format!("{} {}", name, type_to_string(qt)), id_counter);
        q.children = vec![
            f("QNAME", start, end - start, name.clone(), id_counter),
            f("QTYPE", off, 2, type_to_string(qt).to_string(), id_counter),
            f("QCLASS", off + 2, 2, if qc == 1 { "IN".to_string() } else { format!("0x{:04x}", qc) }, id_counter),
        ];
        info.fields.push(q);
        off += 4;
    }

    let mut answers = Vec::new();
    for (section, count) in [("Answers", an), ("Authority", ns), ("Additional", ar)] {
        for _ in 0..count {
            let start = off;
            let (name, end) = match decode_name(data, off) { Some(v) => v, None => return finish(info) };
            off = end;
            if off + 10 > data.len() { return finish(info); }
            let rtype = be16(data, off).unwrap_or(0);
            let rclass = be16(data, off + 2).unwrap_or(0);
            let ttl = be32(data, off + 4).unwrap_or(0);
            let rdlen = be16(data, off + 8).unwrap_or(0) as usize;
            let rdata_start = off + 10;
            if rdata_start + rdlen > data.len() { return finish(info); }

            if rtype == 41 { info.has_edns = true; }

            let mut rr = f(section, start, rdata_start + rdlen - start, format!("{} {}", name, type_to_string(rtype)), id_counter);
            rr.children = vec![
                f("NAME", start, end - start, name.clone(), id_counter),
                f("TYPE", off, 2, type_to_string(rtype).to_string(), id_counter),
                f("CLASS", off + 2, 2, format!("0x{:04x}", rclass), id_counter),
                f("TTL", off + 4, 4, format!("{}s", ttl), id_counter),
                f("RDLENGTH", off + 8, 2, rdlen.to_string(), id_counter),
            ];
            let rdata_fields = parse_rdata(data, off + 10, rtype, end, id_prefix, id_counter);
            let data_str = rr_data_string(data, off + 10, rtype);
            rr.children.extend(rdata_fields);
            info.fields.push(rr);
            if section == "Answers" {
                answers.push(Answer {
                    name,
                    r#type: type_to_string(rtype).to_string(),
                    class: if rclass == 1 { "IN".into() } else { format!("0x{:04x}", rclass) },
                    ttl,
                    data: data_str,
                });
            }
            off = rdata_start + rdlen;
        }
    }

    info.rcode = rcode_to_string(rcode).to_string();
    info.answers = answers;
    info.response_bytes = data.to_vec();
    let mut summary = format!(
        "{} {} {}",
        if qr { "Response" } else { "Query" },
        info.rcode,
        format_answers(&info.answers)
    );
    if info.has_edns { summary.push_str(" EDNS"); }
    if tc { summary.push_str(" TC"); }
    info.summary = summary;
    finish(info)
}

fn finish(mut info: DnsInfo) -> DnsInfo {
    if info.rcode.is_empty() { info.rcode = rcode_to_string(0).into(); }
    if info.summary.is_empty() { info.summary = "DNS message (truncated parse)".into(); }
    info
}

fn format_answers(answers: &[Answer]) -> String {
    if answers.is_empty() { return "no answers".to_string(); }
    let mut parts = Vec::new();
    for a in answers.iter().take(3) {
        parts.push(format!("{}={}", a.r#type, a.data));
    }
    if answers.len() > 3 { parts.push(format!("+{}", answers.len() - 3)); }
    parts.join(", ")
}

/// Decode a possibly-compressed name. Returns (name, offset-after-name).
pub fn decode_name(data: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut end: Option<usize> = None;
    loop {
        if off >= data.len() { return None; }
        let len = data[off] as usize;
        if len & 0xc0 == 0xc0 {
            if off + 2 > data.len() { return None; }
            let ptr = ((len & 0x3f) as usize) << 8 | data[off + 1] as usize;
            if end.is_none() { end = Some(off + 2); }
            jumps += 1;
            if jumps > 64 { return None; }
            off = ptr;
            continue;
        }
        if len == 0 {
            let end = end.unwrap_or(off + 1);
            let name = if labels.is_empty() { ".".into() } else { labels.join(".") };
            return Some((name, end));
        }
        if off + 1 + len > data.len() { return None; }
        labels.push(String::from_utf8_lossy(&data[off + 1..off + 1 + len]).into_owned());
        off += 1 + len;
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 { return None; }
    }
}

fn rr_data_string(data: &[u8], rdstart: usize, rtype: u16) -> String {
    match rtype {
        1 => {
            if data.len() >= rdstart + 4 {
                std::net::Ipv4Addr::new(data[rdstart], data[rdstart+1], data[rdstart+2], data[rdstart+3]).to_string()
            } else { String::new() }
        }
        28 => {
            if data.len() >= rdstart + 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&data[rdstart..rdstart + 16]);
                std::net::Ipv6Addr::from(b).to_string()
            } else { String::new() }
        }
        _ => {
            // For textual types, run through parse_rdata's renderer.
            let mut idc = 1u64;
            let fields = parse_rdata(data, rdstart, rtype, rdstart.saturating_sub(10), "t", &mut idc);
            let joined: Vec<String> = fields.iter().map(|f| f.value.clone()).collect();
            if joined.is_empty() { String::new() } else { joined.join(" ") }
        }
    }
}

fn parse_rdata(data: &[u8], rdstart: usize, rtype: u16, _name_off: usize, id_prefix: &str, id_counter: &mut u64) -> Vec<Field> {
    let mk = |label: &str, start: usize, len: usize, value: String, idc: &mut u64| {
        *idc += 1;
        let mut field = Field::new(label, field_layer::DNS, start, len, value);
        field.id = format!("{}.{}", id_prefix, *idc);
        field
    };
    let _ = id_prefix;
    match rtype {
        1 => {
            let ip = if data.len() >= rdstart + 4 {
                std::net::Ipv4Addr::new(data[rdstart], data[rdstart+1], data[rdstart+2], data[rdstart+3]).to_string()
            } else { String::new() };
            vec![mk("Address", rdstart, 4, ip, id_counter)]
        }
        28 => {
            let ip = if data.len() >= rdstart + 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&data[rdstart..rdstart + 16]);
                std::net::Ipv6Addr::from(b).to_string()
            } else { String::new() };
            vec![mk("Address", rdstart, 16, ip, id_counter)]
        }
        2 | 5 | 12 => {
            if let Some((name, end)) = decode_name(data, rdstart) {
                vec![mk("Target", rdstart, end - rdstart, name, id_counter)]
            } else { vec![] }
        }
        16 => {
            let mut out = Vec::new();
            let mut off = rdstart;
            let mut idx = 1;
            while off < data.len() {
                let len = *data.get(off).unwrap_or(&0) as usize;
                if off + 1 + len > data.len() { break; }
                out.push(mk("TXT", off, 1 + len, format!("\"{}\"", String::from_utf8_lossy(&data[off+1..off+1+len])), id_counter));
                off += 1 + len;
                idx += 1;
                let _ = idx;
            }
            out
        }
        15 => {
            let pref = be16(data, rdstart).unwrap_or(0);
            if let Some((ex, end)) = decode_name(data, rdstart + 2) {
                vec![
                    mk("Preference", rdstart, 2, pref.to_string(), id_counter),
                    mk("Exchange", rdstart + 2, end - (rdstart + 2), ex, id_counter),
                ]
            } else { vec![] }
        }
        6 => {
            let mut out = Vec::new();
            let (mname, mut off) = match decode_name(data, rdstart) { Some(v) => v, None => return out };
            out.push(mk("Primary NS", rdstart, off - rdstart, mname.clone(), id_counter));
            let (rname, end2) = match decode_name(data, off) { Some(v) => v, None => return out };
            out.push(mk("Admin mailbox", off, end2 - off, rname, id_counter));
            off = end2;
            if off + 20 <= data.len() {
                out.push(mk("Serial", off, 4, be32(data, off).unwrap_or(0).to_string(), id_counter));
                out.push(mk("Refresh", off + 4, 4, be32(data, off + 4).unwrap_or(0).to_string(), id_counter));
                out.push(mk("Retry", off + 8, 4, be32(data, off + 8).unwrap_or(0).to_string(), id_counter));
                out.push(mk("Expire", off + 12, 4, be32(data, off + 12).unwrap_or(0).to_string(), id_counter));
                out.push(mk("Minimum TTL", off + 16, 4, be32(data, off + 16).unwrap_or(0).to_string(), id_counter));
            }
            out
        }
        33 => {
            let prio = be16(data, rdstart).unwrap_or(0);
            let port = be16(data, rdstart + 2).unwrap_or(0);
            if let Some((target, end)) = decode_name(data, rdstart + 4) {
                vec![
                    mk("Priority", rdstart, 2, prio.to_string(), id_counter),
                    mk("Weight", rdstart + 2, 2, be16(data, rdstart + 2).unwrap_or(0).to_string(), id_counter),
                    mk("Port", rdstart + 4, 2, port.to_string(), id_counter),
                    mk("Target", rdstart + 6, end - (rdstart + 6), target, id_counter),
                ]
            } else { vec![] }
        }
        257 => {
            if rdstart + 2 <= data.len() {
                let flen = data[rdstart + 1] as usize;
                let tag = data.get(rdstart + 2..rdstart + 2 + flen).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                let val = data.get(rdstart + 2 + flen..).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                vec![
                    mk("Flags", rdstart, 1, data[rdstart].to_string(), id_counter),
                    mk("Tag", rdstart + 1, 1 + flen, tag, id_counter),
                    mk("Value", rdstart + 2 + flen, data.len().saturating_sub(rdstart + 2 + flen), val, id_counter),
                ]
            } else { vec![] }
        }
        41 => {
            // EDNS OPT
            let ttl_start = rdstart - 6; // TYPE(2) CLASS(2) TTL(4) precede rdata
            let mut out = vec![
                mk("Extended RCODE", ttl_start, 1, data.get(ttl_start).map(|b| b.to_string()).unwrap_or_default(), id_counter),
                mk("EDNS Version", ttl_start + 1, 1, data.get(ttl_start + 1).map(|b| b.to_string()).unwrap_or_default(), id_counter),
                mk("DNSSEC OK (DO)", ttl_start + 2, 2, (be16(data, ttl_start + 2).unwrap_or(0) & 0x8000 != 0).to_string(), id_counter),
            ];
            let rdlen = be16(data, rdstart - 2).unwrap_or(0) as usize;
            let end = (rdstart + rdlen).min(data.len());
            let mut off = rdstart;
            while off + 4 <= end {
                let code = be16(data, off).unwrap_or(0);
                let olen = be16(data, off + 2).unwrap_or(0) as usize;
                if off + 4 + olen > data.len() { break; }
                let name = match code { 8 => "EDNS Client Subnet", 3 => "NSID", 11 => "Keepalive", 12 => "Padding", _ => "Option" };
                let payload = data[off + 4..off + 4 + olen].to_vec();
                let mut opt = mk(name, off, 4 + olen, payload.iter().map(|b| format!("{:02x}", b)).collect::<String>(), id_counter);
                if code == 8 && olen >= 4 {
                    let family = u16::from_be_bytes([payload[0], payload[1]]);
                    let plen = payload[3];
                    let alen = payload[4] as usize;
                    let addr_bytes = &payload[5..(5 + alen).min(payload.len())];
                    let addr = if family == 1 && addr_bytes.len() == 4 {
                        std::net::Ipv4Addr::new(addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]).to_string()
                    } else if family == 2 && addr_bytes.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(addr_bytes);
                        std::net::Ipv6Addr::from(b).to_string()
                    } else {
                        format!("family {} ({:?})", family, addr_bytes)
                    };
                    opt.children = vec![
                        mk("Family", off + 4, 2, format!("{}", family), id_counter),
                        mk("Source Prefix", off + 6, 1, plen.to_string(), id_counter),
                        mk("Scope Prefix", off + 7, 1, payload[4].to_string(), id_counter),
                        mk("Address", off + 8, alen, addr, id_counter),
                    ];
                }
                out.push(opt);
                off += 4 + olen;
            }
            out
        }
        _ => vec![],
    }
}
