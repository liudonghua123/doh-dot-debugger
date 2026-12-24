//! Offset-aware Google DoH JSON dissection.

use crate::model::{field_layer, Field};

pub fn parse_json(data: &[u8], base: usize, prefix: &str, counter: &mut u64) -> Vec<Field> {
    let mut out = Vec::new();
    let mut off = 0usize;
    skip_ws(data, &mut off);
    if off < data.len() && data[off] == b'{' {
        let end = parse_object(data, base, off, &mut out, prefix, counter);
        let _ = end;
    }
    out
}

fn skip_ws(d: &[u8], off: &mut usize) {
    while *off < d.len() && matches!(d[*off], b' ' | b'\t' | b'\r' | b'\n') {
        *off += 1;
    }
}

fn mkfield(label: &str, layer: &str, start: usize, len: usize, value: impl Into<String>, prefix: &str, counter: &mut u64) -> Field {
    *counter += 1;
    let mut f = Field::new(label, layer, start, len, value);
    f.id = format!("{}.{}", prefix, counter);
    f
}

/// Parse a JSON object; pushes fields into `out`. Returns end offset.
fn parse_object(d: &[u8], base: usize, start: usize, out: &mut Vec<Field>, prefix: &str, counter: &mut u64) -> usize {
    let mut off = start + 1; // skip '{'
    loop {
        skip_ws(d, &mut off);
        if off >= d.len() { return off; }
        if d[off] == b'}' { return off + 1; }
        if d[off] == b',' { off += 1; continue; }
        if d[off] != b'"' { return off; }
        let (key, kstart, kend) = match read_string(d, off) { Some(v) => v, None => return off };
        off = kend;
        skip_ws(d, &mut off);
        if off >= d.len() || d[off] != b':' { return off; }
        off += 1;
        skip_ws(d, &mut off);
        let vstart = off;
        let (children, label, value, vlen, layer) = parse_value(d, base, off, prefix, counter, &key);
        off = vstart + vlen;
        let mut f = mkfield(&label, layer, base + kstart, 0, value, prefix, counter);
        f.start = base + kstart;
        f.len = off - kstart;
        f.children = children;
        out.push(f);
    }
}

#[allow(clippy::type_complexity)]
fn parse_value(
    d: &[u8],
    base: usize,
    off: usize,
    prefix: &str,
    counter: &mut u64,
    key: &str,
) -> (Vec<Field>, String, String, usize, &'static str) {
    let layer = field_layer::JSON;
    match d.get(off).copied() {
        Some(b'{') => {
            let mut children = Vec::new();
            let end = parse_object(d, base, off, &mut children, prefix, counter);
            (children, key.to_string(), "{…}".into(), end - off, layer)
        }
        Some(b'[') => {
            let mut children = Vec::new();
            let mut o = off + 1;
            let mut idx = 1usize;
            loop {
                skip_ws(d, &mut o);
                if o >= d.len() { break; }
                if d[o] == b']' { break; }
                if d[o] == b',' { o += 1; continue; }
                let item_start = o;
                let (c, label, value, vlen, l) = parse_value(d, base, o, prefix, counter, &format!("{}[{}]", key, idx));
                let mut f = mkfield(&label, l, base + item_start, vlen, value, prefix, counter);
                f.children = c;
                children.push(f);
                o = item_start + vlen;
                idx += 1;
            }
            let end = (o + 1).min(d.len());
            (children, key.to_string(), format!("[{} items]", idx - 1), end - off, layer)
        }
        Some(b'"') => {
            let (raw, _s, e) = read_string(d, off).unwrap_or((String::new(), off, off + 1));
            (Vec::new(), key.to_string(), raw, e - off, layer)
        }
        Some(_) => {
            // number / true / false / null
            let mut e = off;
            while e < d.len() && matches!(d[e], b'0'..=b'9' | b'.' | b'-' | b'+' | b'e' | b'E' | b'a'..=b'z' | b'A'..=b'Z') {
                e += 1;
            }
            let raw = String::from_utf8_lossy(&d[off..e]).into_owned();
            (Vec::new(), key.to_string(), raw, e - off, layer)
        }
        None => (Vec::new(), key.to_string(), String::new(), 0, layer),
    }
}

/// Read a JSON string starting at `start` (the opening quote).
/// Returns (unescaped text, start, end-after-closing-quote).
fn read_string(d: &[u8], start: usize) -> Option<(String, usize, usize)> {
    if d.get(start) != Some(&b'"') { return None; }
    let mut off = start + 1;
    let mut out = Vec::new();
    loop {
        let b = *d.get(off)?;
        if b == b'"' {
            return Some((String::from_utf8_lossy(&out).into_owned(), start, off + 1));
        }
        if b == b'\\' {
            let esc = *d.get(off + 1)?;
            match esc {
                b'"' => { out.push(b'"'); off += 2; }
                b'\\' => { out.push(b'\\'); off += 2; }
                b'/' => { out.push(b'/'); off += 2; }
                b'n' => { out.push(b'\n'); off += 2; }
                b't' => { out.push(b'\t'); off += 2; }
                b'r' => { out.push(b'\r'); off += 2; }
                b'u' => {
                    let hex = std::str::from_utf8(d.get(off + 2..off + 6)?).ok()?;
                    let cp = u32::from_str_radix(hex, 16).ok()?;
                    if let Some(c) = char::from_u32(cp) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                    off += 6;
                }
                _ => { out.push(esc); off += 2; }
            }
        } else {
            out.push(b);
            off += 1;
        }
    }
}
