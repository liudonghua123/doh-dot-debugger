//! Byte-level recorders wrapping sockets and TLS plaintext streams.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

/// Records all bytes read from / written to the TCP socket (TLS ciphertext).
#[derive(Debug)]
pub struct TapConn {
    inner: TcpStream,
    pub tx: Arc<Vec<u8>>, // ciphertext we sent
    pub rx: Arc<Vec<u8>>, // ciphertext we received
}

impl TapConn {
    pub fn new(inner: TcpStream) -> Self {
        inner.set_nodelay(true).ok();
        TapConn { inner, tx: Arc::new(Vec::new()), rx: Arc::new(Vec::new()) }
    }
}

impl Write for TapConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        Arc::get_mut(&mut self.tx).unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
}

impl Read for TapConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        Arc::get_mut(&mut self.rx).unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

/// A captured stream: byte contents plus wall-clock start for delta computation.
#[derive(Debug, Clone)]
pub struct Capture {
    pub start: Instant,
    pub tx: Vec<u8>,
    pub rx: Vec<u8>,
}

pub struct TapOutcome {
    pub ciphertext: Capture,
    pub plaintext: Capture,
}

/// Build packets from a capture: TLS records for ciphertext, protocol fields supplied by caller.
pub mod time_util {
    pub fn now_log_time() -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        let ms = now.subsec_millis();
        // Format HH:MM:SS.mmm (UTC).
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
    }
}
