package client

import (
	"bytes"
	"io"
	"net"
	"sync"
)

// ByteRecorder accumulates captured bytes in direction order.
type ByteRecorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *ByteRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *ByteRecorder) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

func (r *ByteRecorder) Bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, r.buf.Len())
	copy(out, r.buf.Bytes())
	return out
}

// TapConn wraps a net.Conn and captures raw wire bytes in both directions.
type TapConn struct {
	net.Conn
	Tx *ByteRecorder
	Rx *ByteRecorder
}

func NewTapConn(c net.Conn) *TapConn {
	return &TapConn{Conn: c, Tx: &ByteRecorder{}, Rx: &ByteRecorder{}}
}

func (c *TapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		_, _ = c.Rx.Write(p[:n])
	}
	return n, err
}

func (c *TapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		_, _ = c.Tx.Write(p[:n])
	}
	return n, err
}

// PlainTap wraps a TLS connection and captures decrypted plaintext bytes.
type PlainTap struct {
	rw io.ReadWriter
	Tx *ByteRecorder
	Rx *ByteRecorder
}

func NewPlainTap(rw io.ReadWriter) *PlainTap {
	return &PlainTap{rw: rw, Tx: &ByteRecorder{}, Rx: &ByteRecorder{}}
}

func (t *PlainTap) Read(p []byte) (int, error) {
	n, err := t.rw.Read(p)
	if n > 0 {
		_, _ = t.Rx.Write(p[:n])
	}
	return n, err
}

func (t *PlainTap) Write(p []byte) (int, error) {
	n, err := t.rw.Write(p)
	if n > 0 {
		_, _ = t.Tx.Write(p[:n])
	}
	return n, err
}
