package client

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"doh-dot-debugger/internal/model"
	"doh-dot-debugger/internal/parse"
)

// DotResult contains the RFC 7858 DoT exchange and captured byte streams.
type DotResult struct {
	Response           []byte
	WireHandshakeTX    []byte
	WireHandshakeRX    []byte
	WireAppTX          []byte
	WireAppRX          []byte
	PlainTX            []byte
	PlainRX            []byte
	TLSInfo            parse.TLSInfo
	ServerCert         string
	TCPMs              float64
	TLSMs              float64
	ReqMs              float64
	RespMs             float64
}

// DotRequest performs an RFC 7858 DNS-over-TLS query while tapping every byte.
func DotRequest(ctx context.Context, req model.QueryRequest, endpoint string, dnsQuery []byte) (result *DotResult, err error) {
	defer func() {
		if err != nil {
			emitStage(ctx, "error", "error", err.Error())
		}
	}()
	host, port, err := parseDotEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := &DotResult{}
	addr := net.JoinHostPort(host, port)
	emitStage(ctx, "tcp", "info", "Connecting TCP to "+addr)
	t0 := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TCP connect to %s:%s failed: %w", host, port, err)
	}
	wire := NewTapConn(rawConn)
	defer wire.Close()
	res.TCPMs = float64(time.Since(t0).Microseconds()) / 1000
	emitStage(ctx, "tcp", "ok", fmt.Sprintf("TCP connected to %s (%s)", addr, msText(res.TCPMs)))

	emitStage(ctx, "tls", "info", "TLS handshake (RFC 7858 DoT)...")
	t1 := time.Now()
	cfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: req.InsecureSkipVerify,
	}
	tlsConn := tls.Client(wire, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	res.TLSMs = float64(time.Since(t1).Microseconds()) / 1000
	res.WireHandshakeTX = wire.Tx.Bytes()
	res.WireHandshakeRX = wire.Rx.Bytes()

	cs := tlsConn.ConnectionState()
	res.TLSInfo = parse.TLSInfo{
		Version:     tlsVersionName(cs.Version),
		ALPN:        cs.NegotiatedProtocol,
		CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
	}
	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		res.ServerCert = cert.Subject.CommonName
		if len(cert.DNSNames) > 0 {
			res.ServerCert = cert.DNSNames[0]
		}
	}
	emitStage(ctx, "tls", "ok", fmt.Sprintf("%s · ALPN %s · %s · CN %s (%s)",
		res.TLSInfo.Version, res.TLSInfo.ALPN, res.TLSInfo.CipherSuite, res.ServerCert, msText(res.TLSMs)))

	plain := NewPlainTap(tlsConn)
	framed := make([]byte, 2+len(dnsQuery))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(dnsQuery)))
	copy(framed[2:], dnsQuery)

	emitStage(ctx, "dot", "info", fmt.Sprintf("Sending DoT query (%d DNS bytes, 2-byte length prefix)", len(dnsQuery)))
	t2 := time.Now()
	if _, err := plain.Write(framed); err != nil {
		return nil, fmt.Errorf("write DoT query: %w", err)
	}
	res.ReqMs = float64(time.Since(t2).Microseconds()) / 1000
	emitStage(ctx, "dot", "ok", fmt.Sprintf("Query sent (%d TLS plaintext bytes, %s)", len(framed), msText(res.ReqMs)))

	t3 := time.Now()
	var lenBuf [2]byte
	if _, err := io.ReadFull(plain, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read DoT length prefix: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > 65535 {
		return nil, fmt.Errorf("invalid DoT response length: %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(plain, resp); err != nil {
		return nil, fmt.Errorf("read DoT response: %w", err)
	}
	res.RespMs = float64(time.Since(t3).Microseconds()) / 1000
	emitStage(ctx, "dot", "ok", fmt.Sprintf("DoT response received (%d DNS bytes, %s)", len(resp), msText(res.RespMs)))
	res.Response = resp
	res.PlainTX = plain.Tx.Bytes()
	res.PlainRX = plain.Rx.Bytes()
	res.WireAppTX = wire.Tx.Bytes()[len(res.WireHandshakeTX):]
	res.WireAppRX = wire.Rx.Bytes()[len(res.WireHandshakeRX):]
	return res, nil
}

func parseDotEndpoint(endpoint string) (string, string, error) {
	if endpoint == "" {
		return "", "", fmt.Errorf("endpoint is empty")
	}
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return "", "", fmt.Errorf("invalid DoT endpoint: %w", err)
		}
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			port = "853"
		}
		return host, port, nil
	}
	// host or host:port
	if u, err := url.Parse("tls://" + endpoint); err == nil && u.Hostname() != "" {
		port := u.Port()
		if port == "" {
			port = "853"
		}
		return u.Hostname(), port, nil
	}
	return "", "", fmt.Errorf("invalid DoT endpoint: %s", endpoint)
}
