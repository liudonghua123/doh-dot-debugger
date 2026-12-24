package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"doh-dot-debugger/internal/model"
	"doh-dot-debugger/internal/parse"
)

const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// H2Result contains the HTTP/2 exchange plus all captured byte streams.
type H2Result struct {
	Status             int
	Headers            http.Header
	Body               []byte
	WireHandshakeTX    []byte
	WireHandshakeRX    []byte
	WireAppTX          []byte
	WireAppRX          []byte
	PlainTX            []byte
	PlainRX            []byte
	TLSInfo            parse.TLSInfo
	H2Info             parse.HTTP2Info
	BodyOffsetInPlainRX int
	TCPMs              float64
	TLSMs              float64
	ReqMs              float64
	RespMs             float64
	ServerCert         string
}

// H2Request executes a single HTTP/2 request over TLS while tapping every byte.
func H2Request(ctx context.Context, req model.QueryRequest, rawURL string, dnsQuery []byte, getRFC8484 bool, googleParams url.Values) (result *H2Result, err error) {
	defer func() {
		if err != nil {
			emitStage(ctx, "error", "error", err.Error())
		}
	}()
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("DoH requires https:// endpoint, got %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	timeout := time.Duration(req.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := &H2Result{Headers: make(http.Header)}

	emitStage(ctx, "tcp", "info", "Connecting TCP to "+addr)
	t0 := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TCP connect to %s failed: %w", addr, err)
	}
	wire := NewTapConn(rawConn)
	defer wire.Close()
	res.TCPMs = float64(time.Since(t0).Microseconds()) / 1000
	emitStage(ctx, "tcp", "ok", fmt.Sprintf("TCP connected to %s (%s)", addr, msText(res.TCPMs)))

	emitStage(ctx, "tls", "info", "TLS handshake (ALPN h2)...")
	t1 := time.Now()
	tlsCfg := &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"h2"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: req.InsecureSkipVerify,
	}
	tlsConn := tls.Client(wire, tlsCfg)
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
	if _, err := plain.Write([]byte(clientPreface)); err != nil {
		return nil, fmt.Errorf("write HTTP/2 preface: %w", err)
	}
	framer := http2.NewFramer(plain, plain)
	framer.SetMaxReadFrameSize(1 << 20)

	// Announce a large receive window and give the peer connection-level credit.
	if err := framer.WriteSettings(
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 24},
	); err != nil {
		return nil, fmt.Errorf("write SETTINGS: %w", err)
	}
	if err := framer.WriteWindowUpdate(0, (1<<24)-65535); err != nil {
		return nil, fmt.Errorf("write WINDOW_UPDATE: %w", err)
	}

	// Build request pseudo-headers and path.
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	method := "POST"
	accept := "application/dns-message"
	var dataBody []byte
	if getRFC8484 {
		method = "GET"
		q := u.Query()
		q.Set("dns", base64.RawURLEncoding.EncodeToString(dnsQuery))
		path += "?" + q.Encode()
	} else if googleParams != nil {
		method = "GET"
		accept = "application/dns-json"
		if u.RawQuery != "" {
			path += "?" + u.RawQuery + "&" + googleParams.Encode()
		} else {
			path += "?" + googleParams.Encode()
		}
	} else {
		dataBody = dnsQuery
	}

	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	headers := [][2]string{
		{":method", method},
		{":scheme", "https"},
		{":authority", u.Host},
		{":path", path},
		{"accept", accept},
		{"user-agent", "doh-dot-debugger/1.0"},
	}
	if method == "POST" {
		headers = append(headers,
			[2]string{"content-type", "application/dns-message"},
			[2]string{"content-length", strconv.Itoa(len(dataBody))},
		)
	}
	for _, h := range headers {
		if err := henc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]}); err != nil {
			return nil, err
		}
	}

	emitStage(ctx, "http2", "info", fmt.Sprintf("Sending HTTP/2 %s %s", method, path))
	t2 := time.Now()
	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
		EndStream:     len(dataBody) == 0,
	}); err != nil {
		return nil, fmt.Errorf("write HEADERS: %w", err)
	}
	if len(dataBody) > 0 {
		if err := framer.WriteData(1, true, dataBody); err != nil {
			return nil, fmt.Errorf("write DATA: %w", err)
		}
	}
	res.ReqMs = float64(time.Since(t2).Microseconds()) / 1000
	emitStage(ctx, "http2", "ok", fmt.Sprintf("Request sent (%d plaintext bytes, %s)", len(plain.Tx.Bytes()), msText(res.ReqMs)))

	// Read response frames until END_STREAM on stream 1.
	hdec := hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		res.Headers.Add(f.Name, f.Value)
	})
	var body bytes.Buffer
	t3 := time.Now()
	respDone := false
	for !respDone {
		frame, err := framer.ReadFrame()
		if err != nil {
			return nil, fmt.Errorf("read HTTP/2 frame: %w", err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = framer.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = framer.WritePing(true, f.Data)
			}
		case *http2.HeadersFrame:
			if f.StreamID == 1 {
				_, _ = hdec.Write(f.HeaderBlockFragment())
			}
		case *http2.ContinuationFrame:
			if f.StreamID == 1 {
				_, _ = hdec.Write(f.HeaderBlockFragment())
			}
		case *http2.DataFrame:
			if f.StreamID == 1 {
				body.Write(f.Data())
				if f.StreamEnded() {
					respDone = true
				}
			}
		case *http2.GoAwayFrame:
			return nil, fmt.Errorf("HTTP/2 GOAWAY: %s", f.ErrCode)
		}
	}
	res.RespMs = float64(time.Since(t3).Microseconds()) / 1000
	res.Body = body.Bytes()
	res.Status, _ = strconv.Atoi(res.Headers.Get(":status"))
	emitStage(ctx, "http2", "ok", fmt.Sprintf("HTTP/2 response %d · %d body bytes (%s)", res.Status, len(res.Body), msText(res.RespMs)))
	res.PlainTX = plain.Tx.Bytes()
	res.PlainRX = plain.Rx.Bytes()
	res.WireAppTX = wire.Tx.Bytes()[len(res.WireHandshakeTX):]
	res.WireAppRX = wire.Rx.Bytes()[len(res.WireHandshakeRX):]

	// Offset of the response body inside the plaintext receive stream.
	if len(res.Body) > 0 {
		idx := bytes.Index(res.PlainRX, res.Body)
		if idx >= 0 {
			res.BodyOffsetInPlainRX = idx
		}
	}
	return res, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func queryTypeNumber(s string) uint16 {
	switch strings.ToUpper(s) {
	case "A":
		return 1
	case "NS":
		return 2
	case "CNAME":
		return 5
	case "SOA":
		return 6
	case "PTR":
		return 12
	case "MX":
		return 15
	case "TXT":
		return 16
	case "AAAA":
		return 28
	case "SRV":
		return 33
	case "OPT":
		return 41
	case "DS":
		return 43
	case "RRSIG":
		return 46
	case "NSEC":
		return 47
	case "DNSKEY":
		return 48
	case "HTTPS", "SVCB":
		return 65
	default:
		return 1
	}
}
