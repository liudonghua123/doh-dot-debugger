package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"doh-dot-debugger/internal/model"
)

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	}
}

func testDNSResponse(q []byte) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(q); err != nil {
		return nil
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("93.184.216.34")},
	}
	b, _ := m.Pack()
	return b
}

func startLocalDoH(t *testing.T, cfg *tls.Config, handler http.Handler) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			NextProtos: []string{"h2"},
		},
	}
	srv.Protocols = &http.Protocols{}
	srv.Protocols.SetHTTP2(true)
	srv.Protocols.SetUnencryptedHTTP2(false)
	go func() { _ = srv.Serve(ln) }()
	return "https://" + ln.Addr().String(), func() { _ = srv.Close() }
}

func startLocalDoT(t *testing.T, cfg *tls.Config) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := testDNSResponse(q)
				if resp == nil {
					return
				}
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func assertTrace(t *testing.T, s *model.Session) {
	t.Helper()
	if s.Status != "ok" {
		t.Fatalf("query failed: %s", s.Error)
	}
	if len(s.Packets) < 4 {
		t.Fatalf("expected >=4 packets, got %d", len(s.Packets))
	}
	for i, p := range s.Packets {
		if len(p.Fields) == 0 || len(p.Layers) == 0 {
			t.Errorf("packet %d missing tree/layers", i)
		}
		if len(p.Hex) != p.Length*2 {
			t.Errorf("packet %d hex length mismatch", i)
		}
		for _, f := range flattenFields(p.Fields) {
			if f.Start < 0 || f.Start+f.Length > p.Length {
				t.Errorf("packet %d field %q out of bounds: start=%d len=%d packetLen=%d", i, f.Label, f.Start, f.Length, p.Length)
			}
		}
		for _, l := range p.Layers {
			if l.Start < 0 || l.Start+l.Length > p.Length {
				t.Errorf("packet %d layer %q out of bounds", i, l.Name)
			}
		}
	}
	t.Logf("mode=%s packets=%d layers=%d answers=%d status=%s dns=%s total=%.1fms",
		s.Mode, len(s.Packets), len(s.Packets[len(s.Packets)-1].Layers), len(s.Answers), s.Status, s.DNSStatus, s.TotalMs)
}

func flattenFields(fields []*model.Field) []*model.Field {
	var out []*model.Field
	for _, f := range fields {
		out = append(out, f)
		out = append(out, flattenFields(f.Children)...)
	}
	return out
}

func TestLocalRFC8484Post(t *testing.T) {
	cfg := testTLSConfig(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("content-type") != "application/dns-message" {
			http.Error(w, "bad request", 400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		resp := testDNSResponse(body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(200)
		_, _ = w.Write(resp)
	})
	endpoint, closeFn := startLocalDoH(t, cfg, handler)
	defer closeFn()

	s := RunQuery(context.Background(), model.QueryRequest{
		Mode: "doh-rfc8484", Endpoint: endpoint + "/dns-query", Name: "example.com",
		QType: "A", Method: "POST", RD: true, EDNS: true, InsecureSkipVerify: true, TimeoutMs: 5000,
	})
	assertTrace(t, s)
	if s.DNSStatus != "NOERROR" || len(s.Answers) != 1 || s.Answers[0].Data != "93.184.216.34" {
		t.Fatalf("unexpected result: %+v", s.Answers)
	}
	if s.HTTPStatus != 200 || s.ALPN != "h2" {
		t.Fatalf("unexpected http/alpn: %d %s", s.HTTPStatus, s.ALPN)
	}
}

func TestLocalRFC8484Get(t *testing.T) {
	cfg := testTLSConfig(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Query().Get("dns") == "" {
			http.Error(w, "bad request", 400)
			return
		}
		q, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			http.Error(w, "bad base64", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(testDNSResponse(q))
	})
	endpoint, closeFn := startLocalDoH(t, cfg, handler)
	defer closeFn()

	s := RunQuery(context.Background(), model.QueryRequest{
		Mode: "doh-rfc8484", Endpoint: endpoint + "/dns-query", Name: "example.com",
		QType: "A", Method: "GET", RD: true, InsecureSkipVerify: true, TimeoutMs: 5000,
	})
	assertTrace(t, s)
	if len(s.Answers) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(s.Answers))
	}
}

func TestLocalGoogleJSON(t *testing.T) {
	cfg := testTLSConfig(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/resolve" || r.URL.Query().Get("name") != "example.com" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Status": 0, "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
			"Question": []map[string]any{{"name": "example.com.", "type": 1}},
			"Answer":   []map[string]any{{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}},
		})
	})
	endpoint, closeFn := startLocalDoH(t, cfg, handler)
	defer closeFn()

	s := RunQuery(context.Background(), model.QueryRequest{
		Mode: "doh-google", Endpoint: endpoint + "/resolve", Name: "example.com",
		QType: "A", RD: true, InsecureSkipVerify: true, TimeoutMs: 5000,
	})
	assertTrace(t, s)
	if len(s.Packets) != 5 {
		t.Fatalf("expected 5 packets (incl. reconstructed DNS), got %d", len(s.Packets))
	}
	if len(s.Answers) != 1 || s.Answers[0].Data != "93.184.216.34" {
		t.Fatalf("unexpected answers: %+v", s.Answers)
	}
	if !strings.Contains(s.JSONText, "93.184.216.34") {
		t.Fatalf("missing raw JSON text")
	}
}

func TestLocalDoT(t *testing.T) {
	cfg := testTLSConfig(t)
	cfg.NextProtos = nil
	endpoint, closeFn := startLocalDoT(t, cfg)
	defer closeFn()

	s := RunQuery(context.Background(), model.QueryRequest{
		Mode: "dot", Endpoint: endpoint, Name: "example.com",
		QType: "A", RD: true, EDNS: true, InsecureSkipVerify: true, TimeoutMs: 5000,
	})
	assertTrace(t, s)
	if s.DNSStatus != "NOERROR" || len(s.Answers) != 1 || s.Answers[0].Data != "93.184.216.34" {
		t.Fatalf("unexpected answers: %+v", s.Answers)
	}
}


// TestGenerateDemoFixture writes a real captured session to /tmp/doh-demo-session.json
// for UI visual verification. Opt-in with WRITE_FIXTURE=1.
func TestGenerateDemoFixture(t *testing.T) {
	if os.Getenv("WRITE_FIXTURE") == "" {
		t.Skip("set WRITE_FIXTURE=1 to write a demo session fixture")
	}
	cfg := testTLSConfig(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp := testDNSResponse(body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	})
	endpoint, closeFn := startLocalDoH(t, cfg, handler)
	defer closeFn()
	s := RunQuery(context.Background(), model.QueryRequest{
		Mode: "doh-rfc8484", Endpoint: endpoint + "/dns-query", Name: "example.com",
		QType: "A", Method: "POST", RD: true, EDNS: true, InsecureSkipVerify: true, TimeoutMs: 5000,
	})
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/tmp/doh-demo-session.json", b, 0644); err != nil {
		t.Fatal(err)
	}
}
