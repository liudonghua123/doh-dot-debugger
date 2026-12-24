// Command demo-resolver starts a local self-signed DoH (RFC 8484 + Google JSON)
// and DoT (RFC 7858) resolver for offline testing of the debugger.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func main() {
	dohAddr := flag.String("doh", "127.0.0.1:8443", "DoH HTTPS listen address")
	dotAddr := flag.String("dot", "127.0.0.1:8853", "DoT TLS listen address")
	flag.Parse()

	cfg := selfSignedTLS()
	rawLn, err := net.Listen("tcp", *dohAddr)
	if err != nil {
		log.Fatal(err)
	}
	var dohLn net.Listener = tls.NewListener(rawLn, cfg)
	if os.Getenv("DOH_VERBOSE") == "1" {
		log.Printf("verbose raw-conn logging enabled")
		dohLn = tls.NewListener(verboseListener{rawLn}, cfg)
	}
	dotLn, err := tls.Listen("tcp", *dotAddr, cfg)
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Handler:  http.HandlerFunc(dohHandler),
		ErrorLog: log.New(os.Stderr, "h2srv: ", log.LstdFlags|log.Lshortfile),
	}
	srv.Protocols = &http.Protocols{}
	srv.Protocols.SetHTTP2(true)
	srv.Protocols.SetUnencryptedHTTP2(false)

	log.Printf("Local DoH (RFC 8484 + Google JSON): https://%s/dns-query and /resolve", *dohAddr)
	log.Printf("Local DoT (RFC 7858): %s", *dotAddr)
	log.Printf("Enable 'Skip TLS cert verification' in the debugger for these self-signed endpoints.")

	go func() { log.Fatal(srv.Serve(dohLn)) }()
	go serveDoT(dotLn)
	select {}
}

// verboseListener logs raw connection reads/writes when DOH_VERBOSE=1,
// to trace exactly what bytes arrive and which errors the TLS layer sees.
type verboseListener struct{ net.Listener }

func (l verboseListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if os.Getenv("DOH_VERBOSE") == "1" {
		return verboseConn{c}, nil
	}
	return c, nil
}

type verboseConn struct{ net.Conn }

func (c verboseConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	log.Printf("conn-read n=%d err=%v first=% x", n, err, b[:min(n, 8)])
	return n, err
}
func (c verboseConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	log.Printf("conn-write n=%d err=%v first=% x", n, err, b[:min(n, 8)])
	return n, err
}
func (c verboseConn) Close() error { log.Printf("conn-close"); return c.Conn.Close() }

func dohHandler(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("DOH_VERBOSE") == "1" {
		log.Printf("handler: %s %s proto=%s", r.Method, r.URL.String(), r.Proto)
	}
	switch r.URL.Path {
	case "/dns-query":
		var q []byte
		var err error
		if r.Method == "POST" {
			q, err = io.ReadAll(r.Body)
		} else {
			q, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		if err != nil || len(q) < 12 {
			http.Error(w, "invalid dns message", 400)
			return
		}
		resp := resolve(q)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(resp)
	case "/resolve":
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(r.URL.Query().Get("name")), dns.StringToType[r.URL.Query().Get("type")])
		wire, _ := q.Pack()
		resp := new(dns.Msg)
		_ = resp.Unpack(resolve(wire))
		answers := make([]map[string]any, 0, len(resp.Answer))
		for _, rr := range resp.Answer {
			parts := strings.Split(rr.String(), "\t")
			data := ""
			if len(parts) >= 5 {
				data = parts[4]
			}
			answers = append(answers, map[string]any{
				"name": rr.Header().Name, "type": rr.Header().Rrtype,
				"TTL": rr.Header().Ttl, "data": data,
			})
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Status": resp.Rcode, "TC": resp.Truncated, "RD": resp.RecursionDesired,
			"RA": resp.RecursionAvailable, "AD": resp.AuthenticatedData, "CD": resp.CheckingDisabled,
			"Question": []map[string]any{{"name": q.Question[0].Name, "type": q.Question[0].Qtype}},
			"Answer":   answers,
		})
	default:
		http.NotFound(w, r)
	}
}

func serveDoT(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			for {
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := resolve(q)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
				copy(out[2:], resp)
				if _, err := c.Write(out); err != nil {
					return
				}
			}
		}(c)
	}
}

func resolve(q []byte) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(q); err != nil || len(req.Question) == 0 {
		return nil
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	q0 := req.Question[0]
	switch q0.Qtype {
	case dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q0.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("93.184.216.34"),
		})
	case dns.TypeAAAA:
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q0.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
			AAAA: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946"),
		})
	case dns.TypeTXT:
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: q0.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
			Txt: []string{"doh-dot-debugger local demo responder"},
		})
	default:
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: q0.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: "demo.local.",
		})
	}
	b, _ := m.Pack()
	return b
}

func selfSignedTLS() *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	}
}
