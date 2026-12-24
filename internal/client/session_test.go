package client

import (
	"context"
	"os"
	"testing"

	"doh-dot-debugger/internal/model"
	"doh-dot-debugger/internal/parse"
)

func TestParseDNSQuery(t *testing.T) {
	b, err := parse.EncodeDNSQuery("example.com", "A", true, false, true, true, "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, info := parse.ParseDNS(b, 0)
	if info.QName != "example.com." || info.QType != "A" {
		t.Fatalf("unexpected query info: %+v", info)
	}
	if !info.HasEDNS || !info.DO {
		t.Fatalf("EDNS/DO not parsed: %+v", info)
	}
}

func runLive(t *testing.T, req model.QueryRequest) *model.Session {
	t.Helper()
	if os.Getenv("LIVE_DNS") == "" {
		t.Skip("set LIVE_DNS=1 to run queries against public resolvers")
	}
	s := RunQuery(context.Background(), req)
	if s.Status != "ok" {
		t.Fatalf("query failed: %s", s.Error)
	}
	if len(s.Packets) < 4 {
		t.Fatalf("expected at least 4 packets, got %d", len(s.Packets))
	}
	for i, p := range s.Packets {
		if len(p.Fields) == 0 || len(p.Layers) == 0 {
			t.Errorf("packet %d has no tree/layers", i)
		}
		if len(p.Hex) != p.Length*2 {
			t.Errorf("packet %d hex length mismatch: %d vs %d", i, len(p.Hex), p.Length*2)
		}
	}
	t.Logf("mode=%s status=%s dns=%s answers=%d packets=%d total=%.1fms summary=%s",
		s.Mode, s.Status, s.DNSStatus, len(s.Answers), len(s.Packets), s.TotalMs, s.Summary)
	return s
}

func TestLiveRFC8484(t *testing.T) {
	runLive(t, model.QueryRequest{
		Mode: "doh-rfc8484", Endpoint: "https://dns.google/dns-query",
		Name: "example.com", QType: "A", Method: "POST", RD: true, EDNS: true, TimeoutMs: 10000,
	})
}

func TestLiveRFC8484Get(t *testing.T) {
	runLive(t, model.QueryRequest{
		Mode: "doh-rfc8484", Endpoint: "https://dns.google/dns-query",
		Name: "example.com", QType: "AAAA", Method: "GET", RD: true, TimeoutMs: 10000,
	})
}

func TestLiveGoogleJSON(t *testing.T) {
	runLive(t, model.QueryRequest{
		Mode: "doh-google", Endpoint: "https://dns.google/resolve",
		Name: "example.com", QType: "A", RD: true, TimeoutMs: 10000,
	})
}

func TestLiveDoT(t *testing.T) {
	runLive(t, model.QueryRequest{
		Mode: "dot", Endpoint: "dns.google:853",
		Name: "example.com", QType: "A", RD: true, EDNS: true, TimeoutMs: 10000,
	})
}
