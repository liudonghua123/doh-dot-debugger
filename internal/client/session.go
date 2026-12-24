package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"doh-dot-debugger/internal/model"
	"doh-dot-debugger/internal/parse"
)

// Presets returns well-known resolver endpoints grouped by mode.
func Presets() []model.Preset {
	return []model.Preset{
		{ID: "google-doh-rfc8484", Name: "Google DNS (RFC 8484)", Endpoint: "https://dns.google/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "google-doh-json", Name: "Google DNS (JSON API)", Endpoint: "https://dns.google/resolve", Mode: "doh-google", Note: "Google DNS-over-HTTPS JSON"},
		{ID: "cloudflare-doh", Name: "Cloudflare DNS (RFC 8484)", Endpoint: "https://cloudflare-dns.com/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "adguard-doh", Name: "AdGuard DNS (RFC 8484)", Endpoint: "https://dns.adguard-dns.com/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "quad9-doh", Name: "Quad9 DNS (RFC 8484)", Endpoint: "https://dns.quad9.net/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "google-dot", Name: "Google DNS (DoT)", Endpoint: "dns.google:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
		{ID: "cloudflare-dot", Name: "Cloudflare DNS (DoT)", Endpoint: "1.1.1.1:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
		{ID: "quad9-dot", Name: "Quad9 DNS (DoT)", Endpoint: "9.9.9.9:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
	}
}

type googleRR struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type googleResponse struct {
	Status           int        `json:"Status"`
	TC               bool       `json:"TC"`
	RD               bool       `json:"RD"`
	RA               bool       `json:"RA"`
	AD               bool       `json:"AD"`
	CD               bool       `json:"CD"`
	Question         []googleRR `json:"Question"`
	Answer           []googleRR `json:"Answer"`
	Authority        []googleRR `json:"Authority"`
	Additional       []googleRR `json:"Additional"`
	Comment          string     `json:"Comment"`
	EDNSClientSubnet string     `json:"edns_client_subnet"`
}

// RunQuery executes one full debug trace and returns all captured packets.
func RunQuery(ctx context.Context, req model.QueryRequest) *model.Session {
	started := time.Now()
	s := &model.Session{
		ID:        fmt.Sprintf("q-%d", started.UnixNano()),
		Mode:      req.Mode,
		Endpoint:  req.Endpoint,
		QueryName: req.Name,
		QueryType: strings.ToUpper(req.QType),
		StartedAt: started.Format("2006-01-02 15:04:05.000"),
		Status:    "ok",
		Packets:   []model.Packet{},
		Timings:   []model.Timing{},
	}
	defer func() {
		s.TotalMs = float64(time.Since(started).Microseconds()) / 1000
	}()

	if s.QueryName == "" {
		s.QueryName = "example.com"
	}
	if s.QueryType == "" {
		s.QueryType = "A"
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 10000
	}
	if req.Endpoint == "" {
		for _, p := range Presets() {
			if p.Mode == req.Mode {
				req.Endpoint = p.Endpoint
				break
			}
		}
	}
	s.Endpoint = req.Endpoint

	queryBytes, err := parse.EncodeDNSQuery(s.QueryName, s.QueryType, req.RD, req.CD, req.DO, req.EDNS, req.EDNSSubnet, false)
	if err != nil {
		return failSession(s, "encode DNS query: "+err.Error())
	}
	_, queryInfo := parse.ParseDNS(queryBytes, 0)

	switch req.Mode {
	case "doh-rfc8484", "doh-google":
		var googleParams url.Values
		getRFC8484 := false
		if req.Mode == "doh-google" {
			googleParams = url.Values{}
			googleParams.Set("name", strings.TrimSuffix(s.QueryName, "."))
			googleParams.Set("type", s.QueryType)
			if req.CD {
				googleParams.Set("cd", "1")
			}
			if req.DO {
				googleParams.Set("do", "1")
			}
			if req.EDNSSubnet != "" {
				googleParams.Set("edns_client_subnet", req.EDNSSubnet)
			}
		} else {
			getRFC8484 = strings.EqualFold(req.Method, "GET")
		}

		res, err := H2Request(ctx, req, req.Endpoint, queryBytes, getRFC8484, googleParams)
		if err != nil {
			return failSession(s, err.Error())
		}
		s.TLSServer = res.ServerCert
		s.ALPN = res.TLSInfo.ALPN
		s.TLSVersion = res.TLSInfo.Version
		s.Cipher = res.TLSInfo.CipherSuite
		s.HTTPStatus = res.Status
		s.Timings = []model.Timing{
			{Label: "TCP connect", Ms: res.TCPMs},
			{Label: "TLS handshake", Ms: res.TLSMs},
			{Label: "HTTP/2 request", Ms: res.ReqMs},
			{Label: "HTTP/2 response", Ms: res.RespMs},
		}
		addHandshakePackets(s, res.WireHandshakeTX, res.WireHandshakeRX, &res.TLSInfo)

		plainTxNote := ""
		if getRFC8484 {
			plainTxNote = "RFC 8484 GET: DNS wire message is base64url-encoded in the :path pseudo-header"
		}
		txID := len(s.Packets) + 1
		txOpts := parse.ComposeOptions{
			ID:        txID,
			TimeMs:    res.TCPMs + res.TLSMs + res.ReqMs,
			Direction: "TX",
			Protocol:  "DoH / HTTP2",
			Wire:      res.WireAppTX,
			Plain:     res.PlainTX,
			Note:      plainTxNote,
			TLSInfo:   &res.TLSInfo,
			HTTP2Info: &res.H2Info,
			Summary:   fmt.Sprintf("HTTP/2 %s request to %s (DNS query %s %s)", methodOf(getRFC8484, googleParams != nil), req.Endpoint, s.QueryType, s.QueryName),
		}
		if !getRFC8484 {
			if idx := bytes.Index(res.PlainTX, queryBytes); idx >= 0 {
				txOpts.DNSPayloadStart = idx
				txOpts.DNSPayloadLen = len(queryBytes)
				txOpts.Summary = fmt.Sprintf("RFC 8484 POST %s %s", s.QueryType, queryInfo.QName)
			}
		}
		s.Packets = append(s.Packets, parse.ComposePacket(txOpts))

		rxOpts := parse.ComposeOptions{
			ID:               len(s.Packets) + 1,
			TimeMs:           res.TCPMs + res.TLSMs + res.ReqMs + res.RespMs,
			Direction:        "RX",
			Protocol:         "DoH / HTTP2",
			Wire:             res.WireAppRX,
			Plain:            res.PlainRX,
			TLSInfo:          &res.TLSInfo,
			HTTP2Info: &res.H2Info,
			Summary:   fmt.Sprintf("HTTP/2 response, status %d, %d bytes", res.Status, len(res.Body)),
		}
		if req.Mode == "doh-rfc8484" {
			rxOpts.DNSPayloadStart = res.BodyOffsetInPlainRX
			rxOpts.DNSPayloadLen = len(res.Body)
			rxOpts.Summary = fmt.Sprintf("RFC 8484 DNS response, status %d, %d bytes", res.Status, len(res.Body))
		} else {
			rxOpts.JSONPayloadStart = res.BodyOffsetInPlainRX
			rxOpts.JSONPayloadLen = len(res.Body)
			rxOpts.Summary = fmt.Sprintf("Google DoH JSON response, status %d, %d bytes", res.Status, len(res.Body))
		}
		s.Packets = append(s.Packets, parse.ComposePacket(rxOpts))

		if res.Status != 200 {
			return failSession(s, fmt.Sprintf("HTTP status %d: %s", res.Status, strings.TrimSpace(string(res.Body))))
		}

		if req.Mode == "doh-rfc8484" {
			_, dnsInfo := parse.ParseDNS(res.Body, 0)
			s.DNSStatus = dnsInfo.Rcode
			s.Answers = dnsInfo.Answers
			s.Summary = dnsInfo.Summary
		} else {
			var gj googleResponse
			if err := json.Unmarshal(res.Body, &gj); err != nil {
				return failSession(s, "parse Google DoH JSON: "+err.Error())
			}
			s.JSONText = string(res.Body)
			s.DNSStatus = dns.RcodeToString[gj.Status]
			if s.DNSStatus == "" {
				s.DNSStatus = fmt.Sprintf("RCODE%d", gj.Status)
			}
			for _, a := range gj.Answer {
				s.Answers = append(s.Answers, model.Answer{
					Name: a.Name, Type: dns.TypeToString[uint16(a.Type)], Class: "IN",
					TTL: uint32(a.TTL), Data: a.Data,
				})
			}
			s.Summary = fmt.Sprintf("Google DoH JSON %s %s -> %s (%d answers)", s.QueryType, s.QueryName, s.DNSStatus, len(s.Answers))
			if rebuilt, err := rebuildDNSFromGoogle(queryBytes, &gj); err == nil {
				s.Packets = append(s.Packets, parse.ComposeStandaloneDNS(
					len(s.Packets)+1,
					res.TCPMs+res.TLSMs+res.ReqMs+res.RespMs,
					"INFO", "Reconstructed DNS wire message from Google JSON", rebuilt,
					"Synthesized from Google JSON response",
				))
			}
		}
		return s

	case "dot":
		res, err := DotRequest(ctx, req, req.Endpoint, queryBytes)
		if err != nil {
			return failSession(s, err.Error())
		}
		s.TLSServer = res.ServerCert
		s.ALPN = res.TLSInfo.ALPN
		s.TLSVersion = res.TLSInfo.Version
		s.Cipher = res.TLSInfo.CipherSuite
		s.Timings = []model.Timing{
			{Label: "TCP connect", Ms: res.TCPMs},
			{Label: "TLS handshake", Ms: res.TLSMs},
			{Label: "DNS query", Ms: res.ReqMs},
			{Label: "DNS response", Ms: res.RespMs},
		}
		addHandshakePackets(s, res.WireHandshakeTX, res.WireHandshakeRX, &res.TLSInfo)
		s.Packets = append(s.Packets, parse.ComposePacket(parse.ComposeOptions{
			ID:              len(s.Packets) + 1,
			TimeMs:          res.TCPMs + res.TLSMs + res.ReqMs,
			Direction:       "TX",
			Protocol:        "DoT / DNS",
			Wire:            res.WireAppTX,
			Plain:           res.PlainTX,
			DotLengthPrefix: true,
			TLSInfo:         &res.TLSInfo,
			Summary:         fmt.Sprintf("RFC 7858 DoT query %s %s", s.QueryType, queryInfo.QName),
		}))
		s.Packets = append(s.Packets, parse.ComposePacket(parse.ComposeOptions{
			ID:              len(s.Packets) + 1,
			TimeMs:          res.TCPMs + res.TLSMs + res.ReqMs + res.RespMs,
			Direction:       "RX",
			Protocol:        "DoT / DNS",
			Wire:            res.WireAppRX,
			Plain:           res.PlainRX,
			DotLengthPrefix: true,
			TLSInfo:         &res.TLSInfo,
			Summary:         fmt.Sprintf("RFC 7858 DoT response, %d bytes", len(res.Response)),
		}))
		_, dnsInfo := parse.ParseDNS(res.Response, 0)
		s.DNSStatus = dnsInfo.Rcode
		s.Answers = dnsInfo.Answers
		s.Summary = dnsInfo.Summary
		return s

	default:
		return failSession(s, fmt.Sprintf("unsupported mode %q", req.Mode))
	}
}

func addHandshakePackets(s *model.Session, tx, rx []byte, info *parse.TLSInfo) {
	if len(tx) > 0 {
		s.Packets = append(s.Packets, parse.ComposePacket(parse.ComposeOptions{
			ID:       len(s.Packets) + 1,
			TimeMs:   0,
			Direction: "TX",
			Protocol:  "TLS",
			Wire:     tx,
			TLSInfo:  info,
			Summary:  "TLS Handshake: ClientHello (SNI / ALPN / supported_versions)",
		}))
	}
	if len(rx) > 0 {
		s.Packets = append(s.Packets, parse.ComposePacket(parse.ComposeOptions{
			ID:       len(s.Packets) + 1,
			TimeMs:   0,
			Direction: "RX",
			Protocol:  "TLS",
			Wire:     rx,
			TLSInfo:  info,
			Summary:  "TLS Handshake: ServerHello / Certificate / Finished",
		}))
	}
}

func methodOf(getRFC8484, google bool) string {
	if getRFC8484 || google {
		return "GET"
	}
	return "POST"
}

func failSession(s *model.Session, msg string) *model.Session {
	s.Status = "error"
	s.Error = msg
	s.Summary = "Query failed: " + msg
	return s
}

func rebuildDNSFromGoogle(queryBytes []byte, gj *googleResponse) ([]byte, error) {
	req := new(dns.Msg)
	if err := req.Unpack(queryBytes); err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.Id = req.Id
	m.Response = true
	m.RecursionDesired = gj.RD
	m.RecursionAvailable = gj.RA
	m.AuthenticatedData = gj.AD
	m.CheckingDisabled = gj.CD
	m.Truncated = gj.TC
	m.Rcode = gj.Status
	m.Question = req.Question

	appendRRs := func(rrs []googleRR) error {
		for _, a := range rrs {
			t := dns.TypeToString[uint16(a.Type)]
			if t == "" {
				t = strconv.Itoa(a.Type)
			}
			line := fmt.Sprintf("%s\t%d\tIN\t%s\t%s", a.Name, a.TTL, t, a.Data)
			rr, err := dns.NewRR(line)
			if err != nil {
				continue
			}
			m.Answer = append(m.Answer, rr)
		}
		return nil
	}
	if err := appendRRs(gj.Answer); err != nil {
		return nil, err
	}
	for _, a := range gj.Authority {
		t := dns.TypeToString[uint16(a.Type)]
		if t == "" {
			t = strconv.Itoa(a.Type)
		}
		if rr, err := dns.NewRR(fmt.Sprintf("%s\t%d\tIN\t%s\t%s", a.Name, a.TTL, t, a.Data)); err == nil {
			m.Ns = append(m.Ns, rr)
		}
	}
	return m.Pack()
}
