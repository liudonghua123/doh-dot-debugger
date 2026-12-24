package parse

import (
	"encoding/hex"
	"fmt"
	"strings"

	"doh-dot-debugger/internal/model"
)

// ComposeOptions describes the raw bytes captured in one direction.
type ComposeOptions struct {
	ID               int
	TimeMs           float64
	Direction        string
	Protocol         string
	Wire             []byte
	Plain            []byte
	DNSPayloadStart  int // offset within Plain
	DNSPayloadLen    int
	JSONPayloadStart int // offset within Plain
	JSONPayloadLen   int
	DotLengthPrefix  bool
	Note             string
	Summary          string
	TLSInfo          *TLSInfo
	HTTP2Info        *HTTP2Info
	DNSInfo          *DNSInfo
}

// ComposePacket merges wire bytes and TLS-decrypted plaintext into one Wireshark-style frame.
func ComposePacket(o ComposeOptions) model.Packet {
	raw := make([]byte, 0, len(o.Wire)+len(o.Plain))
	raw = append(raw, o.Wire...)
	plainBase := len(o.Wire)
	raw = append(raw, o.Plain...)

	p := model.Packet{
		ID:        o.ID,
		Timestamp: fmt.Sprintf("%+.2f ms", o.TimeMs),
		TimeMs:    o.TimeMs,
		Direction: o.Direction,
		Protocol:  o.Protocol,
		Length:    len(raw),
		Hex:       hex.EncodeToString(raw),
		Summary:   o.Summary,
		Segments: []model.Segment{
			{Start: 0, Length: len(o.Wire), Kind: "wire", Label: "On-the-wire (TLS records)"},
		},
		Layers: []model.Layer{},
		Fields: []*model.Field{},
	}
	if len(o.Plain) > 0 {
		p.Segments = append(p.Segments, model.Segment{
			Start: plainBase, Length: len(o.Plain), Kind: "decrypted", Label: "TLS-decrypted plaintext",
		})
	}

	// TLS record layer over wire bytes.
	if len(o.Wire) > 0 {
		tlsInfo := o.TLSInfo
		if tlsInfo == nil {
			tlsInfo = &TLSInfo{}
		}
		tlsRoot, tlsLayers := ParseTLSStream(o.Wire, 0, tlsInfo)
		p.Layers = append(p.Layers, tlsLayers...)
		p.Fields = append(p.Fields, tlsRoot)
	}

	if len(o.Plain) == 0 {
		return p
	}

	decRoot := Field("Decrypted TLS Payload", "decrypted", plainBase, len(o.Plain), o.Note)

	if o.DotLengthPrefix {
		// RFC 7858: 2-octet length prefix followed by a DNS wire message.
		if len(o.Plain) >= 2 {
			decRoot.Children = append(decRoot.Children,
				Field("DNS Message Length (RFC 7858)", "tcp", plainBase, 2, fmt.Sprintf("%d bytes", be16(o.Plain[:2]))))
			p.Layers = append(p.Layers, layer("tcp", "DoT Length Prefix", plainBase, 2, fmt.Sprintf("%d bytes", be16(o.Plain[:2]))))
		}
		if len(o.Plain) > 2 {
			dnsRoot, dnsInfo := ParseDNS(o.Plain[2:], plainBase+2)
			decRoot.Children = append(decRoot.Children, dnsRoot)
			p.Layers = append(p.Layers, layer("dns", "DNS", plainBase+2, len(o.Plain)-2, dnsInfo.Summary))
			if o.DNSInfo == nil {
				o.DNSInfo = dnsInfo
			}
		}
		p.Fields = append(p.Fields, decRoot)
		return p
	}

	// DoH: plaintext is an HTTP/2 frame stream.
	h2Info := o.HTTP2Info
	if h2Info == nil {
		h2Info = &HTTP2Info{}
	}
	h2Root, h2Layers := ParseHTTP2Stream(o.Plain, plainBase, h2Info)
	p.Layers = append(p.Layers, h2Layers...)
	decRoot.Children = append(decRoot.Children, h2Root)

	if o.DNSPayloadLen > 0 {
		s := o.DNSPayloadStart
		e := min(s+o.DNSPayloadLen, len(o.Plain))
		if s >= 0 && e > s {
			dnsRoot, dnsInfo := ParseDNS(o.Plain[s:e], plainBase+s)
			decRoot.Children = append(decRoot.Children, dnsRoot)
			p.Layers = append(p.Layers, layer("dns", "DNS (RFC 8484)", plainBase+s, e-s, dnsInfo.Summary))
			if o.DNSInfo == nil {
				o.DNSInfo = dnsInfo
			}
		}
	}

	if o.JSONPayloadLen > 0 {
		s := o.JSONPayloadStart
		e := min(s+o.JSONPayloadLen, len(o.Plain))
		if s >= 0 && e > s {
			jsonRoot := ParseJSON(o.Plain[s:e], plainBase+s)
			decRoot.Children = append(decRoot.Children, jsonRoot)
			p.Layers = append(p.Layers, layer("json", "JSON (Google DoH)", plainBase+s, e-s, fmt.Sprintf("%d bytes", e-s)))
		}
	}

	p.Fields = append(p.Fields, decRoot)
	return p
}

// ComposeStandaloneDNS builds a frame containing only a DNS message (for reconstructed JSON answers).
func ComposeStandaloneDNS(id int, timeMs float64, direction, summary string, data []byte, note string) model.Packet {
	dnsRoot, info := ParseDNS(data, 0)
	if summary == "" {
		summary = info.Summary
	}
	return model.Packet{
		ID:        id,
		Timestamp: fmt.Sprintf("%+.2f ms", timeMs),
		TimeMs:    timeMs,
		Direction: direction,
		Protocol:  "DNS",
		Length:    len(data),
		Summary:   summary,
		Hex:       hex.EncodeToString(data),
		Segments:  []model.Segment{{Start: 0, Length: len(data), Kind: "decrypted", Label: note}},
		Layers:    []model.Layer{layer("dns", "DNS", 0, len(data), info.Summary)},
		Fields:    []*model.Field{dnsRoot},
		Flags:     []string{"reconstructed"},
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func WrapText(s string, width int) string {
	if len(s) <= width {
		return s
	}
	return strings.TrimSpace(s[:width]) + "..."
}
