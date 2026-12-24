package parse

import (
	"encoding/binary"
	"fmt"
	"strings"

	"doh-dot-debugger/internal/model"
)

// TLSInfo holds negotiated TLS parameters extracted from handshake records.
type TLSInfo struct {
	Version     string
	ServerName  string
	ALPN        string
	CipherSuite string
	RecordCount int
}

var tlsContentTypes = map[byte]string{
	20: "Change Cipher Spec",
	21: "Alert",
	22: "Handshake",
	23: "Application Data",
}

var tlsVersions = map[uint16]string{
	0x0300: "SSL 3.0",
	0x0301: "TLS 1.0",
	0x0302: "TLS 1.1",
	0x0303: "TLS 1.2",
	0x0304: "TLS 1.3",
}

var tlsHandshakeTypes = map[byte]string{
	0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket",
	5: "End of Early Data", 8: "Encrypted Extensions", 11: "Certificate",
	12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done",
	15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished",
	24: "Key Update", 25: "Compressed Certificate", 254: "Message Hash",
}

var tlsExtensions = map[uint16]string{
	0: "server_name", 1: "max_fragment_length", 2: "client_certificate_url",
	5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
	13: "signature_algorithms", 16: "application_layer_protocol_negotiation (ALPN)",
	18: "signed_certificate_timestamp", 21: "padding", 23: "extended_master_secret",
	35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions",
	44: "cookie", 45: "psk_key_exchange_modes", 51: "key_share", 52: "compressed_certificate",
}

// ParseTLSStream parses a sequence of TLS records from a raw byte stream.
func ParseTLSStream(data []byte, base int, info *TLSInfo) (*model.Field, []model.Layer) {
	root := Field("Transport Layer Security (TLS)", "tls", base, len(data), "")
	var layers []model.Layer
	off := 0

	for off+5 <= len(data) {
		recStart := off
		ctype := data[off]
		ver := be16(data[off+1 : off+3])
		rlen := int(be16(data[off+3 : off+5]))
		payloadStart := off + 5
		payloadEnd := payloadStart + rlen
		if payloadEnd > len(data) {
			payloadEnd = len(data)
		}
		verName := tlsVersions[ver]
		if verName == "" {
			verName = fmt.Sprintf("0x%04x", ver)
		}
		if ver == 0x0303 && ctype == 23 {
			verName = "TLS 1.2 (0x0303, legacy record version in TLS 1.3)"
		}
		ctypeName := tlsContentTypes[ctype]
		if ctypeName == "" {
			ctypeName = fmt.Sprintf("Unknown (%d)", ctype)
		}

		var children []*model.Field
		summary := fmt.Sprintf("TLSv1.3 %s Record, Length: %d", ctypeName, rlen)
		if ver == 0x0303 && ctype != 23 {
			summary = fmt.Sprintf("TLS 1.2 %s Record, Length: %d", ctypeName, rlen)
		}
		if ctype == 21 && payloadEnd-payloadStart >= 2 {
			summary = fmt.Sprintf("TLS Alert: level=%d, description=%d", data[payloadStart], data[payloadStart+1])
		}
		if ctype == 22 {
			children = append(children, parseHandshakeRecords(data, payloadStart, payloadEnd, base, info)...)
		} else if ctype == 23 {
			children = append(children, Field("Encrypted Application Data", "tls", base+payloadStart, payloadEnd-payloadStart,
				fmt.Sprintf("%d encrypted bytes (TLS 1.3 record payload)", payloadEnd-payloadStart)))
		} else if ctype == 20 {
			children = append(children, Field("Change Cipher Spec", "tls", base+payloadStart, payloadEnd-payloadStart, "1"))
		} else if ctype == 21 {
			if payloadEnd-payloadStart >= 2 {
				children = append(children,
					Field("Level", "tls", base+payloadStart, 1, fmt.Sprintf("%d (%s)", data[payloadStart], alertLevel(data[payloadStart]))),
					Field("Description", "tls", base+payloadStart+1, 1, fmt.Sprintf("%d (%s)", data[payloadStart+1], alertDesc(data[payloadStart+1]))),
				)
			}
		}

		rec := Field(fmt.Sprintf("TLS Record: %s", ctypeName), "tls", base+recStart, payloadEnd-recStart, "",
			Field("Content Type", "tls", base+recStart, 1, fmt.Sprintf("%d (%s)", ctype, ctypeName)),
			Field("Version", "tls", base+recStart+1, 2, fmt.Sprintf("%s (0x%04x)", verName, ver)),
			Field("Length", "tls", base+recStart+3, 2, fmt.Sprintf("%d", rlen)),
			Field("Payload", "tls", base+payloadStart, payloadEnd-payloadStart, summary, children...),
		)
		root.Children = append(root.Children, rec)
		layers = append(layers, layer("tls", "TLS Record", base+recStart, payloadEnd-recStart, ctypeName))
		info.RecordCount++
		off = payloadEnd
	}
	if off < len(data) {
		root.Children = append(root.Children, Notice("Truncated TLS record", "tls", base+off, fmt.Sprintf("%d bytes", len(data)-off), "warn"))
	}
	return root, layers
}

func parseHandshakeRecords(data []byte, start, end, base int, info *TLSInfo) []*model.Field {
	var out []*model.Field
	off := start
	for off+4 <= end {
		hsStart := off
		htype := data[off]
		hlen := int(data[off+1])<<16 | int(data[off+2])<<8 | int(data[off+3])
		bodyStart := off + 4
		bodyEnd := bodyStart + hlen
		if bodyEnd > end {
			bodyEnd = end
		}
		hname := tlsHandshakeTypes[htype]
		if hname == "" {
			hname = fmt.Sprintf("Type %d", htype)
		}
		var children []*model.Field
		switch htype {
		case 1:
			children = parseClientHello(data, bodyStart, bodyEnd, base, info)
		case 2:
			children = parseServerHello(data, bodyStart, bodyEnd, base, info)
		}
		out = append(out, Field(fmt.Sprintf("Handshake: %s", hname), "tls", base+hsStart, bodyEnd-hsStart, "",
			Field("Message Type", "tls", base+hsStart, 1, fmt.Sprintf("%d (%s)", htype, hname)),
			Field("Length", "tls", base+hsStart+1, 3, fmt.Sprintf("%d", hlen)),
			Field("Body", "tls", base+bodyStart, bodyEnd-bodyStart, "", children...),
		))
		off = bodyEnd
	}
	return out
}

func parseClientHello(data []byte, start, end, base int, info *TLSInfo) []*model.Field {
	if start+2 > end {
		return nil
	}
	var out []*model.Field
	ver := be16(data[start : start+2])
	verName := tlsVersions[ver]
	if verName == "" {
		verName = fmt.Sprintf("0x%04x", ver)
	}
	out = append(out, Field("Legacy Version", "tls", base+start, 2, fmt.Sprintf("%s (0x%04x)", verName, ver)))
	off := start + 2
	if off+32 > end {
		return out
	}
	out = append(out, Field("Random", "tls", base+off, 32, shortHex(data[off:off+32], 16)))
	off += 32
	if off >= end {
		return out
	}
	slen := int(data[off])
	out = append(out, Field("Session ID Length", "tls", base+off, 1, fmt.Sprintf("%d", slen)))
	off += 1 + slen
	if off+2 > end {
		return out
	}
	clen := int(be16(data[off : off+2]))
	out = append(out, Field("Cipher Suites Length", "tls", base+off, 2, fmt.Sprintf("%d", clen)))
	csStart := off + 2
	csEnd := csStart + clen
	if csEnd > end {
		csEnd = end
	}
	var suites []*model.Field
	for p := csStart; p+2 <= csEnd; p += 2 {
		cs := be16(data[p : p+2])
		suites = append(suites, Field(fmt.Sprintf("Cipher Suite: %s", cipherName(cs)), "tls", base+p, 2, fmt.Sprintf("0x%04x", cs)))
	}
	out = append(out, Field("Cipher Suites", "tls", base+csStart, csEnd-csStart, "", suites...))
	off = csEnd
	if off >= end {
		return out
	}
	cl := int(data[off])
	out = append(out, Field("Compression Methods", "tls", base+off, 1+cl, fmt.Sprintf("%d method(s)", cl)))
	off += 1 + cl
	if off+2 > end {
		return out
	}
	elen := int(be16(data[off : off+2]))
	out = append(out, Field("Extensions Length", "tls", base+off, 2, fmt.Sprintf("%d", elen)))
	off += 2
	out = append(out, parseExtensions(data, off, min(off+elen, end), base, info)...)
	return out
}

func parseServerHello(data []byte, start, end, base int, info *TLSInfo) []*model.Field {
	if start+2 > end {
		return nil
	}
	var out []*model.Field
	ver := be16(data[start : start+2])
	info.Version = tlsVersions[ver]
	if info.Version == "" {
		info.Version = fmt.Sprintf("0x%04x", ver)
	}
	out = append(out, Field("Legacy Version", "tls", base+start, 2, fmt.Sprintf("%s (0x%04x)", info.Version, ver)))
	off := start + 2
	if off+32 > end {
		return out
	}
	out = append(out, Field("Random", "tls", base+off, 32, shortHex(data[off:off+32], 16)))
	off += 32
	if off >= end {
		return out
	}
	slen := int(data[off])
	out = append(out, Field("Session ID Length", "tls", base+off, 1, fmt.Sprintf("%d", slen)))
	off += 1 + slen
	if off+3 > end {
		return out
	}
	cs := be16(data[off : off+2])
	info.CipherSuite = cipherName(cs)
	out = append(out, Field("Cipher Suite", "tls", base+off, 2, fmt.Sprintf("%s (0x%04x)", info.CipherSuite, cs)))
	off += 2
	if off >= end {
		return out
	}
	comp := data[off]
	out = append(out, Field("Compression Method", "tls", base+off, 1, fmt.Sprintf("%d", comp)))
	off++
	if off+2 <= end {
		elen := int(be16(data[off : off+2]))
		out = append(out, Field("Extensions Length", "tls", base+off, 2, fmt.Sprintf("%d", elen)))
		off += 2
		out = append(out, parseExtensions(data, off, min(off+elen, end), base, info)...)
	}
	return out
}

func parseExtensions(data []byte, start, end, base int, info *TLSInfo) []*model.Field {
	var out []*model.Field
	for off := start; off+4 <= end; {
		etype := be16(data[off : off+2])
		elen := int(be16(data[off+2 : off+4]))
		bodyStart := off + 4
		bodyEnd := min(bodyStart+elen, end)
		name := tlsExtensions[etype]
		if name == "" {
			name = fmt.Sprintf("extension 0x%04x", etype)
		}
		val := ""
		var children []*model.Field
		switch etype {
		case 0: // SNI
			if bodyStart+5 <= bodyEnd {
				listLen := int(be16(data[bodyStart+3 : bodyStart+5]))
				p := bodyStart + 5
				if p+3 <= bodyEnd && p+3 <= bodyStart+5+listLen {
					hl := int(be16(data[p+1 : p+3]))
					host := string(data[p+3 : min(p+3+hl, bodyEnd)])
					info.ServerName = host
					val = host
					children = append(children, Field("Server Name", "tls", base+p+3, hl, host))
				}
			}
		case 16: // ALPN
			if bodyStart+2 <= bodyEnd {
				listLen := int(be16(data[bodyStart : bodyStart+2]))
				p := bodyStart + 2
				listEnd := min(p+listLen, bodyEnd)
				var protos []string
				for p+1 <= listEnd {
					l := int(data[p])
					if p+1+l > listEnd {
						break
					}
					proto := string(data[p+1 : p+1+l])
					protos = append(protos, proto)
					children = append(children, Field("ALPN Protocol", "tls", base+p+1, l, proto))
					p += 1 + l
				}
				val = strings.Join(protos, ", ")
				if info.ALPN == "" && len(protos) > 0 {
					info.ALPN = protos[0]
				}
			}
		case 43: // supported_versions
			if bodyStart < bodyEnd {
				var vers []string
				for p := bodyStart; p+2 <= bodyEnd; p += 2 {
					v := be16(data[p : p+2])
					vn := tlsVersions[v]
					if vn == "" {
						vn = fmt.Sprintf("0x%04x", v)
					}
					vers = append(vers, vn)
					children = append(children, Field("Supported Version", "tls", base+p, 2, fmt.Sprintf("%s (0x%04x)", vn, v)))
				}
				val = strings.Join(vers, ", ")
				if info.Version == "" && len(vers) > 0 {
					info.Version = vers[len(vers)-1]
				}
			}
		default:
			if elen > 0 {
				val = shortHex(data[bodyStart:bodyEnd], 16)
			}
		}
		out = append(out, Field(fmt.Sprintf("Extension: %s", name), "tls", base+off, bodyEnd-off, val,
			append([]*model.Field{
				Field("Type", "tls", base+off, 2, fmt.Sprintf("%d (0x%04x)", etype, etype)),
				Field("Length", "tls", base+off+2, 2, fmt.Sprintf("%d", elen)),
			}, children...)...))
		off = bodyEnd
	}
	return out
}

func cipherName(cs uint16) string {
	switch cs {
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0x1304:
		return "TLS_AES_128_CCM_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0xcca8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305"
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305"
	default:
		return fmt.Sprintf("0x%04x", cs)
	}
}

func alertLevel(v byte) string {
	switch v {
	case 1:
		return "warning"
	case 2:
		return "fatal"
	default:
		return "unknown"
	}
}

func alertDesc(v byte) string {
	switch v {
	case 0:
		return "close_notify"
	case 40:
		return "handshake_failure"
	case 42:
		return "bad_certificate"
	case 47:
		return "illegal_parameter"
	case 48:
		return "unknown_ca"
	case 70:
		return "protocol_version"
	case 80:
		return "internal_error"
	case 112:
		return "unrecognized_name"
	default:
		return "unknown"
	}
}

var _ = binary.BigEndian
