package parse

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/net/http2/hpack"

	"doh-dot-debugger/internal/model"
)

const http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

var http2FrameTypes = map[byte]string{
	0: "DATA", 1: "HEADERS", 2: "PRIORITY", 3: "RST_STREAM",
	4: "SETTINGS", 5: "PUSH_PROMISE", 6: "PING", 7: "GOAWAY",
	8: "WINDOW_UPDATE", 9: "CONTINUATION",
}

var http2Settings = map[uint16]string{
	1: "SETTINGS_HEADER_TABLE_SIZE",
	2: "SETTINGS_ENABLE_PUSH",
	3: "SETTINGS_MAX_CONCURRENT_STREAMS",
	4: "SETTINGS_INITIAL_WINDOW_SIZE",
	5: "SETTINGS_MAX_FRAME_SIZE",
	6: "SETTINGS_MAX_HEADER_LIST_SIZE",
}

// HTTP2Info summarizes decoded HTTP/2 headers and payloads.
type HTTP2Info struct {
	Status     int
	Headers    map[string]string
	DataChunks [][]byte
	FrameCount int
}

// ParseHTTP2Stream parses a TLS-decrypted HTTP/2 byte stream (including client preface).
func ParseHTTP2Stream(data []byte, base int, info *HTTP2Info) (*model.Field, []model.Layer) {
	if info.Headers == nil {
		info.Headers = make(map[string]string)
	}
	root := Field("Hypertext Transfer Protocol 2 (HTTP/2)", "http2", base, len(data), "")
	var layers []model.Layer
	off := 0

	if bytes.HasPrefix(data, []byte(http2Preface)) {
		root.Children = append(root.Children, Notice("Connection Preface", "http2", base, http2Preface[:24], "info"))
		off = len(http2Preface)
	}

	var hpackFields []hpack.HeaderField
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		info.Headers[f.Name] = f.Value
		hpackFields = append(hpackFields, f)
		if f.Name == ":status" {
			fmt.Sscanf(f.Value, "%d", &info.Status)
		}
	})

	for off+9 <= len(data) {
		fStart := off
		flen := int(data[off])<<16 | int(data[off+1])<<8 | int(data[off+2])
		ftype := data[off+3]
		flags := data[off+4]
		streamID := be32(data[off+5:off+9]) & 0x7fffffff
		pStart := off + 9
		pEnd := min(pStart+flen, len(data))
		payload := data[pStart:pEnd]

		tname := http2FrameTypes[ftype]
		if tname == "" {
			tname = fmt.Sprintf("UNKNOWN(0x%02x)", ftype)
		}
		flagNames := decodeHTTP2Flags(ftype, flags)
		summary := fmt.Sprintf("%s, Stream ID: %d, Length: %d", tname, streamID, flen)
		if len(flagNames) > 0 {
			summary += ", Flags: " + strings.Join(flagNames, ", ")
		}

		var children []*model.Field
		switch ftype {
		case 0: // DATA
			children = append(children, parseHTTP2Data(flags, payload, base+pStart, info)...)
		case 1, 9: // HEADERS / CONTINUATION
			hpackFields = hpackFields[:0]
			children = append(children, parseHTTP2Headers(ftype, flags, payload, base+pStart, dec, &hpackFields)...)
		case 4: // SETTINGS
			children = append(children, parseHTTP2Settings(flags, payload, base+pStart)...)
		case 8: // WINDOW_UPDATE
			if len(payload) >= 4 {
				inc := be32(payload[:4]) & 0x7fffffff
				children = append(children, Field("Window Size Increment", "http2", base+pStart, 4, fmt.Sprintf("%d", inc)))
			}
		case 3: // RST_STREAM
			if len(payload) >= 4 {
				children = append(children, Field("Error Code", "http2", base+pStart, 4, http2ErrName(be32(payload[:4]))))
			}
		case 6: // PING
			children = append(children, Field("Opaque Data", "http2", base+pStart, len(payload), shortHex(payload, 16)))
		case 7: // GOAWAY
			if len(payload) >= 8 {
				children = append(children,
					Field("Last Stream ID", "http2", base+pStart, 4, fmt.Sprintf("%d", be32(payload[:4])&0x7fffffff)),
					Field("Error Code", "http2", base+pStart+4, 4, http2ErrName(be32(payload[4:8]))),
				)
				if len(payload) > 8 {
					children = append(children, Field("Debug Data", "http2", base+pStart+8, len(payload)-8, string(payload[8:])))
				}
			}
		case 2: // PRIORITY
			if len(payload) >= 5 {
				children = append(children,
					Field("Stream Dependency", "http2", base+pStart, 4, fmt.Sprintf("%d", be32(payload[:4])&0x7fffffff)),
					Field("Weight", "http2", base+pStart+4, 1, fmt.Sprintf("%d", payload[4])),
				)
			}
		default:
			if len(payload) > 0 {
				children = append(children, Field("Frame Payload", "http2", base+pStart, len(payload), shortHex(payload, 32)))
			}
		}

		frame := Field(fmt.Sprintf("Frame: %s", tname), "http2", base+fStart, pEnd-fStart, "",
			Field("Length", "http2", base+fStart, 3, fmt.Sprintf("%d", flen)),
			Field("Type", "http2", base+fStart+3, 1, fmt.Sprintf("0x%02x (%s)", ftype, tname)),
			Field("Flags", "http2", base+fStart+4, 1, fmt.Sprintf("0x%02x (%s)", flags, strings.Join(flagNames, ", "))),
			Field("Stream Identifier", "http2", base+fStart+5, 4, fmt.Sprintf("%d", streamID)),
			Field("Frame Payload", "http2", base+pStart, len(payload), summary, children...),
		)
		root.Children = append(root.Children, frame)
		layers = append(layers, layer("http2", "HTTP/2 "+tname, base+fStart, pEnd-fStart, summary))
		info.FrameCount++
		off = pEnd
	}
	if off < len(data) {
		root.Children = append(root.Children, Notice("Truncated HTTP/2 frame", "http2", base+off, fmt.Sprintf("%d bytes", len(data)-off), "warn"))
	}
	return root, layers
}

func decodeHTTP2Flags(ftype, flags byte) []string {
	var out []string
	if ftype == 0 || ftype == 1 || ftype == 9 {
		if flags&0x08 != 0 {
			out = append(out, "PADDED")
		}
	}
	if ftype == 1 || ftype == 5 {
		if flags&0x20 != 0 {
			out = append(out, "PRIORITY")
		}
	}
	if ftype == 0 || ftype == 1 || ftype == 5 || ftype == 9 {
		if flags&0x04 != 0 {
			out = append(out, "END_HEADERS")
		}
		if flags&0x01 != 0 {
			out = append(out, "END_STREAM")
		}
	}
	if flags&0x01 != 0 && (ftype == 4 || ftype == 6) {
		out = append(out, "ACK")
	}
	return out
}

func parseHTTP2Data(flags byte, payload []byte, base int, info *HTTP2Info) []*model.Field {
	if len(payload) == 0 {
		return nil
	}
	var out []*model.Field
	p := 0
	end := len(payload)
	if flags&0x08 != 0 && p < end { // PADDED
		padLen := int(payload[p])
		out = append(out, Field("Pad Length", "http2", base+p, 1, fmt.Sprintf("%d", padLen)))
		p++
		if p+padLen > end {
			return out
		}
		end -= padLen
	}
	data := payload[p:end]
	info.DataChunks = append(info.DataChunks, data)
	if len(data) > 0 {
		out = append(out, Notice("DATA payload ("+fmt.Sprintf("%d bytes", len(data))+")", "http2", base+p, shortHex(data, 32), "info"))
	}
	return out
}

func parseHTTP2Headers(ftype byte, flags byte, payload []byte, base int, dec *hpack.Decoder, fields *[]hpack.HeaderField) []*model.Field {
	if len(payload) == 0 {
		return nil
	}
	var out []*model.Field
	p := 0
	end := len(payload)
	if flags&0x08 != 0 && p < end { // PADDED
		padLen := int(payload[p])
		out = append(out, Field("Pad Length", "http2", base+p, 1, fmt.Sprintf("%d", padLen)))
		p++
		if p+padLen > end {
			return out
		}
		end -= padLen
	}
	if ftype == 1 && flags&0x20 != 0 && p+5 <= end { // PRIORITY
		out = append(out, Field("Exclusive / Stream Dependency", "http2", base+p, 4, fmt.Sprintf("%d", be32(payload[p:p+4])&0x7fffffff)),
			Field("Weight", "http2", base+p+4, 1, fmt.Sprintf("%d", payload[p+4])))
		p += 5
	}
	fragStart := p
	frag := payload[p:end]
	if len(frag) > 0 {
		_, err := dec.Write(frag)
		var headers []*model.Field
		for _, f := range *fields {
			headers = append(headers, Notice(f.Name, "http2", base+fragStart, f.Value, "info"))
		}
		if err != nil {
			headers = append(headers, Notice("HPACK decode error", "http2", base+fragStart, err.Error(), "error"))
		}
		out = append(out, Field("HPACK Header Block Fragment", "http2", base+fragStart, len(frag), fmt.Sprintf("%d bytes", len(frag)), headers...))
	}
	return out
}

func parseHTTP2Settings(flags byte, payload []byte, base int) []*model.Field {
	if flags&0x01 != 0 {
		return []*model.Field{Notice("SETTINGS ACK", "http2", base, "acknowledgment", "info")}
	}
	var out []*model.Field
	for p := 0; p+6 <= len(payload); p += 6 {
		id := be16(payload[p : p+2])
		val := be32(payload[p+2 : p+6])
		name := http2Settings[id]
		if name == "" {
			name = fmt.Sprintf("UNKNOWN_SETTING_%d", id)
		}
		out = append(out, Field(name, "http2", base+p, 6, fmt.Sprintf("%d", val)))
	}
	return out
}

func http2ErrName(code uint32) string {
	switch code {
	case 0:
		return "NO_ERROR"
	case 1:
		return "PROTOCOL_ERROR"
	case 2:
		return "INTERNAL_ERROR"
	case 3:
		return "FLOW_CONTROL_ERROR"
	case 4:
		return "SETTINGS_TIMEOUT"
	case 5:
		return "STREAM_CLOSED"
	case 6:
		return "FRAME_SIZE_ERROR"
	case 7:
		return "REFUSED_STREAM"
	case 8:
		return "CANCEL"
	case 9:
		return "COMPRESSION_ERROR"
	case 10:
		return "CONNECT_ERROR"
	case 11:
		return "ENHANCE_YOUR_CALM"
	case 12:
		return "INADEQUATE_SECURITY"
	case 13:
		return "HTTP_1_1_REQUIRED"
	default:
		return fmt.Sprintf("0x%x", code)
	}
}
