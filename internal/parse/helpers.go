package parse

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"doh-dot-debugger/internal/model"
)

var fieldSeq int

func nextID() string {
	fieldSeq++
	return fmt.Sprintf("f%d", fieldSeq)
}

// Field creates a protocol tree node with an absolute byte span.
func Field(label, layer string, start, length int, value string, children ...*model.Field) *model.Field {
	return &model.Field{
		ID:       nextID(),
		Label:    label,
		Value:    value,
		Start:    start,
		Length:   length,
		Layer:    layer,
		Children: children,
	}
}

// Notice creates a zero-length annotation node (used for notes / decoded values).
func Notice(label, layer string, start int, value string, severity string) *model.Field {
	f := Field(label, layer, start, 0, value)
	f.Severity = severity
	return f
}

func HexBytes(b []byte) string {
	return strings.ToLower(hex.EncodeToString(b))
}

func HexUint(v uint64) string {
	return fmt.Sprintf("0x%x", v)
}

func readableString(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func shortHex(b []byte, max int) string {
	if len(b) == 0 {
		return "<empty>"
	}
	if len(b) > max {
		return hex.EncodeToString(b[:max]) + fmt.Sprintf("... (%d bytes)", len(b))
	}
	return hex.EncodeToString(b)
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func layer(key, name string, start, length int, summary string) model.Layer {
	var color string
	switch key {
	case "tcp":
		color = model.ColorTCP
	case "tls":
		color = model.ColorTLS
	case "http":
		color = model.ColorHTTP
	case "http2":
		color = model.ColorHTTP2
	case "dns":
		color = model.ColorDNS
	case "json":
		color = model.ColorJSON
	case "decrypted":
		color = model.ColorDecrypted
	default:
		color = model.ColorFrame
	}
	return model.Layer{
		Key:     key,
		Name:    name,
		Start:   start,
		Length:  length,
		Color:   color,
		Summary: summary,
	}
}
