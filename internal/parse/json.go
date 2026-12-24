package parse

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"doh-dot-debugger/internal/model"
)

// ParseJSON builds an offset-accurate protocol tree for a JSON document.
func ParseJSON(data []byte, base int) *model.Field {
	root := Field("JavaScript Object Notation (JSON)", "json", base, len(data), "")
	p := &jsonScanner{s: data, base: base}
	child := p.value("")
	if child != nil {
		root.Children = append(root.Children, child)
	}
	if p.err != nil {
		root.Children = append(root.Children, Notice("JSON parse error", "json", base+p.pos, p.err.Error(), "error"))
	}
	return root
}

type jsonScanner struct {
	s    []byte
	pos  int
	base int
	err  error
}

func (p *jsonScanner) skip() {
	for p.pos < len(p.s) {
		switch p.s[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonScanner) value(label string) *model.Field {
	p.skip()
	if p.pos >= len(p.s) || p.err != nil {
		return nil
	}
	start := p.pos
	switch p.s[p.pos] {
	case '{':
		return p.object(label, start)
	case '[':
		return p.array(label, start)
	case '"':
		_, val := p.string()
		return Field(labelOr(label, "String"), "json", p.base+start, p.pos-start, val)
	default:
		return p.scalar(label, start)
	}
}

func (p *jsonScanner) object(label string, start int) *model.Field {
	p.pos++ // '{'
	var children []*model.Field
	for {
		p.skip()
		if p.pos >= len(p.s) {
			p.err = fmt.Errorf("unterminated object")
			break
		}
		if p.s[p.pos] == '}' {
			p.pos++
			break
		}
		if p.s[p.pos] != '"' {
			p.err = fmt.Errorf("expected string key at byte %d", p.pos)
			break
		}
		keyStart := p.pos
		_, key := p.string()
		keyField := Field("Key", "json", p.base+keyStart, p.pos-keyStart, key)
		p.skip()
		if p.pos >= len(p.s) || p.s[p.pos] != ':' {
			p.err = fmt.Errorf("expected ':' at byte %d", p.pos)
			break
		}
		p.pos++
		v := p.value(key)
		if v == nil {
			break
		}
		_ = keyField
		children = append(children, v)
		p.skip()
		if p.pos < len(p.s) && p.s[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.s) && p.s[p.pos] == '}' {
			p.pos++
			break
		}
		p.err = fmt.Errorf("expected ',' or '}' at byte %d", p.pos)
		break
	}
	return Field(labelOr(label, "Object"), "json", p.base+start, p.pos-start, fmt.Sprintf("%d fields", len(children)), children...)
}

func (p *jsonScanner) array(label string, start int) *model.Field {
	p.pos++ // '['
	var children []*model.Field
	for {
		p.skip()
		if p.pos >= len(p.s) {
			p.err = fmt.Errorf("unterminated array")
			break
		}
		if p.s[p.pos] == ']' {
			p.pos++
			break
		}
		v := p.value(fmt.Sprintf("Item %d", len(children)+1))
		if v == nil {
			break
		}
		children = append(children, v)
		p.skip()
		if p.pos < len(p.s) && p.s[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.s) && p.s[p.pos] == ']' {
			p.pos++
			break
		}
		p.err = fmt.Errorf("expected ',' or ']' at byte %d", p.pos)
		break
	}
	return Field(labelOr(label, "Array"), "json", p.base+start, p.pos-start, fmt.Sprintf("%d items", len(children)), children...)
}

func (p *jsonScanner) string() (string, string) {
	start := p.pos
	p.pos++ // '"'
	var sb strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '"' {
			p.pos++
			break
		}
		if c == '\\' && p.pos+1 < len(p.s) {
			esc := p.s[p.pos+1]
			switch esc {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			default:
				sb.WriteByte(esc)
			}
			p.pos += 2
			continue
		}
		sb.WriteByte(c)
		p.pos++
	}
	raw := string(p.s[start:p.pos])
	var decoded string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		p.err = err
		decoded = sb.String()
	}
	return raw, decoded
}

func (p *jsonScanner) scalar(label string, start int) *model.Field {
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			break
		}
		p.pos++
	}
	raw := string(p.s[start:p.pos])
	if _, err := strconv.ParseFloat(raw, 64); err == nil {
		return Field(labelOr(label, "Number"), "json", p.base+start, p.pos-start, raw)
	}
	return Field(labelOr(label, "Value"), "json", p.base+start, p.pos-start, raw)
}

func labelOr(label, fallback string) string {
	if label == "" {
		return fallback
	}
	return label
}
