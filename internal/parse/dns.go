package parse

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"doh-dot-debugger/internal/model"
)

// DNSInfo carries decoded DNS message metadata for summaries.
type DNSInfo struct {
	ID        uint16
	QR        bool
	Opcode    string
	Rcode     string
	Flags     []string
	QName     string
	QType     string
	Questions []dns.Question
	Answers   []model.Answer
	Summary   string
	HasEDNS   bool
	EDNSVer   uint8
	DO        bool
	ECS       string
}

type nameResult struct {
	name     string
	consumed int
	fields   []*model.Field
	pointer  bool
	target   int
	err      error
}

// ParseDNS builds a byte-offset-accurate protocol tree for a DNS wire message.
func ParseDNS(data []byte, base int) (*model.Field, *DNSInfo) {
	info := &DNSInfo{Opcode: "QUERY", Rcode: "NOERROR"}
	root := Field("Domain Name System (DNS)", "dns", base, len(data), "")
	if len(data) < 12 {
		root.Children = append(root.Children, Notice("Malformed DNS message: shorter than 12-byte header", "dns", base, fmt.Sprintf("got %d bytes", len(data)), "error"))
		info.Summary = "Malformed DNS message"
		return root, info
	}

	info.ID = be16(data[0:2])
	flags := be16(data[2:4])
	info.QR = flags&0x8000 != 0
	info.Opcode = dns.OpcodeToString[int((flags>>11)&0x0f)]
	info.Rcode = dns.RcodeToString[int(flags&0x0f)]

	flagNames := []struct {
		bit  uint16
		name string
	}{
		{0x8000, "QR"}, {0x0400, "AA"}, {0x0200, "TC"}, {0x0100, "RD"},
		{0x0080, "RA"}, {0x0020, "AD"}, {0x0010, "CD"},
	}
	for _, fn := range flagNames {
		if flags&fn.bit != 0 {
			info.Flags = append(info.Flags, fn.name)
		}
	}
	if flags&0x0010 != 0 {
		info.Flags = append(info.Flags, "CD")
	}

	header := Field("Header", "dns", base, 12, "",
		Field("Transaction ID", "dns", base, 2, fmt.Sprintf("0x%04x (%d)", info.ID, info.ID)),
		Field("Flags", "dns", base+2, 2, fmt.Sprintf("0x%04x", flags),
			Field("Response (QR)", "dns", base+2, 2, boolStr(info.QR)),
			Field("Opcode", "dns", base+2, 2, fmt.Sprintf("%s (%d)", info.Opcode, (flags>>11)&0x0f)),
			Field("Authoritative (AA)", "dns", base+2, 2, boolStr(flags&0x0400 != 0)),
			Field("Truncated (TC)", "dns", base+2, 2, boolStr(flags&0x0200 != 0)),
			Field("Recursion Desired (RD)", "dns", base+2, 2, boolStr(flags&0x0100 != 0)),
			Field("Recursion Available (RA)", "dns", base+2, 2, boolStr(flags&0x0080 != 0)),
			Field("Authentic Data (AD)", "dns", base+2, 2, boolStr(flags&0x0020 != 0)),
			Field("Checking Disabled (CD)", "dns", base+2, 2, boolStr(flags&0x0010 != 0)),
			Field("Reply Code (RCODE)", "dns", base+2, 2, fmt.Sprintf("%s (%d)", info.Rcode, flags&0x0f)),
		),
		Field("Questions", "dns", base+4, 2, fmt.Sprintf("%d", be16(data[4:6]))),
		Field("Answer RRs", "dns", base+6, 2, fmt.Sprintf("%d", be16(data[6:8]))),
		Field("Authority RRs", "dns", base+8, 2, fmt.Sprintf("%d", be16(data[8:10]))),
		Field("Additional RRs", "dns", base+10, 2, fmt.Sprintf("%d", be16(data[10:12]))),
	)
	root.Children = append(root.Children, header)

	off := 12
	qd, an, ns, ar := int(be16(data[4:6])), int(be16(data[6:8])), int(be16(data[8:10])), int(be16(data[10:12]))

	readSection := func(title string, count int) *model.Field {
		sec := Field(title, "dns", base+off, 0, "")
		start := off
		for i := 0; i < count; i++ {
			if off >= len(data) {
				sec.Children = append(sec.Children, Notice("Truncated section", "dns", base+off, "message ended early", "error"))
				break
			}
			rrStart := off
			nr := readName(data, off, base, len(data))
			if nr.err != nil {
				sec.Children = append(sec.Children, Notice("Invalid domain name", "dns", base+rrStart, nr.err.Error(), "error"))
				off = len(data)
				break
			}
			off += nr.consumed
			if off+4 > len(data) {
				sec.Children = append(sec.Children, Notice("Truncated resource record", "dns", base+rrStart, "", "error"))
				off = len(data)
				break
			}
			rrType := be16(data[off : off+2])
			rrClass := be16(data[off+2 : off+4])
			typeName := dns.TypeToString[rrType]
			if typeName == "" {
				typeName = fmt.Sprintf("TYPE%d", rrType)
			}
			classStr := dns.ClassToString[rrClass]
			if classStr == "" {
				classStr = fmt.Sprintf("CLASS%d", rrClass)
			}
			classField := Field("Class", "dns", base+off+2, 2, fmt.Sprintf("%s (0x%04x)", classStr, rrClass))

			if title == "Queries" {
				info.QName, info.QType = nr.name, typeName
				info.Questions = append(info.Questions, dns.Question{Name: nr.name, Qtype: rrType, Qclass: rrClass})
				q := Field(fmt.Sprintf("%s: type %s, class %s", nr.name, typeName, classStr), "dns", base+rrStart, off+4-rrStart, "",
					Field("Name", "dns", base+rrStart, nr.consumed, nr.name, nr.fields...),
					Field("Type", "dns", base+off, 2, fmt.Sprintf("%s (%d)", typeName, rrType)),
					classField,
				)
				sec.Children = append(sec.Children, q)
				off += 4
				continue
			}

			if off+10 > len(data) {
				sec.Children = append(sec.Children, Notice("Truncated resource record", "dns", base+rrStart, "", "error"))
				off = len(data)
				break
			}
			ttl := be32(data[off+4 : off+8])
			rdlen := int(be16(data[off+8 : off+10]))
			rdataStart := off + 10
			rdataEnd := rdataStart + rdlen
			if rdataEnd > len(data) {
				rdataEnd = len(data)
			}
			rdata := data[rdataStart:rdataEnd]

			rdataChildren := decodeRDATA(data, rdataStart, rdataEnd, base, rrType, rrClass, rdlen)
			rr := Field(fmt.Sprintf("%s: type %s, class %s", nr.name, typeName, classStr), "dns", base+rrStart, rdataEnd-rrStart, "",
				Field("Name", "dns", base+rrStart, nr.consumed, nr.name, nr.fields...),
				Field("Type", "dns", base+off, 2, fmt.Sprintf("%s (%d)", typeName, rrType)),
				classField,
				Field("Time to live", "dns", base+off+4, 4, fmt.Sprintf("%d seconds (%s)", ttl, fmtDuration(ttl))),
				Field("Data length", "dns", base+off+8, 2, fmt.Sprintf("%d", rdlen)),
				Field("Data", "dns", base+rdataStart, rdataEnd-rdataStart, rrDataShort(rrType, rdata), rdataChildren...),
			)
			sec.Children = append(sec.Children, rr)
			if title == "Answers" {
				info.Answers = append(info.Answers, model.Answer{
					Name: nr.name, Type: typeName, Class: classStr, TTL: ttl, Data: rrDataShort(rrType, rdata),
				})
			}
			if rrType == dns.TypeOPT {
				info.HasEDNS = true
				// off points at CLASS; TTL is off+4..off+8 with EXTENDED-RCODE, VERSION, DO/Z.
				info.EDNSVer = data[off+5]
				info.DO = data[off+6]&0x80 != 0
				parseEDNSOptions(rdata, base+rdataStart, info)
			}
			off = rdataEnd
		}
		if off > start {
			sec.Start, sec.Length = base+start, off-start
		}
		return sec
	}

	root.Children = append(root.Children, readSection("Queries", qd))
	root.Children = append(root.Children, readSection("Answers", an))
	root.Children = append(root.Children, readSection("Authoritative nameservers", ns))
	root.Children = append(root.Children, readSection("Additional records", ar))

	if off < len(data) {
		root.Children = append(root.Children, Notice("Trailing bytes", "dns", base+off, fmt.Sprintf("%d unreferenced bytes", len(data)-off), "warn"))
	}

	q := info.QName
	if q == "" {
		q = "<root>"
	}
	kind := "Standard query"
	if info.QR {
		kind = "Standard query response"
	}
	if info.Rcode != "NOERROR" {
		kind += fmt.Sprintf(", %s", info.Rcode)
	}
	info.Summary = fmt.Sprintf("%s 0x%04x %s %s", kind, info.ID, info.QType, q)
	if info.QR && len(info.Answers) > 0 {
		parts := make([]string, 0, 3)
		for _, a := range info.Answers {
			if len(parts) >= 3 {
				break
			}
			parts = append(parts, a.Data)
		}
		info.Summary += " -> " + strings.Join(parts, "; ")
	}
	return root, info
}

func boolStr(b bool) string {
	if b {
		return "True (1)"
	}
	return "False (0)"
}

func fmtDuration(ttl uint32) string {
	switch {
	case ttl >= 86400:
		return fmt.Sprintf("%dd %dh", ttl/86400, (ttl%86400)/3600)
	case ttl >= 3600:
		return fmt.Sprintf("%dh %dm", ttl/3600, (ttl%3600)/60)
	case ttl >= 60:
		return fmt.Sprintf("%dm %ds", ttl/60, ttl%60)
	default:
		return fmt.Sprintf("%ds", ttl)
	}
}

func readName(data []byte, pos int, base int, limit int) nameResult {
	var res nameResult
	start := pos
	labels := make([]string, 0, 8)
	endsWithRoot := false
	jump := pos
	jumped := false
	visited := make(map[int]bool)

	for {
		if jump >= limit || jump >= len(data) {
			res.err = fmt.Errorf("name offset %d out of bounds", jump)
			return res
		}
		if visited[jump] {
			res.err = fmt.Errorf("compression pointer loop at offset %d", jump)
			return res
		}
		visited[jump] = true
		l := int(data[jump])
		if l == 0 {
			if !jumped {
				res.consumed = jump - start + 1
			}
			endsWithRoot = true
			break
		}
		switch l & 0xc0 {
		case 0xc0:
			if jump+1 >= len(data) {
				res.err = fmt.Errorf("truncated compression pointer at %d", jump)
				return res
			}
			target := int(be16(data[jump:jump+2]) & 0x3fff)
			if !jumped {
				res.consumed = jump + 2 - start
			}
			res.pointer = true
			res.target = target
			res.fields = append(res.fields, Field("Compression pointer", "dns", base+jump, 2,
				fmt.Sprintf("0x%04x -> offset %d", be16(data[jump:jump+2]), target)))
			jump = target
			jumped = true
			continue
		case 0x00:
			end := jump + 1 + l
			if end > limit || end > len(data) {
				res.err = fmt.Errorf("label at %d exceeds message", jump)
				return res
			}
			label := string(data[jump+1 : end])
			labels = append(labels, label)
			res.fields = append(res.fields, Field(fmt.Sprintf("Label: %s", label), "dns", base+jump, 1+l, label))
			jump = end
			if jumped {
				continue
			}
		default:
			res.err = fmt.Errorf("invalid label type 0x%02x at %d", l&0xc0, jump)
			return res
		}
	}
	res.name = strings.Join(labels, ".")
	if endsWithRoot && len(labels) > 0 {
		res.name += "."
	}
	if res.name == "" {
		res.name = "<Root>"
	}
	return res
}

func decodeRDATA(data []byte, start, end, base int, rrType, rrClass uint16, rdlen int) []*model.Field {
	if start >= end {
		return nil
	}
	r := data[start:end]
	off := start
	var out []*model.Field

	readRName := func(label string) (string, int, []*model.Field) {
		nr := readName(data, off, base, end)
		if nr.err != nil {
			return "", 0, nil
		}
		off += nr.consumed
		return nr.name, nr.consumed, nr.fields
	}

	switch rrType {
	case dns.TypeA:
		if len(r) == 4 {
			ip := net.IP(r).String()
			out = append(out, Field("IP Address", "dns", base+start, 4, ip))
		}
	case dns.TypeAAAA:
		if len(r) == 16 {
			ip := net.IP(r).String()
			out = append(out, Field("IPv6 Address", "dns", base+start, 16, ip))
		}
	case dns.TypeCNAME, dns.TypeNS, dns.TypePTR:
		name, n, children := readRName("Name")
		if n > 0 {
			out = append(out, Field("Target", "dns", base+start, n, name, children...))
		}
	case dns.TypeMX:
		if len(r) >= 3 {
			pref := be16(r[0:2])
			out = append(out, Field("Preference", "dns", base+off, 2, fmt.Sprintf("%d", pref)))
			off += 2
			name, n, children := readRName("Exchange")
			if n > 0 {
				out = append(out, Field("Exchange", "dns", base+off, n, name, children...))
			}
		}
	case dns.TypeTXT:
		p := 0
		for p < len(r) {
			l := int(r[p])
			s := p + 1 + l
			if s > len(r) {
				break
			}
			out = append(out, Field(fmt.Sprintf("TXT String #%d", len(out)+1), "dns", base+start+p, 1+l, string(r[p+1:s])))
			p = s
		}
	case dns.TypeSOA:
		mname, n1, c1 := readRName("MNAME")
		if n1 == 0 {
			break
		}
		rname, n2, c2 := readRName("RNAME")
		if n2 == 0 {
			break
		}
		if off+20 > end {
			break
		}
		out = append(out,
			Field("Primary Name Server (MNAME)", "dns", base+off-n1, n1, mname, c1...),
			Field("Responsible Authority (RNAME)", "dns", base+off-n2, n2, rname, c2...),
			Field("Serial", "dns", base+off, 4, fmt.Sprintf("%d", be32(data[off:off+4]))),
			Field("Refresh", "dns", base+off+4, 4, fmt.Sprintf("%d", be32(data[off+4:off+8]))),
			Field("Retry", "dns", base+off+8, 4, fmt.Sprintf("%d", be32(data[off+8:off+12]))),
			Field("Expire", "dns", base+off+12, 4, fmt.Sprintf("%d", be32(data[off+12:off+16]))),
			Field("Minimum", "dns", base+off+16, 4, fmt.Sprintf("%d", be32(data[off+16:off+20]))),
		)
	case dns.TypeSRV:
		if len(r) >= 7 {
			out = append(out,
				Field("Priority", "dns", base+off, 2, fmt.Sprintf("%d", be16(data[off:off+2]))),
				Field("Weight", "dns", base+off+2, 2, fmt.Sprintf("%d", be16(data[off+2:off+4]))),
				Field("Port", "dns", base+off+4, 2, fmt.Sprintf("%d", be16(data[off+4:off+6]))),
			)
			off += 6
			name, n, children := readRName("Target")
			if n > 0 {
				out = append(out, Field("Target", "dns", base+off, n, name, children...))
			}
		}
	case dns.TypeCAA:
		if len(r) >= 2 {
			flag := r[0]
			tlen := int(r[1])
			if 2+tlen <= len(r) {
				out = append(out,
					Field("Flags", "dns", base+off, 1, fmt.Sprintf("%d", flag)),
					Field("Tag", "dns", base+off+1, 1+tlen, string(r[2:2+tlen])),
					Field("Value", "dns", base+off+2+tlen, len(r)-2-tlen, string(r[2+tlen:])),
				)
			}
		}
	case dns.TypeOPT:
		// start (off) is rdataStart = CLASS(2)+TTL(4)+RDLENGTH(2) after CLASS start.
		ttlStart := start - 6
		dobit := data[ttlStart+2]&0x80 != 0
		out = append(out,
			Field("UDP Payload Size", "dns", base+start-10, 2, fmt.Sprintf("%d", be16(data[start-10:start-8]))),
			Field("Extended RCODE", "dns", base+ttlStart, 1, fmt.Sprintf("%d", data[ttlStart])),
			Field("EDNS Version", "dns", base+ttlStart+1, 1, fmt.Sprintf("%d", data[ttlStart+1])),
			Field("DNSSEC OK (DO)", "dns", base+ttlStart+2, 2, boolStr(dobit)),
		)
		parseEDNSOptionFields(r, base+start, &out)
	case dns.TypeDNSKEY:
		if len(r) >= 4 {
			out = append(out,
				Field("Flags", "dns", base+off, 2, fmt.Sprintf("%d", be16(r[0:2]))),
				Field("Protocol", "dns", base+off+2, 1, fmt.Sprintf("%d", r[2])),
				Field("Algorithm", "dns", base+off+3, 1, fmt.Sprintf("%d", r[3])),
				Field("Public Key", "dns", base+off+4, len(r)-4, shortHex(r[4:], 24)),
			)
		}
	case dns.TypeDS:
		if len(r) >= 4 {
			out = append(out,
				Field("Key Tag", "dns", base+off, 2, fmt.Sprintf("%d", be16(r[0:2]))),
				Field("Algorithm", "dns", base+off+2, 1, fmt.Sprintf("%d", r[2])),
				Field("Digest Type", "dns", base+off+3, 1, fmt.Sprintf("%d", r[3])),
				Field("Digest", "dns", base+off+4, len(r)-4, shortHex(r[4:], 32)),
			)
		}
	}
	if len(out) == 0 && rdlen > 0 {
		out = append(out, Field("Raw RDATA", "dns", base+start, rdlen, shortHex(r, 64)))
	}
	return out
}

func parseEDNSOptions(rdata []byte, base int, info *DNSInfo) {
	p := 0
	for p+4 <= len(rdata) {
		code := be16(rdata[p : p+2])
		length := int(be16(rdata[p+2 : p+4]))
		end := p + 4 + length
		if end > len(rdata) {
			break
		}
		if code == 8 && length >= 4 { // EDNS Client Subnet
			family := be16(rdata[p+4 : p+6])
			prefix := int(rdata[p+6])
			scope := int(rdata[p+7])
			addrLen := (prefix + 7) / 8
			addr := ""
			if p+8+addrLen <= end && family == 1 {
				ip := make(net.IP, 4)
				copy(ip, rdata[p+8:p+8+addrLen])
				addr = ip.String()
			} else if p+8+addrLen <= end && family == 2 {
				ip := make(net.IP, 16)
				copy(ip, rdata[p+8:p+8+addrLen])
				addr = ip.String()
			}
			info.ECS = fmt.Sprintf("%s/%d (scope /%d)", addr, prefix, scope)
		}
		p = end
	}
}

func parseEDNSOptionFields(rdata []byte, base int, out *[]*model.Field) {
	p := 0
	for p+4 <= len(rdata) {
		code := be16(rdata[p : p+2])
		length := int(be16(rdata[p+2 : p+4]))
		end := p + 4 + length
		if end > len(rdata) {
			break
		}
		name := "Unknown"
		switch code {
		case 3:
			name = "NSID"
		case 8:
			name = "EDNS Client Subnet (ECS)"
		case 10:
			name = "Cookie"
		case 11:
			name = "TCP Keepalive"
		case 12:
			name = "Padding"
		case 15:
			name = "Extended DNS Error (EDE)"
		}
		val := shortHex(rdata[p+4:end], 32)
		if code == 8 && length >= 4 {
			prefix := int(rdata[p+6])
			val = fmt.Sprintf("family=%d, source prefix=/%d, scope=/%d", be16(rdata[p+4:p+6]), prefix, rdata[p+7])
		}
		*out = append(*out, Field(fmt.Sprintf("Option: %s (0x%04x)", name, code), "dns", base+p, end-p, val,
			Field("Option Code", "dns", base+p, 2, fmt.Sprintf("%d (0x%04x)", code, code)),
			Field("Option Length", "dns", base+p+2, 2, fmt.Sprintf("%d", length)),
			Field("Option Data", "dns", base+p+4, length, val),
		))
		p = end
	}
}

func rrDataShort(rrType uint16, r []byte) string {
	switch rrType {
	case dns.TypeA:
		if len(r) == 4 {
			return net.IP(r).String()
		}
	case dns.TypeAAAA:
		if len(r) == 16 {
			return net.IP(r).String()
		}
	case dns.TypeCNAME, dns.TypeNS, dns.TypePTR:
		if nr := readName(r, 0, 0, len(r)); nr.err == nil {
			return nr.name
		}
	case dns.TypeTXT:
		var parts []string
		p := 0
		for p < len(r) {
			l := int(r[p])
			if p+1+l > len(r) {
				break
			}
			parts = append(parts, string(r[p+1:p+1+l]))
			p += 1 + l
		}
		return strings.Join(parts, " ")
	case dns.TypeMX:
		if len(r) > 2 {
			if nr := readName(r, 2, 0, len(r)); nr.err == nil {
				return fmt.Sprintf("%d %s", be16(r[0:2]), nr.name)
			}
		}
	case dns.TypeSOA:
		if nr := readName(r, 0, 0, len(r)); nr.err == nil {
			return nr.name
		}
	case dns.TypeSRV:
		if len(r) > 6 {
			if nr := readName(r, 6, 0, len(r)); nr.err == nil {
				return fmt.Sprintf("%d %d %d %s", be16(r[0:2]), be16(r[2:4]), be16(r[4:6]), nr.name)
			}
		}
	case dns.TypeOPT:
		return "EDNS0 OPT"
	}
	return fmt.Sprintf("%d bytes", len(r))
}

// EncodeDNSQuery creates a DNS wire query using the standard encoder.
func EncodeDNSQuery(name, qtype string, rd, cd, do, edns bool, ecs string, padding bool) ([]byte, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.StringToType[strings.ToUpper(qtype)])
	m.RecursionDesired = rd
	m.CheckingDisabled = cd
	if edns || do || ecs != "" || padding {
		m.SetEdns0(1232, do)
		if ecs != "" {
			if opt := buildEDNSSubnet(ecs); opt != nil {
				m.IsEdns0().Option = append(m.IsEdns0().Option, opt)
			}
		}
		if padding {
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 32)})
		}
	}
	return m.Pack()
}

// buildEDNSSubnet parses "192.0.2.0/24" into an EDNS0 client subnet option.
func buildEDNSSubnet(ecs string) *dns.EDNS0_SUBNET {
	ipStr, maskStr, ok := strings.Cut(ecs, "/")
	if !ok {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	prefix, err := strconv.Atoi(strings.TrimSpace(maskStr))
	if err != nil || ip == nil {
		return nil
	}
	opt := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, SourceScope: 0}
	if v4 := ip.To4(); v4 != nil {
		if prefix < 0 || prefix > 32 {
			return nil
		}
		opt.Family, opt.SourceNetmask = 1, uint8(prefix)
		mask := net.CIDRMask(prefix, 32)
		opt.Address = make(net.IP, 4)
		for i := 0; i < 4; i++ {
			opt.Address[i] = v4[i] & mask[i]
		}
	} else {
		if prefix < 0 || prefix > 128 {
			return nil
		}
		opt.Family, opt.SourceNetmask = 2, uint8(prefix)
		mask := net.CIDRMask(prefix, 128)
		opt.Address = make(net.IP, 16)
		for i := 0; i < 16; i++ {
			opt.Address[i] = ip[i] & mask[i]
		}
	}
	return opt
}

// ParseAnswersFromMsg converts a miekg/dns message into compact answers.
func ParseAnswersFromMsg(m *dns.Msg) []model.Answer {
	out := make([]model.Answer, 0, len(m.Answer))
	for _, rr := range m.Answer {
		h := rr.Header()
		s := rr.String()
		data := s
		if idx := strings.Index(s, "\t"); idx >= 0 {
			parts := strings.SplitN(s[idx+1:], "\t", 4)
			if len(parts) == 4 {
				data = parts[3]
			}
		}
		out = append(out, model.Answer{
			Name:  h.Name,
			Type:  dns.TypeToString[h.Rrtype],
			Class: dns.ClassToString[h.Class],
			TTL:   h.Ttl,
			Data:  data,
		})
	}
	return out
}

var _ = binary.BigEndian
