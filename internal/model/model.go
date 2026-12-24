package model

// Field is a single protocol tree node with exact byte offsets into its packet.
type Field struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Value    string   `json:"value,omitempty"`
	Start    int      `json:"start"`
	Length   int      `json:"length"`
	Layer    string   `json:"layer"`
	Severity string   `json:"severity,omitempty"` // ok | info | warn | error
	Children []*Field `json:"children,omitempty"`
}

// Layer describes a contiguous byte range belonging to one protocol layer.
type Layer struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Start   int    `json:"start"`
	Length  int    `json:"length"`
	Color   string `json:"color"`
	Summary string `json:"summary,omitempty"`
}

// Segment marks a byte range as on-the-wire bytes or TLS-decrypted plaintext.
type Segment struct {
	Start  int    `json:"start"`
	Length int    `json:"length"`
	Kind   string `json:"kind"` // wire | decrypted
	Label  string `json:"label"`
}

// Packet mirrors a Wireshark frame: raw bytes, layer spans and a protocol tree.
type Packet struct {
	ID        int      `json:"id"`
	Timestamp string   `json:"timestamp"`
	TimeMs    float64  `json:"timeMs"`
	Direction string   `json:"direction"` // TX | RX
	Protocol  string   `json:"protocol"`
	Length    int      `json:"length"`
	Summary   string   `json:"summary"`
	Hex       string   `json:"hex"`
	Segments  []Segment `json:"segments"`
	Layers    []Layer  `json:"layers"`
	Fields    []*Field `json:"fields"`
	Flags     []string `json:"flags,omitempty"`
}

// Timing records a phase duration in milliseconds.
type Timing struct {
	Label string  `json:"label"`
	Ms    float64 `json:"ms"`
}

// Answer is a compact, protocol-independent DNS answer summary.
type Answer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Class string `json:"class"`
	TTL   uint32 `json:"ttl"`
	Data  string `json:"data"`
}

// LogEntry records a single capture stage event for live UI display.
type LogEntry struct {
	Time    string `json:"time"`
	Stage   string `json:"stage"`
	Level   string `json:"level"` // info | ok | warn | error
	Message string `json:"message"`
}

// Session holds the complete trace of one query.
type Session struct {
	ID         string     `json:"id"`
	Mode       string     `json:"mode"`
	Endpoint   string     `json:"endpoint"`
	QueryName  string     `json:"queryName"`
	QueryType  string     `json:"queryType"`
	Status     string     `json:"status"` // ok | error
	Error      string     `json:"error,omitempty"`
	StartedAt  string     `json:"startedAt"`
	TotalMs    float64    `json:"totalMs"`
	Packets    []Packet   `json:"packets"`
	Timings    []Timing   `json:"timings"`
	Logs       []LogEntry `json:"logs"`
	Summary    string     `json:"summary"`
	JSONText   string     `json:"jsonText,omitempty"`
	TLSServer  string     `json:"tlsServer,omitempty"`
	ALPN       string     `json:"alpn,omitempty"`
	TLSVersion string     `json:"tlsVersion,omitempty"`
	Cipher     string     `json:"cipher,omitempty"`
	HTTPStatus int        `json:"httpStatus,omitempty"`
	DNSStatus  string     `json:"dnsStatus,omitempty"`
	Answers    []Answer   `json:"answers,omitempty"`
}

// QueryRequest is sent from the UI to the Go backend.
type QueryRequest struct {
	Mode               string `json:"mode"` // doh-rfc8484 | doh-google | dot
	Endpoint           string `json:"endpoint"`
	Name               string `json:"name"`
	QType              string `json:"qtype"`
	Method             string `json:"method"` // POST | GET
	RD                 bool   `json:"rd"`
	CD                 bool   `json:"cd"`
	DO                 bool   `json:"do"`
	EDNS               bool   `json:"edns"`
	EDNSSubnet         string `json:"ednsSubnet"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	TimeoutMs          int    `json:"timeoutMs"`
}

// Preset is a well-known resolver endpoint.
type Preset struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Mode     string `json:"mode"`
	Note     string `json:"note"`
}

// Layer palette: distinct Wireshark-style colors that stay readable in light and dark themes.
const (
	ColorFrame     = "#64748b"
	ColorTCP       = "#3b82f6"
	ColorTLS       = "#a855f7"
	ColorHTTP      = "#0ea5e9"
	ColorHTTP2     = "#f59e0b"
	ColorDNS       = "#10b981"
	ColorJSON      = "#06b6d4"
	ColorDecrypted = "#ec4899"
)
