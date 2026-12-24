package client

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"doh-dot-debugger/internal/model"
)

var presetMu sync.Mutex

// BuiltinPresets returns the resolver endpoints shipped with the application.
func BuiltinPresets() []model.Preset {
	return []model.Preset{
		{ID: "google-doh-rfc8484", Name: "Google DNS (RFC 8484)", Endpoint: "https://dns.google/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "google-doh-json", Name: "Google DNS (JSON API)", Endpoint: "https://dns.google/resolve", Mode: "doh-google", Note: "Google DNS-over-HTTPS JSON"},
		{ID: "scholar-doh", Name: "Scholar DNS (RFC 8484)", Endpoint: "https://doh.scholar.work/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "cloudflare-doh", Name: "Cloudflare DNS (RFC 8484)", Endpoint: "https://cloudflare-dns.com/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "adguard-doh", Name: "AdGuard DNS (RFC 8484)", Endpoint: "https://dns.adguard-dns.com/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "quad9-doh", Name: "Quad9 DNS (RFC 8484)", Endpoint: "https://dns.quad9.net/dns-query", Mode: "doh-rfc8484", Note: "HTTP/2 application/dns-message"},
		{ID: "google-dot", Name: "Google DNS (DoT)", Endpoint: "dns.google:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
		{ID: "cloudflare-dot", Name: "Cloudflare DNS (DoT)", Endpoint: "1.1.1.1:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
		{ID: "quad9-dot", Name: "Quad9 DNS (DoT)", Endpoint: "9.9.9.9:853", Mode: "dot", Note: "RFC 7858 DNS-over-TLS"},
	}
}

type presetStore struct {
	Presets []model.Preset `json:"presets"`
	Deleted []string       `json:"deleted,omitempty"`
}

func presetsFile() string {
	if f := os.Getenv("PRESETS_FILE"); f != "" {
		return f
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "doh-dot-debugger", "presets.json")
	}
	return ""
}

func loadPresetStore() presetStore {
	var st presetStore
	path := presetsFile()
	if path == "" {
		return st
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	return st
}

func savePresetStore(st presetStore) error {
	path := presetsFile()
	if path == "" {
		return fmt.Errorf("cannot resolve user config directory")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// LoadPresets merges built-in presets with saved overrides, custom entries, and deletions.
func LoadPresets() []model.Preset {
	presetMu.Lock()
	defer presetMu.Unlock()
	return effectivePresets(loadPresetStore())
}

func effectivePresets(st presetStore) []model.Preset {
	builtins := BuiltinPresets()
	builtinIDs := make(map[string]bool, len(builtins))
	overrides := make(map[string]model.Preset, len(st.Presets))
	custom := make([]model.Preset, 0)
	for _, p := range st.Presets {
		overrides[p.ID] = p
	}
	deleted := make(map[string]bool, len(st.Deleted))
	for _, id := range st.Deleted {
		deleted[id] = true
	}
	out := make([]model.Preset, 0, len(builtins)+len(st.Presets))
	for _, b := range builtins {
		builtinIDs[b.ID] = true
		if deleted[b.ID] {
			continue
		}
		if p, ok := overrides[b.ID]; ok {
			out = append(out, p)
		} else {
			out = append(out, b)
		}
	}
	for _, p := range st.Presets {
		if !builtinIDs[p.ID] && !deleted[p.ID] {
			custom = append(custom, p)
		}
	}
	return append(out, custom...)
}

func validatePreset(p model.Preset) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Endpoint = strings.TrimSpace(p.Endpoint)
	if p.Name == "" {
		return fmt.Errorf("preset name is required")
	}
	if p.Endpoint == "" {
		return fmt.Errorf("endpoint is required")
	}
	switch p.Mode {
	case "doh-rfc8484", "doh-google":
		u, err := url.Parse(p.Endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("DoH endpoint must be a valid https:// URL")
		}
	case "dot":
		if _, _, err := parseDotEndpoint(p.Endpoint); err != nil {
			return fmt.Errorf("invalid DoT endpoint: %w", err)
		}
	default:
		return fmt.Errorf("unsupported preset mode %q", p.Mode)
	}
	return nil
}

// SavePreset creates or updates a preset and returns the effective preset list.
func SavePreset(p model.Preset) ([]model.Preset, error) {
	presetMu.Lock()
	defer presetMu.Unlock()
	if err := validatePreset(p); err != nil {
		return nil, err
	}
	p.Name = strings.TrimSpace(p.Name)
	p.Endpoint = strings.TrimSpace(p.Endpoint)
	p.Note = strings.TrimSpace(p.Note)
	if p.ID == "" {
		p.ID = fmt.Sprintf("custom-%d", time.Now().UnixNano())
	}
	st := loadPresetStore()
	found := false
	for i := range st.Presets {
		if st.Presets[i].ID == p.ID {
			st.Presets[i] = p
			found = true
			break
		}
	}
	if !found {
		st.Presets = append(st.Presets, p)
	}
	// Re-enabling an edited builtin removes it from the deleted list.
	deleted := st.Deleted[:0]
	for _, id := range st.Deleted {
		if id != p.ID {
			deleted = append(deleted, id)
		}
	}
	st.Deleted = deleted
	if err := savePresetStore(st); err != nil {
		return nil, err
	}
	return effectivePresets(st), nil
}

// DeletePreset removes a custom preset or hides a built-in one and returns the effective list.
func DeletePreset(id string) []model.Preset {
	presetMu.Lock()
	defer presetMu.Unlock()
	st := loadPresetStore()
	kept := st.Presets[:0]
	for _, p := range st.Presets {
		if p.ID != id {
			kept = append(kept, p)
		}
	}
	st.Presets = kept
	builtin := false
	for _, b := range BuiltinPresets() {
		if b.ID == id {
			builtin = true
			break
		}
	}
	if builtin {
		exists := false
		for _, d := range st.Deleted {
			if d == id {
				exists = true
				break
			}
		}
		if !exists {
			st.Deleted = append(st.Deleted, id)
		}
	}
	_ = savePresetStore(st)
	return effectivePresets(st)
}

// ResetPresets restores the built-in preset list.
func ResetPresets() []model.Preset {
	presetMu.Lock()
	defer presetMu.Unlock()
	if path := presetsFile(); path != "" {
		_ = os.Remove(path)
	}
	return BuiltinPresets()
}
