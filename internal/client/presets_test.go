package client

import (
	"path/filepath"
	"testing"

	"doh-dot-debugger/internal/model"
)

func TestPresetManagement(t *testing.T) {
	t.Setenv("PRESETS_FILE", filepath.Join(t.TempDir(), "presets.json"))

	initial := LoadPresets()
	foundScholar := false
	for _, p := range initial {
		if p.Endpoint == "https://doh.scholar.work/dns-query" {
			foundScholar = true
			if p.Mode != "doh-rfc8484" {
				t.Fatalf("scholar preset mode = %q", p.Mode)
			}
		}
	}
	if !foundScholar {
		t.Fatal("Scholar DNS preset missing from builtins")
	}

	// Add custom preset
	list, err := SavePreset(model.Preset{Name: "My DoH", Endpoint: "https://doh.example.net/dns-query", Mode: "doh-rfc8484"})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != len(initial)+1 || list[len(list)-1].Name != "My DoH" {
		t.Fatalf("unexpected list after add: %+v", list)
	}
	customID := list[len(list)-1].ID

	// Validate bad endpoint
	if _, err := SavePreset(model.Preset{Name: "Bad", Endpoint: "http://insecure.example.com/dns-query", Mode: "doh-rfc8484"}); err == nil {
		t.Fatal("expected validation error for http DoH endpoint")
	}

	// Edit builtin preset
	list, err = SavePreset(model.Preset{ID: "google-doh-rfc8484", Name: "Google (custom)", Endpoint: "https://dns.google/dns-query", Mode: "doh-rfc8484"})
	if err != nil {
		t.Fatal(err)
	}
	if list[0].Name != "Google (custom)" {
		t.Fatalf("builtin override not applied: %+v", list[0])
	}
	if got := LoadPresets(); got[0].Name != "Google (custom)" {
		t.Fatal("override not persisted")
	}

	// Delete custom and builtin
	list = DeletePreset(customID)
	if len(list) != len(initial) {
		t.Fatalf("custom preset not deleted: %d", len(list))
	}
	list = DeletePreset("google-doh-rfc8484")
	if len(list) != len(initial)-1 {
		t.Fatalf("builtin preset not hidden: %d", len(list))
	}
	if got := LoadPresets(); len(got) != len(initial)-1 {
		t.Fatal("deletion not persisted")
	}

	// Restore builtin via SavePreset, then reset all
	if _, err := SavePreset(model.Preset{ID: "google-doh-rfc8484", Name: "Google DNS (RFC 8484)", Endpoint: "https://dns.google/dns-query", Mode: "doh-rfc8484"}); err != nil {
		t.Fatal(err)
	}
	if len(LoadPresets()) != len(initial) {
		t.Fatal("builtin restore failed")
	}
	if got := ResetPresets(); len(got) != len(initial) || got[0].Name != "Google DNS (RFC 8484)" {
		t.Fatal("reset failed")
	}
}
