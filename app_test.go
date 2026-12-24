package main

import (
	"testing"
)

func TestVersionBindings(t *testing.T) {
	app := NewApp()
	if got := app.Version(); got != Version {
		t.Fatalf("Version() = %q, want %q", got, Version)
	}
	if got := app.RepoSlug(); got != RepoSlug {
		t.Fatalf("RepoSlug() = %q, want %q", got, RepoSlug)
	}
}

func TestOpenExternalRejectsInvalidURL(t *testing.T) {
	app := NewApp()
	for _, u := range []string{"", "javascript:alert(1)", "file:///etc/passwd", "not-a-url", "https://"} {
		if err := app.OpenExternal(u); err == nil {
			t.Errorf("OpenExternal(%q) should fail", u)
		}
	}
}
