package update

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"doh-dot-debugger/internal/model"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.0.1", "1.0.0", 1},
		{"v1.0.0", "v1.0.1", -1},
		{"1.2.0", "1.1.9", 1},
		{"v2.0.0", "v1.99.99", 1},
		{"v1.0.0", "1.0.0", 0},
		{"v1.0.0", "v1.0.0-rc.2", 1},
		{"v1.0.0-rc.2", "v1.0.0-rc.1", 1},
		{"v1.0.0-rc.10", "v1.0.0-rc.2", 1},
		{"v1.0.0-beta.1", "v1.0.0-rc.1", -1},
		{"v1.0.0-1", "v1.0.0-alpha", -1},
		{"v1.0.0+build7", "v1.0.0", 0},
	}
	for _, c := range cases {
		got := CompareVersions(c.a, c.b)
		if (got > 0 && c.want <= 0) || (got < 0 && c.want >= 0) || (got == 0 && c.want != 0) {
			t.Errorf("CompareVersions(%q, %q) = %d, want sign %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSelectAsset(t *testing.T) {
	assets := []model.ReleaseAsset{
		{Name: "SHA256SUMS.txt"},
		{Name: "doh-dot-debugger-1.2.0-windows-amd64.zip"},
		{Name: "doh-dot-debugger-1.2.0-darwin-universal.zip"},
		{Name: "doh-dot-debugger-1.2.0-linux-amd64.tar.gz"},
	}
	if a := SelectAsset(assets, "darwin", "arm64"); a == nil || a.Name != "doh-dot-debugger-1.2.0-darwin-universal.zip" {
		t.Fatalf("darwin asset = %+v", a)
	}
	if a := SelectAsset(assets, "windows", "amd64"); a == nil || a.Name != "doh-dot-debugger-1.2.0-windows-amd64.zip" {
		t.Fatalf("windows asset = %+v", a)
	}
	if a := SelectAsset(assets, "linux", "amd64"); a == nil || a.Name != "doh-dot-debugger-1.2.0-linux-amd64.tar.gz" {
		t.Fatalf("linux asset = %+v", a)
	}
}

func TestCheckAndCache(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
			t.Errorf("Accept header = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"tag_name":"v1.2.0","name":"v1.2.0","html_url":"https://github.com/liudonghua123/doh-dot-debugger/releases/tag/v1.2.0",
			"published_at":"2026-12-24T00:00:00Z","body":"## What's new\n- Update checker","prerelease":false,"draft":false,
			"assets":[{"name":"doh-dot-debugger-1.2.0-darwin-universal.zip","browser_download_url":"https://example.com/mac.zip","size":1234,"content_type":"application/zip"}]
		}`)
	}))
	defer srv.Close()

	stateFile := filepath.Join(t.TempDir(), "update.json")
	t.Setenv("UPDATE_STATE_FILE", stateFile)
	t.Setenv("UPDATE_API_URL", srv.URL)

	s := New("liudonghua123/doh-dot-debugger", "1.0.0")
	info := s.Check(false)
	if info.Error != "" {
		t.Fatalf("unexpected error: %s", info.Error)
	}
	if !info.HasUpdate || info.LatestVersion != "v1.2.0" || info.FromCache {
		t.Fatalf("unexpected fresh info: %+v", info)
	}
	if info.SuggestedAsset == nil || info.SuggestedAsset.Name != "doh-dot-debugger-1.2.0-darwin-universal.zip" {
		t.Fatalf("suggested asset: %+v", info.SuggestedAsset)
	}
	if calls != 1 {
		t.Fatalf("expected 1 API call, got %d", calls)
	}

	cached := s.Check(false)
	if !cached.FromCache || !cached.HasUpdate || calls != 1 {
		t.Fatalf("expected cache hit, got %+v (calls=%d)", cached, calls)
	}
	forced := s.Check(true)
	if forced.FromCache || !forced.HasUpdate || calls != 2 {
		t.Fatalf("expected forced refresh, got %+v (calls=%d)", forced, calls)
	}

	s2 := New("liudonghua123/doh-dot-debugger", "1.0.0")
	if cfg := s2.GetConfig(); !cfg.AutoCheck || cfg.CheckedAt == 0 {
		t.Fatalf("persisted config not loaded: %+v", cfg)
	}
	if cfg := s2.SetConfig(model.UpdateConfig{AutoCheck: false}); cfg.AutoCheck {
		t.Fatal("failed to disable auto-check")
	}
}

func TestCheckUpToDateAndRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"tag_name":"v1.0.0","html_url":"https://example.com","assets":[]}`)
	}))
	defer srv.Close()
	t.Setenv("UPDATE_STATE_FILE", filepath.Join(t.TempDir(), "update.json"))
	t.Setenv("UPDATE_API_URL", srv.URL)

	s := New("owner/repo", "1.0.0")
	info := s.Check(true)
	if info.HasUpdate || info.Error != "" {
		t.Fatalf("expected up-to-date, got %+v", info)
	}

	limitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer limitSrv.Close()
	s.apiURL = limitSrv.URL
	info = s.Check(true)
	if info.Error == "" {
		t.Fatal("expected rate-limit error message")
	}
}
