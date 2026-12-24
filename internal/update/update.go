// Package update checks GitHub Releases for newer versions of the desktop app
// and persists the auto-check preference in the user's config directory.
package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"doh-dot-debugger/internal/model"
)

const DefaultInterval = 24 * time.Hour

// githubRelease mirrors the subset of the GitHub Releases API we consume.
type githubRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Prerelease  bool   `json:"prerelease"`
	Draft       bool   `json:"draft"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
		ContentType        string `json:"content_type"`
	} `json:"assets"`
}

// cachedState is persisted on disk between launches.
type cachedState struct {
	model.UpdateConfig
	LatestVersion string               `json:"latestVersion"`
	TagName       string               `json:"tagName"`
	ReleaseURL    string               `json:"releaseUrl"`
	PublishedAt   string               `json:"publishedAt"`
	Notes         string               `json:"notes"`
	Prerelease    bool                 `json:"prerelease"`
	Assets        []model.ReleaseAsset `json:"assets"`
}

// Service serializes update checks and caches the latest release locally.
type Service struct {
	mu           sync.Mutex
	inflight     bool
	inflightDone chan struct{}
	slug         string
	version      string
	apiURL       string
	interval     time.Duration
	path         string
}

// New creates an update service for the given GitHub owner/repo and current version.
func New(slug, version string) *Service {
	if slug == "" {
		slug = "liudonghua123/doh-dot-debugger"
	}
	if version == "" {
		version = "1.0.0"
	}
	apiURL := os.Getenv("UPDATE_API_URL")
	if apiURL == "" {
		apiURL = "https://api.github.com/repos/" + slug + "/releases/latest"
	}
	interval := DefaultInterval
	if v := os.Getenv("UPDATE_CHECK_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			interval = d
		}
	}
	path := os.Getenv("UPDATE_STATE_FILE")
	if path == "" {
		if dir, err := os.UserConfigDir(); err == nil {
			path = filepath.Join(dir, "doh-dot-debugger", "update.json")
		}
	}
	return &Service{
		slug:     slug,
		version:  version,
		apiURL:   apiURL,
		interval: interval,
		path:     path,
	}
}

func (s *Service) load() cachedState {
	var st cachedState
	if s.path == "" {
		st.AutoCheck = true
		return st
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		st.AutoCheck = true
		return st
	}
	if err := json.Unmarshal(b, &st); err != nil {
		st.AutoCheck = true
		return st
	}
	// Default to enabled for users upgrading from older versions without the key.
	if st.CheckedAt == 0 {
		st.AutoCheck = true
	}
	return st
}

func (s *Service) save(st cachedState) {
	if s.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o755)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(s.path, b, 0o644)
}

// GetConfig returns the persisted auto-check setting and last successful check time.
func (s *Service) GetConfig() model.UpdateConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	return st.UpdateConfig
}

// SetConfig updates the auto-check preference. Setting AutoCheck to true clears
// the cooldown so the next startup performs an immediate check.
func (s *Service) SetConfig(cfg model.UpdateConfig) model.UpdateConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.load()
	st.AutoCheck = cfg.AutoCheck
	if cfg.AutoCheck && cfg.CheckedAt == 0 {
		st.CheckedAt = 0
	}
	s.save(st)
	return st.UpdateConfig
}

// Check returns update information. When force is false and a recent cached
// result exists, no network request is made.
func (s *Service) Check(force bool) model.UpdateInfo {
	s.mu.Lock()
	if s.inflight {
		done := s.inflightDone
		s.mu.Unlock()
		<-done
		info := s.infoFromState(s.load())
		if info.LatestVersion == "" {
			info.Error = "update check unavailable; please retry"
		}
		return info
	}
	s.inflight = true
	s.inflightDone = make(chan struct{})
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inflight = false
		close(s.inflightDone)
		s.mu.Unlock()
	}()

	st := s.load()
	if !force && st.CheckedAt > 0 && time.Since(time.Unix(st.CheckedAt, 0)) < s.interval && st.LatestVersion != "" {
		return s.infoFromState(st)
	}

	now := time.Now().Unix()
	info := model.UpdateInfo{CurrentVersion: s.version, CheckedAt: st.CheckedAt}
	rel, err := s.fetch()
	if err != nil {
		info.Error = err.Error()
		return info
	}

	assets := make([]model.ReleaseAsset, 0, len(rel.Assets))
	for _, a := range rel.Assets {
		assets = append(assets, model.ReleaseAsset{
			Name:        a.Name,
			DownloadURL: a.BrowserDownloadURL,
			Size:        a.Size,
			ContentType: a.ContentType,
		})
	}
	version := strings.TrimSpace(rel.TagName)
	if version == "" {
		version = strings.TrimSpace(rel.Name)
	}
	info.LatestVersion = version
	info.TagName = rel.TagName
	info.ReleaseURL = rel.HTMLURL
	info.PublishedAt = rel.PublishedAt
	info.Notes = rel.Body
	info.Prerelease = rel.Prerelease
	info.Assets = assets
	info.SuggestedAsset = SelectAsset(assets, runtime.GOOS, runtime.GOARCH)
	info.HasUpdate = CompareVersions(version, s.version) > 0
	info.CheckedAt = now
	info.FromCache = false

	st.UpdateConfig.CheckedAt = now
	st.LatestVersion = version
	st.TagName = rel.TagName
	st.ReleaseURL = rel.HTMLURL
	st.PublishedAt = rel.PublishedAt
	st.Notes = rel.Body
	st.Prerelease = rel.Prerelease
	st.Assets = assets
	s.save(st)
	return info
}

func (s *Service) infoFromState(st cachedState) model.UpdateInfo {
	info := model.UpdateInfo{
		CurrentVersion: s.version,
		LatestVersion:  st.LatestVersion,
		TagName:        st.TagName,
		ReleaseURL:     st.ReleaseURL,
		PublishedAt:    st.PublishedAt,
		Notes:          st.Notes,
		Prerelease:     st.Prerelease,
		Assets:         st.Assets,
		SuggestedAsset: SelectAsset(st.Assets, runtime.GOOS, runtime.GOARCH),
		CheckedAt:      st.CheckedAt,
		FromCache:      true,
	}
	info.HasUpdate = CompareVersions(st.LatestVersion, s.version) > 0
	return info
}

func (s *Service) fetch() (*githubRelease, error) {
	req, err := http.NewRequest(http.MethodGet, s.apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "doh-dot-debugger/"+s.version)
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub API unreachable: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read GitHub response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("no published release found on GitHub")
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("GitHub API rate limited (HTTP %d); try again later", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}
	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("invalid GitHub release JSON: %w", err)
	}
	if rel.Draft {
		return nil, errors.New("latest release is a draft")
	}
	return &rel, nil
}

// CompareVersions compares two semver-ish version strings (with optional leading
// "v" and optional prerelease suffix). Returns >0 when a > b, <0 when a < b.
func CompareVersions(a, b string) int {
	pa, oka := parseSemver(a)
	pb, okb := parseSemver(b)
	if !oka || !okb {
		// Fall back to tag/string equality for non-semver versions.
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	for i := 0; i < 3; i++ {
		if pa.core[i] != pb.core[i] {
			if pa.core[i] > pb.core[i] {
				return 1
			}
			return -1
		}
	}
	if pa.pre == pb.pre {
		return 0
	}
	if pa.pre == "" {
		return 1 // release > prerelease
	}
	if pb.pre == "" {
		return -1
	}
	partsA := strings.Split(pa.pre, ".")
	partsB := strings.Split(pb.pre, ".")
	for i := 0; i < len(partsA) && i < len(partsB); i++ {
		na, ea := strconv.Atoi(partsA[i])
		nb, eb := strconv.Atoi(partsB[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na > nb {
					return 1
				}
				return -1
			}
		case ea == nil && eb != nil:
			return -1 // numeric identifiers have lower precedence
		case ea != nil && eb == nil:
			return 1
		default:
			if c := strings.Compare(partsA[i], partsB[i]); c != 0 {
				return c
			}
		}
	}
	if len(partsA) > len(partsB) {
		return 1
	}
	return -1
}

type semver struct {
	core [3]int
	pre  string
}

func parseSemver(s string) (semver, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx] // build metadata is ignored for precedence
	}
	var out semver
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		out.pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out.core[i] = n
	}
	return out, true
}

// SelectAsset picks the most relevant release asset for the running platform.
func SelectAsset(assets []model.ReleaseAsset, goos, goarch string) *model.ReleaseAsset {
	if len(assets) == 0 {
		return nil
	}
	candidates := make([]model.ReleaseAsset, 0, len(assets))
	for _, a := range assets {
		name := strings.ToLower(a.Name)
		if strings.Contains(name, "checksum") || strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".sig") {
			continue
		}
		switch goos {
		case "darwin":
			if strings.Contains(name, "darwin") || strings.Contains(name, "macos") || strings.Contains(name, "universal") || strings.Contains(name, ".dmg") {
				candidates = append(candidates, a)
			}
		case "windows":
			if strings.Contains(name, "win") || strings.HasSuffix(name, ".exe") || strings.HasSuffix(name, ".msi") {
				candidates = append(candidates, a)
			}
		case "linux":
			if strings.Contains(name, "linux") || strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".appimage") {
				candidates = append(candidates, a)
			}
		}
	}
	if len(candidates) == 0 {
		return &assets[0]
	}
	// Prefer archives matching arch, then installers, then anything else.
	sort.SliceStable(candidates, func(i, j int) bool {
		return assetScore(candidates[i].Name, goos, goarch) > assetScore(candidates[j].Name, goos, goarch)
	})
	return &candidates[0]
}

func assetScore(name, goos, goarch string) int {
	n := strings.ToLower(name)
	score := 0
	if goarch == "arm64" && (strings.Contains(n, "arm64") || strings.Contains(n, "universal") || strings.Contains(n, "aarch64")) {
		score += 40
	}
	if goarch == "amd64" && (strings.Contains(n, "amd64") || strings.Contains(n, "x86_64") || strings.Contains(n, "x64") || strings.Contains(n, "universal")) {
		score += 40
	}
	if goos == "darwin" && (strings.HasSuffix(n, ".dmg") || strings.Contains(n, "universal")) {
		score += 20
	}
	if goos == "windows" && (strings.Contains(n, "setup") || strings.Contains(n, "installer") || strings.Contains(n, "nsis")) {
		score += 20
	}
	if goos == "linux" && (strings.HasSuffix(n, ".appimage") || strings.HasSuffix(n, ".deb")) {
		score += 20
	}
	if strings.HasSuffix(n, ".zip") || strings.HasSuffix(n, ".tar.gz") {
		score += 10
	}
	return score
}
