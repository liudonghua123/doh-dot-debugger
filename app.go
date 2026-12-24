package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"doh-dot-debugger/internal/client"
	"doh-dot-debugger/internal/model"
	"doh-dot-debugger/internal/update"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const updateEvent = "update:checked"

// App exposes the Go debug engine to the Wails React frontend.
type App struct {
	ctx     context.Context
	updates *update.Service
}

func NewApp() *App {
	return &App{
		updates: update.New(RepoSlug, Version),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	// Auto-check on startup when enabled and the cache has expired.
	go func() {
		time.Sleep(1200 * time.Millisecond)
		cfg := a.updates.GetConfig()
		if !cfg.AutoCheck {
			return
		}
		info := a.updates.Check(false)
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, updateEvent, info)
		}
	}()
}

// RunQuery executes a DoH (RFC 8484 / Google JSON) or DoT (RFC 7858) debug query.
func (a *App) RunQuery(req model.QueryRequest) *model.Session {
	return client.RunQueryWithLog(a.ctx, req, func(e model.LogEntry) {
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "query:log", e)
		}
	})
}

// GetPresets returns built-in and user-managed resolver endpoints.
func (a *App) GetPresets() []model.Preset {
	return client.LoadPresets()
}

// SavePreset creates or updates a resolver preset.
func (a *App) SavePreset(p model.Preset) ([]model.Preset, error) {
	return client.SavePreset(p)
}

// DeletePreset removes a resolver preset by ID.
func (a *App) DeletePreset(id string) []model.Preset {
	return client.DeletePreset(id)
}

// ResetPresets restores the built-in presets.
func (a *App) ResetPresets() []model.Preset {
	return client.ResetPresets()
}

// Version returns the backend version string (injected at build time).
func (a *App) Version() string {
	return Version
}

// RepoSlug returns the GitHub owner/repo used for release checks.
func (a *App) RepoSlug() string {
	return RepoSlug
}

// GetUpdateConfig returns the persisted auto-check preference.
func (a *App) GetUpdateConfig() model.UpdateConfig {
	return a.updates.GetConfig()
}

// SetUpdateConfig persists the auto-check preference.
func (a *App) SetUpdateConfig(cfg model.UpdateConfig) model.UpdateConfig {
	return a.updates.SetConfig(cfg)
}

// CheckUpdate queries the GitHub Releases API (force=true bypasses the cache).
func (a *App) CheckUpdate(force bool) model.UpdateInfo {
	info := a.updates.Check(force)
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, updateEvent, info)
	}
	return info
}

// OpenExternal opens an https:// URL (release page or download asset) in the system browser.
func (a *App) OpenExternal(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid URL: %s", strings.TrimSpace(rawURL))
	}
	if a.ctx == nil {
		return fmt.Errorf("application context not ready")
	}
	runtime.BrowserOpenURL(a.ctx, u.String())
	return nil
}
