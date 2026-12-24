package model

// UpdateConfig holds the persisted user preference for automatic update checks.
type UpdateConfig struct {
	AutoCheck bool  `json:"autoCheck"`
	CheckedAt int64 `json:"checkedAt"` // Unix seconds of the last successful check
}

// ReleaseAsset describes one downloadable file attached to a GitHub Release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"downloadUrl"`
	Size        int64  `json:"size"`
	ContentType string `json:"contentType"`
}

// UpdateInfo is returned to the UI by CheckUpdate.
type UpdateInfo struct {
	HasUpdate      bool         `json:"hasUpdate"`
	CurrentVersion string       `json:"currentVersion"`
	LatestVersion  string       `json:"latestVersion"`
	TagName        string       `json:"tagName"`
	ReleaseURL     string       `json:"releaseUrl"`
	PublishedAt    string       `json:"publishedAt"`
	Notes          string       `json:"notes"`
	Prerelease     bool         `json:"prerelease"`
	Assets         []ReleaseAsset `json:"assets"`
	SuggestedAsset *ReleaseAsset `json:"suggestedAsset"`
	CheckedAt      int64        `json:"checkedAt"`
	FromCache      bool         `json:"fromCache"`
	Error          string       `json:"error"`
}
