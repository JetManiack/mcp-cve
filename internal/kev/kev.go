// Package kev syncs the CISA Known Exploited Vulnerabilities catalog.
package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/storage"
)

// DefaultURL is the CISA JSON feed.
const DefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// SourceName is the SourceState key.
const SourceName = "kev"

// Syncer downloads the catalog and replaces the stored copy.
type Syncer struct {
	DB   *gorm.DB
	URL  string
	HTTP *http.Client
}

// NewSyncer returns a syncer for the public feed.
func NewSyncer(db *gorm.DB) *Syncer {
	return &Syncer{DB: db, URL: DefaultURL, HTTP: &http.Client{Timeout: time.Minute}}
}

type feed struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		DueDate                    string `json:"dueDate"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		ShortDescription           string `json:"shortDescription"`
		RequiredAction             string `json:"requiredAction"`
	} `json:"vulnerabilities"`
}

// RunOnce fetches the feed and stores it. The catalog version is the cursor:
// an unchanged catalog is not rewritten.
func (s *Syncer) RunOnce(ctx context.Context) (err error) {
	state, err := storage.GetSourceState(s.DB, SourceName)
	if err != nil {
		return err
	}
	now := time.Now()
	state.LastRun = &now
	defer func() {
		if err != nil {
			state.LastError = err.Error()
		} else {
			done := time.Now()
			state.LastSuccess, state.LastError = &done, ""
		}
		_ = storage.SaveSourceState(s.DB, state)
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return err
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("KEV feed: HTTP %d", resp.StatusCode)
	}
	var f feed
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&f); err != nil {
		return fmt.Errorf("decoding KEV feed: %w", err)
	}
	if f.CatalogVersion != "" && f.CatalogVersion == state.Cursor {
		return nil
	}
	entries := make([]storage.KnownExploited, 0, len(f.Vulnerabilities))
	for _, v := range f.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if !strings.HasPrefix(id, "CVE-") || len(id) > 20 {
			continue
		}
		entries = append(entries, storage.KnownExploited{
			CVEID: id, VendorProject: v.VendorProject, Product: v.Product, Name: v.VulnerabilityName,
			DateAdded: v.DateAdded, DueDate: v.DueDate, Ransomware: v.KnownRansomwareCampaignUse,
			ShortDescription: v.ShortDescription, RequiredAction: v.RequiredAction,
		})
	}
	if err := storage.ReplaceKnownExploited(s.DB, entries); err != nil {
		return err
	}
	state.Cursor = f.CatalogVersion
	state.Items = len(entries)
	return nil
}
