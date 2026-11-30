// Package epss looks up FIRST EPSS scores (probability of exploitation in the
// next 30 days) on demand and caches them for a day.
package epss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/storage"
)

// DefaultURL is the FIRST EPSS API.
const DefaultURL = "https://api.first.org/data/v1/epss"

// TTL is how long a cached score is reused; EPSS is published daily.
const TTL = 24 * time.Hour

const batchSize = 100

// Client fetches and caches scores. A nil *Client is valid and returns no
// scores, which is how EPSS is disabled.
type Client struct {
	DB   *gorm.DB
	URL  string
	HTTP *http.Client
}

// NewClient returns a client for the public API.
func NewClient(db *gorm.DB) *Client {
	return &Client{DB: db, URL: DefaultURL, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// Scores returns scores for the CVE IDs it can find, keyed by ID. Errors are
// logged, not returned: a score is an enrichment and must never fail a tool
// call. IDs that are not CVEs are ignored.
func (c *Client) Scores(ctx context.Context, ids []string) map[string]storage.EPSSScore {
	out := map[string]storage.EPSSScore{}
	if c == nil {
		return out
	}
	var cves []string
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			cves = append(cves, id)
		}
	}
	if len(cves) == 0 {
		return out
	}
	cached, err := storage.CachedEPSS(c.DB, cves, time.Now().Add(-TTL))
	if err != nil {
		slog.Warn("reading EPSS cache failed", "error", err)
	}
	var missing []string
	for _, id := range cves {
		if s, ok := cached[id]; ok {
			out[id] = s
		} else {
			missing = append(missing, id)
		}
	}
	for start := 0; start < len(missing); start += batchSize {
		batch := missing[start:min(start+batchSize, len(missing))]
		scores, err := c.fetch(ctx, batch)
		if err != nil {
			slog.Warn("EPSS lookup failed", "error", err, "cves", len(batch))
			break
		}
		if err := storage.SaveEPSS(c.DB, scores); err != nil {
			slog.Warn("saving EPSS cache failed", "error", err)
		}
		for _, s := range scores {
			out[s.CVEID] = s
		}
	}
	return out
}

func (c *Client) fetch(ctx context.Context, cves []string) ([]storage.EPSSScore, error) {
	u := c.URL + "?cve=" + url.QueryEscape(strings.Join(cves, ","))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("EPSS API: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
			Date       string `json:"date"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&body); err != nil {
		return nil, err
	}
	now := time.Now()
	scores := make([]storage.EPSSScore, 0, len(body.Data))
	for _, d := range body.Data {
		score, err1 := strconv.ParseFloat(d.EPSS, 64)
		pct, err2 := strconv.ParseFloat(d.Percentile, 64)
		if err1 != nil || err2 != nil || len(d.CVE) > 20 {
			continue
		}
		scores = append(scores, storage.EPSSScore{CVEID: strings.ToUpper(d.CVE), Score: score, Percentile: pct, Date: d.Date, FetchedAt: now})
	}
	return scores, nil
}
