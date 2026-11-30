// Package osv ingests advisories from the OSV.dev data dump (GHSA, PYSEC,
// GO, RUSTSEC …) and matches them against product watches.
//
// Data comes from the public GCS bucket rather than api.osv.dev: per
// ecosystem, modified_id.csv lists every record as "<modified>,<id>" (newest
// first) and <id>.json holds the record. That allows an incremental,
// resumable sync without downloading multi-hundred-megabyte archives.
package osv

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL is the public OSV data bucket.
const DefaultBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

// Client downloads OSV index files and records.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient returns a client for the public bucket.
func NewClient() *Client {
	return &Client{BaseURL: DefaultBaseURL, HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

// Entry is one line of modified_id.csv.
type Entry struct {
	Modified time.Time
	ID       string
}

// ModifiedSince returns the entries of ecosystem modified strictly after
// since, oldest first. Malicious-package reports (MAL-…) are skipped: they
// describe packages to avoid, not vulnerabilities in dependencies, and npm
// alone has hundreds of thousands of them.
func (c *Client) ModifiedSince(ctx context.Context, ecosystem string, since time.Time) ([]Entry, error) {
	body, err := c.get(ctx, url.PathEscape(ecosystem)+"/modified_id.csv")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	var out []Entry
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		ts, id, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		modified, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if !modified.After(since) {
			break // The file is sorted newest first.
		}
		if strings.HasPrefix(id, "MAL-") || id == "" || len(id) > 64 {
			continue
		}
		out = append(out, Entry{Modified: modified, ID: id})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %s modified_id.csv: %w", ecosystem, err)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// Fetch downloads one record.
func (c *Client) Fetch(ctx context.Context, ecosystem, id string) (*Record, error) {
	body, err := c.get(ctx, url.PathEscape(ecosystem)+"/"+url.PathEscape(id)+".json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	var rec Record
	if err := json.NewDecoder(io.LimitReader(body, 16<<20)).Decode(&rec); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", id, err)
	}
	return &rec, nil
}

// ErrNotFound is returned for a missing object (a record deleted between
// listing and fetching).
var ErrNotFound = errors.New("osv object not found")

func (c *Client) get(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.BaseURL, "/")+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		_ = resp.Body.Close()
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	return resp.Body, nil
}

// Record is the subset of the OSV schema that is stored.
type Record struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published time.Time  `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Details   string     `json:"details"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}
