package cve

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/storage"
	"github.com/JetManiack/mcp-cve/internal/versions"
)

// --- search_advisories ---

type searchAdvisoriesInput struct {
	Package        string `json:"package,omitempty" jsonschema:"Package name or ecosystem/name substring e.g. litellm or pypi/litellm"`
	Ecosystem      string `json:"ecosystem,omitempty" jsonschema:"OSV ecosystem e.g. PyPI Go npm crates.io"`
	Query          string `json:"query,omitempty" jsonschema:"Keyword in the advisory summary or details"`
	Severity       string `json:"severity,omitempty" jsonschema:"CRITICAL HIGH MEDIUM LOW (GitHub advisories only)"`
	Since          string `json:"since,omitempty" jsonschema:"Only advisories published on or after this date (YYYY-MM-DD or RFC 3339)"`
	AffectsVersion string `json:"affects_version,omitempty" jsonschema:"Only advisories whose affected ranges include this version of the package (or that cannot be evaluated); requires package. total counts the returned matches; follow next_cursor for more"`
	Limit          int    `json:"limit,omitempty" jsonschema:"Max results (default 20 max 100)"`
	Cursor         string `json:"cursor,omitempty" jsonschema:"Pagination cursor from a previous response"`
}

type searchAdvisoriesOutput struct {
	Advisories []*advisoryView `json:"advisories"`
	Total      int             `json:"total"`
	NextCursor string          `json:"next_cursor,omitempty"`
	Error      string          `json:"error,omitempty"`
}

func searchAdvisoriesHandler(db *gorm.DB) mcp.ToolHandlerFor[searchAdvisoriesInput, searchAdvisoriesOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in searchAdvisoriesInput) (*mcp.CallToolResult, searchAdvisoriesOutput, error) {
		if in.AffectsVersion != "" && in.Package == "" {
			return nil, searchAdvisoriesOutput{Error: "affects_version requires package"}, nil
		}
		f := storage.AdvisoryFilter{Package: in.Package, Ecosystem: in.Ecosystem, Query: in.Query, Severity: in.Severity, Limit: in.Limit, Cursor: in.Cursor}
		if in.Since != "" {
			t, err := parseDate(in.Since)
			if err != nil {
				return nil, searchAdvisoriesOutput{Error: "since must be YYYY-MM-DD or RFC 3339"}, nil
			}
			f.Since = &t
		}
		limit := f.Limit
		if limit <= 0 || limit > storage.MaxCVEPageSize {
			limit = storage.DefaultCVEPageSize
		}
		out := searchAdvisoriesOutput{Advisories: []*advisoryView{}}
		// With affects_version the filter is applied in Go, so pages are read
		// until limit matches are collected (or the scan budget is spent);
		// next_cursor then continues after the last row scanned.
		const maxPages = 50
		for page := 0; page < maxPages; page++ {
			advs, next, err := storage.SearchAdvisories(db, f)
			if errors.Is(err, storage.ErrUnknownCursor) {
				return nil, searchAdvisoriesOutput{Error: "unknown cursor"}, nil
			}
			if err != nil {
				return nil, searchAdvisoriesOutput{}, err
			}
			out.NextCursor = next
			for i := range advs {
				if in.AffectsVersion != "" && affects(advs[i:i+1], watchedProduct(in.Package), in.AffectsVersion) == versions.NotAffected {
					continue
				}
				out.Advisories = append(out.Advisories, viewAdvisory(&advs[i], false))
				if len(out.Advisories) == limit {
					// Stop exactly here so the cursor resumes after this row.
					out.NextCursor = ""
					if i < len(advs)-1 || next != "" {
						out.NextCursor = advs[i].ID
					}
					break
				}
			}
			if in.AffectsVersion == "" || len(out.Advisories) == limit || next == "" {
				break
			}
			f.Cursor = next
		}
		out.Total = len(out.Advisories)
		return nil, out, nil
	}
}

func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// --- get_sync_status ---

type syncStatusInput struct{}

type syncStatusOutput struct {
	NVD            *storage.SyncState    `json:"nvd"`
	Sources        []storage.SourceState `json:"sources"`
	CVEs           int64                 `json:"cves"`
	Advisories     int64                 `json:"advisories"`
	KnownExploited int64                 `json:"known_exploited"`
}

func syncStatusHandler(db *gorm.DB) mcp.ToolHandlerFor[syncStatusInput, syncStatusOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in syncStatusInput) (*mcp.CallToolResult, syncStatusOutput, error) {
		var out syncStatusOutput
		var err error
		if out.NVD, err = storage.GetSyncState(db); err != nil {
			return nil, out, err
		}
		if out.Sources, err = storage.ListSourceStates(db); err != nil {
			return nil, out, err
		}
		if out.Sources == nil {
			out.Sources = []storage.SourceState{}
		}
		out.CVEs, _ = storage.CountCVEs(db)
		out.Advisories, _ = storage.CountAdvisories(db)
		db.Model(&storage.KnownExploited{}).Count(&out.KnownExploited)
		return nil, out, nil
	}
}
