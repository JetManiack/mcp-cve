// Package cve registers all CVE-related MCP tools.
package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/auth"
	"github.com/JetManiack/mcp-cve/internal/epss"
	"github.com/JetManiack/mcp-cve/internal/mcpserver"
	"github.com/JetManiack/mcp-cve/internal/storage"
)

// Registrar implements mcpserver.ToolRegistrar and registers all CVE tools.
// EPSS may be nil, which disables EPSS enrichment.
type Registrar struct {
	EPSS *epss.Client
}

// NewRegistrar constructs a Registrar.
func NewRegistrar(ep *epss.Client) *Registrar { return &Registrar{EPSS: ep} }

// Register adds every CVE tool to srv.
func (r *Registrar) Register(srv *mcp.Server, db *gorm.DB) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_cve",
		Description: "Fetch one vulnerability by CVE ID (CVE-2024-12345) or OSV advisory ID (GHSA-… PYSEC-… GO-…): NVD record, OSV advisories with affected package ranges and fixed versions, CISA KEV status and EPSS score",
	}, recorded(db, "get_cve", getCVEHandlerWith(db, r.EPSS)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "search_cves",
		Description: "Search NVD CVEs by keyword in the description, severity, vendor/product CPE substring, publication date or CISA KEV membership; paginated. For package advisories that NVD does not have yet (e.g. GitHub advisories without a CVE) use search_advisories",
	}, recorded(db, "search_cves", searchCVEsHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "recent_cves",
		Description: "Get recently published or updated CVEs, optionally filtered by severity",
	}, recorded(db, "recent_cves", recentCVEsHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "watch_product",
		Description: "Subscribe to new vulnerabilities affecting a vendor or product: NVD CVEs (matched against CPE strings) and OSV advisories (matched against package names); returns a watch_id",
	}, recorded(db, "watch_product", watchProductHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "unwatch_product",
		Description: "Remove a product watch by its watch_id",
	}, recorded(db, "unwatch_product", unwatchProductHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_watches",
		Description: "List all product watches created by the calling agent",
	}, recorded(db, "list_watches", listWatchesHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_watch_hits",
		Description: "Get unseen vulnerabilities (NVD CVEs and OSV advisories, deduplicated by alias) that matched the calling agent's watches, with KEV status and EPSS score; optionally only those affecting a given version, sorted by risk, and marked as seen",
	}, recorded(db, "get_watch_hits", getWatchHitsHandlerWith(db, r.EPSS)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "search_advisories",
		Description: "Search OSV advisories (GitHub GHSA, PYSEC, Go, RustSec …) by package, ecosystem, keyword, severity or date, optionally only those affecting a package version; paginated",
	}, recorded(db, "search_advisories", searchAdvisoriesHandler(db)))

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_sync_status",
		Description: "Show synchronisation state of every data source (NVD, OSV ecosystems, CISA KEV) and record counts",
	}, recorded(db, "get_sync_status", syncStatusHandler(db)))
}

// recorded wraps a typed tool handler with audit-record persistence.
func recorded[In, Out any](db *gorm.DB, tool string, h mcp.ToolHandlerFor[In, Out]) mcp.ToolHandlerFor[In, Out] {
	rec := mcpserver.DefaultPreviewBytes
	return func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		start := time.Now()
		result, out, err := h(ctx, req, in)
		go func() {
			actor, ok := auth.ActorFromContext(ctx)
			if !ok {
				slog.Warn("tool call not recorded: no authenticated actor in context", "tool", tool)
				return
			}

			call := &storage.ToolCall{
				ID:         uuid.NewString(),
				ActorID:    actor.ID,
				Tool:       tool,
				InputJSON:  marshalForHistory(in),
				DurationMS: time.Since(start).Milliseconds(),
				CalledAt:   start,
			}
			if err != nil {
				call.IsError = true
				call.OutputJSON = marshalForHistory(struct {
					Error string `json:"error"`
				}{Error: err.Error()})
			} else {
				encoded := marshalForHistory(out)
				call.OutputSize = len(encoded)
				call.OutputJSON, call.Truncated = truncateUTF8(encoded, rec)
			}

			if dbErr := storage.RecordToolCall(db, call); dbErr != nil {
				slog.Error("failed to record tool call", "tool", tool, "actor_id", actor.ID, "error", fmt.Sprintf("%v", dbErr))
			}
		}()
		return result, out, err
	}
}

func marshalForHistory(v any) string {
	encoded, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("{%q:%q}", "history_encoding_error", err.Error())
	}
	return string(encoded)
}

func truncateUTF8(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	cut := s[:limit]
	for len(cut) > 0 {
		r, size := utf8.DecodeLastRuneInString(cut)
		if r == utf8.RuneError && size <= 1 {
			cut = cut[:len(cut)-1]
			continue
		}
		break
	}
	return cut, true
}
