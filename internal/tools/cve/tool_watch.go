package cve

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/auth"
	"github.com/JetManiack/mcp-cve/internal/epss"
	"github.com/JetManiack/mcp-cve/internal/storage"
	"github.com/JetManiack/mcp-cve/internal/versions"
)

// --- watch_product ---

type watchProductInput struct {
	VendorProduct string `json:"vendor_product" jsonschema:"Vendor or product to watch e.g. openssl or apache struts or litellm. NVD CVEs match it as a case-insensitive substring of the CPE vendor and product fields (openssl also matches lua-openssl). OSV advisories (GHSA PYSEC GO …) match when the product part equals the package name or a path segment of it; write ecosystem/name (pypi/litellm) to match one package exactly"`
}

type watchProductOutput struct {
	WatchID string `json:"watch_id,omitempty"`
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}

func watchProductHandler(db *gorm.DB) mcp.ToolHandlerFor[watchProductInput, watchProductOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in watchProductInput) (*mcp.CallToolResult, watchProductOutput, error) {
		actor, ok := auth.ActorFromContext(ctx)
		if !ok {
			return nil, watchProductOutput{}, fmt.Errorf("no authenticated actor in context")
		}

		watch, err := storage.CreateWatch(db, actor.ID, in.VendorProduct)
		if errors.Is(err, storage.ErrEmptyVendorProduct) {
			return nil, watchProductOutput{Error: err.Error()}, nil
		}
		if err != nil {
			return nil, watchProductOutput{}, err
		}

		out := watchProductOutput{
			WatchID: watch.ID,
			Message: fmt.Sprintf("Now watching for CVEs matching %q. Watch ID: %s", in.VendorProduct, watch.ID),
		}
		return nil, out, nil
	}
}

// --- unwatch_product ---

type unwatchProductInput struct {
	WatchID string `json:"watch_id" jsonschema:"Watch ID returned by watch_product"`
}

type unwatchProductOutput struct {
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}

func unwatchProductHandler(db *gorm.DB) mcp.ToolHandlerFor[unwatchProductInput, unwatchProductOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in unwatchProductInput) (*mcp.CallToolResult, unwatchProductOutput, error) {
		actor, ok := auth.ActorFromContext(ctx)
		if !ok {
			return nil, unwatchProductOutput{}, fmt.Errorf("no authenticated actor in context")
		}

		if in.WatchID == "" {
			return nil, unwatchProductOutput{Error: "watch_id is required"}, nil
		}

		err := storage.DeleteWatch(db, actor.ID, in.WatchID)
		if errors.Is(err, storage.ErrWatchNotFound) {
			return nil, unwatchProductOutput{Error: "watch not found or does not belong to this agent"}, nil
		}
		if err != nil {
			return nil, unwatchProductOutput{}, err
		}

		return nil, unwatchProductOutput{Message: "Watch removed."}, nil
	}
}

// --- list_watches ---

type listWatchesInput struct{}

type listWatchesOutput struct {
	Watches []storage.CVEWatch `json:"watches"`
}

func listWatchesHandler(db *gorm.DB) mcp.ToolHandlerFor[listWatchesInput, listWatchesOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in listWatchesInput) (*mcp.CallToolResult, listWatchesOutput, error) {
		actor, ok := auth.ActorFromContext(ctx)
		if !ok {
			return nil, listWatchesOutput{}, fmt.Errorf("no authenticated actor in context")
		}

		watches, err := storage.ListWatches(db, actor.ID)
		if err != nil {
			return nil, listWatchesOutput{}, err
		}
		if watches == nil {
			watches = []storage.CVEWatch{}
		}

		out := listWatchesOutput{Watches: watches}
		return nil, out, nil
	}
}

// --- get_watch_hits ---

type getWatchHitsInput struct {
	MarkSeen       bool   `json:"mark_seen,omitempty" jsonschema:"If true mark the returned hits as seen so they don't appear in future calls"`
	AffectsVersion string `json:"affects_version,omitempty" jsonschema:"Only return hits that affect this version of the watched package (e.g. 1.82.3). Checked against OSV affected ranges; NVD-only hits have no ranges and are 'unknown'"`
	IncludeUnknown *bool  `json:"include_unknown,omitempty" jsonschema:"With affects_version: also return hits whose effect on the version cannot be determined (default true)"`
	Sort           string `json:"sort,omitempty" jsonschema:"newest (default) or risk: known-exploited first then by EPSS score"`
}

type watchHitDetail struct {
	Hit      storage.CVEWatchHit `json:"hit"`
	CVE      *storage.CVE        `json:"cve,omitempty"`
	Advisory *advisoryView       `json:"advisory,omitempty"`
	// Related lists other IDs of the same issue (CVE and advisory aliases).
	Related        []string                `json:"related,omitempty"`
	KnownExploited *storage.KnownExploited `json:"known_exploited,omitempty"`
	EPSS           *storage.EPSSScore      `json:"epss,omitempty"`
	// AffectsVersion is "yes", "no" or "unknown" when affects_version was given.
	AffectsVersion string `json:"affects_version,omitempty"`
}

type getWatchHitsOutput struct {
	Hits  []watchHitDetail `json:"hits"`
	Total int              `json:"total"`
}

func getWatchHitsHandler(db *gorm.DB) mcp.ToolHandlerFor[getWatchHitsInput, getWatchHitsOutput] {
	return getWatchHitsHandlerWith(db, nil)
}

func getWatchHitsHandlerWith(db *gorm.DB, ep *epss.Client) mcp.ToolHandlerFor[getWatchHitsInput, getWatchHitsOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in getWatchHitsInput) (*mcp.CallToolResult, getWatchHitsOutput, error) {
		actor, ok := auth.ActorFromContext(ctx)
		if !ok {
			return nil, getWatchHitsOutput{}, fmt.Errorf("no authenticated actor in context")
		}
		if in.Sort != "" && in.Sort != "newest" && in.Sort != "risk" {
			return nil, getWatchHitsOutput{}, fmt.Errorf("sort must be newest or risk")
		}

		hits, err := storage.GetUnseenHits(db, actor.ID)
		if err != nil {
			return nil, getWatchHitsOutput{}, err
		}
		watches, err := storage.ListWatches(db, actor.ID)
		if err != nil {
			return nil, getWatchHitsOutput{}, err
		}
		product := map[string]string{}
		for _, w := range watches {
			product[w.ID] = watchedProduct(w.VendorProduct)
		}

		type resolved struct {
			detail     watchHitDetail
			ids        []string
			advisories []storage.Advisory
		}
		all := make([]resolved, 0, len(hits))
		var ids []string
		for _, hit := range hits {
			r := resolved{detail: watchHitDetail{Hit: hit}, ids: []string{hit.CVEID}}
			if strings.HasPrefix(hit.CVEID, "CVE-") {
				if cve, err := storage.GetCVE(db, hit.CVEID); err == nil {
					r.detail.CVE = cve
				}
			} else if adv, err := storage.GetAdvisory(db, hit.CVEID); err == nil {
				r.detail.Advisory = viewAdvisory(adv, false)
				r.advisories = append(r.advisories, *adv)
			}
			if related, err := storage.RelatedIDs(db, hit.CVEID); err == nil {
				r.detail.Related = related
				r.ids = append(r.ids, related...)
			}
			if advs, err := storage.AdvisoriesForAlias(db, hit.CVEID); err == nil {
				r.advisories = append(r.advisories, advs...)
			}
			ids = append(ids, r.ids...)
			all = append(all, r)
		}

		enrich := newEnricher(ctx, db, ep, ids)
		includeUnknown := in.IncludeUnknown == nil || *in.IncludeUnknown
		details := make([]watchHitDetail, 0, len(all))
		for _, r := range all {
			x := enrich.of(r.ids)
			r.detail.KnownExploited, r.detail.EPSS = x.KnownExploited, x.EPSS
			if in.AffectsVersion != "" {
				verdict := affects(r.advisories, product[r.detail.Hit.WatchID], in.AffectsVersion)
				r.detail.AffectsVersion = string(verdict)
				if verdict == versions.NotAffected || (verdict == versions.Unknown && !includeUnknown) {
					continue
				}
			}
			details = append(details, r.detail)
		}
		if in.Sort == "risk" {
			sort.SliceStable(details, func(i, j int) bool { return risk(details[i]) > risk(details[j]) })
		}

		if in.MarkSeen && len(details) > 0 {
			seen := make([]string, len(details))
			for i, d := range details {
				seen[i] = d.Hit.ID
			}
			if err := storage.MarkHitsSeenByID(db, actor.ID, seen); err != nil {
				return nil, getWatchHitsOutput{}, err
			}
		}
		return nil, getWatchHitsOutput{Hits: details, Total: len(details)}, nil
	}
}

// watchedProduct is the package name a watch refers to: the part after an
// "ecosystem/" prefix or the last ':' of "vendor:product".
func watchedProduct(watch string) string {
	w := strings.ToLower(strings.TrimSpace(watch))
	if eco, name, ok := strings.Cut(w, "/"); ok && !strings.Contains(eco, ".") {
		return name
	}
	if i := strings.LastIndexByte(w, ':'); i >= 0 {
		w = w[i+1:]
	}
	return strings.ReplaceAll(strings.TrimSpace(w), " ", "-")
}

// affects combines the verdicts of all advisories for an issue: any "yes"
// wins, otherwise any "no", otherwise "unknown". Only affected entries for
// the watched package count when the advisory names it.
func affects(advs []storage.Advisory, pkg, version string) versions.Verdict {
	verdict := versions.Unknown
	for i := range advs {
		affected := advs[i].Affected()
		name := ""
		for _, a := range affected {
			if strings.EqualFold(a.Name, pkg) || strings.HasSuffix(strings.ToLower(a.Name), "/"+pkg) {
				name = a.Name
				break
			}
		}
		switch versions.Check(affected, name, version) {
		case versions.Affected:
			return versions.Affected
		case versions.NotAffected:
			verdict = versions.NotAffected
		}
	}
	return verdict
}

// risk orders hits: known exploited first, then by EPSS score.
func risk(d watchHitDetail) float64 {
	r := 0.0
	if d.EPSS != nil {
		r = d.EPSS.Score
	}
	if d.KnownExploited != nil {
		r += 10
	}
	return r
}
