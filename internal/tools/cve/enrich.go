package cve

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/epss"
	"github.com/JetManiack/mcp-cve/internal/storage"
)

// advisoryView is an OSV advisory as returned to agents.
type advisoryView struct {
	ID         string                    `json:"id"`
	Aliases    []string                  `json:"aliases,omitempty"`
	Summary    string                    `json:"summary,omitempty"`
	Details    string                    `json:"details,omitempty"`
	Published  time.Time                 `json:"published"`
	Modified   time.Time                 `json:"modified"`
	Withdrawn  *time.Time                `json:"withdrawn,omitempty"`
	Severity   string                    `json:"severity,omitempty"`
	CVSSVector string                    `json:"cvss_vector,omitempty"`
	Affected   []storage.AffectedPackage `json:"affected,omitempty"`
	References json.RawMessage           `json:"references,omitempty"`
}

func viewAdvisory(a *storage.Advisory, withDetails bool) *advisoryView {
	v := &advisoryView{ID: a.ID, Aliases: a.AliasList(), Summary: a.Summary, Published: a.Published, Modified: a.Modified,
		Withdrawn: a.Withdrawn, Severity: a.Severity, CVSSVector: a.CVSSVector, Affected: a.Affected()}
	if withDetails {
		v.Details = a.Details
		if a.RefsJSON != "" && a.RefsJSON != "null" {
			v.References = json.RawMessage(a.RefsJSON)
		}
	}
	return v
}

// exploitation is the KEV and EPSS enrichment of an issue, looked up by
// every CVE ID it is known under.
type exploitation struct {
	KnownExploited *storage.KnownExploited `json:"known_exploited,omitempty"`
	EPSS           *storage.EPSSScore      `json:"epss,omitempty"`
}

// enricher resolves KEV entries and EPSS scores for many issues at once.
type enricher struct {
	db   *gorm.DB
	epss *epss.Client
	kev  map[string]storage.KnownExploited
	sc   map[string]storage.EPSSScore
}

func newEnricher(ctx context.Context, db *gorm.DB, ep *epss.Client, ids []string) *enricher {
	cves := cveIDs(ids)
	e := &enricher{db: db, epss: ep}
	e.kev, _ = storage.KnownExploitedFor(db, cves)
	e.sc = ep.Scores(ctx, cves)
	return e
}

// of returns the enrichment for an issue known under ids; the highest EPSS
// score among its CVE aliases wins.
func (e *enricher) of(ids []string) exploitation {
	var x exploitation
	for _, id := range cveIDs(ids) {
		if k, ok := e.kev[id]; ok && x.KnownExploited == nil {
			k := k
			x.KnownExploited = &k
		}
		if s, ok := e.sc[id]; ok && (x.EPSS == nil || s.Score > x.EPSS.Score) {
			s := s
			x.EPSS = &s
		}
	}
	return x
}

func cveIDs(ids []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
