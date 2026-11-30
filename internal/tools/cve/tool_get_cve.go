package cve

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/epss"
	"github.com/JetManiack/mcp-cve/internal/storage"
)

type getCVEInput struct {
	CVEID string `json:"cve_id" jsonschema:"Vulnerability identifier: a CVE (CVE-2024-12345) or an OSV advisory ID (GHSA-xxxx-xxxx-xxxx PYSEC-… GO-… RUSTSEC-…)"`
}

type getCVEOutput struct {
	CVE *storage.CVE `json:"cve,omitempty"`
	// Advisory is set when the ID is an OSV advisory.
	Advisory *advisoryView `json:"advisory,omitempty"`
	// Advisories are OSV records describing the same CVE, with package-level
	// affected ranges and fixed versions.
	Advisories     []*advisoryView         `json:"advisories,omitempty"`
	KnownExploited *storage.KnownExploited `json:"known_exploited,omitempty" jsonschema:"CISA KEV entry when the issue is known to be exploited"`
	EPSS           *storage.EPSSScore      `json:"epss,omitempty" jsonschema:"FIRST EPSS probability of exploitation in the next 30 days"`
	Error          string                  `json:"error,omitempty"`
}

func getCVEHandler(db *gorm.DB) mcp.ToolHandlerFor[getCVEInput, getCVEOutput] {
	return getCVEHandlerWith(db, nil)
}

func getCVEHandlerWith(db *gorm.DB, ep *epss.Client) mcp.ToolHandlerFor[getCVEInput, getCVEOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, in getCVEInput) (*mcp.CallToolResult, getCVEOutput, error) {
		id := strings.ToUpper(strings.TrimSpace(in.CVEID))
		if id == "" {
			return nil, getCVEOutput{Error: "cve_id is required"}, nil
		}
		var out getCVEOutput
		ids := []string{id}

		if strings.HasPrefix(id, "CVE-") {
			cve, err := storage.GetCVE(db, id)
			if err != nil && !errors.Is(err, storage.ErrCVENotFound) {
				return nil, getCVEOutput{}, err
			}
			out.CVE = cve
		} else {
			adv, err := storage.GetAdvisory(db, id)
			if err != nil && !errors.Is(err, storage.ErrAdvisoryNotFound) {
				return nil, getCVEOutput{}, err
			}
			if adv != nil {
				out.Advisory = viewAdvisory(adv, true)
				ids = append(ids, adv.AliasList()...)
				for _, alias := range cveIDs(adv.AliasList()) {
					if cve, err := storage.GetCVE(db, alias); err == nil {
						out.CVE = cve
						break
					}
				}
			}
		}
		// Other OSV records for the same issue (e.g. the PYSEC record of a GHSA).
		related, err := storage.AdvisoriesForAlias(db, id)
		if err != nil {
			return nil, getCVEOutput{}, err
		}
		for i := range related {
			if out.Advisory != nil && related[i].ID == out.Advisory.ID {
				continue
			}
			out.Advisories = append(out.Advisories, viewAdvisory(&related[i], false))
			ids = append(ids, related[i].AliasList()...)
		}
		if out.CVE == nil && out.Advisory == nil && len(out.Advisories) == 0 {
			return nil, getCVEOutput{Error: fmt.Sprintf("%q not found in local database; the initial sync may still be running", in.CVEID)}, nil
		}
		x := newEnricher(ctx, db, ep, ids).of(ids)
		out.KnownExploited, out.EPSS = x.KnownExploited, x.EPSS
		return nil, out, nil
	}
}
