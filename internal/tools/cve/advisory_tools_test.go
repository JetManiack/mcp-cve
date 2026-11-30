package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/JetManiack/mcp-cve/internal/auth"
	"github.com/JetManiack/mcp-cve/internal/storage"
	"github.com/JetManiack/mcp-cve/internal/testutil"
)

func advisory(id, alias, fixed string, published time.Time) *storage.Advisory {
	aff, _ := json.Marshal([]storage.AffectedPackage{{Ecosystem: "PyPI", Name: "litellm", Ranges: []storage.AffectedRange{
		{Type: "ECOSYSTEM", Events: []storage.RangeEvent{{Introduced: "0"}, {Fixed: fixed}}},
	}}})
	return &storage.Advisory{ID: id, Aliases: alias, Summary: id + " summary", Published: published, Modified: published,
		Severity: "HIGH", Packages: "pypi/litellm", AffectedJSON: string(aff)}
}

func TestGetCVEResolvesAdvisoriesAndKEV(t *testing.T) {
	db := testutil.NewTestDB(t)
	now := time.Now()
	storage.UpsertCVE(db, &storage.CVE{ID: "CVE-2026-40217", Published: now, LastModified: now, Severity: "CRITICAL"})
	if err := storage.UpsertAdvisory(db, advisory("GHSA-wxxx-gvqv-xp7p", "CVE-2026-40217", "1.80.0", now)); err != nil {
		t.Fatal(err)
	}
	if err := storage.UpsertAdvisory(db, advisory("GHSA-noid-noid-noid", "", "1.81.0", now)); err != nil {
		t.Fatal(err)
	}
	if err := storage.ReplaceKnownExploited(db, []storage.KnownExploited{{CVEID: "CVE-2026-40217", DateAdded: "2026-11-18", DueDate: "2026-12-02"}}); err != nil {
		t.Fatal(err)
	}
	h := getCVEHandler(db)

	_, out, err := h(context.Background(), &mcp.CallToolRequest{}, getCVEInput{CVEID: "cve-2026-40217"})
	if err != nil || out.CVE == nil || len(out.Advisories) != 1 || out.Advisories[0].ID != "GHSA-wxxx-gvqv-xp7p" || out.KnownExploited == nil || out.KnownExploited.DueDate != "2026-12-02" {
		t.Fatalf("by CVE: %+v %v", out, err)
	}
	// An advisory ID, in any case, resolves to the advisory plus its CVE and KEV.
	_, out, err = h(context.Background(), &mcp.CallToolRequest{}, getCVEInput{CVEID: "GHSA-WXXX-GVQV-XP7P"})
	if err != nil || out.Advisory == nil || out.CVE == nil || out.KnownExploited == nil {
		t.Fatalf("by GHSA: %+v %v", out, err)
	}
	// An advisory without a CVE (not in NVD) is still found.
	_, out, err = h(context.Background(), &mcp.CallToolRequest{}, getCVEInput{CVEID: "GHSA-noid-noid-noid"})
	if err != nil || out.Advisory == nil || out.CVE != nil || out.Error != "" {
		t.Fatalf("no-CVE advisory: %+v %v", out, err)
	}
	_, out, _ = h(context.Background(), &mcp.CallToolRequest{}, getCVEInput{CVEID: "GHSA-none-none-none"})
	if out.Error == "" {
		t.Fatal("missing ID did not report an error")
	}
}

func TestGetWatchHitsVersionFilterAndRisk(t *testing.T) {
	db := testutil.NewTestDB(t)
	actor, _ := storage.CreateAgent(db, "Version Agent")
	ctx := auth.WithActorForTesting(context.Background(), actor)
	watch, _ := storage.CreateWatch(db, actor.ID, "litellm")
	now := time.Now()
	if err := storage.UpsertAdvisory(db, advisory("GHSA-old1-old1-old1", "", "1.70.0", now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := storage.UpsertAdvisory(db, advisory("GHSA-new1-new1-new1", "CVE-2026-2", "1.90.0", now)); err != nil {
		t.Fatal(err)
	}
	storage.UpsertCVE(db, &storage.CVE{ID: "CVE-2026-3", Published: now, LastModified: now})
	if err := storage.ReplaceKnownExploited(db, []storage.KnownExploited{{CVEID: "CVE-2026-2"}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"GHSA-old1-old1-old1", "GHSA-new1-new1-new1"} {
		if _, err := storage.RecordWatchHitDedup(db, watch.ID, id, "osv", nil); err != nil {
			t.Fatal(err)
		}
	}
	storage.RecordWatchHit(db, watch.ID, "CVE-2026-3")

	h := getWatchHitsHandler(db)
	no := false
	_, out, err := h(ctx, &mcp.CallToolRequest{}, getWatchHitsInput{AffectsVersion: "1.80.0", IncludeUnknown: &no})
	if err != nil || out.Total != 1 || out.Hits[0].Hit.CVEID != "GHSA-new1-new1-new1" || out.Hits[0].AffectsVersion != "yes" || out.Hits[0].KnownExploited == nil {
		t.Fatalf("filtered: %+v %v", out, err)
	}
	_, out, _ = h(ctx, &mcp.CallToolRequest{}, getWatchHitsInput{AffectsVersion: "1.80.0", Sort: "risk", MarkSeen: true})
	if out.Total != 2 || out.Hits[0].Hit.CVEID != "GHSA-new1-new1-new1" || out.Hits[1].AffectsVersion != "unknown" {
		t.Fatalf("with unknown: %+v", out)
	}
	// Only the returned hits were marked seen; the unaffected one remains.
	_, out, _ = h(ctx, &mcp.CallToolRequest{}, getWatchHitsInput{})
	if out.Total != 1 || out.Hits[0].Hit.CVEID != "GHSA-old1-old1-old1" {
		t.Fatalf("after mark_seen: %+v", out)
	}
}

func TestSearchAdvisories(t *testing.T) {
	db := testutil.NewTestDB(t)
	now := time.Now()
	if err := storage.UpsertAdvisory(db, advisory("GHSA-old1-old1-old1", "", "1.70.0", now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := storage.UpsertAdvisory(db, advisory("GHSA-new1-new1-new1", "", "1.90.0", now)); err != nil {
		t.Fatal(err)
	}
	h := searchAdvisoriesHandler(db)
	_, out, err := h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{Package: "litellm"})
	if err != nil || out.Total != 2 || out.Advisories[0].ID != "GHSA-new1-new1-new1" {
		t.Fatalf("%+v %v", out, err)
	}
	_, out, _ = h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{Package: "pypi/litellm", AffectsVersion: "1.75.0"})
	if out.Total != 1 || out.Advisories[0].ID != "GHSA-new1-new1-new1" {
		t.Fatalf("version filter: %+v", out)
	}
	_, out, _ = h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{AffectsVersion: "1.0"})
	if out.Error == "" {
		t.Fatal("affects_version without package accepted")
	}
}

func TestSearchAdvisoriesVersionFilterFillsPages(t *testing.T) {
	db := testutil.NewTestDB(t)
	now := time.Now()
	// 30 recent advisories fixed long ago, one old advisory that affects 1.95.
	for i := 0; i < 30; i++ {
		if err := storage.UpsertAdvisory(db, advisory(fmt.Sprintf("GHSA-new%d-xxxx-xxxx", i), "", "1.0.0", now.Add(-time.Duration(i)*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.UpsertAdvisory(db, advisory("GHSA-old1-old1-old1", "", "2.0.0", now.Add(-48*time.Hour))); err != nil {
		t.Fatal(err)
	}
	h := searchAdvisoriesHandler(db)
	_, out, err := h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{Package: "litellm", AffectsVersion: "1.95.0"})
	if err != nil || out.Total != 1 || out.Advisories[0].ID != "GHSA-old1-old1-old1" || out.NextCursor != "" {
		t.Fatalf("%+v %v", out, err)
	}
	// With limit 1 the cursor resumes right after the match.
	_, out, _ = h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{Package: "litellm", AffectsVersion: "0.5.0", Limit: 2})
	if out.Total != 2 || out.NextCursor == "" {
		t.Fatalf("limited: %+v", out)
	}
	_, next, _ := h(context.Background(), &mcp.CallToolRequest{}, searchAdvisoriesInput{Package: "litellm", AffectsVersion: "0.5.0", Limit: 2, Cursor: out.NextCursor})
	if next.Total != 2 || next.Advisories[0].ID == out.Advisories[1].ID {
		t.Fatalf("next page repeats or is empty: %+v", next)
	}
}
