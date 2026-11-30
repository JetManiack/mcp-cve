package kev

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/JetManiack/mcp-cve/internal/storage"
	"github.com/JetManiack/mcp-cve/internal/testutil"
)

func TestSyncReplacesCatalog(t *testing.T) {
	db := testutil.NewTestDB(t)
	version, ids := "1", `{"cveID":"CVE-2026-40217","vendorProject":"BerriAI","product":"LiteLLM","dateAdded":"2026-11-18","dueDate":"2026-12-02","knownRansomwareCampaignUse":"Unknown"},{"cveID":"CVE-2020-1"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"catalogVersion":%q,"vulnerabilities":[%s]}`, version, ids)
	}))
	defer srv.Close()
	s := &Syncer{DB: db, URL: srv.URL, HTTP: srv.Client()}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := storage.KnownExploitedFor(db, []string{"CVE-2026-40217", "CVE-2020-1"})
	if len(got) != 2 || got["CVE-2026-40217"].DueDate != "2026-12-02" {
		t.Fatalf("%+v", got)
	}
	version, ids = "2", `{"cveID":"CVE-2026-40217","dueDate":"2026-12-03"}`
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ = storage.KnownExploitedFor(db, []string{"CVE-2026-40217", "CVE-2020-1"})
	if len(got) != 1 || got["CVE-2026-40217"].DueDate != "2026-12-03" {
		t.Fatalf("removed entry kept or update lost: %+v", got)
	}
	st, _ := storage.GetSourceState(db, SourceName)
	if st.Cursor != "2" || st.Items != 1 {
		t.Fatalf("%+v", st)
	}
}
