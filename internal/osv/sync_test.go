package osv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JetManiack/mcp-cve/internal/storage"
	"github.com/JetManiack/mcp-cve/internal/testutil"
)

const ghsa = `{"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-11-20T10:00:00Z","published":"2026-11-20T09:00:00Z",
"aliases":["CVE-2026-1111"],"summary":"RCE in litellm proxy","details":"details",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.80.0"}]}]}],
"references":[{"type":"ADVISORY","url":"https://example.invalid/a"}],"database_specific":{"severity":"CRITICAL"}}`

const pysec = `{"id":"PYSEC-2026-1","modified":"2026-11-21T10:00:00Z","published":"2026-11-21T09:00:00Z",
"aliases":["CVE-2026-1111","GHSA-aaaa-bbbb-cccc"],"summary":"same issue",
"affected":[{"package":{"ecosystem":"PyPI","name":"litellm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.80.0"}]}]}]}`

// bucket serves a fake OSV bucket for the PyPI ecosystem.
type bucket struct {
	index   []string // modified_id.csv lines, newest first
	records map[string]string
	fail    atomic.Bool
	fetched atomic.Int32
}

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/PyPI/modified_id.csv":
		_, _ = fmt.Fprint(w, strings.Join(b.index, "\n")+"\n")
	case strings.HasPrefix(r.URL.Path, "/PyPI/"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/PyPI/"), ".json")
		if b.fail.Load() && id == "PYSEC-2026-1" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		rec, ok := b.records[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		b.fetched.Add(1)
		_, _ = fmt.Fprint(w, rec)
	default:
		http.NotFound(w, r)
	}
}

func newBucket() *bucket {
	return &bucket{
		index: []string{
			"2026-11-21T10:00:00Z,PYSEC-2026-1",
			"2026-11-20T12:00:00Z,MAL-2026-9",
			"2026-11-20T10:00:00Z,GHSA-aaaa-bbbb-cccc",
			"2026-11-19T10:00:00Z,GHSA-gone-gone-gone",
		},
		records: map[string]string{"GHSA-aaaa-bbbb-cccc": ghsa, "PYSEC-2026-1": pysec, "MAL-2026-9": `{"id":"MAL-2026-9"}`},
	}
}

func TestSyncIngestsResumesAndDedupesHits(t *testing.T) {
	db := testutil.NewTestDB(t)
	actor, _ := storage.CreateAgent(db, "osv agent")
	watch, _ := storage.CreateWatch(db, actor.ID, "litellm")
	// The watch predates both advisories.
	db.Model(&storage.CVEWatch{}).Where("id = ?", watch.ID).Update("created_at", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))

	b := newBucket()
	srv := httptest.NewServer(b)
	defer srv.Close()
	client := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	var notified atomic.Int32
	s := NewSyncer(db, client, []string{"PyPI"}, 2, func(context.Context, string) { notified.Add(1) })

	// First run fails on one record of the chunk: the cursor must not move
	// past it, and the error is recorded.
	b.fail.Store(true)
	if err := s.RunOnce(context.Background()); err == nil {
		t.Fatal("expected failure")
	}
	st, _ := storage.GetSourceState(db, "osv:PyPI")
	if st.LastError == "" || st.Cursor != "" {
		t.Fatalf("state %+v", st)
	}

	b.fail.Store(false)
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, _ = storage.GetSourceState(db, "osv:PyPI")
	if st.Cursor != "2026-11-21T10:00:00Z" || st.LastError != "" || st.LastSuccess == nil {
		t.Fatalf("state %+v", st)
	}

	if _, err := storage.GetAdvisory(db, "MAL-2026-9"); err == nil {
		t.Fatal("MAL record ingested")
	}
	adv, err := storage.GetAdvisory(db, "GHSA-aaaa-bbbb-cccc")
	if err != nil || adv.Severity != "CRITICAL" || adv.Packages != "pypi/litellm" || !strings.Contains(adv.CVSSVector, "CVSS:3.1") {
		t.Fatalf("advisory %+v %v", adv, err)
	}
	if got := adv.Affected(); len(got) != 1 || got[0].Ranges[0].Events[1].Fixed != "1.80.0" {
		t.Fatalf("affected %+v", got)
	}

	// Both advisories describe the same issue: one hit only.
	var hits []storage.CVEWatchHit
	db.Find(&hits)
	if len(hits) != 1 || hits[0].CVEID != "GHSA-aaaa-bbbb-cccc" || hits[0].Source != "osv" {
		t.Fatalf("hits %+v", hits)
	}
	if notified.Load() != 1 {
		t.Fatalf("notified %d", notified.Load())
	}

	// A later NVD record for the aliased CVE does not add a second hit.
	related, _ := storage.RelatedIDs(db, "CVE-2026-1111")
	if created, _ := storage.RecordWatchHitDedup(db, watch.ID, "CVE-2026-1111", "nvd", related); created {
		t.Fatal("CVE hit duplicated the advisory hit")
	}

	// Nothing new: no fetches.
	before := b.fetched.Load()
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b.fetched.Load() != before {
		t.Fatal("unchanged index refetched records")
	}
}

func TestMatchesWatch(t *testing.T) {
	pkgs := []string{"pypi/litellm", "go/github.com/gin-gonic/gin", "pypi/types-redis"}
	cases := map[string]bool{
		"litellm":         true,
		"LiteLLM":         true,
		"berriai:litellm": true,
		"pypi/litellm":    true,
		"npm/litellm":     false,
		"gin":             true,
		"redis":           false,
		"types redis":     true,
		"lite":            false,
		"":                false,
	}
	for watch, want := range cases {
		if got := MatchesWatch(watch, pkgs); got != want {
			t.Errorf("MatchesWatch(%q) = %v, want %v", watch, got, want)
		}
	}
}
