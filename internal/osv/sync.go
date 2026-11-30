package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"

	"github.com/JetManiack/mcp-cve/internal/storage"
)

// WatchNotifier is called when a newly ingested advisory matches a watch.
type WatchNotifier func(ctx context.Context, actorID string)

// Syncer keeps the advisories of a set of ecosystems up to date.
type Syncer struct {
	db          *gorm.DB
	client      *Client
	ecosystems  []string
	concurrency int
	notifier    WatchNotifier
}

// NewSyncer constructs a Syncer. concurrency bounds parallel record fetches.
func NewSyncer(db *gorm.DB, client *Client, ecosystems []string, concurrency int, notifier WatchNotifier) *Syncer {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Syncer{db: db, client: client, ecosystems: ecosystems, concurrency: concurrency, notifier: notifier}
}

// SourceName is the SourceState key of an ecosystem.
func SourceName(ecosystem string) string { return "osv:" + ecosystem }

// checkpointEvery bounds how much work a restart repeats.
const checkpointEvery = 200

// RunOnce syncs every ecosystem; one failing ecosystem does not stop the
// others. The first run is a full load; later runs fetch only records
// modified after the stored cursor.
func (s *Syncer) RunOnce(ctx context.Context) error {
	var errs []error
	for _, eco := range s.ecosystems {
		if err := s.syncEcosystem(ctx, eco); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Error("OSV sync failed", "ecosystem", eco, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", eco, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Syncer) syncEcosystem(ctx context.Context, eco string) (err error) {
	state, err := storage.GetSourceState(s.db, SourceName(eco))
	if err != nil {
		return err
	}
	now := time.Now()
	state.LastRun = &now
	defer func() {
		if err != nil {
			state.LastError = err.Error()
		} else {
			done := time.Now()
			state.LastSuccess, state.LastError = &done, ""
		}
		if serr := storage.SaveSourceState(s.db, state); serr != nil {
			slog.Warn("saving OSV source state failed", "ecosystem", eco, "error", serr)
		}
	}()

	var since time.Time
	if state.Cursor != "" {
		if since, err = time.Parse(time.RFC3339Nano, state.Cursor); err != nil {
			return fmt.Errorf("invalid cursor %q: %w", state.Cursor, err)
		}
	}
	entries, err := s.client.ModifiedSince(ctx, eco, since)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	slog.Info("OSV sync", "ecosystem", eco, "since", state.Cursor, "records", len(entries))
	watches, err := storage.ListAllWatches(s.db)
	if err != nil {
		return err
	}

	// Entries are oldest first; they are processed in chunks so the cursor
	// can move forward safely: it only ever passes records that are stored.
	for start, end := 0, 0; start < len(entries); start = end {
		end = min(start+checkpointEvery, len(entries))
		// Never split records with the same modified time across chunks: the
		// cursor is exclusive, so the rest of them would be skipped.
		for end < len(entries) && entries[end].Modified.Equal(entries[end-1].Modified) {
			end++
		}
		if err := s.ingest(ctx, eco, entries[start:end], watches); err != nil {
			return err
		}
		state.Cursor = entries[end-1].Modified.UTC().Format(time.RFC3339Nano)
		state.Items += end - start
		if err := storage.SaveSourceState(s.db, state); err != nil {
			return err
		}
		slog.Info("OSV sync progress", "ecosystem", eco, "done", end, "total", len(entries))
	}
	return nil
}

// ingest fetches and stores a chunk of records concurrently, then matches
// them against watches sequentially. A record that
// disappeared between listing and fetching is skipped; any other error fails
// the chunk so the cursor does not move past it.
func (s *Syncer) ingest(ctx context.Context, eco string, entries []Entry, watches []storage.CVEWatch) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	work := make(chan int)
	stored := make([]*storage.Advisory, len(entries))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		mu.Unlock()
	}
	for i := 0; i < s.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				e := entries[i]
				rec, err := s.client.Fetch(ctx, eco, e.ID)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err != nil {
					fail(err)
					continue
				}
				adv, err := Convert(rec)
				if err != nil {
					slog.Warn("skipping malformed OSV record", "id", e.ID, "error", err)
					continue
				}
				if err := storage.UpsertAdvisory(s.db, adv); err != nil {
					fail(err)
					continue
				}
				stored[i] = adv
			}
		}()
	}
	for i := range entries {
		select {
		case work <- i:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(work)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Match only after the whole chunk is stored, in order: aliases between
	// records of one chunk (a GHSA and its PYSEC twin) are then known, so the
	// same issue produces one hit.
	for _, adv := range stored {
		if adv != nil {
			s.matchWatches(ctx, adv, watches)
		}
	}
	return nil
}

// matchWatches records hits for watches that match the advisory's packages,
// skipping advisories published before the watch existed and issues the
// watch already has a hit for under another ID (e.g. the aliased CVE).
func (s *Syncer) matchWatches(ctx context.Context, adv *storage.Advisory, watches []storage.CVEWatch) {
	if adv.Withdrawn != nil || len(watches) == 0 {
		return
	}
	pkgs := strings.Fields(adv.Packages)
	var related []string
	for _, w := range watches {
		if adv.Published.Before(w.CreatedAt) || !MatchesWatch(w.VendorProduct, pkgs) {
			continue
		}
		if related == nil {
			var err error
			if related, err = storage.RelatedIDs(s.db, adv.ID); err != nil {
				slog.Warn("resolving advisory aliases failed", "id", adv.ID, "error", err)
				return
			}
		}
		created, err := storage.RecordWatchHitDedup(s.db, w.ID, adv.ID, "osv", related)
		if err != nil {
			slog.Warn("failed to record watch hit", "watch_id", w.ID, "id", adv.ID, "error", err)
			continue
		}
		if created && s.notifier != nil {
			s.notifier(ctx, w.ActorID)
		}
	}
}

// MatchesWatch reports whether a watch string matches any package
// ("ecosystem/name", lowercased). A watch written as "ecosystem/name"
// (e.g. "pypi/litellm") must match exactly. Otherwise the product part (after
// the last ':' of a CPE-style "vendor:product", spaces as '-') must equal the
// package name or one of its '/'-separated segments, so "litellm" matches
// pypi/litellm and "gin" matches go/github.com/gin-gonic/gin, but "redis"
// does not match pypi/types-redis.
func MatchesWatch(watch string, pkgs []string) bool {
	w := strings.ToLower(strings.TrimSpace(watch))
	if w == "" {
		return false
	}
	if eco, name, ok := strings.Cut(w, "/"); ok && !strings.Contains(eco, ".") {
		for _, p := range pkgs {
			if p == eco+"/"+name {
				return true
			}
		}
		return false
	}
	if i := strings.LastIndexByte(w, ':'); i >= 0 {
		w = w[i+1:]
	}
	w = strings.ReplaceAll(strings.TrimSpace(w), " ", "-")
	if w == "" {
		return false
	}
	for _, p := range pkgs {
		_, name, ok := strings.Cut(p, "/")
		if !ok {
			continue
		}
		if name == w {
			return true
		}
		for _, seg := range strings.Split(name, "/") {
			if seg == w {
				return true
			}
		}
	}
	return false
}

// maxExplicitVersions bounds the explicit version list kept per package; it
// is only stored when the entry has no evaluable range.
const maxExplicitVersions = 200

// Convert maps an OSV record to a storage.Advisory.
func Convert(rec *Record) (*storage.Advisory, error) {
	if rec.ID == "" || len(rec.ID) > 64 {
		return nil, errors.New("missing or oversized id")
	}
	published := rec.Published
	if published.IsZero() {
		published = rec.Modified
	}
	adv := &storage.Advisory{
		ID:        rec.ID,
		Aliases:   strings.Join(rec.Aliases, " "),
		Summary:   truncate(rec.Summary, 1000),
		Details:   truncate(rec.Details, 8000),
		Published: published,
		Modified:  rec.Modified,
		Withdrawn: rec.Withdrawn,
	}
	for _, sev := range rec.Severity {
		if strings.HasPrefix(sev.Type, "CVSS_V3") || (adv.CVSSVector == "" && strings.HasPrefix(sev.Type, "CVSS_")) {
			adv.CVSSVector = truncate(sev.Score, 255)
		}
	}
	if sev, ok := rec.DatabaseSpecific["severity"].(string); ok {
		adv.Severity = normalizeSeverity(sev)
	}
	var affected []storage.AffectedPackage
	seen := map[string]bool{}
	var pkgs []string
	for _, a := range rec.Affected {
		key := strings.ToLower(a.Package.Ecosystem + "/" + a.Package.Name)
		if a.Package.Name != "" && !seen[key] {
			seen[key] = true
			pkgs = append(pkgs, key)
		}
		ap := storage.AffectedPackage{Ecosystem: a.Package.Ecosystem, Name: a.Package.Name}
		evaluable := false
		for _, r := range a.Ranges {
			ar := storage.AffectedRange{Type: r.Type}
			for _, e := range r.Events {
				ar.Events = append(ar.Events, storage.RangeEvent{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected, Limit: e.Limit})
			}
			evaluable = evaluable || r.Type == "SEMVER" || r.Type == "ECOSYSTEM"
			ap.Ranges = append(ap.Ranges, ar)
		}
		if !evaluable && len(a.Versions) > 0 {
			ap.Versions = a.Versions[:min(len(a.Versions), maxExplicitVersions)]
		}
		affected = append(affected, ap)
	}
	adv.Packages = strings.Join(pkgs, " ")
	if data, err := json.Marshal(affected); err == nil {
		adv.AffectedJSON = string(data)
	}
	type ref struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	var refs []ref
	for _, r := range rec.References {
		if len(refs) == 20 {
			break
		}
		refs = append(refs, ref{Type: r.Type, URL: r.URL})
	}
	if data, err := json.Marshal(refs); err == nil {
		adv.RefsJSON = string(data)
	}
	return adv, nil
}

func normalizeSeverity(s string) string {
	switch s = strings.ToUpper(strings.TrimSpace(s)); s {
	case "CRITICAL", "HIGH", "LOW", "NONE":
		return s
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := s[:n]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}
