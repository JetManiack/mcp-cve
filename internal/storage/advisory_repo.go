package storage

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrAdvisoryNotFound = errors.New("advisory not found")

// AffectedPackage is one OSV "affected" entry, reduced to what matching and
// version checks need.
type AffectedPackage struct {
	Ecosystem string          `json:"ecosystem"`
	Name      string          `json:"name"`
	Ranges    []AffectedRange `json:"ranges,omitempty"`
	// Versions lists explicitly affected versions. It is kept only when the
	// entry has no evaluable range, and is bounded.
	Versions []string `json:"versions,omitempty"`
}

// AffectedRange is an OSV range: ordered events of one type (SEMVER,
// ECOSYSTEM or GIT).
type AffectedRange struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events"`
}

// RangeEvent is one OSV range event; exactly one field is set.
type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Affected decodes AffectedJSON.
func (a *Advisory) Affected() []AffectedPackage {
	var out []AffectedPackage
	if a.AffectedJSON != "" {
		_ = json.Unmarshal([]byte(a.AffectedJSON), &out)
	}
	return out
}

// AliasList returns Aliases as a slice.
func (a *Advisory) AliasList() []string { return strings.Fields(a.Aliases) }

// UpsertAdvisory inserts or updates an advisory and replaces its alias rows.
func UpsertAdvisory(db *gorm.DB, adv *Advisory) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"aliases", "summary", "details", "published", "modified", "withdrawn",
				"severity", "cvss_vector", "packages", "affected_json", "refs_json", "updated_at",
			}),
		}).Create(adv).Error; err != nil {
			return err
		}
		if err := tx.Where("advisory_id = ?", adv.ID).Delete(&AdvisoryAlias{}).Error; err != nil {
			return err
		}
		self := strings.ToUpper(adv.ID)
		rows := []AdvisoryAlias{{AdvisoryID: adv.ID, Alias: self}}
		seen := map[string]bool{self: true}
		for _, alias := range adv.AliasList() {
			alias = strings.ToUpper(alias)
			if seen[alias] || len(alias) > 64 {
				continue
			}
			seen[alias] = true
			rows = append(rows, AdvisoryAlias{AdvisoryID: adv.ID, Alias: alias})
		}
		return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
	})
}

// GetAdvisory returns an advisory by its own ID, case-insensitively (GHSA IDs
// are canonically lower case after the prefix, but agents write them either
// way).
func GetAdvisory(db *gorm.DB, id string) (*Advisory, error) {
	up := strings.ToUpper(strings.TrimSpace(id))
	var adv Advisory
	err := db.Where("id IN (SELECT advisory_id FROM advisory_aliases WHERE alias = ?) AND UPPER(id) = ?", up, up).
		First(&adv).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrAdvisoryNotFound
	}
	if err != nil {
		return nil, err
	}
	return &adv, nil
}

// AdvisoriesForAlias returns advisories that list alias (e.g. a CVE ID) among
// their aliases, excluding an advisory whose own ID is alias.
func AdvisoriesForAlias(db *gorm.DB, alias string) ([]Advisory, error) {
	alias = strings.ToUpper(strings.TrimSpace(alias))
	var advs []Advisory
	err := db.Where("id IN (SELECT advisory_id FROM advisory_aliases WHERE alias = ?) AND UPPER(id) <> ?", alias, alias).
		Order("id").Find(&advs).Error
	return advs, err
}

// RelatedIDs returns every ID known to describe the same issue as id: the
// stored advisories that mention it (canonical IDs) and their other aliases
// (upper case). id itself is not included.
func RelatedIDs(db *gorm.DB, id string) ([]string, error) {
	up := strings.ToUpper(strings.TrimSpace(id))
	var rows []AdvisoryAlias
	err := db.Where("advisory_id IN (SELECT advisory_id FROM advisory_aliases WHERE alias = ?)", up).
		Order("advisory_id, alias").Find(&rows).Error
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{up: true}
	var out []string
	add := func(v string) {
		if k := strings.ToUpper(v); !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	for _, r := range rows {
		add(r.AdvisoryID)
	}
	for _, r := range rows {
		add(r.Alias)
	}
	return out, nil
}

// AdvisoryFilter selects and pages advisories.
type AdvisoryFilter struct {
	Package   string // substring of "ecosystem/name" (lowercased)
	Ecosystem string // exact ecosystem, case-insensitive
	Query     string // keyword in summary or details
	Severity  string
	Since     *time.Time
	Limit     int
	Cursor    string // ID of the last row of the previous page
}

// SearchAdvisories returns a page of advisories, newest-published first.
// Withdrawn advisories are excluded.
func SearchAdvisories(db *gorm.DB, f AdvisoryFilter) ([]Advisory, string, error) {
	limit := f.Limit
	if limit <= 0 || limit > MaxCVEPageSize {
		limit = DefaultCVEPageSize
	}
	q := db.Model(&Advisory{}).Where("withdrawn IS NULL")
	if f.Package != "" {
		q = q.Where("packages LIKE ?", "%"+strings.ToLower(f.Package)+"%")
	}
	if f.Ecosystem != "" {
		q = q.Where("packages LIKE ?", "%"+strings.ToLower(f.Ecosystem)+"/%")
	}
	if f.Query != "" {
		kw := "%" + strings.ToLower(f.Query) + "%"
		q = q.Where("LOWER(summary) LIKE ? OR LOWER(details) LIKE ?", kw, kw)
	}
	if f.Severity != "" {
		q = q.Where("severity = ?", strings.ToUpper(f.Severity))
	}
	if f.Since != nil {
		q = q.Where("published >= ?", *f.Since)
	}
	if f.Cursor != "" {
		var after Advisory
		err := db.First(&after, "id = ?", f.Cursor).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, "", ErrUnknownCursor
		}
		if err != nil {
			return nil, "", err
		}
		q = q.Where("(published < ?) OR (published = ? AND id < ?)", after.Published, after.Published, after.ID)
	}
	var advs []Advisory
	if err := q.Order("published DESC, id DESC").Limit(limit).Find(&advs).Error; err != nil {
		return nil, "", err
	}
	next := ""
	if len(advs) == limit {
		next = advs[len(advs)-1].ID
	}
	return advs, next, nil
}

// CountAdvisories returns the number of stored advisories.
func CountAdvisories(db *gorm.DB) (int64, error) {
	var n int64
	err := db.Model(&Advisory{}).Count(&n).Error
	return n, err
}

// ReplaceKnownExploited upserts the full KEV catalog and deletes entries that
// are no longer in it.
func ReplaceKnownExploited(db *gorm.DB, entries []KnownExploited) error {
	if len(entries) == 0 {
		return errors.New("refusing to replace KEV catalog with an empty list")
	}
	now := time.Now()
	return db.Transaction(func(tx *gorm.DB) error {
		for i := range entries {
			entries[i].UpdatedAt = now
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "cve_id"}},
			UpdateAll: true,
		}).CreateInBatches(entries, 200).Error; err != nil {
			return err
		}
		return tx.Where("updated_at < ?", now).Delete(&KnownExploited{}).Error
	})
}

// KnownExploitedFor returns KEV entries for the given CVE IDs, keyed by ID.
func KnownExploitedFor(db *gorm.DB, cveIDs []string) (map[string]KnownExploited, error) {
	out := map[string]KnownExploited{}
	if len(cveIDs) == 0 {
		return out, nil
	}
	var rows []KnownExploited
	if err := db.Where("cve_id IN ?", cveIDs).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.CVEID] = r
	}
	return out, nil
}

// CachedEPSS returns cached scores fetched after notBefore, keyed by CVE ID.
func CachedEPSS(db *gorm.DB, cveIDs []string, notBefore time.Time) (map[string]EPSSScore, error) {
	out := map[string]EPSSScore{}
	if len(cveIDs) == 0 {
		return out, nil
	}
	var rows []EPSSScore
	if err := db.Where("cve_id IN ? AND fetched_at >= ?", cveIDs, notBefore).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.CVEID] = r
	}
	return out, nil
}

// SaveEPSS upserts scores into the cache.
func SaveEPSS(db *gorm.DB, scores []EPSSScore) error {
	if len(scores) == 0 {
		return nil
	}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "cve_id"}},
		UpdateAll: true,
	}).Create(&scores).Error
}

// GetSourceState returns the state row for source, or a zero value.
func GetSourceState(db *gorm.DB, source string) (*SourceState, error) {
	var st SourceState
	err := db.First(&st, "source = ?", source).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return &SourceState{Source: source}, nil
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveSourceState upserts a source state row.
func SaveSourceState(db *gorm.DB, st *SourceState) error {
	st.UpdatedAt = time.Now()
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "source"}},
		UpdateAll: true,
	}).Create(st).Error
}

// ListSourceStates returns all source state rows ordered by source.
func ListSourceStates(db *gorm.DB) ([]SourceState, error) {
	var rows []SourceState
	err := db.Order("source").Find(&rows).Error
	return rows, err
}
