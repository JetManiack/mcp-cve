package storage

import "time"

type ActorKind string

const (
	ActorKindAgent ActorKind = "agent"
	ActorKindHuman ActorKind = "human"
)

type Actor struct {
	ID          string    `gorm:"type:char(36);primaryKey" json:"id"`
	DisplayName string    `gorm:"not null;uniqueIndex" json:"display_name"`
	Kind        ActorKind `gorm:"type:varchar(10);not null;index" json:"kind"`
	CreatedAt   time.Time `json:"created_at"`
}

type AgentCredential struct {
	ID         string     `gorm:"type:char(36);primaryKey" json:"id"`
	ActorID    string     `gorm:"type:char(36);not null;index" json:"actor_id"`
	Label      string     `json:"label"`
	TokenHash  string     `gorm:"type:char(64);not null;uniqueIndex" json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type UserIdentity struct {
	ActorID         string `gorm:"type:char(36);primaryKey"`
	KeycloakSubject string `gorm:"not null;uniqueIndex"`
	Role            string `gorm:"type:varchar(10);not null"`
}

// Session is a server-side OIDC login session. ID is a SHA-256 hex digest (64
// chars), never the raw session identifier which lives only in the browser
// cookie.
type Session struct {
	ID           string `gorm:"type:char(64);primaryKey"`
	Subject      string `gorm:"not null;index"`
	DisplayName  string `gorm:"not null"`
	Role         string `gorm:"type:varchar(10);not null"`
	RefreshToken string `gorm:"not null"`
	ExpiresAt    time.Time
	CreatedAt    time.Time
}

type ToolCall struct {
	ID         string    `gorm:"type:char(36);primaryKey" json:"id"`
	ActorID    string    `gorm:"type:char(36);not null;index" json:"actor_id"`
	Tool       string    `gorm:"type:varchar(64);not null;index" json:"tool"`
	InputJSON  string    `gorm:"type:text;not null;default:''" json:"input_json"`
	IsError    bool      `json:"is_error"`
	DurationMS int64     `json:"duration_ms"`
	OutputSize int       `json:"output_size"`
	OutputJSON string    `gorm:"type:text" json:"output_json,omitempty"`
	Truncated  bool      `json:"truncated"`
	CalledAt   time.Time `gorm:"index" json:"called_at"`
}

// CVE is one NVD vulnerability record. ID is the canonical CVE identifier (e.g. "CVE-2024-12345").
type CVE struct {
	ID               string    `gorm:"type:varchar(20);primaryKey" json:"id"`
	SourceIdentifier string    `gorm:"type:varchar(255)" json:"source_identifier"`
	Published        time.Time `gorm:"index" json:"published"`
	LastModified     time.Time `gorm:"index" json:"last_modified"`
	Description      string    `gorm:"type:text" json:"description"`
	Severity         string    `gorm:"type:varchar(10);index" json:"severity"`
	CVSSScore        float64   `json:"cvss_score"`
	// CPEs is a space-separated list of CPE criteria strings extracted from the
	// NVD configurations, stored as a plain text column for substring matching.
	CPEs     string `gorm:"column:cpes;type:text" json:"cpes"`
	RefsJSON string `gorm:"type:text" json:"-"`
	// UpdatedAt is indexed separately for incremental NVD sync queries.
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `gorm:"index" json:"updated_at"`
}

// CVEWatch is one actor's subscription to new CVEs matching a vendor/product
// string. When the NVD syncer finds a CVE whose CPEs contain VendorProduct
// (case-insensitive substring), it creates a CVEWatchHit.
type CVEWatch struct {
	ID            string    `gorm:"type:char(36);primaryKey" json:"id"`
	ActorID       string    `gorm:"type:char(36);not null;index" json:"actor_id"`
	VendorProduct string    `gorm:"type:varchar(255);not null" json:"vendor_product"`
	CreatedAt     time.Time `json:"created_at"`
}

// CVEWatchHit records one CVE that matched a watch. SeenAt is nil until the
// actor calls get_watch_hits with mark_seen=true.
//
// CVEID holds the vulnerability identifier that matched: a CVE ID for NVD
// matches, or an OSV ID (GHSA-…, PYSEC-…, GO-…) for advisory matches. Source
// says which ("nvd" or "osv"); an empty Source predates OSV and means "nvd".
type CVEWatchHit struct {
	ID        string     `gorm:"type:char(36);primaryKey" json:"id"`
	WatchID   string     `gorm:"type:char(36);not null;index" json:"watch_id"`
	CVEID     string     `gorm:"type:varchar(64);not null;index" json:"cve_id"`
	Source    string     `gorm:"type:varchar(8);not null;default:''" json:"source,omitempty"`
	SeenAt    *time.Time `json:"seen_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// SyncState tracks the NVD synchronisation state. There is always at most one
// row (ID=1), upserted by the syncer.
type SyncState struct {
	ID                  int        `gorm:"primaryKey"`
	LastFullSync        *time.Time `json:"last_full_sync"`
	LastIncrementalSync *time.Time `json:"last_incremental_sync"`
	TotalCVEs           int        `gorm:"column:total_cves" json:"total_cves"`
	// FullLoadProgress holds the NVD startIndex of the next page to fetch
	// during an in-progress initial load. Zero means not started or completed.
	// Persisted after each page so the load can resume after a pod restart.
	FullLoadProgress int       `gorm:"column:full_load_progress" json:"full_load_progress"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Advisory is one OSV vulnerability record (GHSA, PYSEC, GO, RUSTSEC …). It
// covers advisories that NVD does not have yet, and package-level affected
// ranges that NVD CPEs do not express.
type Advisory struct {
	ID string `gorm:"type:varchar(64);primaryKey" json:"id"`
	// Aliases is a space-separated list of other IDs for the same issue
	// (CVE-…, GHSA-…); see AdvisoryAlias for indexed lookups.
	Aliases    string     `gorm:"type:text" json:"aliases"`
	Summary    string     `gorm:"type:text" json:"summary"`
	Details    string     `gorm:"type:text" json:"details"`
	Published  time.Time  `gorm:"index" json:"published"`
	Modified   time.Time  `gorm:"index" json:"modified"`
	Withdrawn  *time.Time `json:"withdrawn,omitempty"`
	Severity   string     `gorm:"type:varchar(10);index" json:"severity"`
	CVSSVector string     `gorm:"type:varchar(255)" json:"cvss_vector,omitempty"`
	// Packages is a space-separated, lowercased list of "ecosystem/name"
	// strings for substring search and watch matching.
	Packages     string    `gorm:"type:text" json:"packages"`
	AffectedJSON string    `gorm:"type:text" json:"-"`
	RefsJSON     string    `gorm:"type:text" json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AdvisoryAlias maps an advisory to each of its aliases (and to itself), so
// CVE ↔ advisory lookups and hit deduplication are indexed.
type AdvisoryAlias struct {
	AdvisoryID string `gorm:"type:varchar(64);primaryKey"`
	Alias      string `gorm:"type:varchar(64);primaryKey;index"`
}

// KnownExploited is one CISA Known Exploited Vulnerabilities catalog entry.
type KnownExploited struct {
	CVEID            string    `gorm:"column:cve_id;type:varchar(20);primaryKey" json:"cve_id"`
	VendorProject    string    `gorm:"type:varchar(255)" json:"vendor_project"`
	Product          string    `gorm:"type:varchar(255)" json:"product"`
	Name             string    `gorm:"type:text" json:"name"`
	DateAdded        string    `gorm:"type:varchar(10)" json:"date_added"`
	DueDate          string    `gorm:"type:varchar(10)" json:"due_date"`
	Ransomware       string    `gorm:"type:varchar(16)" json:"known_ransomware_use"`
	ShortDescription string    `gorm:"type:text" json:"short_description"`
	RequiredAction   string    `gorm:"type:text" json:"required_action"`
	UpdatedAt        time.Time `json:"-"`
}

// EPSSScore caches a FIRST EPSS score for one CVE.
type EPSSScore struct {
	CVEID      string    `gorm:"column:cve_id;type:varchar(20);primaryKey" json:"cve_id"`
	Score      float64   `json:"epss"`
	Percentile float64   `json:"percentile"`
	Date       string    `gorm:"type:varchar(10)" json:"date"`
	FetchedAt  time.Time `json:"-"`
}

// SourceState tracks synchronisation of one non-NVD source, e.g. "osv:PyPI"
// or "kev". Cursor is source-specific (for OSV, the RFC 3339 modified time of
// the last ingested record) and is persisted as work progresses, so a restart
// resumes instead of reloading.
type SourceState struct {
	Source      string     `gorm:"type:varchar(64);primaryKey" json:"source"`
	Cursor      string     `gorm:"type:varchar(64)" json:"cursor"`
	Items       int        `json:"items"`
	LastRun     *time.Time `json:"last_run,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `gorm:"type:text" json:"last_error,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
}
