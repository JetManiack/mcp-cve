package storage

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// hitMu serialises hit deduplication within the process.
var hitMu sync.Mutex

var (
	ErrWatchNotFound      = errors.New("watch not found")
	ErrWatchAlreadyExists = errors.New("watch for this vendor/product already exists")
	ErrEmptyVendorProduct = errors.New("vendor_product must not be empty")
)

func CreateWatch(db *gorm.DB, actorID, vendorProduct string) (*CVEWatch, error) {
	if strings.TrimSpace(vendorProduct) == "" {
		return nil, ErrEmptyVendorProduct
	}

	watch := &CVEWatch{
		ID:            uuid.NewString(),
		ActorID:       actorID,
		VendorProduct: vendorProduct,
	}
	if err := db.Create(watch).Error; err != nil {
		return nil, err
	}
	return watch, nil
}

func DeleteWatch(db *gorm.DB, actorID, watchID string) error {
	result := db.Where("id = ? AND actor_id = ?", watchID, actorID).Delete(&CVEWatch{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrWatchNotFound
	}
	return nil
}

func ListWatches(db *gorm.DB, actorID string) ([]CVEWatch, error) {
	var watches []CVEWatch
	if err := db.Where("actor_id = ?", actorID).Order("created_at").Find(&watches).Error; err != nil {
		return nil, err
	}
	return watches, nil
}

// ListAllWatches returns all watches across all actors, used by the NVD syncer
// to match new CVEs against active subscriptions.
func ListAllWatches(db *gorm.DB) ([]CVEWatch, error) {
	var watches []CVEWatch
	if err := db.Find(&watches).Error; err != nil {
		return nil, err
	}
	return watches, nil
}

// RecordWatchHit creates a CVEWatchHit linking watchID to cveID. It is a
// no-op if the hit already exists (the syncer may re-process the same CVE on
// an incremental sync).
func RecordWatchHit(db *gorm.DB, watchID, cveID string) error {
	_, err := RecordWatchHitDedup(db, watchID, cveID, "nvd", nil)
	return err
}

// RecordWatchHitDedup records a hit for id unless the watch already has a hit
// for id or for any of related (other IDs of the same issue, e.g. the CVE an
// advisory aliases). It reports whether a new hit was created.
func RecordWatchHitDedup(db *gorm.DB, watchID, id, source string, related []string) (bool, error) {
	// The NVD and OSV syncers run concurrently; the check and the insert must
	// not interleave or one issue gets a hit from each.
	hitMu.Lock()
	defer hitMu.Unlock()
	ids := []string{strings.ToUpper(id)}
	for _, r := range related {
		ids = append(ids, strings.ToUpper(r))
	}
	var n int64
	if err := db.Model(&CVEWatchHit{}).Where("watch_id = ? AND UPPER(cve_id) IN ?", watchID, ids).Count(&n).Error; err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	hit := &CVEWatchHit{
		ID:      uuid.NewString(),
		WatchID: watchID,
		CVEID:   id,
		Source:  source,
	}
	if err := db.Create(hit).Error; err != nil {
		return false, err
	}
	return true, nil
}

// MarkHitsSeenByID sets SeenAt on the given hits, limited to actorID's watches.
func MarkHitsSeenByID(db *gorm.DB, actorID string, hitIDs []string) error {
	if len(hitIDs) == 0 {
		return nil
	}
	return db.
		Model(&CVEWatchHit{}).
		Where("id IN ? AND watch_id IN (SELECT id FROM cve_watches WHERE actor_id = ?) AND seen_at IS NULL", hitIDs, actorID).
		Update("seen_at", time.Now()).Error
}

// GetUnseenHits returns all unseen CVEWatchHit rows for actorID (via their
// CVEWatch.ActorID). Non-destructive: nothing is marked seen here.
func GetUnseenHits(db *gorm.DB, actorID string) ([]CVEWatchHit, error) {
	var hits []CVEWatchHit
	err := db.
		Joins("JOIN cve_watches ON cve_watches.id = cve_watch_hits.watch_id").
		Where("cve_watches.actor_id = ? AND cve_watch_hits.seen_at IS NULL", actorID).
		Order("cve_watch_hits.created_at DESC").
		Find(&hits).Error
	return hits, err
}

// GetAllHits returns all CVEWatchHit rows (seen and unseen) for actorID.
func GetAllHits(db *gorm.DB, actorID string) ([]CVEWatchHit, error) {
	var hits []CVEWatchHit
	err := db.
		Joins("JOIN cve_watches ON cve_watches.id = cve_watch_hits.watch_id").
		Where("cve_watches.actor_id = ?", actorID).
		Order("cve_watch_hits.created_at DESC").
		Find(&hits).Error
	return hits, err
}

// MarkHitsSeen sets SeenAt on all unseen hits belonging to actorID.
// Uses a subquery instead of a JOIN so it works on both SQLite and Postgres
// (SQLite does not support JOIN in UPDATE).
func MarkHitsSeen(db *gorm.DB, actorID string) error {
	now := time.Now()
	return db.
		Model(&CVEWatchHit{}).
		Where("watch_id IN (SELECT id FROM cve_watches WHERE actor_id = ?) AND seen_at IS NULL", actorID).
		Update("seen_at", now).Error
}
