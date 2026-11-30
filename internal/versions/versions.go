// Package versions decides whether a package version falls into OSV affected
// ranges. Comparison is approximate and ecosystem-agnostic: versions are split
// into numeric and alphabetic segments, numbers compare numerically, and
// pre-release markers (dev, a/alpha, b/beta, rc, pre) sort before the release
// while post-release markers (post, p) sort after it. That is right for
// SemVer, Go, PEP 440 and Cargo versions in practice; exotic schemes may
// compare wrongly, so callers should treat the answer as a hint.
package versions

import (
	"strconv"
	"strings"

	"github.com/JetManiack/mcp-cve/internal/storage"
)

// Verdict is the answer to "does this advisory affect version X".
type Verdict string

const (
	Affected    Verdict = "yes"
	NotAffected Verdict = "no"
	Unknown     Verdict = "unknown"
)

// Check reports whether version is affected by any entry in affected. When
// pkg is non-empty only entries for that package name (case-insensitive) are
// considered. GIT ranges are not evaluable and yield Unknown.
func Check(affected []storage.AffectedPackage, pkg, version string) Verdict {
	version = strings.TrimSpace(version)
	if version == "" {
		return Unknown
	}
	verdict := Unknown
	for _, a := range affected {
		if pkg != "" && !strings.EqualFold(a.Name, pkg) {
			continue
		}
		for _, v := range a.Versions {
			if Compare(v, version) == 0 {
				return Affected
			}
		}
		for _, r := range a.Ranges {
			if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
				continue
			}
			if inRange(r.Events, version) {
				return Affected
			}
			verdict = NotAffected
		}
		if len(a.Ranges) == 0 && len(a.Versions) > 0 {
			verdict = NotAffected
		}
	}
	return verdict
}

// inRange evaluates OSV range events in order: a version is affected after an
// "introduced" event until a "fixed" (exclusive) or "last_affected"
// (inclusive) event.
func inRange(events []storage.RangeEvent, version string) bool {
	affected := false
	for _, e := range events {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" || Compare(version, e.Introduced) >= 0 {
				affected = true
			}
		case e.Fixed != "":
			if affected && Compare(version, e.Fixed) >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			if affected && Compare(version, e.LastAffected) > 0 {
				affected = false
			}
		case e.Limit != "":
			if affected && Compare(version, e.Limit) >= 0 {
				affected = false
			}
		}
	}
	return affected
}

// Compare returns -1, 0 or 1 as a is less than, equal to or greater than b.
func Compare(a, b string) int {
	sa, sb := segments(a), segments(b)
	for i := 0; i < len(sa) || i < len(sb); i++ {
		var x, y segment
		if i < len(sa) {
			x = sa[i]
		} else {
			x = segment{num: true}
		}
		if i < len(sb) {
			y = sb[i]
		} else {
			y = segment{num: true}
		}
		if c := x.compare(y); c != 0 {
			return c
		}
	}
	return 0
}

type segment struct {
	num  bool
	n    uint64
	text string
}

// rank orders a segment relative to a missing one (which acts as "0"):
// pre-release markers are negative, numbers and unknown words zero, and
// post-release markers positive.
func (s segment) rank() int {
	if s.num {
		return 0
	}
	switch s.text {
	case "dev":
		return -4
	case "a", "alpha":
		return -3
	case "b", "beta":
		return -2
	case "c", "rc", "pre", "preview":
		return -1
	case "post", "p", "patch":
		return 1
	}
	return 0
}

func (s segment) compare(o segment) int {
	if s.num && o.num {
		switch {
		case s.n < o.n:
			return -1
		case s.n > o.n:
			return 1
		}
		return 0
	}
	if rs, ro := s.rank(), o.rank(); rs != ro {
		if rs < ro {
			return -1
		}
		return 1
	}
	if s.num != o.num {
		// A word with neutral rank against a number: numbers sort first.
		if s.num {
			return -1
		}
		return 1
	}
	return strings.Compare(s.text, o.text)
}

func segments(v string) []segment {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i] // Build metadata does not affect precedence.
	}
	var out []segment
	i := 0
	for i < len(v) {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n, _ := strconv.ParseUint(v[i:j], 10, 64)
			out = append(out, segment{num: true, n: n})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			out = append(out, segment{text: v[i:j]})
			i = j
		default:
			i++
		}
	}
	// Trailing zero segments do not change a version: 1.2 == 1.2.0.
	for len(out) > 0 && out[len(out)-1].num && out[len(out)-1].n == 0 {
		out = out[:len(out)-1]
	}
	return out
}
