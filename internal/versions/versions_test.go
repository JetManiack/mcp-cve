package versions

import (
	"testing"

	"github.com/JetManiack/mcp-cve/internal/storage"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"v1.10.0", "1.9.9", 1},
		{"1.82.2", "1.82.10", -1},
		{"2.0.0rc1", "2.0.0", -1},
		{"2.0.0-beta.2", "2.0.0-rc.1", -1},
		{"1.0.dev1", "1.0a1", -1},
		{"1.0.post1", "1.0", 1},
		{"1.0.0+build5", "1.0.0", 0},
		{"0.11.0", "0.9.2", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCheck(t *testing.T) {
	litellm := []storage.AffectedPackage{{Ecosystem: "PyPI", Name: "litellm", Ranges: []storage.AffectedRange{
		{Type: "ECOSYSTEM", Events: []storage.RangeEvent{{Introduced: "0"}, {LastAffected: "1.82.2"}}},
	}}}
	fixed := []storage.AffectedPackage{{Ecosystem: "Go", Name: "example.com/m", Ranges: []storage.AffectedRange{
		{Type: "SEMVER", Events: []storage.RangeEvent{{Introduced: "1.2.0"}, {Fixed: "1.4.1"}, {Introduced: "2.0.0"}, {Fixed: "2.0.3"}}},
	}}}
	cases := []struct {
		aff     []storage.AffectedPackage
		pkg, v  string
		verdict Verdict
	}{
		{litellm, "", "1.82.2", Affected},
		{litellm, "", "1.82.3", NotAffected},
		{litellm, "litellm", "1.50.0", Affected},
		{litellm, "other", "1.50.0", Unknown},
		{fixed, "", "1.1.9", NotAffected},
		{fixed, "", "1.3.0", Affected},
		{fixed, "", "1.4.1", NotAffected},
		{fixed, "", "2.0.2", Affected},
		{fixed, "", "2.1.0", NotAffected},
		{fixed, "", "", Unknown},
		{[]storage.AffectedPackage{{Name: "x", Ranges: []storage.AffectedRange{{Type: "GIT", Events: []storage.RangeEvent{{Introduced: "abc"}}}}}}, "", "1.0", Unknown},
		{[]storage.AffectedPackage{{Name: "x", Versions: []string{"1.0.1", "1.0.2"}}}, "", "1.0.2", Affected},
		{[]storage.AffectedPackage{{Name: "x", Versions: []string{"1.0.1"}}}, "", "1.0.3", NotAffected},
	}
	for i, c := range cases {
		if got := Check(c.aff, c.pkg, c.v); got != c.verdict {
			t.Errorf("case %d: Check(%q, %q) = %s, want %s", i, c.pkg, c.v, got, c.verdict)
		}
	}
}
