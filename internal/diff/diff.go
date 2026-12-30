// Package diff compares the components of two SBOMs.
package diff

import (
	"sort"

	"github.com/amritraj7237/fwdiff/internal/identity"
	"github.com/amritraj7237/fwdiff/internal/sbom"
	"github.com/amritraj7237/fwdiff/internal/version"
)

// Kind is what happened to a component.
type Kind string

const (
	Added      Kind = "added"
	Removed    Kind = "removed"
	Upgraded   Kind = "upgraded"
	Downgraded Kind = "downgraded"
	Changed    Kind = "changed" // the version differs, but the order is not known
)

// Change is one difference. Identity describes the new version, or the old one
// for a removed component.
type Change struct {
	Name     string          `json:"name"`
	Kind     Kind            `json:"kind"`
	Old      string          `json:"old_version,omitempty"`
	New      string          `json:"new_version,omitempty"`
	Identity identity.Status `json:"identity"`
	Reason   string          `json:"reason,omitempty"`
}

// Result is the whole comparison.
type Result struct {
	Changes   []Change
	Unchanged int
}

// Compare pairs components by name. When a name has several leftover versions
// on either side, which one became which would be a guess, so they are reported
// as removed and added.
func Compare(old, new *sbom.SBOM) Result {
	var r Result
	before, after := byName(old), byName(new)
	for _, name := range names(before, after) {
		gone, fresh, same := subtract(before[name], after[name])
		r.Unchanged += same
		if len(gone) == 1 && len(fresh) == 1 {
			r.add(kindOf(gone[0].Version, fresh[0].Version), fresh[0], gone[0].Version, fresh[0].Version)
			continue
		}
		for _, c := range gone {
			r.add(Removed, c, c.Version, "")
		}
		for _, c := range fresh {
			r.add(Added, c, "", c.Version)
		}
	}
	return r
}

func (r *Result) add(kind Kind, c sbom.Component, old, new string) {
	status, reason := identity.Check(c)
	r.Changes = append(r.Changes, Change{Name: c.Name, Kind: kind, Old: old, New: new, Identity: status, Reason: reason})
}

func kindOf(old, new string) Kind {
	switch version.Compare(old, new) {
	case version.Upgrade:
		return Upgraded
	case version.Downgrade:
		return Downgraded
	}
	return Changed
}

func byName(b *sbom.SBOM) map[string][]sbom.Component {
	m := map[string][]sbom.Component{}
	for _, c := range b.Components {
		m[c.Name] = append(m[c.Name], c)
	}
	return m
}

func names(before, after map[string][]sbom.Component) []string {
	seen := map[string]bool{}
	for n := range before {
		seen[n] = true
	}
	for n := range after {
		seen[n] = true
	}
	list := make([]string, 0, len(seen))
	for n := range seen {
		list = append(list, n)
	}
	sort.Strings(list)
	return list
}

// subtract removes versions present on both sides and counts them.
func subtract(before, after []sbom.Component) (gone, fresh []sbom.Component, same int) {
	left := map[string]int{}
	for _, c := range after {
		left[c.Version]++
	}
	matched := map[string]int{}
	for _, c := range before {
		if left[c.Version] > 0 {
			left[c.Version]--
			matched[c.Version]++
			same++
			continue
		}
		gone = append(gone, c)
	}
	for _, c := range after {
		if matched[c.Version] > 0 {
			matched[c.Version]--
			continue
		}
		fresh = append(fresh, c)
	}
	return gone, fresh, same
}
