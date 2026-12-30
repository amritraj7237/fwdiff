// Package report prints a comparison as a table or as JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/amritraj7237/fwdiff/internal/diff"
	"github.com/amritraj7237/fwdiff/internal/identity"
	"github.com/amritraj7237/fwdiff/internal/sbom"
)

const lineWidth = 96

// Flagged is a component that cannot be looked up, and why.
type Flagged struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Status  identity.Status `json:"status"`
	Reason  string          `json:"reason"`
}

type release struct {
	Label      string                  `json:"label"`
	SHA256     string                  `json:"sha256"`
	Components int                     `json:"components"`
	Lookup     map[identity.Status]int `json:"lookup"`
}

func summarize(b *sbom.SBOM) (release, []Flagged) {
	r := release{Label: b.Label, SHA256: b.SHA256, Components: len(b.Components), Lookup: map[identity.Status]int{
		identity.Matchable: 0, identity.NoIdentifier: 0, identity.UnusableVersion: 0,
	}}
	flagged := []Flagged{}
	for _, c := range b.Components {
		status, reason := identity.Check(c)
		r.Lookup[status]++
		if status != identity.Matchable {
			flagged = append(flagged, Flagged{c.Name, c.Version, status, reason})
		}
	}
	return r, flagged
}

// JSON writes the whole comparison, one entry per component.
func JSON(w io.Writer, old, new *sbom.SBOM, d diff.Result) error {
	before, _ := summarize(old)
	after, flagged := summarize(new)
	changes := d.Changes
	if changes == nil {
		changes = []diff.Change{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Old          release       `json:"old"`
		New          release       `json:"new"`
		Unchanged    int           `json:"unchanged"`
		Changes      []diff.Change `json:"changes"`
		NotMatchable []Flagged     `json:"not_matchable"`
	}{before, after, d.Unchanged, changes, flagged})
}

// Table writes the report for a terminal. Unless full is set, components that
// made the same move share a row.
func Table(w io.Writer, old, new *sbom.SBOM, d diff.Result, full bool) error {
	before, _ := summarize(old)
	after, flagged := summarize(new)

	count := map[diff.Kind]int{}
	for _, c := range d.Changes {
		count[c.Kind]++
	}
	fmt.Fprintf(w, "old  %s  (%d components, %d matchable)\n", before.Label, before.Components, before.Lookup[identity.Matchable])
	fmt.Fprintf(w, "new  %s  (%d components, %d matchable)\n\n", after.Label, after.Components, after.Lookup[identity.Matchable])
	fmt.Fprintf(w, "added %d, removed %d, upgraded %d, downgraded %d, order unknown %d, unchanged %d\n\n",
		count[diff.Added], count[diff.Removed], count[diff.Upgraded], count[diff.Downgraded], count[diff.Changed], d.Unchanged)

	if len(d.Changes) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "COMPONENT\tCHANGE\tOLD\tNEW\tLOOKUP")
		for _, row := range group(d.Changes, full) {
			c := row.change
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", row.names(), c.Kind, dash(c.Old), dash(c.New), c.Identity)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "NOT MATCHABLE in %s: %d of %d\n", after.Label, len(flagged), after.Components)
	if len(flagged) > 0 {
		fmt.Fprintln(w, "These are unknown, not clean. No vulnerability lookup is possible for them.")
	}
	for _, g := range byReason(flagged) {
		fmt.Fprintf(w, "\n%s (%d)\n", g.reason, len(g.names))
		writeWrapped(w, g.names)
	}
	_, err := fmt.Fprintln(w)
	return err
}

type row struct {
	change  diff.Change
	members []string
}

func (r row) names() string {
	if len(r.members) <= 2 {
		return strings.Join(r.members, ", ")
	}
	return fmt.Sprintf("%s, %s and %d more", r.members[0], r.members[1], len(r.members)-2)
}

func group(changes []diff.Change, full bool) []row {
	var rows []row
	index := map[diff.Change]int{}
	for _, c := range changes {
		key := c
		key.Name = ""
		if i, seen := index[key]; seen && !full {
			rows[i].members = append(rows[i].members, c.Name)
			continue
		}
		index[key] = len(rows)
		rows = append(rows, row{c, []string{c.Name}})
	}
	return rows
}

type reasonGroup struct {
	reason string
	names  []string
}

func byReason(flagged []Flagged) []reasonGroup {
	var groups []reasonGroup
	index := map[string]int{}
	for _, f := range flagged {
		i, seen := index[f.Reason]
		if !seen {
			i = len(groups)
			index[f.Reason] = i
			groups = append(groups, reasonGroup{reason: f.Reason})
		}
		groups[i].names = append(groups[i].names, f.Name)
	}
	return groups
}

func writeWrapped(w io.Writer, names []string) {
	line := " "
	for i, n := range names {
		if i < len(names)-1 {
			n += ","
		}
		if len(line)+1+len(n) > lineWidth {
			fmt.Fprintln(w, line)
			line = " "
		}
		line += " " + n
	}
	fmt.Fprintln(w, line)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
