// Package identity decides whether a component can be looked up in a
// vulnerability database. It never guesses an identifier from a name: a
// component it cannot identify is reported as unknown, not as clean.
package identity

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/amritraj7237/fwdiff/internal/sbom"
)

// Status says what a scanner could do with a component.
type Status string

const (
	Matchable       Status = "matchable"        // a PURL or CPE with a real version
	NoIdentifier    Status = "no_identifier"    // neither a PURL nor a CPE
	UnusableVersion Status = "unusable_version" // an identifier, but no version to compare
)

// snapshot matches a git snapshot version such as 2024.09.15~5ace39b0. Advisory
// ranges are written in release numbers, so there is nothing to compare it with.
var snapshot = regexp.MustCompile(`~[0-9a-f]{7,40}$`)

// Check returns the status of a component and, when it is not matchable, why.
func Check(c sbom.Component) (Status, string) {
	if c.PURL == "" && c.CPE == "" {
		return NoIdentifier, "no PURL or CPE"
	}
	reason := ""
	for _, id := range []struct{ kind, value, version string }{
		{"PURL", c.PURL, purlVersion(c.PURL)},
		{"CPE", c.CPE, cpeVersion(c.CPE)},
	} {
		switch {
		case id.value == "":
			continue
		case id.version == "":
			reason = id.kind + " has no version"
		case !strings.ContainsAny(id.version, "0123456789"):
			reason = id.kind + " version is not a release number (" + id.version + ")"
		case snapshot.MatchString(id.version):
			reason = id.kind + " version is a git snapshot (" + id.version + ")"
		default:
			return Matchable, ""
		}
	}
	return UnusableVersion, reason
}

// purlVersion returns the version of a package URL, or "". The @ of an npm
// scope (pkg:npm/@babel/core) and one inside a qualifier are not versions.
func purlVersion(purl string) string {
	if i := strings.IndexAny(purl, "?#"); i >= 0 {
		purl = purl[:i]
	}
	last := purl[strings.LastIndex(purl, "/")+1:]
	_, version, _ := strings.Cut(last, "@")
	if decoded, err := url.PathUnescape(version); err == nil {
		return decoded
	}
	return version
}

// cpeVersion returns the version of a CPE 2.2 URI (cpe:/a:vendor:product:version)
// or a CPE 2.3 string (cpe:2.3:a:vendor:product:version:...), or "".
func cpeVersion(cpe string) string {
	field := 4
	if strings.HasPrefix(cpe, "cpe:2.3:") {
		field = 5
	}
	parts := strings.Split(strings.ReplaceAll(cpe, `\:`, "%3a"), ":")
	if len(parts) <= field || parts[field] == "*" || parts[field] == "-" {
		return ""
	}
	return parts[field]
}
