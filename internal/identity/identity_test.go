package identity

import (
	"testing"

	"github.com/amritraj7237/fwdiff/internal/sbom"
)

func TestCheck(t *testing.T) {
	tests := []struct {
		name string
		in   sbom.Component
		want Status
	}{
		{"nothing to look up", sbom.Component{Name: "netifd", Version: "2025.05.23~7901e66c"}, NoIdentifier},
		{"CPE 2.2 with version", sbom.Component{CPE: "cpe:/a:busybox:busybox:1.36.1"}, Matchable},
		{"CPE 2.3 with version", sbom.Component{CPE: "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"}, Matchable},
		{"CPE 2.3 with escaped colon in product", sbom.Component{CPE: `cpe:2.3:a:acme:foo\:bar:2.0:*:*:*:*:*:*:*`}, Matchable},
		{"CPE without version", sbom.Component{CPE: "cpe:/a:busybox:busybox"}, UnusableVersion},
		{"CPE with wildcard version", sbom.Component{CPE: "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*"}, UnusableVersion},
		{"CPE whose version is a git snapshot", sbom.Component{CPE: "cpe:/a:w1.fi:hostapd:2024.09.15~5ace39b0"}, UnusableVersion},
		{"PURL with version", sbom.Component{PURL: "pkg:pypi/jinja2@3.1.6"}, Matchable},
		{"PURL without version", sbom.Component{PURL: "pkg:pypi/jinja2"}, UnusableVersion},
		{"PURL with empty version", sbom.Component{PURL: "pkg:npm/next@"}, UnusableVersion},
		{"Go build without a release", sbom.Component{PURL: "pkg:golang/example.com/app@(devel)"}, UnusableVersion},
		{"the same, percent-encoded", sbom.Component{PURL: "pkg:golang/example.com/app@%28devel%29"}, UnusableVersion},
		{"npm scope is not a version", sbom.Component{PURL: "pkg:npm/@babel/core"}, UnusableVersion},
		{"npm scope with version", sbom.Component{PURL: "pkg:npm/@babel/core@7.0.0"}, Matchable},
		{"@ inside a qualifier is not a version", sbom.Component{PURL: "pkg:deb/debian/curl?vcs_url=git@example.com"}, UnusableVersion},
		{"usable CPE rescues a versionless PURL", sbom.Component{PURL: "pkg:generic/busybox", CPE: "cpe:/a:busybox:busybox:1.36.1"}, Matchable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := Check(tt.in)
			if got != tt.want {
				t.Fatalf("status = %q (%s), want %q", got, reason, tt.want)
			}
			if (got == Matchable) != (reason == "") {
				t.Errorf("status %q has reason %q: only a flagged component needs one", got, reason)
			}
		})
	}
}
