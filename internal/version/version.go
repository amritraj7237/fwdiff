// Package version orders two version strings, but only when a number decides.
package version

import (
	"regexp"
	"strings"
)

// Direction is the move from an old version to a new one.
type Direction string

const (
	Same      Direction = "same"
	Upgrade   Direction = "upgrade"
	Downgrade Direction = "downgrade"
	Unknown   Direction = "unknown"
)

var (
	commitSuffix = regexp.MustCompile(`~[0-9a-f]{7,40}$`)
	bareCommit   = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	hasLetter    = regexp.MustCompile(`[a-z]`)
	token        = regexp.MustCompile(`[0-9]+|[^0-9]+`)
	preRelease   = regexp.MustCompile(`^[~._-]?(alpha|beta|dev|pre|rc|test)[._-]?$`)
	yearFirst    = regexp.MustCompile(`^(19|20)[0-9]{2}([0-9]{4})?([^0-9]|$)`)
)

// Compare puts a pre-release before its release: 2.86test3 comes before 2.86.
// It returns Unknown whenever the order would be a guess: other letters decide
// (9.9 against 9.9p1), only the commit hash differs, or the numbering scheme
// changed between a date and a release number.
func Compare(old, new string) Direction {
	if old == new {
		return Same
	}
	if old == "" || new == "" || isCommit(old) || isCommit(new) || yearFirst.MatchString(old) != yearFirst.MatchString(new) {
		return Unknown
	}
	a := token.FindAllString(commitSuffix.ReplaceAllString(old, ""), -1)
	b := token.FindAllString(commitSuffix.ReplaceAllString(new, ""), -1)
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] == b[i] {
			continue
		}
		if !isNumber(a[i]) || !isNumber(b[i]) {
			return byPreRelease(preRelease.MatchString(a[i]), preRelease.MatchString(b[i]))
		}
		if c := compareNumbers(a[i], b[i]); c < 0 {
			return Upgrade
		} else if c > 0 {
			return Downgrade
		}
	}
	switch {
	case addsNumber(a, b):
		return Upgrade
	case addsNumber(b, a):
		return Downgrade
	}
	return byPreRelease(len(a) > len(b) && preRelease.MatchString(a[len(b)]), len(b) > len(a) && preRelease.MatchString(b[len(a)]))
}

// byPreRelease orders two versions that are equal up to the point where one of
// them turns into a pre-release.
func byPreRelease(old, new bool) Direction {
	switch {
	case old && !new:
		return Upgrade
	case new && !old:
		return Downgrade
	}
	return Unknown
}

// addsNumber reports whether long is short plus a further number above zero,
// as in 2.90 and 2.90.1.
func addsNumber(short, long []string) bool {
	return len(long) >= len(short)+2 && long[len(short)] == "." && strings.Trim(long[len(short)+1], "0") != ""
}

func isCommit(v string) bool { return bareCommit.MatchString(v) && hasLetter.MatchString(v) }

func isNumber(s string) bool { return s[0] >= '0' && s[0] <= '9' }

// compareNumbers works on strings because a date-and-build version can be
// longer than any integer type.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
