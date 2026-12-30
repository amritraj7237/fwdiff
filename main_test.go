package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	oldSBOM = "testdata/openwrt-24.10.0-ath79-generic.bom.cdx.json"
	newSBOM = "testdata/openwrt-24.10.4-ath79-generic.bom.cdx.json"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestTableFlagsWhatCannotBeLookedUp(t *testing.T) {
	code, out, stderr := runCLI(t, oldSBOM, newSBOM)
	if code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr)
	}
	for _, want := range []string{
		"(140 components, 12 matchable)",
		"(140 components, 51 matchable)",
		"added 0, removed 0, upgraded 90, downgraded 0, order unknown 0, unchanged 50",
		"NOT MATCHABLE in openwrt-24.10.4-ath79-generic: 89 of 140",
		"no PURL or CPE (87)",
		"CPE version is a git snapshot (2024.09.15~5ace39b0) (2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if t.Failed() {
		t.Log("\n" + out)
	}
}

func TestReadmeShowsTheRealOutput(t *testing.T) {
	_, out, _ := runCLI(t, oldSBOM, newSBOM)
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ReplaceAll(string(readme), "\r\n", "\n"), out) {
		t.Error("README.md does not contain the current output; paste it in again")
	}
}

func TestFullListsEveryChangeOnItsOwnRow(t *testing.T) {
	_, out, _ := runCLI(t, "-full", oldSBOM, newSBOM)
	if got := strings.Count(out, "  upgraded  "); got != 90 {
		t.Errorf("%d upgraded rows, want 90", got)
	}
	if strings.Contains(out, " more") {
		t.Error("-full still groups rows")
	}
}

func TestJSONReport(t *testing.T) {
	code, out, stderr := runCLI(t, "-json", oldSBOM, newSBOM)
	if code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr)
	}
	var got struct {
		New struct {
			Components int            `json:"components"`
			Lookup     map[string]int `json:"lookup"`
		} `json:"new"`
		Changes      []map[string]string `json:"changes"`
		NotMatchable []struct {
			Name, Reason string
		} `json:"not_matchable"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.New.Components != 140 || got.New.Lookup["matchable"] != 51 || got.New.Lookup["no_identifier"] != 87 || got.New.Lookup["unusable_version"] != 2 {
		t.Errorf("new = %+v", got.New)
	}
	if len(got.Changes) != 90 || len(got.NotMatchable) != 89 {
		t.Errorf("%d changes and %d not matchable, want 90 and 89", len(got.Changes), len(got.NotMatchable))
	}
}

func TestDatabaseFlagSavesAndReports(t *testing.T) {
	db := filepath.Join(t.TempDir(), "fw.db")
	code, out, stderr := runCLI(t, "-db", db, oldSBOM, newSBOM)
	if code != 0 {
		t.Fatalf("exit code %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(out, "49 of the 90 changed components cannot be looked up") {
		t.Errorf("no database summary in:\n%s", out)
	}
	if _, err := os.Stat(db); err != nil {
		t.Error(err)
	}
}

func TestBadInputExitsWithAnErrorAndNoReport(t *testing.T) {
	notSBOM := filepath.Join(t.TempDir(), "page.json")
	if err := os.WriteFile(notSBOM, []byte("<html>404</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		args []string
		code int
	}{
		"one file only": {[]string{oldSBOM}, 2},
		"unknown flag":  {[]string{"-nope", oldSBOM, newSBOM}, 2},
		"missing file":  {[]string{oldSBOM, "nowhere.json"}, 1},
		"not an SBOM":   {[]string{oldSBOM, notSBOM}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, stderr := runCLI(t, tt.args...)
			if code != tt.code || out != "" || stderr == "" {
				t.Errorf("code %d (want %d), stdout %q, stderr %q", code, tt.code, out, stderr)
			}
		})
	}
}
