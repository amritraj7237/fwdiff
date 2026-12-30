package sbom

import (
	"strings"
	"testing"
)

func TestParseReadsComponentFields(t *testing.T) {
	got, err := Parse(strings.NewReader(`{
	  "bomFormat": "CycloneDX", "specVersion": "1.4",
	  "metadata": {"timestamp": "2025-10-21T12:59:33Z"},
	  "components": [{"type": "application", "name": "busybox", "version": "1.36.1", "cpe": "cpe:/a:busybox:busybox:1.36.1"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Component{Name: "busybox", Version: "1.36.1", Type: "application", CPE: "cpe:/a:busybox:busybox:1.36.1"}
	if len(got.Components) != 1 || got.Components[0] != want {
		t.Fatalf("components = %+v, want [%+v]", got.Components, want)
	}
	if got.Timestamp != "2025-10-21T12:59:33Z" {
		t.Errorf("timestamp = %q", got.Timestamp)
	}
}

func TestParseIncludesNestedComponents(t *testing.T) {
	got, err := Parse(strings.NewReader(`{"bomFormat": "CycloneDX", "components": [
	  {"name": "outer", "version": "1", "components": [{"name": "inner", "version": "2"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 2 || got.Components[1].Name != "inner" {
		t.Fatalf("components = %+v, want outer and inner", got.Components)
	}
}

func TestParsePutsGroupInName(t *testing.T) {
	got, err := Parse(strings.NewReader(`{"bomFormat": "CycloneDX", "components": [
	  {"group": "@babel", "name": "core", "version": "7.0.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.Components[0].Name != "@babel/core" {
		t.Fatalf("name = %q, want @babel/core", got.Components[0].Name)
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	for name, in := range map[string]string{
		"not JSON":               `<html>`,
		"not CycloneDX":          `{"spdxVersion": "SPDX-2.3", "packages": []}`,
		"component with no name": `{"bomFormat": "CycloneDX", "components": [{"version": "1"}]}`,
		"no components at all":   `{"bomFormat": "CycloneDX"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Parse(strings.NewReader(in)); err == nil {
				t.Fatalf("no error, got %+v", got)
			}
		})
	}
}

func TestLoadRealOpenWrtSBOM(t *testing.T) {
	got, err := Load("../../testdata/openwrt-24.10.4-ath79-generic.bom.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 140 {
		t.Errorf("components = %d, want 140", len(got.Components))
	}
	if got.SHA256 != "5731f3ea27fe3d7dc0bddf70e406df025f7c6cc9997aa775cce3e25e8bb3641c" {
		t.Errorf("sha256 = %s", got.SHA256)
	}
	if got.Label != "openwrt-24.10.4-ath79-generic" {
		t.Errorf("label = %q", got.Label)
	}
}
