// Package sbom reads CycloneDX JSON files.
package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Component is one entry of an SBOM. PURL and CPE are empty when the file has none.
type Component struct {
	Name    string
	Version string
	Type    string
	PURL    string
	CPE     string
}

// SBOM is one parsed file.
type SBOM struct {
	Label      string // file name without its extension
	SHA256     string // hash of the file, used as its identity in the database
	Timestamp  string
	Components []Component
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	CPE        string         `json:"cpe"`
	Components []cdxComponent `json:"components"`
}

type cdxFile struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

// Load reads an SBOM from disk and records its label and hash.
func Load(path string) (*SBOM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := Parse(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	b.SHA256 = hex.EncodeToString(sum[:])
	b.Label = strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".json"), ".bom.cdx")
	return b, nil
}

// Parse reads CycloneDX JSON. An SBOM with no components is an error, because
// diffing it would report every component as added or removed.
func Parse(r io.Reader) (*SBOM, error) {
	var f cdxFile
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if f.BOMFormat != "CycloneDX" {
		return nil, errors.New("not a CycloneDX file (bomFormat is missing or different)")
	}
	b := &SBOM{Timestamp: f.Metadata.Timestamp}
	if err := b.add(f.Components); err != nil {
		return nil, err
	}
	if len(b.Components) == 0 {
		return nil, errors.New("the SBOM lists no components")
	}
	return b, nil
}

func (b *SBOM) add(list []cdxComponent) error {
	for _, c := range list {
		if c.Name == "" {
			return fmt.Errorf("component %d has no name", len(b.Components)+1)
		}
		name := c.Name
		if c.Group != "" {
			name = c.Group + "/" + c.Name
		}
		b.Components = append(b.Components, Component{Name: name, Version: c.Version, Type: c.Type, PURL: c.PURL, CPE: c.CPE})
		if err := b.add(c.Components); err != nil {
			return err
		}
	}
	return nil
}
