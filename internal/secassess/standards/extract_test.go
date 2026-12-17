package standards

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestMITREExtractHoldsEveryPinnedID is the check that a listed technique still
// exists, un-revoked and un-deprecated, in the pinned MITRE release. It reads
// the committed extract, so it needs no network and no 55 MB file; refreshing
// the extract is TestRefreshMITREExtract.
func TestMITREExtractHoldsEveryPinnedID(t *testing.T) {
	ex, err := Extract()
	if err != nil {
		t.Fatal(err)
	}
	if ex.Schema != ExtractSchema {
		t.Fatalf("schema %q", ex.Schema)
	}
	for _, c := range []struct {
		family  string
		pinned  []Technique
		have    ExtractFamily
		release Release
	}{
		{FamilyAttack, AttackTechniques, ex.Attack, AttackRelease},
		{FamilyAtlas, AtlasTechniques, ex.Atlas, AtlasRelease},
	} {
		if !reflect.DeepEqual(c.have.Release, c.release) {
			t.Errorf("%s: the extract's release %+v is not the pinned %+v", c.family, c.have.Release, c.release)
		}
		byID := map[string]ExtractTechnique{}
		for _, e := range c.have.Techniques {
			byID[e.ID] = e
		}
		for _, p := range c.pinned {
			e, ok := byID[p.ID]
			switch {
			case !ok:
				t.Errorf("%s %s is not in the pinned release's extract", c.family, p.ID)
			case e.Revoked:
				t.Errorf("%s %s is revoked in %s", c.family, p.ID, c.release.Name)
			case e.Deprecated:
				t.Errorf("%s %s is deprecated in %s", c.family, p.ID, c.release.Name)
			case e.Name == "":
				t.Errorf("%s %s has no name in the extract", c.family, p.ID)
			}
		}
		if len(c.have.Techniques) != len(c.pinned) {
			t.Errorf("%s: the extract holds %d techniques, the module lists %d", c.family, len(c.have.Techniques), len(c.pinned))
		}
	}
	if len(AttackTechniques) != 16 || len(AtlasTechniques) != 10 {
		t.Errorf("the module lists %d ATT&CK and %d ATLAS techniques, want 16 and 10", len(AttackTechniques), len(AtlasTechniques))
	}
}

// TestShippedNoticesCarryMITRELines holds the licence rule: MITRE's copyright
// line and licence travel with the data, and the Apache notice with ATLAS.
func TestShippedNoticesCarryMITRELines(t *testing.T) {
	if !strings.Contains(LicenceText(FamilyAttack), "The MITRE Corporation") || !strings.Contains(LicenceText(FamilyAttack), AttackRelease.Copyright) {
		t.Errorf("the ATT&CK licence text lost MITRE's copyright designation")
	}
	if !strings.Contains(LicenceText(FamilyAtlas), "Apache License, Version 2.0") || !strings.Contains(LicenceText(FamilyAtlas), AtlasRelease.Copyright) {
		t.Errorf("the ATLAS licence text lost the Apache notice")
	}
}

type stixFile struct {
	Objects []struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		Revoked    bool   `json:"revoked"`
		Deprecated bool   `json:"x_mitre_deprecated"`
		Modified   string `json:"modified"`
		Version    string `json:"x_mitre_version"`
		Refs       []struct {
			Source string `json:"source_name"`
			ID     string `json:"external_id"`
		} `json:"external_references"`
	} `json:"objects"`
}

type atlasFile struct {
	Collection struct {
		Version  string `yaml:"version"`
		Modified string `yaml:"modified-date"`
	} `yaml:"collection"`
	Techniques map[string]struct {
		Name string `yaml:"name"`
	} `yaml:"techniques"`
}

func fileDigest(t *testing.T, path string) (string, []byte) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: a path the developer named in an environment variable, read by a test
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), b
}

// TestRefreshMITREExtract rebuilds the extract from the full MITRE files. It
// runs only when MITRE_DATA_DIR names a folder holding the pinned
// enterprise-attack-20.1.json and ATLAS-2026.11.yaml (the files' sha256 must be
// the pinned ones). It fails when the committed extract differs from what the
// files give; with MITRE_EXTRACT_WRITE=1 it writes the extract instead:
//
//	MITRE_DATA_DIR=/path/to/files MITRE_EXTRACT_WRITE=1 go test ./internal/secassess/standards -run TestRefreshMITREExtract
//
// To move to a newer release, change the Release values in mitre.go (name,
// version, file, sha256, source) and the technique tables first, then run it.
func TestRefreshMITREExtract(t *testing.T) {
	dir := os.Getenv("MITRE_DATA_DIR")
	if dir == "" {
		t.Skip("MITRE_DATA_DIR is not set")
	}
	attackSum, attackRaw := fileDigest(t, filepath.Join(dir, AttackRelease.File))
	if attackSum != AttackRelease.SHA256 {
		t.Fatalf("%s has sha256 %s, the pinned release is %s", AttackRelease.File, attackSum, AttackRelease.SHA256)
	}
	atlasSum, atlasRaw := fileDigest(t, filepath.Join(dir, AtlasRelease.File))
	if atlasSum != AtlasRelease.SHA256 {
		t.Fatalf("%s has sha256 %s, the pinned release is %s", AtlasRelease.File, atlasSum, AtlasRelease.SHA256)
	}

	var stix stixFile
	if err := json.Unmarshal(attackRaw, &stix); err != nil {
		t.Fatal(err)
	}
	attack := ExtractFamily{Release: AttackRelease}
	for _, o := range stix.Objects {
		if o.Type == "x-mitre-collection" {
			attack.Modified = o.Modified
		}
	}
	for _, want := range AttackTechniques {
		found := false
		for _, o := range stix.Objects {
			if o.Type != "attack-pattern" {
				continue
			}
			for _, r := range o.Refs {
				if r.Source == "mitre-attack" && r.ID == want.ID {
					attack.Techniques = append(attack.Techniques, ExtractTechnique{ID: want.ID, Name: o.Name, Revoked: o.Revoked, Deprecated: o.Deprecated})
					found = true
				}
			}
		}
		if !found {
			attack.Techniques = append(attack.Techniques, ExtractTechnique{ID: want.ID, Revoked: true, Deprecated: true})
			t.Errorf("%s is not in %s", want.ID, AttackRelease.File)
		}
	}

	var atlas atlasFile
	if err := yaml.Unmarshal(atlasRaw, &atlas); err != nil {
		t.Fatal(err)
	}
	if atlas.Collection.Version != AtlasRelease.Version {
		t.Fatalf("the ATLAS file is version %q, the pinned release is %q", atlas.Collection.Version, AtlasRelease.Version)
	}
	atl := ExtractFamily{Release: AtlasRelease, Modified: atlas.Collection.Modified}
	for _, want := range AtlasTechniques {
		tech, ok := atlas.Techniques[want.ID]
		if !ok {
			t.Errorf("%s is not in %s", want.ID, AtlasRelease.File)
			continue
		}
		atl.Techniques = append(atl.Techniques, ExtractTechnique{ID: want.ID, Name: tech.Name})
	}

	doc := ExtractDoc{
		Schema: ExtractSchema,
		Note:   "Only the ids the security assessments module lists, with MITRE's own name and status for each, cut from the pinned releases below. Observer's own technique names are in mitre.go. See NOTICE.txt for the licences.",
		Attack: attack,
		Atlas:  atl,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()
	path := filepath.Join("data", "mitre-extract.json")
	if os.Getenv("MITRE_EXTRACT_WRITE") == "1" {
		if err := os.WriteFile(path, out, 0o644); err != nil { //nolint:gosec // G306: a committed data file, not a secret
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(path) //nolint:gosec // G304: a fixed relative path
	if err != nil {
		t.Fatal(err)
	}
	if string(have) != string(out) {
		t.Errorf("the committed extract differs from the pinned files; rerun with MITRE_EXTRACT_WRITE=1")
	}
}
