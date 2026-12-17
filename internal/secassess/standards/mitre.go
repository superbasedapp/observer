package standards

import (
	"embed"
	"encoding/json"
	"fmt"
)

// The MITRE ATT&CK and MITRE ATLAS techniques the module lists, from two
// pinned releases. Names are Observer's own one-line words (MITRE's
// descriptions are not copied); the ids are MITRE's. The embedded extract
// (data/mitre-extract.json) holds MITRE's own name and revoked/deprecated
// status for exactly these ids, with the release, the sha256 of the full file
// it was cut from and its source, and the test TestMITREExtractHoldsEveryPinnedID
// fails when a pinned id is missing, revoked or deprecated there.

// The technique families.
const (
	// FamilyAttack is MITRE ATT&CK Enterprise.
	FamilyAttack = "attack"
	// FamilyAtlas is MITRE ATLAS.
	FamilyAtlas = "atlas"
)

// Technique is one technique of a pinned release.
type Technique struct {
	// ID is MITRE's id ("T1190", "AML.T0051.000").
	ID string `json:"id"`
	// Name is Observer's own one-line name for the technique.
	Name string `json:"name"`
	// Children lists the sub-techniques of this list that roll up into this
	// technique's row (only AML.T0051, whose two sub-techniques are listed): a
	// technique with children has no mapping of its own and reads as the
	// strongest status among them.
	Children []string `json:"children,omitempty"`
}

// AttackTechniques are the 16 ATT&CK techniques, in display order.
var AttackTechniques = []Technique{
	{ID: "T1190", Name: "Attacking an application exposed to the internet"},
	{ID: "T1078.001", Name: "Signing in with a default account"},
	{ID: "T1110", Name: "Guessing passwords"},
	{ID: "T1589", Name: "Gathering identity details about the target"},
	{ID: "T1594", Name: "Reading the target's own web pages for clues"},
	{ID: "T1539", Name: "Stealing a web session cookie"},
	{ID: "T1550.001", Name: "Reusing a stolen application token"},
	{ID: "T1606.001", Name: "Forging web session cookies"},
	{ID: "T1059", Name: "Running commands or scripts through the application"},
	{ID: "T1059.007", Name: "Running script in a visitor's browser"},
	{ID: "T1505.003", Name: "Planting a web shell"},
	{ID: "T1068", Name: "Gaining higher privilege through a flaw"},
	{ID: "T1189", Name: "Reaching a visitor through a web page"},
	{ID: "T1557", Name: "Sitting between two parties on the network"},
	{ID: "T1552.001", Name: "Finding credentials left in files"},
	{ID: "T1499.004", Name: "Overloading an application until it fails"},
}

// AtlasTechniques are the 10 ATLAS techniques, in display order.
var AtlasTechniques = []Technique{
	{ID: "AML.T0051", Name: "Injecting instructions into a model", Children: []string{"AML.T0051.000", "AML.T0051.001"}},
	{ID: "AML.T0051.000", Name: "Injecting instructions in the user's own turn"},
	{ID: "AML.T0051.001", Name: "Injecting instructions through content the model reads"},
	{ID: "AML.T0054", Name: "Jailbreaking a model"},
	{ID: "AML.T0053", Name: "Making an AI agent call a tool"},
	{ID: "AML.T0086", Name: "Sending data out through an agent's tool call"},
	{ID: "AML.T0069.002", Name: "Learning a model's hidden instructions"},
	{ID: "AML.T0077", Name: "Using how an answer is displayed to cause harm"},
	{ID: "AML.T0085", Name: "Reading data through an AI service"},
	{ID: "AML.T0136", Name: "Sending data out through the AI's user interface"},
}

// TechniquesOf returns the technique list of a family (nil for another word).
func TechniquesOf(family string) []Technique {
	switch family {
	case FamilyAttack:
		return AttackTechniques
	case FamilyAtlas:
		return AtlasTechniques
	}
	return nil
}

// TechniqueByID returns the listed technique with the id, in either family.
func TechniqueByID(id string) (Technique, bool) {
	for _, list := range [][]Technique{AttackTechniques, AtlasTechniques} {
		for _, t := range list {
			if t.ID == id {
				return t, true
			}
		}
	}
	return Technique{}, false
}

// Release pins one MITRE release the technique ids were checked against.
type Release struct {
	// Family is FamilyAttack or FamilyAtlas.
	Family string `json:"family"`
	// Name is the release as MITRE names it ("Enterprise ATT&CK v20.1").
	Name string `json:"name"`
	// Version is the release version.
	Version string `json:"version"`
	// File is the name of the full file the extract was cut from, SHA256 its
	// digest and Source where it comes from.
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Source string `json:"source"`
	// Copyright is the copyright line shipped with the data and Licence the
	// licence it is under.
	Copyright string `json:"copyright"`
	Licence   string `json:"licence"`
}

// The pinned releases.
var (
	// AttackRelease is MITRE ATT&CK Enterprise v20.1.
	AttackRelease = Release{
		Family: FamilyAttack, Name: "Enterprise ATT&CK v20.1", Version: "20.1",
		File:      "enterprise-attack-20.1.json",
		SHA256:    "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
		Source:    "https://github.com/mitre-attack/attack-stix-data (enterprise-attack/enterprise-attack-20.1.json)",
		Copyright: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
		Licence:   "MITRE ATT&CK terms of use (data/LICENSE-ATTACK.txt)",
	}
	// AtlasRelease is MITRE ATLAS 2026.11.
	AtlasRelease = Release{
		Family: FamilyAtlas, Name: "ATLAS 2026.11", Version: "2026.11",
		File:      "ATLAS-2026.11.yaml",
		SHA256:    "e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce",
		Source:    "https://github.com/mitre-atlas/atlas-data (dist/v6/ATLAS-2026.11.yaml)",
		Copyright: "Copyright 2021-2026 MITRE",
		Licence:   "Apache License, Version 2.0 (data/LICENSE-ATLAS.txt)",
	}
)

// ReleaseOf returns the pinned release of a family.
func ReleaseOf(family string) (Release, bool) {
	switch family {
	case FamilyAttack:
		return AttackRelease, true
	case FamilyAtlas:
		return AtlasRelease, true
	}
	return Release{}, false
}

// FamilyWords is how a surface names a family on first use. "MITRE ATT&CK®"
// is MITRE's registered mark and is written exactly so; nothing here is a
// feature name and nothing implies MITRE's endorsement.
var FamilyWords = map[string]string{
	FamilyAttack: "MITRE ATT&CK®",
	FamilyAtlas:  "MITRE ATLAS™",
}

// Notice is the attribution line a surface carries for a family's data: the
// words the surface writes, MITRE's copyright line, and a plain statement that
// the technique names are Observer's own.
func Notice(family string) string {
	r, ok := ReleaseOf(family)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %s. %s The technique names here are Observer's own words, and MITRE has not reviewed or endorsed this list.",
		FamilyWords[family], r.Name, r.Copyright)
}

//go:embed data/LICENSE-ATTACK.txt data/LICENSE-ATLAS.txt data/NOTICE.txt data/mitre-extract.json
var dataFiles embed.FS

// LicenceText returns the full licence text MITRE publishes for a family's
// data, as shipped beside it.
func LicenceText(family string) string {
	name := map[string]string{FamilyAttack: "data/LICENSE-ATTACK.txt", FamilyAtlas: "data/LICENSE-ATLAS.txt"}[family]
	if name == "" {
		return ""
	}
	b, err := dataFiles.ReadFile(name)
	if err != nil {
		return ""
	}
	return string(b)
}

// ExtractTechnique is one technique of the committed extract: MITRE's own name
// and status for an id the module lists.
type ExtractTechnique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Revoked and Deprecated are MITRE's flags. ATLAS carries neither, so its
	// rows hold false and the check there is that the id exists in the release.
	Revoked    bool `json:"revoked"`
	Deprecated bool `json:"deprecated"`
}

// ExtractFamily is one family's part of the extract.
type ExtractFamily struct {
	Release    Release            `json:"release"`
	Modified   string             `json:"modified,omitempty"`
	Techniques []ExtractTechnique `json:"techniques"`
}

// ExtractDoc is the committed extract of the pinned MITRE releases: just the
// ids the module lists with their name and status, never the 55 MB data files.
type ExtractDoc struct {
	Schema string        `json:"schema"`
	Note   string        `json:"note"`
	Attack ExtractFamily `json:"attack"`
	Atlas  ExtractFamily `json:"atlas"`
}

// ExtractSchema is the schema id of the extract file.
const ExtractSchema = "observer.mitre-extract.v1"

// Extract reads the embedded extract.
func Extract() (ExtractDoc, error) {
	b, err := dataFiles.ReadFile("data/mitre-extract.json")
	if err != nil {
		return ExtractDoc{}, fmt.Errorf("standards.Extract: %w", err)
	}
	var d ExtractDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return ExtractDoc{}, fmt.Errorf("standards.Extract: %w", err)
	}
	return d, nil
}
