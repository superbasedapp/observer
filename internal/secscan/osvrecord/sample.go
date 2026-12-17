package osvrecord

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
)

// Sample is one advisory record of an export that carries a severity
// block, with a package and version it names as affected: what a
// self-test matches to prove the reader loaded records of that shape (the
// shape a binding that does not know a field of drops).
type Sample struct {
	// ID is the record's id.
	ID string
	// Package is the affected package's name, as the record names it.
	Package string
	// Version is an affected version the record lists, "" when the record
	// lists none and names no fix (every version is affected, so the caller
	// may use any version of the release).
	Version string
}

// MaxSampleScan caps the records SeveritySample reads before giving up.
const MaxSampleScan = 100000

// SeveritySample returns the first record of the export, in entry order,
// that has a severity block and an affected package of ecosystem (that
// name, or one of its sub-ecosystems "<ecosystem>:<part>", as Red Hat's
// "...:9::appstream") with either a listed version or no fix at all, and
// that is not withdrawn (the matcher never returns one). A record Repair
// can make readable stays a sample, so a file not yet repaired fails the
// self-test and gets "download again" (which repairs it); one Repair
// cannot read is skipped, since it stays in the repaired file and the
// matcher never returns it. ok is false when no record within
// MaxSampleScan entries qualifies (an export whose records carry no
// severity has nothing to sample).
func SeveritySample(zr *zip.Reader, ecosystem string) (Sample, bool) {
	if zr == nil {
		return Sample{}, false
	}
	n := 0
	for _, f := range zr.File {
		if !isRecord(f) {
			continue
		}
		if n++; n > MaxSampleScan {
			break
		}
		b, err := readEntry(f)
		if err != nil || !bytes.Contains(b, []byte(`"severity"`)) {
			continue
		}
		if s, ok := sampleOf(b, ecosystem); ok {
			return s, true
		}
	}
	return Sample{}, false
}

// sampleOf reads the fields a sample needs from one record; ok is false
// for a withdrawn record and for one even Repair cannot make readable
// (a repairable record stays a sample: see SeveritySample).
func sampleOf(b []byte, ecosystem string) (Sample, bool) {
	var r struct {
		ID        string            `json:"id"`
		Withdrawn string            `json:"withdrawn"`
		Severity  []json.RawMessage `json:"severity"`
		Affected  []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Versions []string `json:"versions"`
			Ranges   []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if json.Unmarshal(b, &r) != nil || r.ID == "" || r.Withdrawn != "" || len(r.Severity) == 0 {
		return Sample{}, false
	}
	for _, a := range r.Affected {
		eco := a.Package.Ecosystem
		if a.Package.Name == "" || (eco != ecosystem && !strings.HasPrefix(eco, ecosystem+":")) {
			continue
		}
		var s Sample
		switch {
		case len(a.Versions) > 0 && a.Versions[0] != "":
			s = Sample{ID: r.ID, Package: a.Package.Name, Version: a.Versions[0]}
		case unfixed(a.Ranges):
			s = Sample{ID: r.ID, Package: a.Package.Name}
		default:
			continue
		}
		// Last, as the dearest check: only a qualifying record is read
		// with the pinned reader (and repaired when it must be).
		if _, o, _ := Repair(b); o == Unreadable {
			return Sample{}, false
		}
		return s, true
	}
	return Sample{}, false
}

// unfixed: the ranges open at "0" and name no fix or last affected
// version, so every version is affected.
func unfixed(ranges []struct {
	Events []map[string]string `json:"events"`
},
) bool {
	if len(ranges) == 0 {
		return false
	}
	for _, rg := range ranges {
		opens := false
		for _, ev := range rg.Events {
			if ev["introduced"] == "0" {
				opens = true
			}
			if ev["fixed"] != "" || ev["last_affected"] != "" || ev["limit"] != "" {
				return false
			}
		}
		if !opens {
			return false
		}
	}
	return true
}
