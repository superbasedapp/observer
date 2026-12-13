//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secengine"
)

// security_assess_box_dast.go is the pinned app scanner of the box assessment: where
// the program lives on this machine, how the pinned release zip is checked and
// unpacked (from a zip a person names, or the pinned download a person starts:
// security_assess_box_nuclei_get.go), the flags and the
// templates that go to the box, and how a match is read. The templates are Observer's
// own small, plain GET checks (no payload, no form, no credential), so nothing is
// fetched at scan time and the set is part of the build: a template that is not in
// this file is not run.
//
// Ported from the fork's security_assess_box_dast.go. The program is hashed with the
// one file hasher (fileSHA256Of) and the pin is secengine's.

// nucleiRecord is the install record beside the program: the pin it was unpacked from
// and the program's own digest.
type nucleiRecord struct {
	Version       string `json:"version"`
	ZipSHA256     string `json:"zip_sha256"`
	ProgramSHA256 string `json:"program_sha256"`
}

// nucleiDir is where the program and its record live on this machine.
func nucleiDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no user cache directory: %w", err)
	}
	return filepath.Join(base, "superbased-observer", "scanners", "nuclei"), nil
}

// nucleiProgramFile names the program a verified install made.
type nucleiProgramFile struct {
	Path   string
	Digest string
}

// nucleiProgram returns the installed program after re-checking it against the record
// the install wrote and the pin the record names. The closed code says why not.
func (w *boxWire) nucleiProgram() (nucleiProgramFile, string) {
	dir, err := nucleiDir()
	if err != nil {
		return nucleiProgramFile{}, "not_installed"
	}
	prog := filepath.Join(dir, "bin", secengine.NucleiProgram)
	fi, err := os.Lstat(prog)
	if err != nil || !fi.Mode().IsRegular() {
		return nucleiProgramFile{}, "not_installed"
	}
	b, err := os.ReadFile(filepath.Join(dir, "install.json")) //nolint:gosec // G304: a fixed name under the user's own cache
	if err != nil {
		return nucleiProgramFile{}, "driver_unverified"
	}
	var rec nucleiRecord
	if json.Unmarshal(b, &rec) != nil || rec.Version != secengine.NucleiVersion || rec.ZipSHA256 != secengine.NucleiZipSHA256 || len(rec.ProgramSHA256) != sha256.Size*2 {
		return nucleiProgramFile{}, "driver_unverified"
	}
	sum, err := fileSHA256Of(prog)
	if err != nil || sum != rec.ProgramSHA256 {
		return nucleiProgramFile{}, "driver_unverified"
	}
	return nucleiProgramFile{Path: prog, Digest: sum}, ""
}

// nucleiAvail is the plan's word for the app scan.
func (w *boxWire) nucleiAvail() dashapi.BoxEngineFact {
	if _, code := w.nucleiProgram(); code != "" {
		why := "nuclei " + secengine.NucleiVersion + " is not installed on this machine. Install it here, or with observer security assess box install-nuclei."
		if code == "driver_unverified" {
			why = "The nuclei on this machine does not match the pinned release, so it is not sent to a box. Install it again here, or with observer security assess box install-nuclei."
		}
		if blocked := w.nucleiBlocked(); blocked != "" {
			why = "nuclei " + secengine.NucleiVersion + " is not installed on this machine. " + blocked
		}
		return dashapi.BoxEngineFact{Code: code, Reason: why, Install: dashapi.BoxInstallNuclei}
	}
	return dashapi.BoxEngineFact{Available: true}
}

// installNuclei checks the zip a person supplies against the pinned digest and size,
// extracts the one program, and writes the install record. Nothing is written before
// the zip verifies.
func installNuclei(zipPath string) (string, error) {
	fi, err := os.Lstat(zipPath) //nolint:gosec // G703: false positive; the zip path the person typed on the command line, checked regular and against the pinned size and digest before anything is read
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("the zip is not a regular file")
	}
	if fi.Size() != secengine.NucleiZipBytes {
		return "", fmt.Errorf("the zip is %d bytes; the pinned release %s is %d", fi.Size(), secengine.NucleiAsset, secengine.NucleiZipBytes)
	}
	data, err := os.ReadFile(zipPath) //nolint:gosec // G304: the path a person named, read once, size-checked above
	if err != nil {
		return "", err
	}
	return installNucleiBytes(data)
}

// installNucleiBytes checks the pinned release zip's bytes (from a person's file or
// the pinned download) against the pinned size and digest, extracts the one program,
// and writes the install record. Nothing is written before the zip verifies.
func installNucleiBytes(data []byte) (string, error) {
	if int64(len(data)) != secengine.NucleiZipBytes {
		return "", fmt.Errorf("the zip is %d bytes; the pinned release %s is %d", len(data), secengine.NucleiAsset, secengine.NucleiZipBytes)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != secengine.NucleiZipSHA256 {
		return "", fmt.Errorf("the zip's sha256 is not the pinned %s: it is not the release this build vouches for", secengine.NucleiZipSHA256)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", err
	}
	var prog []byte
	for _, f := range zr.File {
		if f.Name != secengine.NucleiProgram {
			continue
		}
		if f.UncompressedSize64 > uint64(secengine.NucleiMaxProgramBytes) {
			return "", errors.New("the program in the zip is larger than the cap")
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		prog, err = io.ReadAll(io.LimitReader(rc, secengine.NucleiMaxProgramBytes+1))
		_ = rc.Close()
		if err != nil {
			return "", err
		}
	}
	if len(prog) == 0 || int64(len(prog)) > secengine.NucleiMaxProgramBytes {
		return "", errors.New("the zip holds no " + secengine.NucleiProgram + " program of a usable size")
	}
	dir, err := nucleiDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o700); err != nil {
		return "", err
	}
	progSum := sha256.Sum256(prog)
	dst := filepath.Join(dir, "bin", secengine.NucleiProgram)
	if err := os.WriteFile(dst+".tmp", prog, 0o700); err != nil { //nolint:gosec // G306: a program, owner-only
		return "", err
	}
	if err := os.Rename(dst+".tmp", dst); err != nil {
		return "", err
	}
	rec, _ := json.Marshal(nucleiRecord{Version: secengine.NucleiVersion, ZipSHA256: secengine.NucleiZipSHA256, ProgramSHA256: hex.EncodeToString(progSum[:])})
	if err := os.WriteFile(filepath.Join(dir, "install.json"), rec, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

// nucleiMatch reads one JSONL match.
func nucleiMatch(line []byte) (dashapi.BoxFinding, bool) {
	var m struct {
		TemplateID string `json:"template-id"`
		Info       struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
		} `json:"info"`
		MatchedAt string `json:"matched-at"`
	}
	if json.Unmarshal(line, &m) != nil || m.TemplateID == "" || m.MatchedAt == "" {
		return dashapi.BoxFinding{}, false
	}
	// Only Observer's own templates run, so only their ids are believed: a line for a
	// template this build did not send is dropped.
	if _, ok := boxNucleiTemplates()[m.TemplateID+".yaml"]; !ok {
		return dashapi.BoxFinding{}, false
	}
	u, err := url.Parse(m.MatchedAt)
	if err != nil {
		return dashapi.BoxFinding{}, false
	}
	p := "app" + u.EscapedPath()
	level := "warning"
	switch strings.ToLower(m.Info.Severity) {
	case "critical", "high":
		level = "error"
	case "low", "info":
		level = "note"
	}
	return dashapi.BoxFinding{Step: "dast", Engine: "nuclei", RuleID: m.TemplateID, Level: level, Message: "The app answered an Observer check: " + m.TemplateID + ".", Path: p, Line: 0}, true
}

// boxNucleiTemplates are Observer's own templates: plain GETs, each with a matcher on
// what the app sends back.
func boxNucleiTemplates() map[string][]byte {
	return map[string][]byte{
		"observer-exposed-git.yaml": []byte(nucleiTemplate("observer-exposed-git", "Exposed git metadata", "high", "/.git/HEAD",
			"      - type: word\n        part: body\n        words:\n          - \"ref: refs/\"\n")),
		"observer-exposed-env.yaml": []byte(nucleiTemplate("observer-exposed-env", "Exposed environment file", "high", "/.env",
			"      - type: regex\n        part: body\n        regex:\n          - \"(?m)^[A-Z][A-Z0-9_]{2,}=.+$\"\n")),
		"observer-directory-listing.yaml": []byte(nucleiTemplate("observer-directory-listing", "Directory listing", "medium", "/",
			"      - type: word\n        part: body\n        words:\n          - \"Index of /\"\n")),
		"observer-debug-console.yaml": []byte(nucleiTemplate("observer-debug-console", "Framework debug console", "high", "/console",
			"      - type: word\n        part: body\n        words:\n          - \"Interactive Console\"\n          - \"Werkzeug\"\n        condition: or\n")),
		"observer-actuator-env.yaml": []byte(nucleiTemplate("observer-actuator-env", "Exposed application metrics and settings", "medium", "/actuator/env",
			"      - type: word\n        part: body\n        words:\n          - \"propertySources\"\n")),
		"observer-phpinfo.yaml": []byte(nucleiTemplate("observer-phpinfo", "Exposed phpinfo page", "medium", "/phpinfo.php",
			"      - type: word\n        part: body\n        words:\n          - \"PHP Version\"\n")),
	}
}

// nucleiTemplate renders one plain GET template with a status 200 matcher and the
// given extra matcher.
func nucleiTemplate(id, name, severity, p, matcher string) string {
	return "id: " + id + "\ninfo:\n  name: " + name + "\n  author: observer\n  severity: " + severity + "\n  tags: observer\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}" + p + "\"\n    matchers-condition: and\n    matchers:\n      - type: status\n        status:\n          - 200\n" + matcher
}
