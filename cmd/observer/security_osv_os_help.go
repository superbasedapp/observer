//go:build !sbo_omit_security && !sbo_omit_security_deps

package main

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secscan/osvdb"
)

// security_osv_os_help.go says, when a release database is why a host was
// not scanned, which database is missing, where it comes from and what the
// person does (lane C1). The accept is the person's own: the words only
// point at where it is given (Code security, Scanners, or `observer
// security scan db accept --os`); an agent can never give it (guard rule
// R-165).

// osDBHelp is that answer.
type osDBHelp struct {
	// Release is the release in words ("Ubuntu 26.04 LTS").
	Release string `json:"release"`
	// File is the release's database file ("Ubuntu-26.04-LTS.zip").
	File string `json:"file"`
	// Source is where the file comes from on this machine.
	Source string `json:"source"`
	// Help is what to do, in one or two sentences.
	Help string `json:"help"`
	// Accept is set when the person's one accept of the OS release
	// databases (Code security, Scanners) is what downloads it.
	Accept bool `json:"accept,omitempty"`
}

// osDBHelpRows are the cases, walked top down: the first row whose reason
// is the scan's and whose when holds (nil: always) answers. In the help,
// %[1]s is the release, %[2]s the file and %[3]s the source. The
// osReasonMissing rows follow osFetchGate's order.
var osDBHelpRows = []struct {
	reason string
	when   func(*depsScanEnv) bool
	accept bool
	help   string
}{
	{
		osReasonNotAccepted, nil, true,
		"The %[1]s database (%[2]s) is not on this machine yet. It downloads from %[3]s after you accept the OS release databases once, in Code security, Scanners (or `observer security scan db accept --os`). Then scan again.",
	},
	{
		osReasonMissing, func(e *depsScanEnv) bool { return e.managed && !e.mirror }, false,
		"The %[1]s database (%[2]s) is not on this machine. Your organization manages this machine and its OS release databases come only from %[3]s, which this machine is not set to use. Ask your administrator to turn it on.",
	},
	{
		osReasonMissing, func(e *depsScanEnv) bool { return !depsScannerSourceAllowed(e.cfg.Security, e.dbSource()) }, false,
		"The %[1]s database (%[2]s) is not on this machine, and the scanner sources your security settings allow do not include %[3]s, where it comes from.",
	},
	{
		osReasonMissing, func(e *depsScanEnv) bool { return !e.managed && osSettingFetchesNothing(e.dbSetting()) }, false,
		"The %[1]s database (%[2]s) is not on this machine, and your [security.deps] db_source setting fetches no OS release database. Remove db_source to download it from %[3]s.",
	},
	{
		osReasonFeedUnavailable, nil, false,
		"The %[1]s database (%[2]s) could not be fetched from %[3]s: it could not be reached, or what it sent did not verify. The next scan tries again.",
	},
	{
		osReasonNotPublished, nil, false,
		"The %[1]s database (%[2]s) is not published by %[3]s yet.",
	},
	{
		osReasonMissing, nil, false,
		"The %[1]s database (%[2]s) is not on this machine; it comes from %[3]s.",
	},
}

// osDatabaseHelp returns the answer for release r and a scan's reason, nil
// when the reason is not about the release's database.
func (e *depsScanEnv) osDatabaseHelp(r osvdb.OSRelease, reason string) *osDBHelp {
	source := "SuperBased's signed mirror at superbased.app"
	if e.managed {
		source = "your organization's mirror"
	}
	for _, row := range osDBHelpRows {
		if row.reason != reason || (row.when != nil && !row.when(e)) {
			continue
		}
		rel, file := osReleaseWords(r), r.ExportArtifact()
		return &osDBHelp{Release: rel, File: file, Source: source, Accept: row.accept && !e.managed, Help: fmt.Sprintf(row.help, rel, file, source)}
	}
	return nil
}

// osDistroNames are the distributions' names in words.
var osDistroNames = map[string]string{"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "rhel": "Red Hat Enterprise Linux", "rocky": "Rocky Linux"}

// osDistroName is a distribution's name in words.
func osDistroName(distro string) string {
	if n := osDistroNames[distro]; n != "" {
		return n
	}
	return distro
}

// osReleaseWords is a release in words ("Ubuntu 26.04 LTS", "Debian 12").
func osReleaseWords(r osvdb.OSRelease) string {
	s := osDistroName(r.Distro) + " " + r.Version
	if strings.HasSuffix(r.Ecosystem, ":LTS") {
		s += " LTS"
	}
	return s
}
