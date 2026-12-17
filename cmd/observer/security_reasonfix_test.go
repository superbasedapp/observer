//go:build !sbo_omit_security && !sbo_omit_security_cloud && !sbo_omit_security_surface && !sbo_omit_security_dast && !sbo_omit_security_deps && !sbo_omit_security_scan_scalibr && !sbo_omit_security_scan_os && !sbo_omit_security_scan_host

package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/secimage"
	"github.com/marmutapp/superbased-observer/internal/secscan/depscan"
)

// nobodyCanFix are the reasons no one can change from a dashboard (the
// words stand alone), each with why. A new reason that is not here needs an
// action: a switch, the organization's setting and a request, an install, a
// terminal, a page or a retry.
var nobodyCanFix = map[string]string{
	"domains/" + secfix.DomainsNucleiPlatform: "nuclei is published for Linux amd64 only",
	"hosts/" + secfix.HostNoOSRelease:         "the host itself carries no release file",
	"hosts/" + secfix.HostDistro:              "a distribution this build does not match",
	"hosts/" + secfix.HostRelease:             "a release this build does not match",
	"hosts/" + secfix.HostNotPublished:        "no advisory database is published for it",
	"hosts/" + secfix.HostNoCanary:            "no self-test exists for the release",
	"hosts/" + secfix.HostRPMOnWindows:        "a platform limit; the words name the other way",
	"hosts/" + secfix.HostOtherRelease:        "a note about one package, not a stop",
	"hosts/" + secfix.HostNotCompiled:         "this build has no scanner",
	"hosts/" + secfix.HostUnsupported:         "this platform has no scanner",
	"hosts/" + secfix.HostReadCapExceeded:     "the host's files are over the read cap",
	"hosts/" + secfix.HostReadUnsafe:          "the host sent an unsafe path",
}

// TestEveryInfraReasonHasAFix is the no dead ends rule for the
// Infrastructure security cards and the secret check: every reason a card
// can show has a row in internal/secfix, every row has an action (or is
// named in nobodyCanFix with why), and no sentence names a component id.
func TestEveryInfraReasonHasAFix(t *testing.T) {
	kinds := secfix.Kinds()
	compID := regexp.MustCompile(`\bsecurity\.[a-z]`)
	for _, r := range secfix.Rows() {
		key := string(r.Surface) + "/" + r.Code
		if !slices.Contains(kinds, r.Kind) {
			t.Errorf("%s: unknown kind %q", key, r.Kind)
		}
		if strings.Contains(r.Words, "—") || compID.MatchString(r.Words) || compID.MatchString(r.Label) {
			t.Errorf("%s: words name a component id or use an em dash: %q", key, r.Words)
		}
		if r.Kind == secfix.Nobody {
			if _, ok := nobodyCanFix[key]; !ok {
				t.Errorf("%s: no action, and it is not a reason no one can fix (nobodyCanFix)", key)
			}
			continue
		}
		if r.Label == "" {
			t.Errorf("%s: an action with no label", key)
		}
		if r.Kind == secfix.TurnOn || (r.Kind == secfix.OrgAllow && r.Component != "") {
			if _, ok := components.Get(r.Component); !ok {
				t.Errorf("%s: component %q is not in the catalog", key, r.Component)
			}
		}
		if r.Kind == secfix.TurnOn && r.Component == "" {
			t.Errorf("%s: a turn_on with no component", key)
		}
		if r.Kind == secfix.Terminal {
			// A cloud row may type a command for some clouds only (a sign-in
			// of Observer's own checker): one is enough.
			found := false
			for _, pr := range secfix.Providers() {
				p := secfix.Params{ProviderID: pr.ID, Profile: "audit", Host: "web-1"}
				if _, ok := secfix.Command(r.Surface, r.Code, p, "linux", "amd64"); ok {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: a terminal fix with no command on linux", key)
			}
		}
		if r.Kind == secfix.Link && r.KeyPage {
			for _, pr := range secfix.Providers() {
				if pr.KeyPage == "" && pr.ID != "aws" && pr.ID != "azure" && pr.ID != "gcp" {
					t.Errorf("%s: %s has no key page to open", key, pr.ID)
				}
			}
		}
	}
	for key := range nobodyCanFix {
		s, c, _ := strings.Cut(key, "/")
		if r, ok := secfix.For(secfix.Surface(s), c); !ok || r.Kind != secfix.Nobody {
			t.Errorf("%s is listed as nobody can fix but its row has an action (or no row)", key)
		}
	}

	// Every reason each card can end with has a row.
	need := map[secfix.Surface][]string{
		secfix.Cloud:       {secfix.CloudOff, secfix.CloudOrgBlocked, secfix.CloudProwlerMissing, secfix.CloudProwlerUntested, secfix.CloudProwlerInstallFailed, secfix.CloudCLIMissing, secfix.CloudSignIn, secfix.CloudSignInKey},
		secfix.Domains:     {secfix.DomainsOff, secfix.DomainsOrgBlocked},
		secfix.Hosts:       {secfix.HostsOff, secfix.HostsOrgBlocked, secfix.HostOSCheckOff, secfix.HostOSCheckOrgBlocked},
		secfix.SecretCheck: {secfix.SecretCheckOff, secfix.SecretCheckOrgBlocked},
	}
	for code := range cloudReasonWords {
		need[secfix.Cloud] = append(need[secfix.Cloud], code)
	}
	for code := range surfaceNucleiWords {
		need[secfix.Domains] = append(need[secfix.Domains], code)
	}
	for code := range hostReasonWords {
		need[secfix.Hosts] = append(need[secfix.Hosts], code)
	}
	need[secfix.Hosts] = append(need[secfix.Hosts],
		depscan.ReasonNoOSCanary, depscan.ReasonRPMOnWindows, depscan.ReasonNoOSRelease, depscan.ReasonDistroNotSupported,
		depscan.ReasonReleaseNotSupported, depscan.ReasonFeedUnavailable, depscan.ReasonReleaseNotPublished, depscan.ReasonOtherRelease,
		depscan.ReasonImageEntryRefused, depscan.ReasonNoImagePackages, depscan.ReasonDatabaseLinkFailed, depscan.ReasonNoDatabase,
		depscan.ReasonMatchFailed, depscan.ReasonUnsupported, depscan.ReasonNotCompiled, depscan.ReasonNotInstalled,
		depscan.ReasonEngineFailed, depscan.ReasonIsolationRefused, depscan.ReasonDBNotAccepted,
		secimage.ReasonCapExceeded, secimage.ReasonCorrupt, secimage.ReasonUnsafe, secimage.ReasonOutputFailed, secimage.ReasonNotADirectory,
	)
	for s, codes := range need {
		for _, c := range codes {
			if _, ok := secfix.For(s, c); !ok {
				t.Errorf("%s/%s: a reason the card can show has no row in internal/secfix", s, c)
			}
		}
	}

	// A managed machine downloads no scanner: no reason offers Install
	// Prowler there, each becomes the organization's (CloudProwlerManaged).
	managed := secFixEnv{noDownloads: true}
	for _, r := range secfix.Rows() {
		if r.Kind != secfix.InstallProwler {
			continue
		}
		if f := managed.fix(r.Surface, r.Code, secfix.Params{}); f.Kind != string(secfix.OrgAllow) || f.Code != secfix.CloudProwlerManaged {
			t.Errorf("%s/%s on a managed machine: kind %s code %s, want the organization's", r.Surface, r.Code, f.Kind, f.Code)
		}
	}
}

// TestEveryCloudCLIInstallHasAWay: on each OS a person can run Observer on,
// a missing cloud command line offers its install command or, where the
// vendor publishes none for that OS, a link to its download page; never a
// line with no button.
func TestEveryCloudCLIInstallHasAWay(t *testing.T) {
	for _, pr := range secfix.Providers() {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			p := secfix.Params{ProviderID: pr.ID}
			if _, ok := secfix.Command(secfix.Cloud, secfix.CloudCLIMissing, p, goos, "amd64"); !ok && pr.InstallPage == "" {
				t.Errorf("%s on %s: no install command and no download page", pr.ID, goos)
			}
		}
	}
}
