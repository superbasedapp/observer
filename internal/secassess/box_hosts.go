package secassess

import (
	"slices"
	"strings"
)

// box_hosts.go is the extra hosts of a box assessment (the person is told explicitly
// that a host beyond the strict list is allowed, and can switch them off). A box reaches its profile's hosts; a few of them are beyond the strict
// list (the package hosts of the run box, github.com for the fetch box) and are
// used only where they apply: the Go module hosts when the project is a Go project,
// GitLab or Bitbucket when the repository is there. The person sees which extra
// hosts a run allows and why, and can switch them off for one run or for good; off
// leaves every extra host out of every box. The organization's network list and the
// profile still bound what a box reaches: the switch only narrows.

// BoxExtraHost is one host beyond a box's strict list, the box it is for and why.
type BoxExtraHost struct {
	Host string `json:"host"`
	// Box is "run" or "fetch".
	Box string `json:"box"`
	// Group is "go", "gitlab" or "bitbucket".
	Group string `json:"group"`
	// Why is the reason in words, as the plan, the profile editor and the report say it.
	Why string `json:"why"`
}

// The groups of extra hosts.
const (
	BoxExtraGo        = "go"
	BoxExtraGitLab    = "gitlab"
	BoxExtraBitbucket = "bitbucket"
)

// Closed codes of a step or a source an extra host decides.
const (
	// BoxRefusalHostOff: the run needs an extra host and the extra hosts are switched
	// off (for this run, or in Settings).
	BoxRefusalHostOff = "box_host_off"
	// BoxRefusalHostMissing: the run needs an extra host that the profile does not
	// reach (made before the organization's list allowed it, or the list leaves it out).
	BoxRefusalHostMissing = "box_host_missing"
	// BoxReasonHostNotAllowed is the reason of a step the run found, once it had the
	// files, to need a host its box does not reach.
	BoxReasonHostNotAllowed = "host_not_allowed"
)

var boxExtraHosts = []BoxExtraHost{
	{Host: "proxy.golang.org", Box: "run", Group: BoxExtraGo, Why: "Go modules for your tests"},
	{Host: "sum.golang.org", Box: "run", Group: BoxExtraGo, Why: "Go modules for your tests"},
	{Host: "gitlab.com", Box: "fetch", Group: BoxExtraGitLab, Why: "to fetch your repository from GitLab"},
	{Host: "bitbucket.org", Box: "fetch", Group: BoxExtraBitbucket, Why: "to fetch your repository from Bitbucket"},
}

// BoxExtraHosts are the extra hosts, in the order they are named.
func BoxExtraHosts() []BoxExtraHost { return append([]BoxExtraHost(nil), boxExtraHosts...) }

// BoxExtraHostOf is the extra host named h (case does not matter).
func BoxExtraHostOf(h string) (BoxExtraHost, bool) {
	h = strings.ToLower(strings.TrimSpace(h))
	for _, e := range boxExtraHosts {
		if e.Host == h {
			return e, true
		}
	}
	return BoxExtraHost{}, false
}

// BoxGoModuleHosts are the hosts `go` fetches modules and their checksums from.
func BoxGoModuleHosts() []string { return boxExtraGroup(BoxExtraGo) }

func boxExtraGroup(g string) []string {
	var out []string
	for _, e := range boxExtraHosts {
		if e.Group == g {
			out = append(out, e.Host)
		}
	}
	return out
}

// BoxHostsIn is what decides the extra hosts of one box.
type BoxHostsIn struct {
	// Off: the extra hosts are switched off (this run's choice or the setting).
	Off bool
	// GoModules: the project is a Go project whose tests fetch modules (a go.mod that
	// requires modules, and no vendor folder that holds them).
	GoModules bool
	// RepoHost is the repository's host for a repository run ("" for a folder).
	RepoHost string
	// Profile are the hosts the box's profile reaches.
	Profile []string
}

// BoxHostPlan is the network of one box as the run uses it.
type BoxHostPlan struct {
	// Allowed are the extra hosts the box reaches, each with why.
	Allowed []BoxExtraHost
	// Drop are the profile's hosts the box leaves out (extra hosts that are off or do
	// not apply). Empty: the box gets the profile's network as it is.
	Drop []string
	// Missing are extra hosts the run would use that the profile does not reach.
	Missing []BoxExtraHost
	// Withheld are extra hosts the run would use and the switch leaves out.
	Withheld []BoxExtraHost
}

// BoxRunBoxHosts is the run box's network: the Go module hosts only for a Go
// project that fetches modules, and none when the extra hosts are off.
func BoxRunBoxHosts(in BoxHostsIn) BoxHostPlan {
	return boxHostPlan(in, "run", func(e BoxExtraHost) bool { return e.Group == BoxExtraGo && in.GoModules })
}

// BoxFetchBoxHosts is the fetch box's network: GitLab or Bitbucket only for a
// repository on that host, and neither when the extra hosts are off.
func BoxFetchBoxHosts(in BoxHostsIn) BoxHostPlan {
	repo := strings.ToLower(in.RepoHost)
	return boxHostPlan(in, "fetch", func(e BoxExtraHost) bool { return e.Host == repo })
}

func boxHostPlan(in BoxHostsIn, box string, needed func(BoxExtraHost) bool) BoxHostPlan {
	var p BoxHostPlan
	for _, e := range boxExtraHosts {
		if e.Box != box {
			continue
		}
		has := boxHostIn(in.Profile, e.Host)
		need := needed(e)
		switch {
		case need && in.Off:
			p.Withheld = append(p.Withheld, e)
		case need && !has:
			p.Missing = append(p.Missing, e)
		case need:
			p.Allowed = append(p.Allowed, e)
		}
		if has && (in.Off || !need) {
			p.Drop = append(p.Drop, e.Host)
		}
	}
	return p
}

// BoxExtraHostsWords says which extra hosts a box may reach and why:
// "Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)". "" for none.
func BoxExtraHostsWords(hosts []BoxExtraHost) string {
	if len(hosts) == 0 {
		return ""
	}
	return "Allowed: " + boxHostsWhy(hosts)
}

// boxHostsWhy names hosts grouped by their reason: "a, b (why); c (why)".
func boxHostsWhy(hosts []BoxExtraHost) string {
	var order []string
	by := map[string][]string{}
	for _, e := range hosts {
		if _, ok := by[e.Why]; !ok {
			order = append(order, e.Why)
		}
		if !slices.Contains(by[e.Why], e.Host) {
			by[e.Why] = append(by[e.Why], e.Host)
		}
	}
	parts := make([]string, 0, len(order))
	for _, why := range order {
		parts = append(parts, strings.Join(by[why], ", ")+" ("+why+")")
	}
	return strings.Join(parts, "; ")
}

// BoxHostsOffWhere says where the extra hosts were switched off.
func BoxHostsOffWhere(bySetting bool) string {
	if bySetting {
		return "in Settings (Code security, \"Extra hosts for box assessments\")"
	}
	return "for this run"
}

// BoxHostsGate is what a plan says about the extra hosts.
type BoxHostsGate struct {
	// On: the run may use extra hosts; OffBySetting: the setting switched them off
	// (else, when !On, this run's choice did).
	On           bool `json:"on"`
	OffBySetting bool `json:"off_by_setting,omitempty"`
	// Allowed are the extra hosts this run's boxes may reach; Withheld the ones it
	// would use and leaves out; Missing the ones it would use that a profile lacks.
	Allowed  []BoxExtraHost `json:"allowed"`
	Withheld []BoxExtraHost `json:"withheld,omitempty"`
	Missing  []BoxExtraHost `json:"missing,omitempty"`
	// RepoUnknown: a repository run cannot know before the fetch whether the project
	// is a Go project; the run box then gets the Go module hosts only if it is.
	RepoUnknown bool `json:"repo_unknown,omitempty"`
	// Words is the plain sentence the plan shows.
	Words string `json:"words"`
	// RunDrop and FetchDrop are the profile hosts the run and the fetch box leave out
	// (extra hosts that are off or do not apply): the box is made with its profile's
	// hosts minus these, and read back against the same list.
	RunDrop   []string `json:"-"`
	FetchDrop []string `json:"-"`
}

// boxHostsGate fills the plan's extra hosts.
func boxHostsGate(f BoxFacts, sf BoxSetupFacts, req BoxRequest, g BoxGate) BoxHostsGate {
	off := req.NoExtraHosts || f.ExtraHostsOff
	hg := BoxHostsGate{On: !off, OffBySetting: f.ExtraHostsOff, Allowed: []BoxExtraHost{}}
	if g.FetchBox {
		p := BoxFetchBoxHosts(BoxHostsIn{Off: off, RepoHost: BoxRepoHost(req.RepoURL), Profile: sf.Fetch.Hosts})
		hg.FetchDrop = p.Drop
		hg.Allowed, hg.Withheld, hg.Missing = append(hg.Allowed, p.Allowed...), append(hg.Withheld, p.Withheld...), append(hg.Missing, p.Missing...)
	}
	if g.RunBox {
		goMods := f.GoModules
		if !boxIsLocal(req) {
			// Not known before the fetch: say what the run box gets if it is one.
			goMods, hg.RepoUnknown = true, true
		}
		p := BoxRunBoxHosts(BoxHostsIn{Off: off, GoModules: goMods, Profile: sf.Run.Hosts})
		hg.RunDrop = p.Drop
		hg.Allowed, hg.Withheld, hg.Missing = append(hg.Allowed, p.Allowed...), append(hg.Withheld, p.Withheld...), append(hg.Missing, p.Missing...)
	}
	hg.Words = boxHostsGateWords(hg)
	return hg
}

func boxHostsGateWords(hg BoxHostsGate) string {
	var parts []string
	if w := BoxExtraHostsWords(hg.Allowed); w != "" {
		if hg.RepoUnknown {
			w += ", the Go module hosts only if the repository turns out to be a Go project"
		}
		parts = append(parts, w+".")
	}
	if len(hg.Withheld) > 0 {
		parts = append(parts, "Extra hosts are switched off "+BoxHostsOffWhere(hg.OffBySetting)+", so no box reaches "+boxHostsWhy(hg.Withheld)+".")
	} else if !hg.On {
		parts = append(parts, "Extra hosts are switched off "+BoxHostsOffWhere(hg.OffBySetting)+": every box reaches only its strict list.")
	}
	if len(hg.Missing) > 0 {
		parts = append(parts, "The profiles do not reach "+boxHostsWhy(hg.Missing)+". Create profiles in this plan adds them where your organization's network list allows.")
	}
	if len(parts) == 0 {
		return "No extra hosts: every box reaches only its strict list."
	}
	return strings.Join(parts, " ")
}

// boxGoTestsBlocked is the reason a Go project's tests cannot fetch their modules in
// the run box ("" when they can, or the project is not one that fetches modules).
func boxGoTestsBlocked(hg BoxHostsGate) (code, reason string) {
	goHosts := func(list []BoxExtraHost) bool {
		return slices.ContainsFunc(list, func(e BoxExtraHost) bool { return e.Group == BoxExtraGo })
	}
	switch {
	case hg.RepoUnknown:
		return "", ""
	case goHosts(hg.Withheld):
		return BoxRefusalHostOff, "This Go project's tests fetch modules from " + strings.Join(BoxGoModuleHosts(), " and ") +
			", and extra hosts are switched off " + BoxHostsOffWhere(hg.OffBySetting) + ", so the module host is not allowed and the tests are not run. Turn the extra hosts on, or vendor the modules (go mod vendor), to run them."
	case goHosts(hg.Missing):
		return BoxRefusalHostMissing, "This Go project's tests fetch modules from " + strings.Join(BoxGoModuleHosts(), " and ") +
			", and the sandbox profile \"" + BoxProfileRun + "\" does not reach them, so the tests are not run. Create profiles in this plan adds them where your organization's network list allows."
	}
	return "", ""
}

// BoxGoNeedsModules reads a go.mod and says whether `go test` fetches modules: it
// requires at least one module and the project has no vendor/modules.txt (vendored
// modules need no network).
func BoxGoNeedsModules(goMod []byte, vendored bool) bool {
	if vendored {
		return false
	}
	inBlock := false
	for _, line := range strings.Split(string(goMod), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case inBlock && line == ")":
			inBlock = false
		case inBlock && line != "":
			return true
		case line == "require (" || line == "require(":
			inBlock = true
		case strings.HasPrefix(line, "require ") && !strings.HasSuffix(line, "("):
			return true
		}
	}
	return false
}
