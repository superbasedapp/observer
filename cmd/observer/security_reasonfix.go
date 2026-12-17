//go:build !sbo_omit_security

package main

import (
	"context"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/marmutapp/superbased-observer/internal/accessgrant"
	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secfix"
	"github.com/marmutapp/superbased-observer/internal/settingslink"
)

// security_reasonfix.go turns a card's reason into its fix on this machine (the
// "no dead ends" rule, docs/app-design-system.md "Every reason links to its
// fix"): the row of internal/secfix, with the organization's name and its
// dashboard's Node components link, the provider, the host and the text a
// terminal fix types. Every Infrastructure security card and the secret
// check build their reasons here, so a reason with no fix cannot be shown
// (TestEveryInfraReasonHasAFix).

// secFixEnv is what the fixes depend on: the component state and the
// organization's dashboard address.
type secFixEnv struct {
	snap    componentstate.Snapshot
	orgAddr string
	// noDownloads: an organization manages this machine, so Observer
	// downloads no scanner here (surfaceManaged's rule): no row offers an
	// install from the internet.
	noDownloads bool
}

// loadSecFixEnv resolves the component state of cfg and, on a managed
// machine, the organization's dashboard address.
func loadSecFixEnv(cfg config.Config) secFixEnv {
	e := secFixEnv{snap: componentSnapshotForConfig(cfg)}
	if !e.snap.Governed.OrgManaged {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if st, done := openComponentGovernanceStore(ctx, cfg.Observer.DBPath); st != nil {
		defer done()
		if enr, err := st.LoadEnrolment(ctx); err == nil {
			e.orgAddr = orgDashboardAddress(enr)
		}
		if lookup := codeSecurityManagedLookup(st); lookup != nil {
			e.noDownloads = lookup()
		}
	}
	return e
}

// loadSecFixEnvAt is loadSecFixEnv for a config path; a config that cannot
// be read gives an unmanaged machine's env.
func loadSecFixEnvAt(configPath string) secFixEnv {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return secFixEnv{}
	}
	return loadSecFixEnv(cfg)
}

// orgManagesScanners is the rule the Prowler install shares with nuclei and
// its templates (surfaceManaged): on a machine an organization manages,
// Observer downloads no scanner; scanners come only from its mirror. It
// lives here, in every build that has security, so the cloud check keeps the
// rule in a build without the Domains check.
func orgManagesScanners(configPath string) bool {
	cfg, err := config.Load(config.LoadOptions{GlobalPath: configPath})
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, done := openComponentGovernanceStore(ctx, cfg.Observer.DBPath)
	if st == nil {
		return false
	}
	defer done()
	if lookup := codeSecurityManagedLookup(st); lookup != nil {
		return lookup()
	}
	return false
}

// orgBlockReasons are the resolver reasons that mean the organization (its
// node.components policy, its plan, its availability, its local ceiling)
// keeps a component off, so only the organization can turn it on.
var orgBlockReasons = []components.Reason{
	components.ReasonPolicyDenied, components.ReasonPolicyUnlisted, components.ReasonNotAvailable,
	components.ReasonNotEntitled, components.ReasonAboveCeiling,
}

// orgBlocks reports that the organization keeps id off on this machine.
// The secret check also waits for the organization's own allow on a managed
// machine (secretCheckGate).
func (e secFixEnv) orgBlocks(id string) bool {
	if !e.snap.Governed.OrgManaged {
		return false
	}
	if d, ok := e.snap.Decision(id); ok && d.State == components.StateBlocked && slices.Contains(orgBlockReasons, d.Reason) {
		return true
	}
	return orgAllowNeeded[id] && !e.snap.OrgAllows(id)
}

// orgAllowNeeded are the components a managed machine runs only when its
// organization allows them by its own choice (they send something off the
// machine on a person's click).
var orgAllowNeeded = map[string]bool{"security.secret-check": true}

// componentFix is the fix of a component a card needs: nil when it runs,
// orgCode when the organization keeps it off, offCode when it is only off.
func (e secFixEnv) componentFix(surface secfix.Surface, id, offCode, orgCode string) *dashapi.Fix {
	if e.orgBlocks(id) {
		f := e.fix(surface, orgCode, secfix.Params{})
		return &f
	}
	if securitySelected(e.snap, id) {
		return nil
	}
	f := e.fix(surface, offCode, secfix.Params{})
	return &f
}

// fix builds one reason's fix. A code the table does not carry (a scanner
// added a reason after this build) reads in its own words, with no fix
// claimed: TestEveryInfraReasonHasAFix keeps that from shipping.
func (e secFixEnv) fix(surface secfix.Surface, code string, p secfix.Params) dashapi.Fix {
	r, ok := secfix.For(surface, code)
	if !ok {
		r = secfix.Row{Surface: surface, Code: code, Words: code, Kind: secfix.Nobody}
	}
	if e.snap.Governed.OrgManaged {
		p.Org = e.snap.Governed.OrgLabel()
	}
	words := ""
	if r.Kind == secfix.InstallProwler && e.noDownloads {
		// A managed machine downloads no scanner: the reason stays, its fix
		// becomes the organization's.
		words = p.Fill(r.Words) + " "
		code = secfix.CloudProwlerManaged
		r, _ = secfix.For(surface, code)
	}
	f := dashapi.Fix{
		Surface: string(surface), Code: code, Words: words + p.Fill(r.Words), Kind: string(r.Kind), Label: p.Fill(r.Label),
		Component: r.Component, Href: r.Href,
	}
	if r.Component != "" {
		f.ComponentName = componentTitle(r.Component)
	}
	switch r.Kind {
	case secfix.OrgAllow:
		f.OrgName = e.snap.Governed.OrgLabel()
		if r.Component == "" {
			// Nothing on the organization's dashboard turns this on yet
			// (nuclei is not in its scanner mirror): the request says what
			// is missing, and no link pretends a setting exists.
			f.RequestType = accessgrant.TypeOther
			f.RequestMessage = "Please make this available on my machine: " + f.Words
			break
		}
		l := settingslink.OrgComponent(e.orgAddr, r.Component)
		f.OrgSettings, f.OrgSettingsLabel = l.Href, l.Label
		f.RequestType = accessgrant.TypeComponentEnable
		f.RequestMessage = "Please allow " + f.ComponentName + " on my machine. " + f.Words
	case secfix.InstallProwler:
		// The install's second way, in a terminal where its output shows.
		if exe, err := os.Executable(); err == nil {
			p.Observer = exe
		}
		if cmd, ok := secfix.Command(surface, code, p, runtime.GOOS, runtime.GOARCH); ok {
			f.Command = cmd
		}
	case secfix.Terminal:
		f.Provider, f.Profile, f.LocalEndpoint, f.Host = p.ProviderID, p.Profile, p.LocalEndpoint, p.Host
		cmd, ok := secfix.Command(surface, code, p, runtime.GOOS, runtime.GOARCH)
		if !ok {
			// No command on this OS (or a value unsafe to type): the
			// command line's own download page when the cloud has one,
			// else the words stand alone rather than offering a terminal
			// that types nothing.
			if pr, has := secfix.ProviderFor(p.ProviderID); has && pr.InstallPage != "" && code == secfix.CloudCLIMissing {
				f.Kind, f.Href = string(secfix.Link), pr.InstallPage
				f.Label = "Open the " + pr.Name + " command line download page"
				break
			}
			f.Kind, f.Label = string(secfix.Nobody), ""
			break
		}
		f.Command = cmd
	case secfix.Link:
		f.Provider = p.ProviderID
		if pr, ok := secfix.ProviderFor(p.ProviderID); ok {
			f.Href = pr.Access
			if r.KeyPage && pr.KeyPage != "" {
				f.Href = pr.KeyPage
			}
		}
	}
	return f
}

// componentTitle is a component's name for people, never its id.
func componentTitle(id string) string {
	if c, ok := components.Get(id); ok && c.Title != "" {
		return c.Title
	}
	return id
}
