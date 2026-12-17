//go:build !sbo_omit_security

package main

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
	"github.com/marmutapp/superbased-observer/internal/secdepdetail/projectfs"
	"github.com/marmutapp/superbased-observer/internal/secexplain"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// security_feedback_fix.go is the suggest-a-fix half of the explain flow
// (`observer security explain <id> --fix`, os-and-ci plan section 14.8): the
// rule's fix hint and, for a dependency finding, the package, the installed
// version and the smallest fixed version, composed at view time from the
// lockfile and the node's LOCAL OSV database (internal/secdepdetail). Only
// versions and the rule's own template reach the prompt; advisory prose is
// never read into it. The call itself, its caps, the advisory label and the
// JUDGE-1 routing are explainSecurityFindingWith's, unchanged.

// securityFixContextFunc builds the suggest-a-fix rule data of finding f
// (evidence is its redacted evidence).
type securityFixContextFunc func(ctx context.Context, f secfinding.Finding, evidence string) secexplain.FixContext

// securityProjectRoots is the read-only store surface the fix context needs:
// the projects a finding's root hash can name.
type securityProjectRoots interface {
	SecProjectRefs(ctx context.Context) ([]store.SecProjectRef, error)
}

// securityPackageFindings is the optional store read of the other open
// findings of the same package (the store has it; a test fixture may not).
type securityPackageFindings interface {
	ListSecFindings(ctx context.Context, f store.SecFindingFilter) ([]secfinding.Finding, error)
}

// maxOtherPackageFindings caps the other findings of one package read for
// one pick.
const maxOtherPackageFindings = 50

// securityOtherPackageFindings lists the other open findings of the package
// and version f names in f's project, each with the advisory ids it names,
// so the fixed version clears them too (the dashboard drawer's rule).
func securityOtherPackageFindings(ctx context.Context, roots securityProjectRoots, f secfinding.Finding, evidence string) []secdepdetail.OtherFinding {
	lister, ok := roots.(securityPackageFindings)
	p, isPkg := secdepdetail.ParsePackage(string(f.Category), evidence)
	if !ok || !isPkg || f.Project.RootHash == "" {
		return nil
	}
	got, err := lister.ListSecFindings(ctx, store.SecFindingFilter{
		ProjectRootHash: f.Project.RootHash, Status: policy.FindingStatusOpen,
		Categories: []string{string(policy.FindingVulnerableDependency)},
		Ecosystems: []string{p.Ecosystem}, Package: p.String(), Limit: maxOtherPackageFindings + 1,
	})
	if err != nil {
		return nil
	}
	var out []secdepdetail.OtherFinding
	for _, o := range got {
		if o.ID != f.ID && len(out) < maxOtherPackageFindings {
			out = append(out, secdepdetail.OtherFinding{ID: o.ID, AdvisoryIDs: secdepdetail.AdvisoryIDs(o.Rule.ID, o.Message)})
		}
	}
	return out
}

// securityFixContextFor returns the fix-context builder over the store and
// the injected local OSV record read (securityLocalOSVLookup) and package
// read (securityLocalOSVPackageLookup, nil: this finding's advisories
// only); the fixed version then clears every known advisory of the
// package, the other open findings of the same package included. A finding
// whose project is no longer known, or whose lockfile cannot be read, still
// gets its hint and the package and version from the evidence; the fixed
// version is then simply absent (the prompt says none is known).
func securityFixContextFor(roots securityProjectRoots, lookup func(eco, id string) ([]byte, error), pkg func(eco, name string) ([]string, error)) securityFixContextFunc {
	return func(ctx context.Context, f secfinding.Finding, evidence string) secexplain.FixContext {
		fx := secexplain.FixContext{FixHint: f.FixHint}
		in := secdepdetail.Input{
			Category: string(f.Category), Evidence: evidence, RuleID: f.Rule.ID, Message: f.Message,
			RelPath: f.Location.RelPath, LookupRecord: lookup, LookupPackage: pkg,
			OtherFindings: securityOtherPackageFindings(ctx, roots, f, evidence),
		}
		if root := securityProjectRootOf(ctx, roots, f.Project.RootHash); root != "" {
			in.ReadFile = func(rel string) ([]byte, error) { return projectfs.Read(root, rel, projectfs.MaxLockfileBytes) }
		}
		if d, ok := secdepdetail.Build(in); ok {
			fx.Package, fx.Version, fx.FixedVersion = d.Name, d.Version, d.SuggestedVersion
		}
		return fx
	}
}

// securityProjectRootOf resolves a finding's project root hash to the
// project's root path ("" when unknown).
func securityProjectRootOf(ctx context.Context, roots securityProjectRoots, hash string) string {
	if roots == nil || hash == "" {
		return ""
	}
	refs, err := roots.SecProjectRefs(ctx)
	if err != nil {
		return ""
	}
	for _, r := range refs {
		if secposture.ProjectRootHash(r.Root) == hash {
			return r.Root
		}
	}
	return ""
}
