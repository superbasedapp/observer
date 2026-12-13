//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_row_sandhold.go is the one place the box assessment's setup names the
// SandHold row: how its saved profiles and secrets are read, and how the run, fetch and
// review profiles are offered. The box assessment's own files (security_assess_box_*.go,
// internal/secassess/box*.go) name no backend; this file registers the row's setup into
// the neutral table (boxSetupRows) and is the only reader of SandHold's profile and
// secret lists for it.
//
// Ported from the fork's security_assess_box_wire.go (boxProfileOf, boxMemoryMiB,
// boxReviewFacts, offerProfiles, boxAddExtraHosts, orgRefusedHosts, offerReviewProfile).
// What changed: the connection is the row's own (the neutral opener built it and checked
// its endpoint binding), and the fork's scan profile is not offered (the scan box here
// is made with no profile).

// sandholdPlaceholderPrefix is what the node puts in a box's environment for a secret it
// keeps bound to a host: "sandhold-ph-" and 32 hex characters (the node contract).
const sandholdPlaceholderPrefix = "sandhold-ph-"

func init() {
	boxSetupRows[sandboxremote.VendorSandHold] = boxSetupRow{
		PlaceholderPrefix: sandholdPlaceholderPrefix,
		Open: func(conn boxConn) (boxSetup, bool) {
			b, ok := conn.Client.(*sandhold.Box)
			if !ok || b.API() == nil {
				return nil, false
			}
			return sandholdBoxSetup{c: b.API()}, true
		},
	}
}

// sandholdBoxSetup reads and offers the SandHold profiles of one connection.
type sandholdBoxSetup struct{ c *sandhold.Client }

// Facts reads the run and fetch profiles, each review provider's key and review
// profile. A node with no secrets route (an older node: the list is answered not found,
// not allowed or not implemented) has no keys: every key then reads as absent. Any other
// failure of the secret list (a refused sign-in, a node error, no answer) is carried as
// ReviewErr and the keys are left unread, never read as absent: a plan that holds the
// model review says the setup could not be read (box_setup_unreadable) instead of
// sending the person to create a key that may already be there. Only the review uses
// the list, so a plan of tests, the app scan or a repository fetch is not refused for it.
func (s sandholdBoxSetup) Facts(ctx context.Context) (dashapi.BoxSetup, error) {
	profs, err := s.c.ListProfiles(ctx)
	if err != nil {
		return dashapi.BoxSetup{}, fmt.Errorf("read the sandbox's profiles: %w", err)
	}
	out := dashapi.BoxSetup{Offered: true, PlaceholderPrefix: sandholdPlaceholderPrefix}
	for _, p := range profs {
		switch p.Name {
		case secassess.BoxProfileRun:
			out.Run = sandholdBoxProfileOf(p)
		case secassess.BoxProfileFetch:
			out.Fetch = sandholdBoxProfileOf(p)
		}
	}
	secrets, err := s.c.ListSecrets(ctx)
	if err != nil && !sandholdNoSecretsRoute(err) {
		out.ReviewErr = fmt.Sprintf("read the sandbox's secrets: %v", err)
		return out, nil
	}
	out.Review = sandholdBoxReviewFacts(secrets, profs)
	return out, nil
}

// sandholdNoSecretsRoute says the node has no secret list at all: it answered the route
// not found, not allowed or not implemented. Only that reads as "no keys"; a node that
// has the route and failed to answer does not.
func sandholdNoSecretsRoute(err error) bool {
	var ae *sandhold.APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.Status {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return true
	}
	return false
}

// sandholdBoxProfileOf is a profile as a plan reads it. The network is the one a box
// from the profile gets, as the node derives it (the profile's own hosts plus its bound
// secrets' hosts); an older node that does not say reads the profile's own list.
func sandholdBoxProfileOf(p sandhold.Profile) dashapi.BoxProfile {
	out := dashapi.BoxProfile{Exists: true, Network: "none", Secrets: len(p.SecretLinks)}
	if n := len(p.Setup.Secrets); n > out.Secrets {
		out.Secrets = n
	}
	if z := p.Setup.Size; z != nil {
		out.MemoryMiB = sandholdBoxMemoryMiB(z.Memory)
	}
	var open bool
	var allow []string
	switch {
	case p.Network != nil:
		open, allow = p.Network.Open, p.Network.Allow
	case p.Setup.Network != nil:
		open, allow = p.Setup.Network.Open, p.Setup.Network.Allow
	}
	switch {
	case open:
		out.Network = "open"
	case len(allow) > 0:
		out.Network = "limited"
		out.Hosts = append([]string(nil), allow...)
	}
	return out
}

// sandholdLinked are the names of the secrets a profile links: the node's own list of
// links, else the setup's.
func sandholdLinked(p sandhold.Profile) []string {
	var out []string
	for _, l := range p.SecretLinks {
		out = append(out, l.Name)
	}
	if len(out) == 0 {
		out = append(out, p.Setup.Secrets...)
	}
	return out
}

// sandholdBoxMemoryMiB reads a Kubernetes-style quantity ("2Gi", "2048Mi", "2G") as MiB;
// 0 when it is empty or not understood.
func sandholdBoxMemoryMiB(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	mult := map[string]float64{"Ki": 1.0 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1 << 20, "K": 1000.0 / (1 << 20), "M": 1e6 / (1 << 20), "G": 1e9 / (1 << 20)}
	for _, suf := range []string{"Ki", "Mi", "Gi", "Ti", "K", "M", "G"} {
		if strings.HasSuffix(s, suf) {
			n, err := strconv.ParseFloat(strings.TrimSuffix(s, suf), 64)
			if err != nil || n < 0 {
				return 0
			}
			return int(n * mult[suf])
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 {
		return 0
	}
	return int(n / (1 << 20))
}

// sandholdBoxReviewFacts reads each review provider's key and profile from the node's
// lists.
func sandholdBoxReviewFacts(secrets []sandhold.Secret, profs []sandhold.Profile) map[string]dashapi.BoxReviewFact {
	byName := map[string]sandhold.Secret{}
	for _, s := range secrets {
		byName[s.Name] = s
	}
	byProfile := map[string]sandhold.Profile{}
	for _, p := range profs {
		byProfile[p.Name] = p
	}
	out := map[string]dashapi.BoxReviewFact{}
	for _, p := range secassess.BoxReviewProviders() {
		if p.Free || p.Secret == "" {
			continue
		}
		var rf dashapi.BoxReviewFact
		if s, ok := byName[p.Secret]; ok {
			rf.SecretExists, rf.SecretBound = true, s.Bound
			rf.SecretHosts = append([]string(nil), s.Hosts...)
		}
		if pr, ok := byProfile[secassess.BoxReviewProfileName(p.ID)]; ok {
			rf.Profile = sandholdBoxProfileOf(pr)
			rf.Linked = sandholdLinked(pr)
		}
		out[p.ID] = rf
	}
	return out
}

// OfferProfiles creates the run and fetch profiles that do not exist on the node. When
// extraHosts is on, a profile that was there already gets the extra hosts it lacks.
func (s sandholdBoxSetup) OfferProfiles(ctx context.Context, extraHosts bool) ([]dashapi.BoxProfileResult, error) {
	have, err := s.c.ListProfiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the sandbox's profiles: %w", err)
	}
	byName := map[string]sandhold.Profile{}
	for _, p := range have {
		byName[p.Name] = p
	}
	iso, _ := sandhold.TierForClass(vocab.ClassHWVM)
	var out []dashapi.BoxProfileResult
	for _, spec := range secassess.BoxProfileOffers() {
		r := dashapi.BoxProfileResult{Name: spec.Name}
		if p, ok := byName[spec.Name]; ok {
			r.Existed = true
			if extraHosts {
				s.addExtraHosts(ctx, p, spec, &r)
			}
			out = append(out, r)
			continue
		}
		save := func(allow []string) error {
			setup := sandhold.ProfileSetup{
				Isolation: iso, TimeoutSeconds: spec.TimeoutSeconds, Packages: spec.Packages,
				Size: &sandhold.ProfileSize{CPU: spec.CPU, Memory: spec.Memory},
			}
			if len(allow) > 0 {
				setup.Network = &sandhold.CreateNetwork{Allow: allow}
			}
			_, err := s.c.SaveProfile(ctx, spec.Name, sandhold.ProfileSave{Setup: setup, About: spec.About}, "")
			return err
		}
		serr := save(spec.Allow)
		// An organization's network list is the node operator's: a host it does not
		// allow is left out of the profile (once, with the hosts named), so the box
		// reaches what the organization allows and the plan shows exactly that.
		if left := sandholdOrgRefusedHosts(serr); len(left) > 0 && len(spec.Allow) > 0 {
			if kept := sandholdWithoutHosts(spec.Allow, left); len(kept) > 0 {
				if serr = save(kept); serr == nil {
					r.Left = left
				}
			}
		}
		switch {
		case serr == nil:
			r.Created = true
		case errors.Is(serr, sandhold.ErrProfileExists):
			r.Existed = true
		default:
			r.Problem = sandholdProfileProblem(serr)
		}
		out = append(out, r)
	}
	return out, nil
}

// addExtraHosts adds to a profile that was already there the extra hosts its offer names
// and it lacks (a profile made before the organization's network list allowed them). Only
// the missing extra hosts are added; everything else the person set stays. A host the
// organization's list still refuses is left out and named.
func (s sandholdBoxSetup) addExtraHosts(ctx context.Context, p sandhold.Profile, spec secassess.BoxProfileSpec, r *dashapi.BoxProfileResult) {
	var have []string
	if p.Setup.Network != nil {
		if p.Setup.Network.Open {
			return
		}
		have = p.Setup.Network.Allow
	}
	if len(have) == 0 {
		return // a profile with no network: the person's choice, not widened here
	}
	var missing []string
	for _, h := range spec.Allow {
		if _, extra := secassess.BoxExtraHostOf(h); extra && !sandholdHostListed(have, h) {
			missing = append(missing, h)
		}
	}
	if len(missing) == 0 {
		return
	}
	save := func(add []string) error {
		setup := p.Setup
		n := *p.Setup.Network
		n.Allow = append(append([]string(nil), have...), add...)
		setup.Network = &n
		_, err := s.c.SaveProfile(ctx, p.Name, sandhold.ProfileSave{Setup: setup, About: p.About, Shared: p.Shared}, p.ETag)
		return err
	}
	err := save(missing)
	if left := sandholdOrgRefusedHosts(err); len(left) > 0 {
		r.Left = left
		if kept := sandholdWithoutHosts(missing, left); len(kept) > 0 {
			if err = save(kept); err == nil {
				r.Added, r.Updated = kept, true
			}
		} else {
			err = nil
		}
	} else if err == nil {
		r.Added, r.Updated = missing, true
	}
	if err != nil {
		r.Problem = "The extra hosts could not be added: " + sandholdProfileProblem(err)
	}
}

// OfferReviewProfile creates one provider's review profile when it is missing: a profile
// that links the provider's model key and reaches the provider's host only. It makes the
// profile only when the node's secret of that name is bound to the provider's host: a
// plain secret would put the real key in the box.
func (s sandholdBoxSetup) OfferReviewProfile(ctx context.Context, providerID string) (dashapi.BoxProfileResult, error) {
	p, ok := secassess.BoxReviewProviderByID(providerID)
	spec, hasSpec := secassess.BoxReviewProfileSpec(p)
	if !ok || !hasSpec {
		return dashapi.BoxProfileResult{}, fmt.Errorf("%q is not a provider a review box can call", providerID)
	}
	res := dashapi.BoxProfileResult{Name: spec.Name}
	have, err := s.c.ListProfiles(ctx)
	if err != nil {
		return res, fmt.Errorf("read the sandbox's profiles: %w", err)
	}
	for _, pr := range have {
		if pr.Name == spec.Name {
			res.Existed = true
			return res, nil
		}
	}
	secrets, err := s.c.ListSecrets(ctx)
	if err != nil {
		return res, fmt.Errorf("read the sandbox's secrets: %w", err)
	}
	var key *sandhold.Secret
	for i := range secrets {
		if secrets[i].Name == p.Secret {
			key = &secrets[i]
		}
	}
	switch {
	case key == nil:
		res.Problem = "The sandbox has no secret named " + p.Secret + ". Add it in the sandbox's portal (Secrets) with your " + p.Title + " key, bound to " + p.Host + "."
		return res, nil
	case !key.Bound:
		res.Problem = "The secret " + p.Secret + " is a plain secret: a box that links it would hold the real key. Set it again bound to " + p.Host + "."
		return res, nil
	case !sandholdHostListed(key.Hosts, p.Host):
		res.Problem = "The secret " + p.Secret + " is bound to " + strings.Join(key.Hosts, ", ") + ", not to " + p.Host + ". Set it again bound to " + p.Host + "."
		return res, nil
	}
	iso, _ := sandhold.TierForClass(vocab.ClassHWVM)
	setup := sandhold.ProfileSetup{
		Isolation: iso, TimeoutSeconds: spec.TimeoutSeconds, Secrets: spec.Secrets,
		Size:    &sandhold.ProfileSize{CPU: spec.CPU, Memory: spec.Memory},
		Network: &sandhold.CreateNetwork{Allow: spec.Allow},
	}
	_, serr := s.c.SaveProfile(ctx, spec.Name, sandhold.ProfileSave{Setup: setup, About: spec.About}, "")
	switch {
	case serr == nil:
		res.Created = true
	case errors.Is(serr, sandhold.ErrProfileExists):
		res.Existed = true
	default:
		res.Problem = sandholdProfileProblem(serr)
	}
	return res, nil
}

// sandholdOrgRefusedHosts reads the hosts a node refused for the organization's network
// list ("network targets not allowed for this organisation: a, b"); nil for any other
// refusal, including the platform's own floor, which nobody can allow.
func sandholdOrgRefusedHosts(err error) []string {
	var ae *sandhold.APIError
	if err == nil || !errors.As(err, &ae) || ae.Status < 400 || ae.Status >= 500 {
		return nil
	}
	const marker = "network targets not allowed for this organisation:"
	i := strings.Index(ae.Msg, marker)
	if i < 0 {
		return nil
	}
	rest := ae.Msg[i+len(marker):]
	if j := strings.Index(rest, " ("); j >= 0 {
		rest = rest[:j]
	}
	var out []string
	for _, h := range strings.Split(rest, ",") {
		if h = strings.TrimSpace(h); h != "" && len(h) <= 253 && strings.Trim(h, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-*") == "" {
			out = append(out, h)
		}
	}
	return out
}

// sandholdWithoutHosts is the list without the named hosts.
func sandholdWithoutHosts(list, drop []string) []string {
	skip := map[string]bool{}
	for _, h := range drop {
		skip[strings.ToLower(h)] = true
	}
	var out []string
	for _, h := range list {
		if !skip[strings.ToLower(h)] {
			out = append(out, h)
		}
	}
	return out
}

// sandholdHostListed says host is among hosts (a host name is not case-sensitive).
func sandholdHostListed(hosts []string, host string) bool {
	for _, h := range hosts {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// sandholdProfileProblem says in a sentence why a profile could not be made. The node's
// own words stand; a plan refusal is named as one, since only the person can fix it in
// the node's portal.
func sandholdProfileProblem(err error) string {
	if ae, ok := sandhold.PlanRefusal(err); ok {
		return "The node refused: your SandHold account needs attention (" + sandhold.PlainLine(ae.Error()) + ")."
	}
	msg := sandhold.PlainLine(err.Error())
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}
