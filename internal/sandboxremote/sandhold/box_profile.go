package sandhold

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// box_profile.go is a box started from a SandHold profile the launch or
// the app named (BoxSpec.FromProfile; a configured template keeps its own
// path and is not read here). The profile is read before the create, and
// the box gets the profile's derived network: the profile's own hosts plus
// the hosts of the secrets it links, as the node derives it. A host list in
// force for the launch (the developer's own, the organization's, or both
// narrowed together, IP-5) only narrows it: the create asks for the hosts
// both allow, and the hosts the narrowing left out are said (profileFit's
// note). Whether the profile can be given at all is decided on the
// profile's own hosts; Observer's own model route (the AI gateway's host,
// the one a create-time bound credential is for) is added after that
// decision and never counts as a host the profile shares with the list. A
// profile whose network the launch's network tier cannot give is refused
// before any box is made. After the create, the box is checked against
// what was asked: the profile's isolation, size and packages always, and
// its network against the list the create asked or, when the profile's own
// network stood, against the profile's derived list (read back from the
// node's report, as for any host list).

// profileOf reads the profile a box starts from. A name the node does not
// know is ErrTemplateUnavailable (no box is made); a node from before
// profiles that keeps only templates is read through /v1/templates.
func (b *Box) profileOf(ctx context.Context, name string) (*Profile, error) {
	cctx, cancel := context.WithTimeout(ctx, callWait)
	defer cancel()
	p, err := b.api.GetProfile(cctx, name)
	if err == nil {
		return &p, nil
	}
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		if ae.Code == "" && !strings.Contains(strings.ToLower(ae.Msg), "profile") {
			// No /v1/profiles route: a node from before profiles.
			var t Profile
			if terr := b.api.Do(cctx, http.MethodGet, "/v1/templates/"+name, nil, &t); terr == nil {
				t.clean()
				return &t, nil
			}
		}
		return nil, fmt.Errorf("%w: %w", sandboxremote.ErrTemplateUnavailable, err)
	}
	if !ValidProfileName(name) {
		return nil, err
	}
	return nil, fmt.Errorf("the profile %s could not be read before the create: %w", name, err)
}

// ProfileReach is the network a sandbox from p gets: open, or the hosts
// it may reach (none when empty). It is the node's derived network when
// the node sends one (the profile's hosts plus its bound secrets'), else
// the profile's own network (a node from before secret hosts).
func ProfileReach(p Profile) (hosts []string, open bool) {
	if n := p.Network; n != nil {
		if n.Open || strings.EqualFold(n.Mode, NetworkOpen) {
			return nil, true
		}
		return dedupHosts(n.Allow), false
	}
	if sn := p.Setup.Network; sn != nil {
		if sn.Open {
			return nil, true
		}
		return dedupHosts(sn.Allow), false
	}
	return []string{}, false
}

// profileFit is what fitting a create to its profile decided: the profile
// read, whether the create carries a network of its own (then the box is
// checked against that list, not the profile's network), and what the list
// in force or the gateway route left out of the profile's network, in
// plain words ("" when nothing was).
type profileFit struct {
	prof       *Profile
	ownNetwork bool
	note       string
}

// fromProfile reads spec's profile and fits the create to it, narrowing
// spec's host list to what the box will be asked for (the list the checks
// after the create hold it to). It refuses, before any box is made, a
// profile whose network the tier or the host list in force cannot give. A
// template the launch did not name as a profile (a configured one) is not
// read: it starts as it stands, as before profiles.
func (b *Box) fromProfile(ctx context.Context, spec *sandboxremote.BoxSpec, req *CreateRequest) (profileFit, error) {
	if spec.Template == "" || !spec.FromProfile {
		return profileFit{ownNetwork: req.Network != nil}, nil
	}
	p, err := b.profileOf(ctx, spec.Template)
	if err != nil {
		return profileFit{}, err
	}
	// What a create says wins on the node, so a launch floor weaker than
	// the profile's isolation is not sent (it would lower the profile's).
	if req.Isolation != "" && p.Setup.Isolation != "" {
		want, ok1 := ClassForTier(p.Setup.Isolation)
		floor, ok2 := ClassForTier(req.Isolation)
		if ok1 && ok2 && want.Rank() >= floor.Rank() {
			req.Isolation = ""
		}
	}
	reach, open := ProfileReach(*p)
	note, err := fitProfileNetwork(p.Name, reach, open, spec, req)
	if err != nil {
		return profileFit{}, err
	}
	return profileFit{prof: p, ownNetwork: req.Network != nil, note: note}, nil
}

// gatewayRouteWords names the gateway model route's hosts in a refusal or
// a note.
func gatewayRouteWords(keep []string) string {
	return "the AI gateway model route's host " + strings.Join(keep, ", ")
}

// fitProfileNetwork applies the profile's network to the create and says
// what it left out of the profile's network ("" when nothing). Pure.
//
// The rules, in order:
//   - a profile host a create cannot carry is refused;
//   - a tier other than internet gives the box no network of its own, so a
//     profile that reaches anything is refused (the gateway route's host
//     does not change that);
//   - no list in force and no route: the profile's network stands, held to
//     its derived list after the create;
//   - the gateway route alone (RouteOnlyHosts): the profile's hosts plus the
//     route's; an open profile is narrowed to the route's host, which a
//     bound credential's strict list needs, and that is said;
//   - a list in force and an open profile: the list stands, and that is
//     said;
//   - a list in force: the box gets the hosts the list and the profile both
//     allow, decided on the profile's own hosts (the route's host is added
//     after and is never a shared host); none shared is refused; the
//     profile's hosts left out are said.
func fitProfileNetwork(name string, reach []string, open bool, spec *sandboxremote.BoxSpec, req *CreateRequest) (string, error) {
	for _, h := range reach {
		if !ValidHostEntry(h) {
			return "", fmt.Errorf("sandhold: the profile %s's network holds %q, which a create cannot carry", name, PlainLine(h))
		}
	}
	reachSaid := "an open network"
	if !open {
		reachSaid = hostsWords(reach)
	}
	// The hosts of Observer's own bound credentials (the gateway model
	// route) and the list in force without them.
	var keep []string
	for _, c := range spec.Credentials {
		keep = append(keep, c.Hosts...)
	}
	keep = dedupHosts(keep)
	inForce := slices.DeleteFunc(dedupHosts(spec.AllowHosts), func(h string) bool { return slices.Contains(keep, h) })
	strict := req.Network != nil && req.Network.Strict
	switch {
	case spec.Tier != vocab.TierInternet && (open || len(reach) > 0):
		// none and proxy_only give the box no egress of its own; a create
		// cannot ask a profile's network down to none (the node reads an
		// empty list as no list).
		return "", fmt.Errorf("sandhold: the profile %s reaches %s, and the %s network tier lets the box reach none; launch on the internet tier to use the profile's network, or pick a profile with no network", name, reachSaid, spec.Tier)
	case !spec.AllowHostsSet:
		// The profile's own network stands (the create sends none of its
		// own); the box is held to the profile's derived list, read back
		// after the create like any host list.
		if spec.Tier == vocab.TierInternet && !open {
			spec.AllowHosts, spec.AllowHostsSet = slices.Clone(reach), true
		}
		return "", nil
	case spec.RouteOnlyHosts && open:
		// A bound credential needs a strict list naming its hosts, so an
		// open network cannot be asked beside it: the route's hosts alone.
		return fmt.Sprintf("The AI gateway model route needs a strict host list, so the profile %s's open network was narrowed to the gateway's host: %s.", name, strings.Join(spec.AllowHosts, ", ")), nil
	case spec.RouteOnlyHosts:
		// No list in force: the profile's hosts, and the route's.
		hosts := dedupHosts(append(slices.Clone(reach), spec.AllowHosts...))
		req.Network = &CreateNetwork{Allow: hosts, Strict: strict}
		spec.AllowHosts = hosts
		return "", nil
	case open:
		// The list in force narrows an open profile: the create asks for it.
		// The route's host is said as the route's, not the policy's.
		to := hostsWords(inForce)
		switch {
		case len(keep) > 0 && len(inForce) == 0:
			to = "no host (only " + gatewayRouteWords(keep) + ")"
		case len(keep) > 0:
			to += " (and " + gatewayRouteWords(keep) + ")"
		}
		return fmt.Sprintf("The network policy in force narrowed the profile %s's open network to %s.", name, to), nil
	}
	// A list is in force: the box gets the hosts both allow, decided on the
	// profile's own hosts.
	both, _ := NarrowHosts(inForce, reach, true, true)
	if len(both) == 0 && len(reach) > 0 {
		listSaid := hostsWords(inForce)
		if len(inForce) == 0 {
			listSaid = "no host of its own"
		}
		route := ""
		if len(keep) > 0 {
			route = " (only " + gatewayRouteWords(keep) + ", which is not the profile's to share)"
		}
		return "", fmt.Errorf("sandhold: the profile %s reaches %s, and the host list in force allows %s: they share no host, so a box could reach none of the profile's hosts%s; pick another profile, or ask for the hosts to be allowed", name, reachSaid, listSaid, route)
	}
	narrowed := dedupHosts(append(both, keep...))
	if len(narrowed) == 0 {
		// The profile reaches nothing: the create sends no network, the
		// profile's none stands, and the box is held to none.
		req.Network, spec.AllowHosts = nil, []string{}
		return "", nil
	}
	req.Network = &CreateNetwork{Allow: narrowed, Strict: strict}
	spec.AllowHosts = narrowed
	return listNote(name, reach, both, narrowed), nil
}

// listNote says what a list in force did to a profile's hosts: the ones it
// left out, and a profile entry it narrowed to narrower hosts of the list
// (a wildcard *.github.com kept only as api.github.com). both is what the
// list and the profile share; narrowed is the box's list (both and the
// gateway route's host). "" when the box reaches every host the profile
// does.
func listNote(name string, reach, both, narrowed []string) string {
	var left, cut []string
	for _, h := range dedupHosts(reach) {
		whole := slices.ContainsFunc(narrowed, func(n string) bool { return n == h || hostCovered(n, h) })
		if whole {
			continue
		}
		var within []string
		for _, n := range both {
			if hostCovered(h, n) {
				within = append(within, n)
			}
		}
		if len(within) == 0 {
			left = append(left, h)
			continue
		}
		cut = append(cut, h+" to "+strings.Join(dedupHosts(within), ", "))
	}
	switch {
	case len(left) > 0 && len(cut) > 0:
		return fmt.Sprintf("The network policy in force left out the profile %s's %s, and narrowed its %s.", name, hostsWords(left), strings.Join(cut, " and "))
	case len(left) > 0:
		return fmt.Sprintf("The network policy in force left out the profile %s's %s.", name, hostsWords(left))
	case len(cut) > 0:
		return fmt.Sprintf("The network policy in force narrowed the profile %s's %s.", name, strings.Join(cut, " and "))
	}
	return ""
}

// checkProfileFit is the check after a create from a profile: the
// profile's isolation, size and packages, and, when the profile's own
// network stood, its network word and derived list.
func checkProfileFit(fit profileFit, sb Sandbox) error {
	if fit.prof == nil {
		return nil
	}
	if fit.ownNetwork {
		return checkProfileGot(fit.prof.Setup, sb, false)
	}
	if err := CheckProfileGot(fit.prof.Setup, sb); err != nil {
		return err
	}
	return CheckDerivedGot(fit.prof.Network, sb)
}
