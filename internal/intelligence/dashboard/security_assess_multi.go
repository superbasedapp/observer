//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// security_assess_multi.go is the dashboard half of several addresses in one
// pen test (lane A7). The pure rules are in secassess (ParseTargets, the E3
// rows, MaxTargets); the run's record is secassesssvc.Run.Addresses. This file
// reads the addresses a request names, gives each its start choice, and shows
// them by name in the plan, the run and the findings. A request with one
// address is the request it always was and reaches none of this.

// securityAssessAddress is one address of a plan or launch request: the name the
// person gave it ("" takes the default), the URL they typed and the start choice
// they made for it (a plan's choice string, a typed command, "none" or "").
type securityAssessAddress struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Start string `json:"start"`
}

// securityAssessAddressesMax bounds how many addresses a request may name before
// it is cut: far above secassess.MaxTargets so the refusal can count them, far
// below anything that costs memory.
const securityAssessAddressesMax = 16

// securityAssessAddressInputs are the further addresses as the eligibility rules
// read them.
func securityAssessAddressInputs(more []securityAssessAddress) []secassess.AddressInput {
	if len(more) == 0 {
		return nil
	}
	out := make([]secassess.AddressInput, 0, len(more))
	for _, a := range more {
		out = append(out, secassess.AddressInput{Name: a.Name, URL: a.URL})
	}
	return out
}

// securityAssessAddressesFromQuery reads the plan's `targets` parameter: a JSON
// list of addresses. It returns nil for a request that has none (the single
// address of the older parameters) or whose list does not decode (the plan then
// judges the older parameters, which are empty, and says the target is needed).
func securityAssessAddressesFromQuery(q url.Values) []securityAssessAddress {
	raw := strings.TrimSpace(q.Get("targets"))
	if raw == "" {
		return nil
	}
	var list []securityAssessAddress
	if json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	if len(list) > securityAssessAddressesMax {
		list = list[:securityAssessAddressesMax]
	}
	return list
}

// securityAssessApplyAddresses puts a list of addresses into the older single
// fields and the further ones: the first is the primary address (typed, name,
// start), the rest are More with their starts. An empty list changes nothing.
func securityAssessApplyAddresses(list []securityAssessAddress, typed, name, start *string, more *[]securityAssessAddress) {
	if len(list) == 0 {
		return
	}
	*typed, *name, *start = strings.TrimSpace(list[0].URL), list[0].Name, strings.TrimSpace(list[0].Start)
	*more = nil
	for _, a := range list[1:] {
		*more = append(*more, securityAssessAddress{Name: a.Name, URL: strings.TrimSpace(a.URL), Start: strings.TrimSpace(a.Start)})
	}
}

// securityAssessHeldAddresses are the addresses a held run of several was held
// with, in the run's own words: the primary's name and the further addresses.
func securityAssessHeldAddresses(r secassesssvc.Run) (name string, more []securityAssessAddress) {
	if len(r.Addresses) < 2 {
		return "", nil
	}
	name = r.Addresses[0].Name
	for _, a := range r.Addresses[1:] {
		more = append(more, securityAssessAddress{Name: a.Name, URL: a.URL, Start: heldStartChoice(a.Start)})
	}
	return name, more
}

// heldStartChoice maps a recorded start back to the choice that replays it: an
// empty record is a declared none.
func heldStartChoice(recorded string) string {
	if recorded == "" {
		return securityAssessNone
	}
	return recorded
}

// securityAssessTargetJS is one address as the plan, the run and the findings
// show it: the name and the normalized URL.
type securityAssessTargetJS struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Port int    `json:"port"`
}

// securityAssessTargetsView is the named addresses of a verdict or a run; nil
// for one address that has no name of its own (a run of one is shown by its
// target, as it always was).
func securityAssessTargetsView(ts []secassess.NamedTarget) []securityAssessTargetJS {
	if len(ts) < 2 {
		return nil
	}
	out := make([]securityAssessTargetJS, 0, len(ts))
	for _, t := range ts {
		out = append(out, securityAssessTargetJS{Name: t.Name, URL: t.Target.String(), Port: t.Target.PortNumber()})
	}
	return out
}

// securityAssessGroundAddr is one address of a run of several in the ground: its
// name, the port the typed URL names (0 when it does not read) and the start
// selection made for it.
type securityAssessGroundAddr struct {
	name  string
	port  int
	start secassess.StartSelection
}

// securityAssessAddressName is the name an address is shown by: the one the
// person gave, cleaned, else the default for its position (1 is the first).
func securityAssessAddressName(raw string, position int) string {
	if n := secassess.CleanTargetName(raw); n != "" {
		return n
	}
	return secassess.DefaultTargetName(position)
}

// selectAddresses fills the ground's addresses for a run of several, each with
// the start selection that fits its own port, and the first address's selection
// as the ground's own. The run's preparation steps are run-level: they are in the
// task when ticked and some selected plan has steps.
func (g *securityAssessGround) selectAddresses(in securityAssessGroundIn) {
	port := func(raw string) int { return securityAssessTypedPort(strings.TrimSpace(raw)) }
	g.addrs = []securityAssessGroundAddr{{
		name: securityAssessAddressName(in.Choices.TargetName, 1), port: in.TargetPort,
		start: secassess.SelectStartAt(g.starts, in.Choices.Start, in.TargetPort),
	}}
	for i, m := range in.Choices.More {
		p := port(m.URL)
		g.addrs = append(g.addrs, securityAssessGroundAddr{
			name: securityAssessAddressName(m.Name, i+2), port: p,
			start: secassess.SelectStartAt(g.starts, m.Start, p),
		})
	}
	g.start = g.addrs[0].start
	for _, a := range g.addrs {
		if in.Choices.Prepare && a.start.Plan != nil && len(a.start.Plan.Prepare) > 0 {
			g.prepare = true
		}
	}
}

// preflightAddresses runs the preflight for each address and joins the notes.
func (g *securityAssessGround) preflightAddresses(tier string) []secassess.Note {
	per := make([][]secassess.Note, 0, len(g.addrs))
	names := make([]string, 0, len(g.addrs))
	for _, a := range g.addrs {
		per = append(per, secassess.Preflight(g.facts, secassess.PreflightInput{
			Tier: tier, Start: a.start.Plan, PrepareChosen: g.prepare, TargetPort: a.port,
		}))
		names = append(names, a.name)
	}
	return secassess.MergeAddressNotes(per, names)
}

// startError is the first start command that was refused, in plain words; with
// several addresses it names the address.
func (g securityAssessGround) startError() string {
	if len(g.addrs) < 2 {
		return g.start.Error
	}
	for _, a := range g.addrs {
		if a.start.Error != "" {
			return a.name + ": " + a.start.Error
		}
	}
	return ""
}

// prepareSteps are the preparation steps the task carries when the person ticked
// them: each selected plan's steps once, in the order of the addresses.
func (g securityAssessGround) prepareSteps() []string {
	if !g.prepare {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(sel secassess.StartSelection) {
		if sel.Plan == nil {
			return
		}
		for _, step := range sel.Plan.Prepare {
			line := strings.Join(step, " ")
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	if len(g.addrs) < 2 {
		add(g.start)
		return out
	}
	for _, a := range g.addrs {
		add(a.start)
	}
	return out
}

// fillTargets puts a run of several's addresses and their starts into the
// prompt input. targets are the verdict's, the primary first; a run of one is
// left as it is.
func (g securityAssessGround) fillTargets(in *secassess.PromptInput, targets []secassess.NamedTarget) {
	if len(targets) < 2 || !g.kind.MultiTarget {
		return
	}
	in.Targets = targets
	if len(g.addrs) != len(targets) {
		return
	}
	in.Starts = make([]secassess.PromptStart, 0, len(g.addrs))
	for _, a := range g.addrs {
		in.Starts = append(in.Starts, secassess.PromptStart{Command: a.start.Command, Cwd: a.start.Cwd, Source: a.start.Source})
	}
}

// recordAddresses sets the run's addresses at launch: the names and URLs the
// verdict settled and the start choice made for each. A run of one keeps the
// record it always had.
func (g securityAssessGround) recordAddresses(run *secassesssvc.Run, targets []secassess.NamedTarget) {
	if len(targets) < 2 || len(g.addrs) != len(targets) {
		return
	}
	run.Addresses = make([]secassesssvc.RunAddress, 0, len(targets))
	for i, t := range targets {
		choice := g.addrs[i].start.Choice
		if choice == securityAssessNone {
			choice = ""
		}
		run.Addresses = append(run.Addresses, secassesssvc.RunAddress{Name: t.Name, URL: t.Target.String(), Start: choice})
	}
}

// securityAssessAddressStartJS is one address's start choice in the plan.
type securityAssessAddressStartJS struct {
	Name            string `json:"name"`
	Port            int    `json:"port,omitempty"`
	SelectedCommand string `json:"selected_command"`
	Edit            string `json:"edit"`
	Edited          bool   `json:"edited"`
	Error           string `json:"error,omitempty"`
	NotPreselected  bool   `json:"not_preselected,omitempty"`
}

// addressStartsJS is the start choice of each address of a run of several; nil
// for a run of one.
func (g securityAssessGround) addressStartsJS() []securityAssessAddressStartJS {
	if len(g.addrs) < 2 {
		return nil
	}
	out := make([]securityAssessAddressStartJS, 0, len(g.addrs))
	for _, a := range g.addrs {
		selected := a.start.Choice
		if selected == securityAssessNone {
			selected = ""
		}
		out = append(out, securityAssessAddressStartJS{
			Name: a.name, Port: a.port, SelectedCommand: selected, Edit: a.start.Edit, Edited: a.start.Edited,
			Error: a.start.Error, NotPreselected: a.start.NotPreselected,
		})
	}
	return out
}

// securityAssessAddressPorts are the ports of a verdict's addresses, the primary
// first (one entry for a run of one).
func securityAssessAddressPorts(ts []secassess.NamedTarget) []int {
	out := make([]int, 0, len(ts))
	for _, t := range ts {
		out = append(out, t.Target.PortNumber())
	}
	return out
}

// securityAssessSameAddresses says a held run's recorded addresses are the ones
// a launch names: the same names and URLs in the same order.
func securityAssessSameAddresses(r secassesssvc.Run, ts []secassess.NamedTarget) bool {
	if len(r.Addresses) < 2 {
		return len(ts) < 2
	}
	if len(r.Addresses) != len(ts) {
		return false
	}
	for i, a := range r.Addresses {
		if a.Name != ts[i].Name || a.URL != ts[i].Target.String() {
			return false
		}
	}
	return true
}

// securityAssessProbeTargets are the addresses the request helper is given: the
// list of a run of several, nil for a run of one (its probe.json is written as it
// always was).
func securityAssessProbeTargets(ts []secassess.NamedTarget) []secassess.NamedTarget {
	if len(ts) < 2 {
		return nil
	}
	return ts
}
