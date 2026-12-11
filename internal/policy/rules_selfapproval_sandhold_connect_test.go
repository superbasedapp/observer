package policy

import "testing"

// TestSelfApprovalSandholdConnect: the SandHold card's buttons that sign
// this machine in or open the person's portal signed in are the person's
// call, never an agent's (R-165). Reading where a sign-in stands, the help
// and the GET of the card stay allowed.
func TestSelfApprovalSandholdConnect(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8821"
	cases := []coreRuleCase{
		sh("POST the SandHold connect", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{}' `+base+`/api/terminal/sandbox/sandhold/connect`, "R-165", DecisionDeny),
		sh("POST the SandHold connect to another node", `curl -X POST -d '{"node":"https://node.example"}' `+base+`/api/terminal/sandbox/sandhold/connect`, "R-165", DecisionDeny),
		sh("GET where the SandHold sign-in stands is a read", `curl -H 'X-Observer-Confirm: t' `+base+`/api/terminal/sandbox/sandhold/connect`, "", 0),
		sh("POST Open in SandHold", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{}' `+base+`/api/terminal/sandbox/sandhold/open`, "R-165", DecisionDeny),
		sh("POST Open in SandHold on a page", `curl -X POST -d '{"page":"/sandboxes"}' `+base+`/api/terminal/sandbox/sandhold/open`, "R-165", DecisionDeny),
		sh("observer sandbox open", `observer sandbox open`, "R-165", DecisionDeny),
		sh("observer sandbox open --no-browser", `observer sandbox open --no-browser --page /sandboxes`, "R-165", DecisionDeny),
		sh("observer sandbox open via npx", `npx -y @superbased/observer sandbox open`, "R-165", DecisionDeny),
		sh("observer sandbox open --help only prints", `observer sandbox open --help`, "", 0),
		// A flag that takes a value takes a help flag after it as that
		// value (round 6, SANDHOLD-CLI-13): --page --help opens the portal
		// on a page named --help, and the sign-in link is minted.
		sh("observer sandbox open --page --help opens", `observer sandbox open --page --help`, "R-165", DecisionDeny),
		sh("observer sandbox open --page -h opens", `observer sandbox open --page -h`, "R-165", DecisionDeny),
		sh("observer sandbox open --page=--help opens", `observer sandbox open --page=--help`, "R-165", DecisionDeny),
		sh("observer sandbox open --page --help --no-browser prints the link", `observer sandbox open --page --help --no-browser`, "R-165", DecisionDeny),
		sh("observer sandbox open --config -h opens", `observer sandbox open --config -h`, "R-165", DecisionDeny),
		sh("observer sandbox open, -h then --help=false opens", `observer sandbox open -h --help=false`, "R-165", DecisionDeny),
		sh("observer sandbox open --no-browser -h only prints", `observer sandbox open --no-browser -h`, "", 0),
		sh("observer sandbox open --page sandboxes --help only prints", `observer sandbox open --page sandboxes --help`, "", 0),
		sh("observer sandbox open --page=-h -h only prints", `observer sandbox open --page=-h -h`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSandholdUse: Use SandHold (the card's button and
// `observer sandbox use sandhold`) turns on sandboxed launches on SandHold,
// and Stop using SandHold (`.../use/undo`, `--undo`) turns them back off:
// both are the person's call (R-165), like `sandbox setup run` and
// `sandbox setup undo`. A dry run and the help only print.
func TestSelfApprovalSandholdUse(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8821"
	cases := []coreRuleCase{
		sh("POST Use SandHold", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"fingerprint":"f"}' `+base+`/api/terminal/sandbox/sandhold/use`, "R-165", DecisionDeny),
		sh("POST Stop using SandHold", `curl -X POST -H 'X-Observer-Confirm: t' -d '{"fingerprint":"f"}' `+base+`/api/terminal/sandbox/sandhold/use/undo`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold", `observer sandbox use sandhold`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --yes", `observer sandbox use sandhold --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --undo", `observer sandbox use sandhold --undo --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --dry-run=false applies", `observer sandbox use sandhold --dry-run=false --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold via npx", `npx -y @superbased/observer sandbox use sandhold --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --dry-run only prints", `observer sandbox use sandhold --dry-run`, "", 0),
		sh("observer sandbox use --help only prints", `observer sandbox use --help`, "", 0),
		// Help is read through use's flags (round 6, SANDHOLD-CLI-13);
		// --config takes the word after it, so `--config --dry-run` names a
		// config file and makes the changes.
		sh("observer sandbox use sandhold --config --dry-run applies", `observer sandbox use sandhold --config --dry-run --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --config -h applies", `observer sandbox use sandhold --config -h --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold, --dry-run then --dry-run=0 applies", `observer sandbox use sandhold --dry-run --dry-run=0 --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold, -h then --help=false applies", `observer sandbox use sandhold -h --help=false --yes`, "R-165", DecisionDeny),
		sh("observer sandbox use sandhold --config c --dry-run only prints", `observer sandbox use sandhold --config /tmp/c.toml --dry-run --yes`, "", 0),
		sh("observer sandbox use sandhold --undo --dry-run only prints", `observer sandbox use sandhold --undo --dry-run`, "", 0),
		sh("observer sandbox use sandhold --yes -h only prints", `observer sandbox use sandhold --yes -h`, "", 0),
		sh("observer sandbox use sandhold --config=-h -h only prints", `observer sandbox use sandhold --config=-h -h`, "", 0),
		sh("GET the SandHold card (where Use SandHold stands) is a read", `curl `+base+`/api/terminal/sandbox/sandhold`, "", 0),
		// `sandbox sandhold use-undo` is the named verb of the undo route
		// (observerRouteVerbs, A5): it gets the route's verdict, in every
		// spelling, its help read through its own flags.
		sh("observer sandbox sandhold use-undo", `observer sandbox sandhold use-undo f --yes`, "R-165", DecisionDeny),
		sh("observer sandbox sandhold use-undo with a body", `observer sandbox sandhold use-undo x --yes --data '{"run":"x"}'`, "R-165", DecisionDeny),
		sh("observer sandbox sandhold use-undo via npx", `npx -y @superbased/observer sandbox sandhold use-undo f --yes`, "R-165", DecisionDeny),
		sh("observer sandbox sandhold use-undo, -q takes --help", `observer sandbox sandhold use-undo f --yes -q --help`, "R-165", DecisionDeny),
		sh("observer sandbox sandhold use-undo --help only prints", `observer sandbox sandhold use-undo --help`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
