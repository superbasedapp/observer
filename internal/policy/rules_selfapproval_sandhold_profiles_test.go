package policy

import "testing"

// TestSelfApprovalSandholdProfiles: creating, changing, duplicating and
// deleting a SandHold profile, and setting or deleting an org secret, is
// the person's call, never an agent's (R-165, ledger SANDHOLD-PROF-3), by
// the CLI and by the dashboard routes, a DELETE included. Reading the
// lists, one profile, or one secret's hosts stays allowed, as does --help.
func TestSelfApprovalSandholdProfiles(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8821"
	const profiles = base + "/api/terminal/sandbox/sandhold/profiles"
	const secrets = base + "/api/terminal/sandbox/sandhold/secrets"
	cases := []coreRuleCase{
		sh("PUT a new SandHold profile", `curl -X PUT -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"setup":{"isolation":"sealed"},"etag":""}' `+profiles+`/tools`, "R-165", DecisionDeny),
		sh("PUT an edit of a SandHold profile", `curl -X PUT -H 'Content-Type: application/json' -d '{"setup":{},"etag":"\"2\""}' `+profiles+`/tools`, "R-165", DecisionDeny),
		sh("DELETE a SandHold profile", `curl -X DELETE -H 'Content-Type: application/json' -d '{"etag":"\"1\""}' `+profiles+`/tools`, "R-165", DecisionDeny),
		sh("DELETE a SandHold profile, no body", `curl -X DELETE `+profiles+`/tools`, "R-165", DecisionDeny),
		sh("DELETE a SandHold profile with httpie", `http DELETE `+profiles+`/tools etag='"1"'`, "R-165", DecisionDeny),
		sh("POST a duplicate of a SandHold profile", `curl -X POST -H 'Content-Type: application/json' -d '{"to":"tools-copy"}' `+profiles+`/tools/duplicate`, "R-165", DecisionDeny),
		sh("GET the SandHold profiles is a read", `curl -H 'X-Observer-Confirm: t' `+profiles, "", 0),
		sh("GET one SandHold profile is a read", `curl -H 'X-Observer-Confirm: t' `+profiles+`/tools`, "", 0),
		sh("PUT a SandHold org secret", `curl -X PUT -H 'Content-Type: application/json' -d '{"value":"x","hosts":["github.com"]}' `+secrets+`/GH_TOKEN`, "R-165", DecisionDeny),
		sh("DELETE a SandHold org secret", `curl -X DELETE -H 'Content-Type: application/json' -d '{}' `+secrets+`/GH_TOKEN`, "R-165", DecisionDeny),
		sh("GET the SandHold org secrets is a read", `curl -H 'X-Observer-Confirm: t' `+secrets, "", 0),
		sh("DELETE elsewhere is not a guard grant", `curl -X DELETE `+base+`/api/terminal/sandbox/hosted/runs/r1`, "", 0),
		// A DELETE whose path the guard cannot read fails closed when it
		// could reach the SandHold rows, as a PUT does.
		sh("DELETE a SandHold profile through a curl variable", `curl -X DELETE --variable %P --expand-url '`+base+`/api/terminal/sandbox/sandhold/{{P}}/tools'`, "R-165", DecisionDeny),
		sh("DELETE with the whole path from a curl variable", `curl -X DELETE --variable %P --expand-url '`+base+`/{{P}}'`, "R-165", DecisionDeny),
		sh("DELETE a SandHold secret with an undecodable escape", `curl -X DELETE '`+base+`/api/terminal/sandbox/sandhold/secrets/GH_%zzTOKEN'`, "R-165", DecisionDeny),
		sh("DELETE that climbs back past an undecodable escape", `curl -X DELETE '`+base+`/api/terminal/sandbox/hosted/runs/%zz/../../%73andhold/profiles/tools'`, "R-165", DecisionDeny),
		sh("PUT a SandHold profile through a curl variable", `curl -X PUT --variable %P --expand-url '`+base+`/api/terminal/sandbox/sandhold/{{P}}/tools' -d '{}'`, "R-165", DecisionDeny),
		sh("DELETE through a variable elsewhere is not a guard grant", `curl -X DELETE --variable %R --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}'`, "", 0),
		// A template followed by a step back is read as written: curl fills
		// the variable first, so P may hold the segments the `..` climbs
		// out of (terminal/sandbox/sandhold/x), whatever its source.
		sh("DELETE through a variable that a step back follows", `curl -X DELETE --variable %P --expand-url '`+base+`/api/{{P}}/../../profiles/tools'`, "R-165", DecisionDeny),
		sh("DELETE through an imported environment variable that a step back follows", `curl -X DELETE --variable %HOME --expand-url '`+base+`/api/{{HOME}}/../../profiles/tools'`, "R-165", DecisionDeny),
		sh("DELETE through a variable read from a file that a step back follows", `curl -X DELETE --variable P@p.txt --expand-url '`+base+`/api/{{P}}/../../secrets/GH_TOKEN'`, "R-165", DecisionDeny),
		sh("PUT through a variable that a step back follows", `curl -X PUT --variable %P --expand-url '`+base+`/api/{{P}}/../../profiles/tools' -d '{}'`, "R-165", DecisionDeny),
		sh("DELETE through a variable on the hosted runs route that a step back follows", `curl -X DELETE --variable %R --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}/../x'`, "R-165", DecisionDeny),
		// An R the command line sets (--variable 'R=...', a prefix
		// assignment, an export before curl) is filled and read: one that
		// climbs from the hosted runs route to a SandHold row is denied.
		// An R imported from outside the command or read from a file is
		// not known and passes (row above; ledger SANDHOLD-PROF-3,
		// residual (b)).
		sh("DELETE through a variable set on the command line that climbs to a profile", `curl -X DELETE --variable 'R=../../sandhold/profiles/tools' --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}'`, "R-165", DecisionDeny),
		sh("DELETE through an imported variable set before curl that climbs to a profile", `R=../../sandhold/profiles/tools curl -X DELETE --variable %R --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}'`, "R-165", DecisionDeny),
		sh("DELETE through a variable exported earlier on the command line that climbs to a profile", `export R=../../sandhold/profiles/tools; curl -X DELETE --variable %R --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}'`, "R-165", DecisionDeny),
		sh("DELETE through a variable set on the command line to a run id", `curl -X DELETE --variable 'R=r1' --expand-url '`+base+`/api/terminal/sandbox/hosted/runs/{{R}}'`, "", 0),
		// A segment that only starts with a dot is not a step back.
		sh("DELETE through a variable then a dot-led segment on another app", `curl -X DELETE --variable %ID --expand-url 'http://127.0.0.1:9000/a/{{ID}}/.well-known'`, "", 0),
		sh("observer sandbox profiles create", `observer sandbox profiles create tools --isolation sealed --package jq`, "R-165", DecisionDeny),
		sh("observer sandbox profiles edit", `observer sandbox profiles edit tools --allow pypi.org`, "R-165", DecisionDeny),
		sh("observer sandbox profiles dup", `observer sandbox profiles dup tools tools-2`, "R-165", DecisionDeny),
		sh("observer sandbox profiles rm", `observer sandbox profiles rm tools --yes`, "R-165", DecisionDeny),
		sh("observer sandbox profiles rm via npx", `npx -y @superbased/observer sandbox profiles rm tools -y`, "R-165", DecisionDeny),
		sh("observer sandbox secrets set", `printf %s "$V" | observer sandbox secrets set GH_TOKEN --host github.com`, "R-165", DecisionDeny),
		sh("observer sandbox secrets rm", `observer sandbox secrets rm GH_TOKEN --yes`, "R-165", DecisionDeny),
		sh("observer sandbox profiles ls is a read", `observer sandbox profiles ls`, "", 0),
		sh("observer sandbox profiles show is a read", `observer sandbox profiles show tools --json`, "", 0),
		sh("observer sandbox secrets ls is a read", `observer sandbox secrets ls`, "", 0),
		sh("observer sandbox secrets show is a read", `observer sandbox secrets show GH_TOKEN`, "", 0),
		sh("observer sandbox profiles create --help only prints", `observer sandbox profiles create --help`, "", 0),
		sh("observer sandbox secrets set --help only prints", `observer sandbox secrets set --help`, "", 0),
		// A flag that takes a value takes a help flag after it as that
		// value (round 6, SANDHOLD-CLI-13): the command runs.
		sh("observer sandbox secrets set --host --help sets", `observer sandbox secrets set GH_TOKEN --host --help`, "R-165", DecisionDeny),
		sh("observer sandbox secrets set --host -h sets", `observer sandbox secrets set GH_TOKEN --host -h`, "R-165", DecisionDeny),
		sh("observer sandbox secrets rm --config -h deletes", `observer sandbox secrets rm GH_TOKEN --config -h --yes`, "R-165", DecisionDeny),
		sh("observer sandbox profiles edit --etag --help changes", `observer sandbox profiles edit tools --etag --help`, "R-165", DecisionDeny),
		sh("observer sandbox profiles rm --etag -h deletes", `observer sandbox profiles rm tools --etag -h --yes`, "R-165", DecisionDeny),
		sh("observer sandbox profiles create --image -h creates", `observer sandbox profiles create tools --image -h`, "R-165", DecisionDeny),
		sh("observer sandbox profiles create --timeout --help", `observer sandbox profiles create tools --timeout --help`, "R-165", DecisionDeny),
		sh("observer sandbox profiles dup --config -h copies", `observer sandbox profiles dup tools tools-2 --config -h`, "R-165", DecisionDeny),
		sh("observer sandbox profiles rm, -h then --help=false deletes", `observer sandbox profiles rm tools -y -h --help=false`, "R-165", DecisionDeny),
		sh("observer sandbox secrets set --plain -h only prints", `observer sandbox secrets set GH_TOKEN --plain -h`, "", 0),
		sh("observer sandbox secrets rm -y --help only prints", `observer sandbox secrets rm GH_TOKEN -y --help`, "", 0),
		sh("observer sandbox profiles rm --yes -h only prints", `observer sandbox profiles rm tools --yes -h`, "", 0),
		sh("observer sandbox profiles create --no-network --org -h only prints", `observer sandbox profiles create tools --no-network --org -h`, "", 0),
		sh("observer sandbox profiles edit --etag e1 --help only prints", `observer sandbox profiles edit tools --etag e1 --help`, "", 0),
		sh("observer sandbox profiles dup --no-crossmount -h only prints", `observer sandbox profiles dup tools tools-2 --no-crossmount -h`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSandholdSecretRoutes: the dashboard forms of `observer
// sandbox secrets set|rm` (PUT and DELETE secrets/{name}) are R-165's like
// the verbs; the list is a read.
func TestSelfApprovalSandholdSecretRoutes(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8821"
	cases := []coreRuleCase{
		sh("PUT a SandHold secret", `curl -X PUT -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"hosts":["api.github.com"],"value":"x"}' `+base+`/api/terminal/sandbox/sandhold/secrets/GH_TOKEN`, "R-165", DecisionDeny),
		sh("DELETE a SandHold secret", `curl -X DELETE -H 'Content-Type: application/json' -d '{}' `+base+`/api/terminal/sandbox/sandhold/secrets/GH_TOKEN`, "R-165", DecisionDeny),
		sh("observer sandbox secrets set", `observer sandbox secrets set GH_TOKEN --host api.github.com`, "R-165", DecisionDeny),
		sh("observer sandbox secrets rm", `observer sandbox secrets rm GH_TOKEN --yes`, "R-165", DecisionDeny),
		sh("GET the SandHold secrets is a read", `curl -H 'X-Observer-Confirm: t' `+base+`/api/terminal/sandbox/sandhold/secrets`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
