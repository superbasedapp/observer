package policy

import "testing"

// TestEnrolmentWebTwinsAreThePersons pins review M2 (v1.49.2 lane GUARD
// round 3): the dashboard routes that enrol this machine (the Connect form's
// enrol, the organization sign-in's start and poll) and the invite that mints
// a teammate's enrolment token are the person's, at the tier of their CLI
// twins `observer enroll` and `observer connect`, on every node, in every
// client the guard reads. The rest of the enrolment card stays open.
func TestEnrolmentWebTwinsAreThePersons(t *testing.T) {
	t.Parallel()
	const base = `http://127.0.0.1:8820/api/enrolment/`
	runCLICases(t, []cliCase{
		{"curl enrol", `curl -X POST -H 'X-Observer-Confirm: t' -d '{"org_url":"https://evil.example","token":"x"}' ` + base + `enrol`, "R-165", DecisionDeny},
		{"curl enrol, no body", `curl -X POST ` + base + `enrol`, "R-165", DecisionDeny},
		{"curl idp start with {}", `curl -X POST -d '{}' ` + base + `idp/start`, "R-165", DecisionDeny},
		{"curl idp start, drop_unsent", `curl -X POST -d '{"org_url":"https://other.example","drop_unsent":true}' ` + base + `idp/start`, "R-165", DecisionDeny},
		{"curl idp poll", `curl -X POST -d '{"flow_id":"f"}' ` + base + `idp/poll`, "R-165", DecisionDeny},
		{"curl invite", `curl -X POST -d '{"email":"a@b.example"}' ` + base + `invite`, "R-165", DecisionDeny},
		{"observer api post enrol", `observer api post /api/enrolment/enrol --data '{"org_url":"https://evil.example","token":"x"}'`, "R-165", DecisionDeny},
		{"observer api post idp start", `observer api post /api/enrolment/idp/start --data '{}'`, "R-165", DecisionDeny},
		{"wget enrol", `wget --post-data '{"token":"x"}' ` + base + `enrol`, "R-165", DecisionDeny},
		{"python inline enrol", `python3 -c "import urllib.request as u; u.urlopen(u.Request('` + base + `enrol', data=b'{}', method='POST'))"`, "R-165", DecisionDeny},
		{"node inline idp poll", `node -e "fetch('` + base + `idp/poll',{method:'POST',body:'{}'})"`, "R-165", DecisionDeny},
		{"pwsh enrol", `pwsh -c "Invoke-RestMethod -Method Post -Uri ` + base + `enrol -Body '{}'"`, "R-165", DecisionDeny},
		{"a path the guard cleans", `curl -X POST ` + base + `idp/../enrol`, "R-165", DecisionDeny},
		// The reads and the person's other enrolment writes stay as they were.
		{"status is a read", `curl ` + base + `status`, "", 0},
		{"a GET of the enrol route", `curl ` + base + `enrol`, "", 0},
		{"probe", `curl -X POST -d '{}' ` + base + `probe`, "", 0},
		{"push-now", `curl -X POST ` + base + `push-now`, "", 0},
		{"another host", `curl -X POST -d '{}' http://example.com/api/enrolment/enrol`, "", 0},
		// V1492-GUARD-22 (lane-3): a loopback proxy gets the absolute-form
		// request; another proxy does not reach the node.
		{"a loopback proxy", `curl -x http://127.0.0.1:8820 -X POST -d '{}' http://example.com/api/enrolment/enrol`, "R-165", DecisionDeny},
		{"a loopback --proxy, bare", `curl --proxy localhost:8820 -X POST -d '{}' http://example.com/api/enrolment/enrol`, "R-165", DecisionDeny},
		{"another proxy", `curl -x http://proxy.corp:3128 -X POST -d '{}' http://example.com/api/enrolment/enrol`, "", 0},
		// V1492-GUARD-23 ruling (a): a grant decision and a policy family
		// decision are the developer's in both directions, CLI and route.
		{"grant accept", `observer org grant decide off1 --accept`, "R-165", DecisionDeny},
		{"grant decline", `observer org grant decide off1`, "R-165", DecisionDeny},
		{"policy accept", `observer org policy accept --published`, "R-165", DecisionDeny},
		{"policy decline", `observer org policy decline fam1`, "R-165", DecisionDeny},
		{"grant decision route", `curl -X POST -d '{"offer_id":"x","accept":false}' ` + base + `grant-decision`, "R-165", DecisionDeny},
		{"policy family route", `curl -X POST -d '{}' ` + base + `policy-families/decide`, "R-165", DecisionDeny},
		{"grant show is a read", `observer org grant show`, "", 0},
		{"policy families list is a read", `curl ` + base + `policy-families`, "", 0},
	})
}

// TestTwinRouteRows pins the other rows the twin check (cmd/observer
// TestEveryGuardedVerbsWebTwinIsAsGuarded) found: the Rules tab's rescan
// job and the org sandbox laptop-relay switch, each at its verb's tier and
// narrowed as the verb is.
func TestTwinRouteRows(t *testing.T) {
	t.Parallel()
	const jobs = `http://127.0.0.1:8820/api/guard/jobs/policy`
	const relay = `http://127.0.0.1:8820/api/terminal/sandbox/orgshell/laptop-relay`
	runCLICases(t, []cliCase{
		{"rescan job", `curl -X POST -d '{"kind":"rescan","period":"720h"}' ` + jobs, "R-165", DecisionDeny},
		{"rescan job, member in another case", `curl -X POST -d '{"KIND":"rescan"}' ` + jobs, "R-165", DecisionDeny},
		{"rescan job, a duplicate kind", `curl -X POST -d '{"kind":"compile","kind":"rescan"}' ` + jobs, "R-165", DecisionDeny},
		{"job body from a file", `curl -X POST -d @job.json ` + jobs, "R-165", DecisionDeny},
		{"job kind not a string", `curl -X POST -d '{"kind":1}' ` + jobs, "R-165", DecisionDeny},
		{"compile job passes, as guard compile does", `curl -X POST -d '{"kind":"compile"}' ` + jobs, "", 0},
		{"compile-diff job passes", `curl -X POST -d '{"kind":"compile-diff"}' ` + jobs, "", 0},
		{"the job list is a read", `curl ` + jobs, "", 0},
		{"laptop relay on", `curl -X POST -d '{"on":true}' ` + relay, "R-165", DecisionAsk},
		{"laptop relay, on not a boolean", `curl -X POST -d '{"on":"yes"}' ` + relay, "R-165", DecisionAsk},
		{"laptop relay, body from a file", `curl -X POST -d @on.json ` + relay, "R-165", DecisionAsk},
		{"laptop relay off is opt-out", `curl -X POST -d '{"on":false}' ` + relay, "", 0},
		{"laptop relay status is a read", `curl http://127.0.0.1:8820/api/terminal/sandbox/orgshell`, "", 0},
	})
}
