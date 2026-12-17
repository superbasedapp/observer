package policy

import "testing"

// TestSelfApprovalUpgradeResult (Try this upgrade result lane): making a
// branch from a trial's change, putting it into the folder, deleting the
// trial's ref and opening a pull request are the person's clicks; an
// agent's POST to any of them, by curl or by the CLI verb, is denied by
// R-165, and the state read stays readable.
func TestSelfApprovalUpgradeResult(t *testing.T) {
	t.Parallel()
	cases := []coreRuleCase{
		sh("POST create a branch", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"id":"T1","name":"upgrade/ejs-3.1.10"}' http://127.0.0.1:8821/api/security/upgrade/result/branch`, "R-165", DecisionDeny),
		sh("POST apply to the folder", `curl -X POST -d '{"id":"T1"}' http://127.0.0.1:8821/api/security/upgrade/result/apply`, "R-165", DecisionDeny),
		sh("POST delete the ref", `curl --request POST --data '{"id":"T1"}' http://localhost:8821/api/security/upgrade/result/forget`, "R-165", DecisionDeny),
		sh("POST open a pull request", `curl -X POST -d '{"id":"T1"}' http://127.0.0.1:8821/api/security/upgrade/result/pull-request`, "R-165", DecisionDeny),
		sh("POST a percent-encoded form", `curl -X POST -d '{"id":"T1"}' http://127.0.0.1:8821/api/security/upgrade/%72esult/apply`, "R-165", DecisionDeny),
		sh("the apply verb", `observer security upgrade apply --id T1 --yes`, "R-165", DecisionDeny),
		sh("the branch verb", `observer security upgrade branch --id T1 --name upgrade/ejs-3.1.10 --yes`, "R-165", DecisionDeny),
		sh("GET the state is a read", `curl 'http://127.0.0.1:8821/api/security/upgrade/result?id=T1'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
