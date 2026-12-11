package policy

import "testing"

// TestSelfApprovalUpdateRollback (lane SEC-P4 decision 7, SECP-6): an
// agent's `observer update rollback --yes` and the /api/update/apply body
// that asks for a rollback are denied in enforce and flagged in observe,
// POSIX and PowerShell; the preview without --yes, a plain apply and its
// dry run pass. A rollback body with dry_run still rolls back (the daemon
// takes the rollback branch first), so it matches.
func TestSelfApprovalUpdateRollback(t *testing.T) {
	t.Parallel()
	ps := func(name, target, rule string, enforce Decision) coreRuleCase {
		return coreRuleCase{name: name, kind: KindShellExec, dialect: DialectPowerShell, target: target, wantRule: rule, wantEnforce: enforce}
	}
	cases := []coreRuleCase{
		sh("CLI rollback", `observer update rollback --yes`, "R-165", DecisionDeny),
		sh("CLI rollback, explicit true", `observer update rollback --yes=true`, "R-165", DecisionDeny),
		sh("CLI rollback via npx", `npx -y @superbased/observer update rollback --yes`, "R-165", DecisionDeny),
		sh("CLI rollback preview", `observer update rollback`, "", 0),
		sh("CLI rollback --yes=false previews", `observer update rollback --yes=false`, "", 0),
		sh("CLI update history is a read", `observer update history`, "", 0),
		ps("PowerShell rollback", `observer.exe update rollback --yes`, "R-165", DecisionDeny),
		ps("PowerShell call operator rollback", `& "C:\Program Files\SuperBased\observer.exe" update rollback --yes`, "R-165", DecisionDeny),
		sh("route rollback", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"rollback":true}'`, "R-165", DecisionDeny),
		sh("route rollback, escaped key", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"\u0072ollback":true}'`, "R-165", DecisionDeny),
		sh("route rollback behind a false duplicate", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"rollback":false,"rollback":true}'`, "R-165", DecisionDeny),
		sh("route rollback with dry_run still rolls back", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"rollback":true,"dry_run":true}'`, "R-165", DecisionDeny),
		sh("route body unreadable", `curl -X POST http://127.0.0.1:8821/api/update/apply -d @body.json`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod rollback", `Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8821/api/update/apply -Body '{"rollback":true}'`, "R-165", DecisionDeny),
		sh("route plain apply", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"version":"1.9.1"}'`, "", 0),
		sh("route apply dry run", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"dry_run":true}'`, "", 0),
		sh("route rollback false", `curl -X POST http://127.0.0.1:8821/api/update/apply -d '{"rollback":false}'`, "", 0),
		// SELFAPPR-BODY-1 (lane F-GUARDBODY): a body the reader cannot read
		// counts as a rollback; one read from a heredoc or a here-string is
		// judged by its content.
		sh("route body from curl --expand-data", `curl --expand-data '{{b}}' --variable b@body.json http://127.0.0.1:8821/api/update/apply`, "R-165", DecisionDeny),
		sh("route body from a curl config file", `curl -K req.cfg http://127.0.0.1:8821/api/update/apply`, "R-165", DecisionDeny),
		sh("route body from HTTPie stdin", `http POST localhost:8821/api/update/apply < body.json`, "R-165", DecisionDeny),
		sh("route HTTPie -I sends no body", `http -I POST localhost:8821/api/update/apply < body.json`, "", 0),
		sh("route rollback in an HTTPie heredoc", "http POST localhost:8821/api/update/apply <<EOF\n{\"rollback\":true}\nEOF", "R-165", DecisionDeny),
		sh("route plain apply in an HTTPie heredoc", "http POST localhost:8821/api/update/apply <<EOF\n{\"version\":\"1.9.1\"}\nEOF", "", 0),
		sh("route rollback in an xh here-string", `xh POST localhost:8821/api/update/apply <<< '{"rollback":true}'`, "R-165", DecisionDeny),
		sh("route plain apply in an xh here-string", `xh POST localhost:8821/api/update/apply <<< '{"dry_run":true}'`, "", 0),
		ps("Invoke-RestMethod fed by a pipeline", `'{"rollback":true}' | Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8821/api/update/apply`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod with splatted parameters", `Invoke-RestMethod -Uri http://127.0.0.1:8821/api/update/apply @p`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod plain apply", `Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8821/api/update/apply -Body '{"version":"1.9.1"}'`, "", 0),
		sh("route body from wget --config", `wget --config=req.rc http://127.0.0.1:8821/api/update/apply`, "R-165", DecisionDeny),
		sh("route rollback in wget -e bodydata", `wget -e method=POST -e 'body_data={"rollback":true}' http://127.0.0.1:8821/api/update/apply`, "R-165", DecisionDeny),
		sh("route plain apply in wget -e bodydata", `wget -e method=POST -e 'body_data={"version":"1.9.1"}' http://127.0.0.1:8821/api/update/apply`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
