package policy

import (
	"testing"
	"time"
)

// TestSelfApprovalSDKSandbox: minting and revoking an SDK app sandbox token
// are the person's (R-165 denies them to an agent), agreeing again asks, by
// the CLI; every write of the App sandbox tokens card's routes is denied.
// Help, status, token list, runs and the GET list only read.
func TestSelfApprovalSDKSandbox(t *testing.T) {
	t.Parallel()
	const base = "http://127.0.0.1:8820"
	cases := []coreRuleCase{
		sh("observer apps sandbox token mint", `observer apps sandbox token mint my-app --yes`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint, a profile", `observer apps sandbox token mint my-app --profile python`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint via npx", `npx -y @superbased/observer apps sandbox token mint my-app --yes`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint, config flag first", `observer --config /tmp/c.toml apps sandbox token mint my-app --yes`, "R-165", DecisionDeny),
		sh("observer apps sandbox token revoke", `observer apps sandbox token revoke app_0123456789abcdef`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint --help only prints", `observer apps sandbox token mint --help`, "", 0),
		// --profile takes the word after it, even a help flag (round 6,
		// SANDHOLD-CLI-13).
		sh("observer apps sandbox token mint --profile --help mints", `observer apps sandbox token mint my-app --profile --help --yes`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint --profile -h mints", `observer apps sandbox token mint my-app --profile -h --yes`, "R-165", DecisionDeny),
		sh("observer apps sandbox token mint --json -h only prints", `observer apps sandbox token mint my-app --json -h`, "", 0),
		sh("observer apps sandbox token revoke --no-crossmount -h only prints", `observer apps sandbox token revoke app_0123456789abcdef --no-crossmount -h`, "", 0),
		sh("observer apps sandbox status is a read", `observer apps sandbox status --json`, "", 0),
		sh("observer apps sandbox token list is a read", `observer apps sandbox token list`, "", 0),
		sh("observer apps sandbox runs is a read", `observer apps sandbox runs --json`, "", 0),
		sh("POST the app token mint", `curl -X POST -H 'X-Observer-Confirm: t' -H 'Content-Type: application/json' -d '{"name":"a","consent":true}' `+base+`/api/sdk/apps/mint`, "R-165", DecisionDeny),
		sh("POST the app token consent", `curl -X POST -H 'X-Observer-Confirm: t' -d '{"consent":true}' `+base+`/api/sdk/apps/app_0123456789abcdef/consent`, "R-165", DecisionDeny),
		sh("POST the app token revoke", `curl -X POST -H 'X-Observer-Confirm: t' -d '{}' `+base+`/api/sdk/apps/app_0123456789abcdef/revoke`, "R-165", DecisionDeny),
		sh("GET the app tokens is a read", `curl `+base+`/api/sdk/apps`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSDKSandboxConsentAsks: an agent's re-consent for an app
// is asked about in both guard modes, with or without --yes.
func TestSelfApprovalSDKSandboxConsentAsks(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		`observer apps sandbox token consent app_0123456789abcdef`,
		`observer apps sandbox token consent app_0123456789abcdef --yes`,
		`npx -y @superbased/observer apps sandbox token consent app_0123456789abcdef --yes`,
	} {
		ev := Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/proj", ProjectRoot: "/home/u/proj", SessionID: "s1", Now: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
		for _, mode := range []Mode{ModeObserve, ModeEnforce} {
			e, err := New(Config{Mode: mode, Home: "/home/u"})
			if err != nil {
				t.Fatal(err)
			}
			if v := e.Evaluate(ev); v.RuleID != "R-165" || v.Decision != DecisionAsk {
				t.Errorf("%s %q: got %s/%s", mode, line, v.RuleID, v.Decision)
			}
		}
	}
}

// TestSelfApprovalSDKSandboxLimits (SDKSBX-7): an agent may not raise an
// AI app's sandbox limits or move its backend, by the CLI, the config keys
// route or the sandbox settings editor (its App sandbox limits group); the
// rest of [terminal.sandbox] stays R-167's.
func TestSelfApprovalSDKSandboxLimits(t *testing.T) {
	t.Parallel()
	const keys = "http://127.0.0.1:8821/api/config/keys"
	const editor = "http://127.0.0.1:8821/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		sh("config set the app box-minutes", `observer config set terminal.sandbox.apps.box_minutes_per_day 99999 --yes`, "R-165", DecisionDeny),
		sh("config set the app box lifetime", `observer config set terminal.sandbox.apps.max_lifetime_seconds 999999`, "R-165", DecisionDeny),
		sh("config set the app backend", `observer config set terminal.sandbox.apps.backend sandhold --yes`, "R-165", DecisionDeny),
		sh("PUT the app boxes at once", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.apps.boxes_at_once","value":50}]}'`, "R-165", DecisionDeny),
		sh("PUT the app runs per minute", `curl -X PUT `+keys+` -d '{"patches":[{"key":"terminal.sandbox.apps.runs_per_minute","value":1000}]}'`, "R-165", DecisionDeny),
		sh("config get of an app limit is a read", `observer config get terminal.sandbox.apps.box_minutes_per_day`, "", 0),
		sh("another sandbox key stays out", `observer config set terminal.sandbox.home_mode readonly`, "", 0),
		sh("PUT the sandbox editor raising an app limit", `curl -X PUT `+editor+` -H 'Content-Type: application/json' -d '{"home_mode":"tmpfs","apps":{"boxes_at_once":50}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor moving the app backend", `curl -X PUT `+editor+` -d '{"APPS":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor keeping the saved app block", `curl -X PUT `+editor+` -d '{"home_mode":"tmpfs","apps":null}'`, "", 0),
		sh("PUT the sandbox editor without the app block", `curl -X PUT `+editor+` -d '{"home_mode":"tmpfs"}'`, "", 0),
		// A body the matcher cannot read counts (R-167 denies it as well).
		sh("PUT the sandbox editor from a file", `curl -X PUT `+editor+` --data-binary @cfg.json`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with HTTPie items", `http PUT localhost:8821/api/terminal/sandbox/config apps:='{"backend":"sandhold"}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with two -d parts", `curl -X PUT `+editor+` -d '{"home_mode":"tmpfs"}' -d '{"apps":{}}'`, "R-165", DecisionDeny),
		// Decoded bodies the member walk must still see.
		sh("PUT the sandbox editor with an escaped member name", `curl -X PUT `+editor+` -d '{"apps":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with the member twice", `curl -X PUT `+editor+` -d '{"apps":null,"apps":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with a query string", `curl -X PUT 'http://127.0.0.1:8821/api/terminal/sandbox/config?x=1' -d '{"apps":{"boxes_at_once":50}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor through a double slash", `curl -X PUT http://127.0.0.1:8821/api//terminal/sandbox/config -d '{"apps":{"boxes_at_once":50}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor through a .localhost name", `curl -X PUT http://box.localhost:8821/api/terminal/sandbox/config -d '{"apps":{"boxes_at_once":50}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with an HTTPie raw body", `http PUT localhost:8821/api/terminal/sandbox/config --raw '{"apps":{"boxes_at_once":50}}'`, "R-165", DecisionDeny),
		sh("PUT the sandbox editor with an HTTPie raw body and no app block", `http PUT localhost:8821/api/terminal/sandbox/config --raw '{"home_mode":"tmpfs"}'`, "", 0),
		ps("Invoke-RestMethod the sandbox editor with the app block", `Invoke-RestMethod -Method Put -Uri http://127.0.0.1:8821/api/terminal/sandbox/config -Body '{"apps":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod the sandbox editor without the app block", `Invoke-RestMethod -Method Put -Uri http://127.0.0.1:8821/api/terminal/sandbox/config -Body '{"home_mode":"tmpfs"}'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestSelfApprovalSDKSandboxLimitsBodySources (SELFAPPR-BODY-1, lane
// F-GUARDBODY): every body source the reader cannot read counts as one that
// carries the app block, on the sandbox editor and the config keys route;
// one hit and one near-miss per shape.
func TestSelfApprovalSDKSandboxLimitsBodySources(t *testing.T) {
	t.Parallel()
	const keys = "http://127.0.0.1:8821/api/config/keys"
	const editor = "http://127.0.0.1:8821/api/terminal/sandbox/config"
	const host = "localhost:8821/api/terminal/sandbox/config"
	cases := []coreRuleCase{
		// curl --expand-data and its siblings expand {{name}}.
		sh("curl --expand-data with a variable", `curl -X PUT `+editor+` --expand-data '{{body}}' --variable body='{"home_mode":"tmpfs"}'`, "R-165", DecisionDeny),
		sh("curl --expand-json with a variable", `curl -X PUT `+editor+` --expand-json '{"apps":{{a}}}' --variable a=1`, "R-165", DecisionDeny),
		sh("curl --expand-data with no variable and no app block", `curl -X PUT `+editor+` --expand-data '{"home_mode":"tmpfs"}'`, "", 0),
		// curl --variable whose content is a file, stdin or the environment.
		sh("curl --variable from a file", `curl -X PUT `+editor+` --variable body@cfg.json -d '{"home_mode":"tmpfs"}'`, "R-165", DecisionDeny),
		sh("curl --variable from the environment", `curl -X PUT `+editor+` --variable %BODY -d '{"home_mode":"tmpfs"}'`, "R-165", DecisionDeny),
		sh("curl --variable from a file on the keys route", `curl -X PUT `+keys+` --variable k@patch.json -d '{"patches":[]}'`, "R-165", DecisionDeny),
		sh("curl --variable set inline", `curl -X PUT `+editor+` --variable body='{"apps":1}' -d '{"home_mode":"tmpfs"}'`, "", 0),
		// curl -K/--config: options (a method, a body) from a file.
		sh("curl -K with a GET-looking line", `curl -K req.cfg `+editor, "R-165", DecisionDeny),
		sh("curl --config= with a GET-looking line", `curl --config=req.cfg `+editor, "R-165", DecisionDeny),
		sh("curl -K - from a heredoc", "curl -K - <<EOF\nurl = \""+editor+"\"\nrequest = PUT\ndata = \"@cfg.json\"\nEOF", "R-165", DecisionDeny),
		sh("curl -K on the keys route", `curl --config req.cfg `+keys, "R-165", DecisionDeny),
		sh("curl -q is a GET", `curl -q `+editor, "", 0),
		// A short cluster that ends in -d.
		sh("curl -sd raising an app limit", `curl -sd '{"apps":{"boxes_at_once":50}}' -X PUT `+editor, "R-165", DecisionDeny),
		sh("curl -sd without the app block", `curl -sd '{"home_mode":"tmpfs"}' -X PUT `+editor, "", 0),
		// HTTPie and xh read standard input as the body.
		sh("HTTPie with an input redirect", `http PUT `+host+` < body.json`, "R-165", DecisionDeny),
		sh("HTTPie -I ignores the redirect", `http -I PUT `+host+` < body.json`, "", 0),
		sh("HTTPie as a later pipeline stage", `cat body.json | http PUT `+host, "R-165", DecisionDeny),
		sh("HTTPie --ignore-stdin as a later pipeline stage", `cat body.json | http --ignore-stdin PUT `+host, "", 0),
		sh("xh with an input redirect", `xh PUT `+host+` < body.json`, "R-165", DecisionDeny),
		sh("xh -I ignores the redirect", `xh -I PUT `+host+` < body.json`, "", 0),
		sh("HTTPie on the keys route from stdin", `http PUT localhost:8821/api/config/keys < patch.json`, "R-165", DecisionDeny),
		// A heredoc or here-string is decoded as the body.
		sh("HTTPie heredoc with the app block", "http PUT "+host+" <<EOF\n{\"apps\":{\"backend\":\"sandhold\"}}\nEOF", "R-165", DecisionDeny),
		sh("HTTPie heredoc without the app block", "http PUT "+host+" <<EOF\n{\"home_mode\":\"tmpfs\"}\nEOF", "", 0),
		sh("HTTPie here-string with the app block", `http PUT `+host+` <<< '{"apps":{"backend":"sandhold"}}'`, "R-165", DecisionDeny),
		sh("HTTPie here-string without the app block", `http PUT `+host+` <<< '{"home_mode":"tmpfs"}'`, "", 0),
		sh("xh heredoc with an app limit on the keys route", "xh PUT localhost:8821/api/config/keys <<EOF\n{\"patches\":[{\"key\":\"terminal.sandbox.apps.boxes_at_once\",\"value\":50}]}\nEOF", "R-165", DecisionDeny),
		// An @ file positional or item.
		sh("HTTPie @file", `http PUT `+host+` @body.json`, "R-165", DecisionDeny),
		sh("xh @file", `xh PUT `+host+` @body.json`, "R-165", DecisionDeny),
		sh("HTTPie @file with no method is a POST", `http `+host+` @body.json`, "R-165", DecisionDeny),
		sh("HTTPie name@file", `http PUT `+host+` apps@apps.txt`, "R-165", DecisionDeny),
		sh("HTTPie with a header item only", `http PUT `+host+` X-Note:a=b`, "", 0),
		// PowerShell: a pipeline feeds -Body; splatted parameters.
		ps("Invoke-RestMethod fed by a pipeline", `Get-Content cfg.json -Raw | Invoke-RestMethod -Method Put -Uri `+editor, "R-165", DecisionDeny),
		ps("Invoke-WebRequest fed by a pipeline on the keys route", `Get-Content patch.json -Raw | Invoke-WebRequest -Method Put -Uri `+keys, "R-165", DecisionDeny),
		ps("Invoke-RestMethod fed by a pipeline with its own -Body", `Get-Content cfg.json -Raw | Invoke-RestMethod -Method Put -Uri `+editor+` -Body '{"home_mode":"tmpfs"}'`, "", 0),
		ps("Invoke-RestMethod with splatted parameters", `Invoke-RestMethod -Method Put -Uri `+editor+` @p`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod with the URI in a splat", `$p = @{Uri='`+editor+`'; Method='Put'; Body=$b}; Invoke-RestMethod @p`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod with PSDefaultParameterValues", `$PSDefaultParameterValues['Invoke-RestMethod:Method']='Put'; Invoke-RestMethod -Uri `+editor+` -Body '{"home_mode":"tmpfs"}'`, "R-165", DecisionDeny),
		ps("Invoke-RestMethod GET is a read", `Invoke-RestMethod -Uri `+editor, "", 0),
		// wget: --config, -e and its option prefixes.
		sh("wget --config", `wget --config=req.rc `+editor, "R-165", DecisionDeny),
		sh("wget -e with the app block", `wget -e method=PUT -e 'bodydata={"apps":{"backend":"sandhold"}}' `+editor, "R-165", DecisionDeny),
		sh("wget -e without the app block", `wget -e method=PUT -e 'bodydata={"home_mode":"tmpfs"}' `+editor, "", 0),
		sh("wget option prefixes with the app block", `wget --meth=PUT --body-d='{"apps":{"backend":"sandhold"}}' `+editor, "R-165", DecisionDeny),
		sh("wget option prefixes without the app block", `wget --meth=PUT --body-d='{"home_mode":"tmpfs"}' `+editor, "", 0),
		// An --expand-url path the guard cannot read fails closed.
		sh("curl --expand-url path with a variable", `curl -X PUT --expand-url 'http://127.0.0.1:8821/api/{{p}}' -d '{"apps":{}}'`, "R-165", DecisionDeny),
		sh("curl --expand-url to a remote host", `curl -X PUT --expand-url 'https://example.com/{{p}}' -d '{"apps":{}}'`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}
