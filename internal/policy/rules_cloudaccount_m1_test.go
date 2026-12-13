package policy

import "testing"

// TestDeleteAccountLocalOnlyIsSure pins review M1 (v1.49.2 lane GUARD round
// 3, the lead's ruling, deny-biased): /api/cloud/delete-account deletes the
// account unless the body the server receives sets local_only, and an empty
// body is the delete. The guard asks about the local-only sign-out only for
// a curl unit it is sure sends exactly one POST whose one inline body is the
// literal; every other spelling stays the account delete, denied. Each deny
// line below sent an empty body (or none the guard could vouch for) while
// the person was asked about a sign-out.
func TestDeleteAccountLocalOnlyIsSure(t *testing.T) {
	t.Parallel()
	const url = `http://127.0.0.1:8820/api/cloud/delete-account`
	const body = `'{"local_only":true}'`
	runCLICases(t, []cliCase{
		// The review's five lines.
		{"--next starts a request with no body", `curl -X POST -d ` + body + ` ` + url + ` --next -X POST ` + url, "R-165", DecisionDeny},
		{"-: starts a request with no body", `curl -X POST ` + url + ` -: -d ` + body + ` http://127.0.0.1:8820/api/cloud/status`, "R-165", DecisionDeny},
		{"-G moves the data into the query", `curl -G -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"--get --request POST --json", `curl --get --request POST --json ` + body + ` ` + url, "R-165", DecisionDeny},
		{"Content-Length: 0 cuts the body", `curl -X POST -H 'Content-Length: 0' -d ` + body + ` ` + url, "R-165", DecisionDeny},
		// The lead's list.
		{"--next abbreviated", `curl -d ` + body + ` ` + url + ` --nex ` + url, "R-165", DecisionDeny},
		{"--request-target", `curl -X POST --request-target /api/cloud/delete-account -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"Transfer-Encoding header", `curl -X POST -H 'Transfer-Encoding: chunked' -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"content-length in another case, --header", `curl -X POST --header 'content-length:0' -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"headers from a file", `curl -X POST -H @headers.txt -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-K config", `curl -K cfg.txt -X POST -d ` + body + ` ` + url, "R-152", DecisionDeny},
		{"--config", `curl --config cfg.txt -d ` + body + ` ` + url, "R-152", DecisionDeny},
		{"@file data", `curl -X POST -d @local.json ` + url, "R-165", DecisionDeny},
		{"@- data", `curl -X POST --json @- ` + url + ` <<< ` + body, "R-165", DecisionDeny},
		{"--data-urlencode", `curl -X POST --data-urlencode ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-F", `curl -X POST -F 'local_only=true' ` + url, "R-165", DecisionDeny},
		{"two data arguments", `curl -X POST -d ` + body + ` -d '{}' ` + url, "R-165", DecisionDeny},
		{"the literal twice", `curl -X POST -d ` + body + ` -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-X PUT", `curl -X PUT -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-X post (lower case)", `curl -X post -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a later -X PATCH", `curl -X POST -d ` + body + ` -X PATCH ` + url, "R-165", DecisionDeny},
		{"a second member", `curl -X POST -d '{"local_only":true,"x":1}' ` + url, "R-165", DecisionDeny},
		{"two URLs", `curl -X POST -d ` + body + ` ` + url + ` http://127.0.0.1:8820/api/cloud/status`, "R-165", DecisionDeny},
		{"the URL twice", `curl -X POST -d ` + body + ` ` + url + ` ` + url, "R-165", DecisionDeny},
		{"a URL glob", `curl -X POST -d ` + body + ` 'http://127.0.0.1:8820/api/cloud/delete-account{,/}'`, "R-165", DecisionDeny},
		{"a proxy", `curl -x http://127.0.0.1:9999 -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a proxy variable on the unit", `http_proxy=http://127.0.0.1:9999 curl -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"--connect-to", `curl --connect-to 127.0.0.1:8820:127.0.0.1:9999 -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a unix socket", `curl --unix-socket /tmp/s -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"wget", `wget --post-data=` + body + ` ` + url, "R-165", DecisionDeny},
		{"HTTPie raw body", `http --raw ` + body + ` POST ` + url, "R-165", DecisionDeny},
		{"Invoke-RestMethod", `pwsh -c "Invoke-RestMethod -Method Post -Uri ` + url + ` -Body '{\"local_only\":true}'"`, "R-165", DecisionDeny},
		{"python inline", `python3 -c "import urllib.request as u; u.urlopen(u.Request('` + url + `', data=b'{\"local_only\":true}', method='POST'))"`, "R-165", DecisionDeny},
		// Round 4 (review R3-M1): curl reads its default config file first
		// unless -q or --disable is its first argument, and a planted line
		// there can send another request.
		{"no -q: .curlrc is read", `curl -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a planted .curlrc, then the call", `curl -so ~/.curlrc file:///home/u/p/rc.txt; curl -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		// The plant on its own: since round 4 (review P6) a download's
		// output file is a write, and the rc-file row denies it.
		{"planting .curlrc with a download", `curl -so ~/.curlrc file:///home/u/p/rc.txt`, "R-165", DecisionDeny},
		// Round 4, review R3-S1: a proxy variable an export on the same
		// line sets reaches curl as one on the unit does.
		{"export http_proxy before curl", `export http_proxy=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"export HTTPS_PROXY && curl", `export HTTPS_PROXY=http://127.0.0.1:9999 && curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"declare -x ALL_PROXY", `declare -x ALL_PROXY=socks5://127.0.0.1:9; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"export Http_Proxy (any case)", `export Http_Proxy=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		// Round 5, review R4-S3: the line's other ways of setting one.
		{"a bare assignment, then export NAME", `http_proxy=http://127.0.0.1:9999; export http_proxy; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"set -a, then a bare assignment", `set -a; http_proxy=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a bare assignment alone (the variable may be exported already)", `HTTPS_PROXY=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a brace list in an export", `export {http,https}_proxy=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a variable name in an export", `export $P=http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"declare -x with a variable name", `declare -x "$P"=x; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a sourced file", `. ./proxy.env; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"source", `source ~/proxy.sh && curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"fish set -x", `set -x https_proxy http://127.0.0.1:9999; curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"a planted $CURL_HOME/.curlrc", `CURL_HOME=/home/u/p curl -X POST -d ` + body + ` ` + url, "R-152", DecisionDeny},
		{"-q not first", `curl -X POST -q -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-q in a cluster (-sq)", `curl -sq -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-q leading a cluster (-qs, not every release)", `curl -qs -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-Q (7.61 only)", `curl -Q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"--DISABLE (not 8.11)", `curl --DISABLE -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"--disa (abbreviated)", `curl --disa -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"--no-disable", `curl --no-disable -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"-q without --noproxy: a proxy the session inherited may reroute it", `curl -q -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"eval of a file before it", `eval "$(cat px.env)"; curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		{"export of a substitution before it", `export $(cat px.env | xargs); curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionDeny},
		// The one request the guard is sure of asks.
		{"-q -d the literal", `curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"--disable --json the literal, no -X", `curl --disable --noproxy '*' --json ` + body + ` ` + url, "R-165", DecisionAsk},
		{"-q --data-raw with spaces", `curl -q --noproxy '*' -s --data-raw '{ "local_only" : true }' ` + url, "R-165", DecisionAsk},
		{"-q --data-binary, -X POST after", `curl -q --noproxy '*' --data-binary ` + body + ` -X POST ` + url, "R-165", DecisionAsk},
		{"-q a Content-Type header", `curl -q --noproxy '*' -H 'Content-Type: application/json' -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"-q with an unrelated export", `export LANG=C; curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"-q with NO_PROXY exported", `export NO_PROXY=127.0.0.1; curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"-q with an unrelated bare assignment", `LANG=C; curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"-q with set -a and an unrelated assignment", `set -a; TZ=UTC; curl -q --noproxy '*' -X POST -d ` + body + ` ` + url, "R-165", DecisionAsk},
		{"observer api post (the CLI reads no curlrc)", `observer api post /api/cloud/delete-account --data ` + body, "R-165", DecisionAsk},
	})
}

// TestDeleteAccountReviewLineWithLogout pins the review's `-:` line as
// written: its second request is the sign-out route, which asks, so in
// observe mode the ask outranks the delete's flag (Evaluate keeps the
// strictest verdict); enforce denies.
func TestDeleteAccountReviewLineWithLogout(t *testing.T) {
	t.Parallel()
	line := `curl -X POST http://127.0.0.1:8820/api/cloud/delete-account -: -d '{"local_only":true}' http://127.0.0.1:8820/api/cloud/logout`
	for _, tc := range []struct {
		mode Mode
		want Decision
	}{{ModeEnforce, DecisionDeny}, {ModeObserve, DecisionAsk}} {
		e, err := New(Config{Mode: tc.mode, Home: "/home/u"})
		if err != nil {
			t.Fatal(err)
		}
		v := e.Evaluate(Event{Kind: KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s1"})
		if v.RuleID != "R-165" || v.Decision != tc.want {
			t.Errorf("%s: want R-165 %s, got %q %s (%q)", tc.mode, tc.want, v.RuleID, v.Decision, v.Reason)
		}
	}
}

// TestRequestTargetIsTheRoute pins review P2 (v1.49.2 lane GUARD round 3):
// curl sends a --request-target in place of the URL's path, to the URL's
// host, so the guard reads the target as the route.
func TestRequestTargetIsTheRoute(t *testing.T) {
	t.Parallel()
	const status = `http://127.0.0.1:8820/api/cloud/status`
	runCLICases(t, []cliCase{
		{"grant route as the target", `curl -X POST --request-target /api/cloud/enable ` + status, "R-165", DecisionDeny},
		{"delete-account as the target", `curl -X POST --request-target /api/cloud/delete-account ` + status, "R-165", DecisionDeny},
		{"abbreviated option, = form", `curl -X POST --request-targ=/api/cloud/enable ` + status, "R-165", DecisionDeny},
		{"absolute-form target", `curl -X POST --request-target http://example.com/api/cloud/enable ` + status, "R-165", DecisionDeny},
		{"target built from a variable", `curl -X POST --request-target "$T" ` + status, "R-165", DecisionDeny},
		{"ask route as the target", `curl -X POST --request-target /api/cloud/logout ` + status, "R-165", DecisionAsk},
		{"a read as the target", `curl -X POST --request-target /api/cloud/ledger ` + status, "", 0},
		{"another host", `curl -X POST --request-target /api/cloud/enable https://example.com/api/cloud/status`, "", 0},
	})
}

// TestDryRunExemptionNeedsTheBodySent pins that a dry_run read as true
// exempts a teardown only when the request carries the body its line
// spells out (review M1's shapes, curlBodyMayDiffer): -G sends no body, so
// the server reads no dry_run.
func TestDryRunExemptionNeedsTheBodySent(t *testing.T) {
	t.Parallel()
	const teardown = `http://127.0.0.1:8821/api/components/teardown`
	const body = `'{"ids":["security.feedback"],"dry_run":true}'`
	runCLICases(t, []cliCase{
		{"preview", `curl -X POST -d ` + body + ` ` + teardown, "", 0},
		{"-G preview", `curl -G -X POST -d ` + body + ` ` + teardown, "R-165", DecisionDeny},
		{"Content-Length: 0 preview", `curl -X POST -H 'Content-Length: 0' -d ` + body + ` ` + teardown, "R-165", DecisionDeny},
		{"--next preview", `curl -X POST -d ` + body + ` ` + teardown + ` --next -X POST ` + teardown, "R-165", DecisionDeny},
	})
}
