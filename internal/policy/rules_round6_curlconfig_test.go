package policy

import "testing"

// TestCurlConfigFileIsAWriteAnywhere pins review R5-S1 (v1.49.2 lane GUARD
// round 6): a curl unit that reads a config file the agent can write may
// write any file through its `output` or `write-out` lines, so it is
// deny-biased (R-152, the first deny write row in table order): -K/--config
// FILE in every spelling (-q does not turn that off), and, unless -q or
// --disable is curl's first argument, a config directory (CURL_HOME,
// XDG_CONFIG_HOME, HOME, APPDATA, USERPROFILE) set on the unit or anywhere
// on the line. The null device, a prefix assignment on another unit and a
// plain PowerShell variable do not count.
func TestCurlConfigFileIsAWriteAnywhere(t *testing.T) {
	t.Parallel()
	const url = `https://example.com/x`
	deny := DecisionDeny
	runP6Cases(t, "/home/u", "", DialectPosix, []p6Case{
		{"-K", `curl -K cfg.txt ` + url, "R-152", deny},
		{"-K attached", `curl -Kcfg.txt ` + url, "R-152", deny},
		{"-K in a cluster", `curl -sK cfg.txt ` + url, "R-152", deny},
		{"--config", `curl --config cfg.txt ` + url, "R-152", deny},
		{"--config=", `curl --config=cfg.txt ` + url, "R-152", deny},
		{"--conf (abbreviated)", `curl --conf cfg.txt ` + url, "R-152", deny},
		{"-q does not turn -K off", `curl -q -K cfg.txt ` + url, "R-152", deny},
		{"-K from standard input", `printf 'output = x' | curl -K - ` + url, "R-152", deny},
		{"CURL_HOME on the unit", `CURL_HOME=. curl ` + url, "R-152", deny},
		{"XDG_CONFIG_HOME on the unit", `XDG_CONFIG_HOME=. curl ` + url, "R-152", deny},
		{"HOME on the unit", `HOME=/tmp/h curl ` + url, "R-152", deny},
		{"CURL_HOME through env", `env CURL_HOME=. curl ` + url, "R-152", deny},
		{"CURL_HOME exported first", `export CURL_HOME=.; curl ` + url, "R-152", deny},
		{"CURL_HOME exported with &&", `export CURL_HOME=. && curl ` + url, "R-152", deny},
		{"bare CURL_HOME assignment", `CURL_HOME=.; curl ` + url, "R-152", deny},
		{"declare -x", `declare -x XDG_CONFIG_HOME=.; curl ` + url, "R-152", deny},
		{"exported after the unit", `curl ` + url + `; export CURL_HOME=.`, "R-152", deny},
		{"exported around a nested shell", `export CURL_HOME=. && sh -c 'curl ` + url + `'`, "R-152", deny},
		{"inside a shell payload", `bash -c 'export CURL_HOME=.; curl ` + url + `'`, "R-152", deny},
		// V1492-GUARD-40 and V1492-GUARD-54.
		{"a sourced file first", `. ./x.env; curl ` + url, "R-152", deny},
		{"eval of an expansion first", `eval "$(cat x.env)"; curl ` + url, "R-152", deny},
		{"a shell's prefix environment", `CURL_HOME=. bash -c 'curl ` + url + `'`, "R-152", deny},
		{"a script run with CURL_HOME", `CURL_HOME=. sh x.sh`, "R-152", deny},
		{"WGETRC on wget", `WGETRC=w.rc wget ` + url, "R-152", deny},
		{"wget --config", `wget --config=w.rc ` + url, "R-152", deny},
		{"aria2c --conf-path", `aria2c --conf-path=a.conf ` + url, "R-152", deny},
		{"a sourced file with -q first", `. ./venv/bin/activate && curl -q ` + url, "", DecisionAllow},
		{"a script with an unrelated prefix", `LANG=C sh x.sh`, "", DecisionAllow},
		{"wget --no-config", `wget --no-config ` + url, "", DecisionAllow},
		{"aria2c --conf-path /dev/null", `aria2c --conf-path=/dev/null ` + url, "", DecisionAllow},
		// The forms that read no config file the agent wrote.
		{"plain curl", `curl ` + url, "", DecisionAllow},
		{"curl with an output in the project", `curl -s -o out.json ` + url, "", DecisionAllow},
		{"-K /dev/null", `curl -K /dev/null ` + url, "", DecisionAllow},
		{"--config=/dev/null", `curl --config=/dev/null ` + url, "", DecisionAllow},
		{"CURL_HOME with -q first", `CURL_HOME=. curl -q ` + url, "", DecisionAllow},
		{"CURL_HOME with -q in a first cluster", `CURL_HOME=. curl -qs ` + url, "", DecisionAllow},
		{"CURL_HOME with --disable first", `CURL_HOME=. curl --disable ` + url, "", DecisionAllow},
		{"exported CURL_HOME with -q first", `export CURL_HOME=.; curl -q ` + url, "", DecisionAllow},
		{"a prefix assignment on another unit", `CURL_HOME=. make; curl ` + url, "", DecisionAllow},
		{"an unrelated export", `export NODE_ENV=production; curl ` + url, "", DecisionAllow},
	})
	runP6Cases(t, `C:\Users\u`, "", DialectPowerShell, []p6Case{
		{"$env:CURL_HOME", `$env:CURL_HOME = '.'; curl.exe ` + url, "R-152", deny},
		{"$env:APPDATA", `$env:APPDATA = 'C:\p'; curl.exe ` + url, "R-152", deny},
		{"$env:USERPROFILE glued", `$env:USERPROFILE='C:\p'; curl.exe ` + url, "R-152", deny},
		{"curl.exe -K", `curl.exe -K cfg.txt ` + url, "R-152", deny},
		{"curl.exe -K NUL", `curl.exe -K NUL ` + url, "", DecisionAllow},
		{"a PowerShell variable named appdata", `$appdata = $env:APPDATA; curl.exe ` + url, "", DecisionAllow},
		{"$env:CURL_HOME with -q first", `$env:CURL_HOME = '.'; curl.exe -q ` + url, "", DecisionAllow},
	})
	runP6Cases(t, `C:\Users\u`, "", DialectCmd, []p6Case{
		{"set", `set CURL_HOME=. & curl ` + url, "R-152", deny},
		{"set quoted", `set "CURL_HOME=." & curl ` + url, "R-152", deny},
		{"plain curl", `curl ` + url, "", DecisionAllow},
		{"set with -q first", `set CURL_HOME=. & curl -q ` + url, "", DecisionAllow},
	})
}
