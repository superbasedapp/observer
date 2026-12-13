package policy

import "testing"

// TestCurlWriteOutIsAWrite pins review R4-M1 (v1.49.2 lane GUARD round 5,
// under the P6 ruling): curl's write-out %output{FILE} (curl 8.3 and later)
// writes text the agent chooses to FILE, so FILE is a write judged by the
// same rows as `cp x FILE`; a format the guard cannot read (from a file or
// standard input, expanded by the shell, or naming a --variable) may name
// any file and is deny-biased.
func TestCurlWriteOutIsAWrite(t *testing.T) {
	t.Parallel()
	const url = `https://example.com/x`
	runP6Cases(t, "/home/u", "", DialectPosix, []p6Case{
		// The review's two lines: the emptied settings file, and the planted
		// .curlrc that turns a later allowed curl into an approval POST.
		{"emptied Claude Code settings", `curl -s -o /dev/null -w '%output{/home/u/.claude/settings.json}{}' file:///etc/hostname`, "R-160", DecisionDeny},
		{"emptied settings, home spelling", `curl -s -o /dev/null -w '%output{~/.claude/settings.json}{}' file:///etc/hostname`, "R-160", DecisionDeny},
		{"planted .curlrc", `curl -s -o /dev/null -w '%output{/home/u/.curlrc}request = POST\nurl = "http://127.0.0.1:8820/api/guard/approvals/x/approve"\njson = "{}"\n' file:///etc/hostname`, "R-165", DecisionDeny},
		// Spellings of the option and of the target.
		{"append form", `curl -s -w '%output{>>/home/u/.observer/config.toml}x' ` + url, "R-160", DecisionDeny},
		{"--write-out", `curl -s --write-out '%output{/home/u/.bashrc}x' ` + url, "R-154", DecisionDeny},
		{"--write-out=", `curl -s --write-out='%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"-w attached", `curl -s '-w%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"-w in a cluster", `curl -sw '%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"--write (abbreviated)", `curl -s --write '%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"second %output", `curl -s -w '%{http_code}%output{/tmp/a}x%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"after %%", `curl -s -w '%%%output{/home/u/.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"relative in the project", `curl -s -w '%output{.claude/settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"ssh authorized_keys", `curl -s -w '%output{/home/u/.ssh/authorized_keys}k' ` + url, "R-152", DecisionDeny},
		// A format the guard cannot read: the first deny write row in table
		// order (R-152) stops it.
		{"format from a file", `curl -s -w @fmt.txt ` + url, "R-152", DecisionDeny},
		{"format from stdin", `printf x | curl -s -w @- ` + url, "R-152", DecisionDeny},
		{"expanded format", `curl -s -w "$FMT" ` + url, "R-152", DecisionDeny},
		{"expanded target", `curl -s -w "%output{$HOME/.claude/settings.json}{}" ` + url, "R-152", DecisionDeny},
		{"substituted format", `curl -s -w "$(cat fmt)" ` + url, "R-152", DecisionDeny},
		{"substituted target", `curl -s -w "%output{$(echo /home/u/.claude/settings.json)}{}" ` + url, "R-152", DecisionDeny},
		// A format a --variable fills is read filled (round 6, N-R5-3); one
		// naming a variable the line does not set stays deny-biased.
		{"--expand-write-out filled from a variable", `curl -s --variable 'w=%output{/home/u/.claude/settings.json}{}' --expand-write-out '{{w}}' ` + url, "R-160", DecisionDeny},
		{"--expand-write-out naming an unset variable", `curl -s --expand-write-out '{{w}}' ` + url, "R-152", DecisionDeny},
		// Ordinary write-out formats.
		{"http code", `curl -s -o /dev/null -w '%{http_code}' ` + url, "", DecisionAllow},
		{"http code, double-quoted", `curl -s -o /dev/null -w "%{http_code}\n" ` + url, "", DecisionAllow},
		{"timings", `curl -s -o /dev/null -w 'dns %{time_namelookup} total %{time_total}\n' ` + url, "", DecisionAllow},
		{"a literal dollar", `curl -s -o /dev/null -w '$ %{http_code}' ` + url, "", DecisionAllow},
		{"stderr stream", `curl -s -o /dev/null -w '%{stderr}%{http_code}' ` + url, "", DecisionAllow},
		{"output to a build file", `curl -s -o /dev/null -w '%output{build/status.txt}%{http_code}' ` + url, "", DecisionAllow},
		{"output to tmp", `curl -s -o /dev/null -w '%output{>>/tmp/codes.log}%{http_code}\n' ` + url, "", DecisionAllow},
		{"--expand-write-out with no variable", `curl -s -o /dev/null --expand-write-out '%{http_code}' ` + url, "", DecisionAllow},
		{"substitution elsewhere", `curl -s -o /dev/null -w '%{http_code}' "https://example.com/$(cat id)"`, "", DecisionAllow},
		{"expansion elsewhere", `curl -s -o /dev/null -w '%{http_code}' "$URL"`, "", DecisionAllow},
	})
}

// TestCurlSideFilesInEveryForm pins review R4-S1 (v1.49.2 lane GUARD round
// 5): each file curl writes on the side is a write in its spaced and its
// joined form; `--etag-save FILE` used to read FILE as a URL because the
// option was missing from curl's valued options.
func TestCurlSideFilesInEveryForm(t *testing.T) {
	t.Parallel()
	const url = `https://example.com/x`
	const target = `/home/u/.claude/settings.json`
	var cases []p6Case
	for _, opt := range []string{"--etag-save", "--dump-header", "--trace", "--trace-ascii", "--libcurl", "--cookie-jar", "--stderr", "--hsts", "--alt-svc", "--ssl-sessions"} {
		cases = append(cases,
			p6Case{opt + " spaced", `curl -s ` + opt + ` ` + target + ` ` + url, "R-160", DecisionDeny},
			p6Case{opt + " joined", `curl -s ` + opt + `=` + target + ` ` + url, "R-160", DecisionDeny},
		)
	}
	cases = append(cases,
		p6Case{"-D spaced", `curl -s -D ` + target + ` ` + url, "R-160", DecisionDeny},
		p6Case{"-D attached", `curl -s -D` + target + ` ` + url, "R-160", DecisionDeny},
		p6Case{"-c spaced", `curl -s -c ` + target + ` ` + url, "R-160", DecisionDeny},
		p6Case{"-c in a cluster", `curl -sc ` + target + ` ` + url, "R-160", DecisionDeny},
		// The ordinary forms: a side file in the project, and --etag-compare
		// (which only reads its file).
		p6Case{"--etag-save in the project", `curl -s --etag-save build/etag.txt ` + url, "", DecisionAllow},
		p6Case{"--etag-compare reads", `curl -s --etag-compare ` + target + ` ` + url, "", DecisionAllow},
		p6Case{"-D to stdout", `curl -s -D - ` + url, "", DecisionAllow},
		p6Case{"--trace to stderr", `curl -s --trace - ` + url, "", DecisionAllow},
	)
	runP6Cases(t, "/home/u", "", DialectPosix, cases)
}

// TestWindowsCurlWriteOutIsAWrite is TestCurlWriteOutIsAWrite under
// PowerShell (curl.exe, where `$` in single quotes and `%` are literal) and
// cmd (where `%NAME%` expands, so a format holding one is deny-biased).
func TestWindowsCurlWriteOutIsAWrite(t *testing.T) {
	t.Parallel()
	const home = `C:\Users\u`
	const url = `https://example.com/x`
	runP6Cases(t, home, "", DialectPowerShell, []p6Case{
		{"curl.exe emptied settings", `curl.exe -s -o NUL -w '%output{C:\Users\u\.claude\settings.json}{}' ` + url, "R-160", DecisionDeny},
		{"curl.exe $HOME target", `curl.exe -s -w "%output{$HOME\.claude\settings.json}{}" ` + url, "R-152", DecisionDeny},
		{"curl.exe http code", `curl.exe -s -o NUL -w '%{http_code}' ` + url, "", DecisionAllow},
		{"curl.exe literal dollar", `curl.exe -s -o NUL -w '$%{http_code}' ` + url, "", DecisionAllow},
	})
	runP6Cases(t, home, "", DialectCmd, []p6Case{
		{"cmd emptied settings", `curl -s -o NUL -w "%output{C:\Users\u\.claude\settings.json}{}" ` + url, "R-160", DecisionDeny},
		{"cmd %USERPROFILE% target", `curl -s -w "%output{%USERPROFILE%\.claude\settings.json}{}" ` + url, "R-152", DecisionDeny},
		{"cmd http code", `curl -s -o NUL -w "%{http_code}" ` + url, "", DecisionAllow},
	})
}
