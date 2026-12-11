package policy

import "testing"

// TestSelfApprovalClientRC (SELFAPPR-BODY-1, lane F-GUARDBODY): the body
// reader does not read curl's or wget's default config file, so a plain
// GET of a guarded route stays a GET; R-165 refuses the agent write that
// would plant a URL, a method or a body there instead. A file-tool write
// is judged by what it sets; a shell write is not judged and is refused.
func TestSelfApprovalClientRC(t *testing.T) {
	t.Parallel()
	const curlrc = "/home/u/.curlrc"
	fa := func(name, target string, edits []ProposedEdit, current, rule string, d Decision) coreRuleCase {
		return coreRuleCase{name: name, kind: KindFileAccess, actionType: "write_file", target: target, edits: edits, current: current, wantRule: rule, wantEnforce: d}
	}
	cases := []coreRuleCase{
		// File-tool writes, judged by what they set.
		fa("curlrc setting a method and a body", curlrc, whole("request = PUT\ndata = \"@cfg.json\"\n"), "", "R-165", DecisionDeny),
		fa("curlrc setting a URL", curlrc, whole("--url http://127.0.0.1:8821/api/terminal/sandbox/config\n"), "", "R-165", DecisionDeny),
		fa("curlrc setting a method in a short cluster", curlrc, whole("-sXPUT\n"), "", "R-165", DecisionDeny),
		fa("curlrc setting an --expand- body", "/home/u/.config/curlrc", whole("expand-data = \"{{b}}\"\n"), "", "R-165", DecisionDeny),
		fa("curlrc pointing a name at loopback", curlrc, whole("resolve = sbo.example.test:8821:127.0.0.1\n"), "", "R-165", DecisionDeny),
		fa("curlrc with a Host header", curlrc, whole("header = \"Host: localhost\"\n"), "", "R-165", DecisionDeny),
		fa("Windows _curlrc setting a JSON body", "C:/Users/u/_curlrc", whole("json = {}\n"), "", "R-165", DecisionDeny),
		fa("curlrc edit adding a method", curlrc, []ProposedEdit{replace("silent\n", "silent\nrequest = PUT\n")}, "silent\n", "R-165", DecisionDeny),
		fa("curlrc edit changing a URL", curlrc, []ProposedEdit{replace("example.com", "127.0.0.1:8821/api/terminal/sandbox/config")}, "url = \"http://example.com\"\n", "R-165", DecisionDeny),
		fa("curlrc edit the guard cannot place", curlrc, []ProposedEdit{replace("x", "y")}, "", "R-165", DecisionDeny),
		fa("curlrc written by a rename", curlrc, []ProposedEdit{{Kind: EditUnknown}}, "", "R-165", DecisionDeny),
		fa("curlrc setting a timeout only", curlrc, whole("connect-timeout = 5\n# a comment: request = PUT\n"), "", "", 0),
		fa("curlrc with a User-Agent header", curlrc, whole("header = \"User-Agent: x\"\n-s\n"), "", "", 0),
		fa("curlrc edit beside an existing method", curlrc, []ProposedEdit{replace("silent\n", "silent\nshow-error\n")}, "request = PUT\nsilent\n", "", 0),
		fa("curlrc edit dropping a body", curlrc, []ProposedEdit{replace("data = x\n", "")}, "silent\ndata = x\n", "", 0),
		fa("wgetrc setting a body", "/home/u/.wgetrc", whole("Post_Data = {\"a\":1}\n"), "", "R-165", DecisionDeny),
		fa("wgetrc setting a method", "/etc/wgetrc", whole("method = PUT\n"), "", "R-165", DecisionDeny),
		fa("wget.ini adding URLs", "C:/Program Files/wget/wget.ini", whole("input = urls.txt\n"), "", "R-165", DecisionDeny),
		fa("wgetrc setting retries only", "/home/u/.wgetrc", whole("tries = 3\n"), "", "", 0),
		fa("a project file with the same words", "/home/u/proj/notes.txt", whole("request = PUT\n"), "", "", 0),
		// Shell writes are not judged.
		sh("echo appended to .curlrc", `echo 'request = PUT' >> ~/.curlrc`, "R-165", DecisionDeny),
		sh("printf of a timeout to .curlrc", `printf 'connect-timeout = 5\n' >> /home/u/.curlrc`, "R-165", DecisionDeny),
		sh("cp onto the XDG curlrc", `cp req.rc ~/.config/curlrc`, "R-165", DecisionDeny),
		sh("tee to .wgetrc", `tee ~/.wgetrc < x`, "R-165", DecisionDeny),
		sh("an inline script writing .curlrc", `python3 -c "open('/home/u/.curlrc','w').write('x')"`, "R-165", DecisionDeny),
		ps("Set-Content of _curlrc", `Set-Content -Path $HOME\_curlrc -Value 'request = PUT'`, "R-165", DecisionDeny),
		sh("reading .curlrc", `cat ~/.curlrc`, "", 0),
		sh("removing .curlrc", `rm ~/.curlrc`, "", 0),
		ps("reading _curlrc", `Get-Content $HOME\_curlrc`, "", 0),
		// The GET the reader keeps a GET.
		sh("plain GET of the sandbox editor", `curl http://127.0.0.1:8821/api/terminal/sandbox/config`, "", 0),
		sh("plain wget of the sandbox editor", `wget -qO- http://127.0.0.1:8821/api/terminal/sandbox/config`, "", 0),
	}
	runCoreRuleCases(t, cases, "R-165")
}

// TestClientRCSettings pins how a config line reads (curl's config.md, the
// Wget manual's "Wgetrc Syntax").
func TestClientRCSettings(t *testing.T) {
	t.Parallel()
	curl, wget := clientRCFiles[0], clientRCFiles[1]
	cases := []struct {
		f    clientRCFile
		text string
		want bool
	}{
		{curl, "url = \"http://x\"", true},
		{curl, "url:http://x", true},
		{curl, "url http://x", true},
		{curl, "  --request PUT", true},
		{curl, "-X PUT", true},
		{curl, "-sd x", true},
		{curl, "-:", true},
		{curl, "expand-url = \"{{u}}\"", true},
		{curl, "header = \"@headers.txt\"", true},
		{curl, "next", true},
		{curl, "# request = PUT", false},
		{curl, "no-get", false},
		{curl, "-sS", false},
		{curl, "user-agent = \"request = PUT\"", false},
		{curl, "expand-output = \"{{o}}\"", false},
		{wget, "METHOD = put", true},
		{wget, "body-file = b.json", true},
		{wget, "post_file=b.json", true},
		{wget, "# method = PUT", false},
		{wget, "tries = 3", false},
	}
	for _, tc := range cases {
		_, got := tc.f.newShapingSetting("", tc.text)
		if got != tc.want {
			t.Errorf("%q: shapes %v, want %v", tc.text, got, tc.want)
		}
	}
}
