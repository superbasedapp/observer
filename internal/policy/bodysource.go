package policy

import (
	"regexp"
	"strings"
)

// Where an HTTP client unit's request body comes from, as the guard's
// shared body reader sees it (ledger SELFAPPR-BODY-1, lane F-GUARDBODY,
// v1.49.1). R-165's body rows (requestJSONBody, bodyMemberLowers,
// bodyMatches) and R-167's allow-list rows all read the body through this
// file. A body the reader cannot see counts as one that names what a row
// guards, never as no body: before this lane several shapes that DO send a
// body (curl's --expand- options, variables and config files, HTTPie and
// xh reading standard input or an @ file, the PowerShell web cmdlets fed
// by a pipeline or splatted parameters) came back as no body, so a
// body-narrowed row did not fire on them.
//
// Each shape is grounded in the client's own documentation or source:
// curl docs/cmdline-opts (variable.md, _VARIABLES.md, config.md,
// disable.md) and src/tool_getparam.c (the --expand- prefix strips before
// an exact long-name lookup, and a long option takes `--name=value`);
// HTTPie docs/README.md ("Redirected Input", "Request data from a
// filename") and httpie/cli/{argtypes,argparser,constants}.py (the item
// separators, the earliest-then-longest separator rule, POST when there is
// data); the xh man page (`@filename`, -I/--ignore-stdin); the PowerShell
// Invoke-RestMethod reference (-Body "Accept pipeline input: True
// (ByValue)") and about_Splatting; the GNU Wget manual (-e/--execute,
// --config) and src/init.c, src/main.c (the wgetrc command names, the
// option table the getopt prefixes are computed from).
//
// The default curl config file (~/.curlrc and its siblings, which curl
// reads unless -q/--disable is the first argument) and wget's ~/.wgetrc
// are NOT read here: treating every plain request as one that may carry a
// hidden body would refuse every GET of a guarded route. An agent's write
// of such a file that sets a body, a method or a URL is an R-165 row of its
// own instead (rules_selfapproval_clientrc.go).

// bodyClients groups the HTTP client bases the reader knows.
var (
	curlClient    = setOf("curl")
	wgetClient    = setOf("wget")
	psWebClients  = setOf("invoke-webrequest", "invoke-restmethod")
	httpieClients = setOf("http", "https", "xh", "xhs")
)

// unreadableBodyRow is one row of the unreadable body table: a shape, for
// the client bases in clients, of a request body the reader cannot read.
type unreadableBodyRow struct {
	clients map[string]bool
	// shape names the row (tests pin which row a command hits).
	shape string
	holds func(cmd *Command) bool
}

// unreadableBodyRows is the ordered table of request bodies the reader
// cannot read; the first row that holds names the shape. A body that is
// read (a literal option value, or a heredoc or here-string HTTPie and xh
// take as standard input) is requestBodyTexts' and is decoded there.
var unreadableBodyRows = []unreadableBodyRow{
	// curl.
	{curlClient, "curl sends a file as the body (-T, --upload-file)", func(c *Command) bool {
		return curlHasOption(c, "upload-file")
	}},
	{curlClient, "curl reads a body option from a file or standard input (-d @file, --json @-)", func(c *Command) bool {
		for _, o := range curlOptions(c) {
			if curlFileBodyOptions[o.name] && o.hasVal && strings.HasPrefix(strings.TrimLeft(o.val, `'"`), "@") {
				return true
			}
		}
		return false
	}},
	{curlClient, "curl builds the body from form or URL-encoded parts (-F, --form, --form-string, --data-urlencode)", func(c *Command) bool {
		for _, o := range curlOptions(c) {
			if curlEncodedBodyOptions[o.name] {
				return true
			}
		}
		return false
	}},
	{curlClient, "curl expands a variable into a body option (--expand-data and its siblings with {{name}})", func(c *Command) bool {
		for _, o := range curlOptions(c) {
			if o.expand && (curlTextBodyOptions[o.name] || curlEncodedBodyOptions[o.name]) && strings.Contains(o.val, "{{") {
				return true
			}
		}
		return false
	}},
	{curlClient, "curl takes a variable's content from a file, standard input or the environment (--variable name@file, name@-, %NAME)", func(c *Command) bool {
		for _, o := range curlOptions(c) {
			if o.name == "variable" && curlVariableUnseen(o) {
				return true
			}
		}
		return false
	}},
	{curlClient, "curl reads its options from a config file or standard input (-K, --config)", func(c *Command) bool {
		return curlHasOption(c, "config")
	}},
	// wget.
	{wgetClient, "wget sends a file as the body (--post-file, --body-file, -e postfile or bodyfile)", func(c *Command) bool {
		_, _, ok := wgetUploadFile(c.Args())
		return ok
	}},
	{wgetClient, "wget reads a startup file named on the command line (--config)", func(c *Command) bool {
		for _, o := range wgetOptions(c.Args()) {
			if o.long == "--config" {
				return true
			}
		}
		return false
	}},
	// Invoke-WebRequest and Invoke-RestMethod.
	{psWebClients, "the web cmdlet sends a file (-InFile)", func(c *Command) bool {
		_, ok := psParamValue(c, "infile")
		return ok
	}},
	{psWebClients, "the web cmdlet's -Body is a variable, an expression or a splat ($x, (...), @x)", func(c *Command) bool {
		v, ok := psParamValue(c, "body")
		return ok && (v == "" || strings.ContainsAny(v[:1], "$(@"))
	}},
	{psWebClients, "the web cmdlet is a later pipeline stage with no -Body or -InFile (the pipeline input binds to -Body)", func(c *Command) bool {
		_, body := psParamValue(c, "body")
		_, file := psParamValue(c, "infile")
		return !body && !file && laterPipeStage(c)
	}},
	{psWebClients, "the web cmdlet takes splatted parameters (@params)", psSplatted},
	{psWebClients, "the command line sets $PSDefaultParameterValues (a default -Body, -Method or -Uri for the cmdlet)", psDefaultsOnLine},
	// HTTPie and xh.
	{httpieClients, "HTTPie or xh builds the body from request items or reads a file (name=value, name:=json, @file, name@file, =@, :=@)", func(c *Command) bool {
		for _, p := range c.Positionals() {
			if httpieDataItem(p) {
				return true
			}
		}
		return false
	}},
	{httpieClients, "HTTPie or xh reads standard input as the body (an input redirect, a process substitution, a descriptor dup, a later pipeline stage, stdin set for the line or a group, or more than one stdin source), without -I/--ignore-stdin", httpieStdinUnread},
	// Every client.
	{bodyClients, "the shell expands part of the body text before the client sends it ($X, ${X}, $(...) or backticks in it, or a substitution elsewhere in the unit)", bodyTextExpands},
	// Configuration the environment points at (curl and wget).
	{curlClient, "curl reads a config file the unit's environment points at (CURL_HOME, XDG_CONFIG_HOME, HOME, APPDATA or USERPROFILE set on it)", curlEnvConfig},
	{wgetClient, "wget reads a startup file the unit's environment points at (WGETRC, SYSTEM_WGETRC or HOME set on it)", wgetEnvConfig},
}

// bodyClients is every client base the reader knows.
var bodyClients = func() map[string]bool {
	out := map[string]bool{}
	for _, m := range []map[string]bool{curlClient, wgetClient, psWebClients, httpieClients} {
		for k := range m {
			out[k] = true
		}
	}
	return out
}()

// bodyTextExpands reports a body text the shell changes before the client
// sees it: a `$` or a backtick in it (a variable, `${...}`, an arithmetic
// or a substitution; POSIX and PowerShell both expand `$` in a double-
// quoted string, a heredoc with an unquoted delimiter and an unquoted
// word), or a command substitution stripped from the unit (Command.hadSub),
// whose output may land in the body. Decoding the text as written read a
// body other than the one sent: `"dry_run": true` followed by an expansion
// that adds `"dry_run": false`, which encoding/json keeps. A literal `$` in
// a single-quoted text or a quoted heredoc counts too (fail closed). A unit
// with no body text is not judged here.
func bodyTextExpands(cmd *Command) bool {
	texts := bodyTexts(cmd)
	if len(texts) == 0 {
		return false
	}
	if cmd.hadSub {
		return true
	}
	for _, t := range texts {
		if strings.ContainsAny(t, "$`") {
			return true
		}
		if cmd.Dialect == DialectCmd && cmdVarRef.MatchString(t) {
			return true
		}
	}
	return false
}

// cmdVarRef is a cmd.exe expansion in a text: %NAME% (with a modifier,
// %NAME:~0,3%) or a delayed !NAME!.
var cmdVarRef = regexp.MustCompile(`%[^%\s"]+%|![^!\s"]+!`)

// clientConfigEnv names the environment variables that point curl or wget
// at a config file it reads on its own: curl's config search
// (docs/cmdline-opts/config.md: $CURL_HOME, $XDG_CONFIG_HOME, $HOME, and on
// Windows %USERPROFILE% and %APPDATA%) and wget's (the GNU Wget manual,
// "Wgetrc Location": $WGETRC, $SYSTEM_WGETRC, ~/.wgetrc).
var clientConfigEnv = map[string]map[string]bool{
	"curl": setOf("CURL_HOME", "XDG_CONFIG_HOME", "HOME", "APPDATA", "USERPROFILE"),
	"wget": setOf("WGETRC", "SYSTEM_WGETRC", "HOME"),
	// aria2c reads $XDG_CONFIG_HOME/aria2/aria2.conf, else ~/.aria2/aria2.conf.
	"aria2c": setOf("HOME", "XDG_CONFIG_HOME"),
}

// envConfigSet reports an assignment on cmd's own environment (Command.Env:
// a prefix assignment or an `env` operand) to one of clientConfigEnv's
// names for its client: the client then reads a config file the guard does
// not see, as with -K or --config.
func envConfigSet(cmd *Command) bool {
	names := clientConfigEnv[cmd.Base]
	for _, e := range cmd.Env {
		if n, _, ok := strings.Cut(e, "="); ok && names[n] {
			return true
		}
	}
	return false
}

// curlEnvConfig is envConfigSet for curl, unless the first argument is -q
// (a short cluster starting with q) or --disable, which tells curl not to
// read its default config file (src/tool_operate.c).
func curlEnvConfig(cmd *Command) bool {
	if args := cmd.Args(); len(args) > 0 && (strings.HasPrefix(args[0], "-q") || args[0] == "--disable") {
		return false
	}
	return envConfigSet(cmd)
}

// wgetEnvConfig is envConfigSet for wget (no wget option turns its startup
// files off but --config, which names one: --no-config is not modelled and
// counts).
func wgetEnvConfig(cmd *Command) bool {
	return envConfigSet(cmd)
}

// unreadableBodyShape returns the shape of the first unreadableBodyRows row
// that holds for cmd, "" when the reader can read its body (or it has
// none).
func unreadableBodyShape(cmd *Command) string {
	for _, r := range unreadableBodyRows {
		if r.clients[cmd.Base] && r.holds(cmd) {
			return r.shape
		}
	}
	return ""
}

// bodyUnreadable reports whether an HTTP client unit sends a body the
// matcher cannot read (unreadableBodyRows): such a body counts as one that
// names what the row guards, so an unreadable body never allows what a
// spelled-out one would deny.
func bodyUnreadable(cmd *Command) bool {
	return unreadableBodyShape(cmd) != ""
}

// laterPipeStage reports whether cmd's standard input is a pipe: a unit
// placed after a `|`. A pipeline segment the step model does not place
// counts (fail closed).
func laterPipeStage(cmd *Command) bool {
	if sep, ok := pipeStepSep(cmd); ok {
		return sep == sepPipe
	}
	return cmd.Pipeline
}

// lineTexts returns the text of every unit on cmd's command line (its
// step sequence), cmd's own text when it was built outside one. Heredoc
// bodies are not in it.
func lineTexts(cmd *Command) []string {
	if cmd.seq == nil {
		return []string{cmd.Raw}
	}
	out := make([]string, 0, len(cmd.seq.steps)+1)
	for _, s := range cmd.seq.steps {
		out = append(out, s.raw)
	}
	return append(out, cmd.Raw)
}

// curl -----------------------------------------------------------------

// curlOption is one option of a curl unit as curl's parser reads it
// (src/tool_getparam.c): a short letter mapped to its long name, a long
// option by its name or an abbreviation some release takes (curlLongName),
// with the --expand- prefix (any option that takes a value; expands
// {{name}}) and the `--name=value` form.
type curlOption struct {
	// name is the long name without dashes ("data", "request"); a short
	// letter curlShortNames does not map stays "-" plus the letter.
	name string
	// expand marks an option written with the --expand- prefix.
	expand bool
	val    string
	hasVal bool
	// arg is the argv index of the word the value is in (>= 1), and off
	// the byte offset of the value in it (`--write-out=F`, `-wF`).
	arg, off int
}

// curlShortNames maps the curl short options the reader names to their
// long names.
var curlShortNames = map[byte]string{
	'd': "data", 'X': "request", 'K': "config", 'T': "upload-file", 'F': "form", 'G': "get",
	'g': "globoff",
}

// Body options by how the reader treats their value: the text is the body
// (a leading @ reads a file for every one but data-raw), or curl rewrites
// it (URL encoding, multipart) so it is never one JSON value as typed.
var (
	curlTextBodyOptions    = setOf("data", "data-ascii", "data-binary", "data-raw", "json")
	curlFileBodyOptions    = setOf("data", "data-ascii", "data-binary", "json", "data-urlencode")
	curlEncodedBodyOptions = setOf("data-urlencode", "form", "form-string")
)

// curlLongNames maps every long option of curl 7.61.1 to 8.5.0 to the
// length of the shortest prefix of it that one of those releases reads as
// that option. Up to 8.5.0, src/tool_getparam.c getparameter() looks a long
// option up with curl_strnequal(aliases[j].lname, word, strlen(word)): a
// case-insensitive prefix match, an exact (case-insensitive) match winning
// and more than one prefix match refused as PARAM_OPTION_AMBIGUOUS; 8.6.0
// replaced it with an exact, case-sensitive bsearch (findlongopt). The guard
// cannot know which curl is installed (Ubuntu 22.04 ships 7.81.0, Debian 12
// ships 7.88.1), so it reads an abbreviation as the option it names in any
// of them (fail closed). Generated from the aliases table at the tags
// curl-7_61_1, curl-7_68_0, curl-7_74_0, curl-7_76_1, curl-7_81_0,
// curl-7_88_1, curl-8_0_0, curl-8_4_0 and curl-8_5_0: no name was removed
// over those releases, and no prefix resolves to two different names in
// two of them (TestCurlLongNamesUnambiguous pins the second).
var curlLongNames = map[string]int{
	"abstract-unix-socket": 2, "alpn": 2, "alt-svc": 3, "anyauth": 2,
	"append": 2, "aws-sigv4": 2, "basic": 2, "buffer": 2, "ca-native": 3,
	"cacert": 3, "capath": 3, "cert": 4, "cert-status": 6, "cert-type": 6,
	"ciphers": 2, "clobber": 2, "compressed": 10, "compressed-ssh": 11,
	"config": 4, "connect-timeout": 10, "connect-to": 10, "continue-at": 4,
	"cookie": 6, "cookie-jar": 7, "create-dirs": 3, "create-file-mode": 8,
	"crlf": 4, "crlfile": 5, "curves": 2, "data": 4, "data-ascii": 6,
	"data-binary": 6, "data-raw": 6, "data-urlencode": 6, "delegation": 2,
	"digest": 3, "disable": 7, "disable-eprt": 11, "disable-epsv": 11,
	"disallow-username-in-url": 5, "dns-interface": 6, "dns-ipv4-addr": 8,
	"dns-ipv6-addr": 8, "dns-servers": 5, "doh-cert-status": 5,
	"doh-insecure": 5, "doh-url": 2, "dump-header": 2, "egd-file": 2,
	"engine": 2, "eprt": 3, "epsv": 3, "etag-compare": 6, "etag-save": 6,
	"expect100-timeout": 2, "fail": 4, "fail-early": 5, "fail-with-body": 6,
	"false-start": 3, "form": 4, "form-escape": 6, "form-string": 5,
	"ftp-account": 6, "ftp-alternative-to-user": 6, "ftp-create-dirs": 5,
	"ftp-method": 5, "ftp-pasv": 6, "ftp-port": 6, "ftp-pret": 6,
	"ftp-skip-pasv-ip": 6, "ftp-ssl": 7, "ftp-ssl-ccc": 11,
	"ftp-ssl-ccc-mode": 12, "ftp-ssl-control": 10, "ftp-ssl-reqd": 9,
	"get": 2, "globoff": 2, "happy-eyeballs-timeout-ms": 4,
	"haproxy-clientip": 9, "haproxy-protocol": 4, "head": 4, "header": 5,
	"help": 3, "hostpubmd5": 2, "hostpubsha256": 8, "hsts": 2, "http0.9": 5,
	"http1.0": 7, "http1.1": 7, "http2": 5, "http2-prior-knowledge": 6,
	"http3": 5, "http3-only": 6, "ignore-content-length": 2, "include": 3,
	"insecure": 3, "interface": 3, "ipfs-gateway": 3, "ipv4": 4, "ipv6": 4,
	"json": 2, "junk-session-cookies": 1, "keepalive": 9,
	"keepalive-time": 10, "key": 3, "key-type": 4, "krb": 3, "krb4": 4,
	"libcurl": 3, "limit-rate": 3, "list-only": 3, "local-port": 5,
	"location": 8, "location-trusted": 9, "login-options": 3, "mail-auth": 6,
	"mail-from": 6, "mail-rcpt": 6, "mail-rcpt-allowfails": 10, "manual": 3,
	"max-filesize": 5, "max-redirs": 5, "max-time": 5, "metalink": 2,
	"negotiate": 3, "netrc": 5, "netrc-file": 7, "netrc-optional": 7,
	"next": 3, "noproxy": 2, "npn": 2, "ntlm": 4, "ntlm-wb": 5,
	"oauth2-bearer": 2, "output": 2, "output-dir": 7, "parallel": 8,
	"parallel-immediate": 10, "parallel-max": 10, "pass": 3, "path-as-is": 3,
	"pinnedpubkey": 2, "post301": 7, "post302": 7, "post303": 7,
	"preproxy": 3, "progress-bar": 4, "progress-meter": 10, "proto": 5,
	"proto-default": 7, "proto-redir": 7, "proxy": 5, "proxy-anyauth": 7,
	"proxy-basic": 7, "proxy-ca-native": 9, "proxy-cacert": 9,
	"proxy-capath": 9, "proxy-cert": 10, "proxy-cert-type": 11,
	"proxy-ciphers": 8, "proxy-crlfile": 8, "proxy-digest": 7,
	"proxy-header": 7, "proxy-http2": 8, "proxy-insecure": 7, "proxy-key": 9,
	"proxy-key-type": 10, "proxy-negotiate": 8, "proxy-ntlm": 8,
	"proxy-pass": 8, "proxy-pinnedpubkey": 8, "proxy-service-name": 8,
	"proxy-ssl-allow-beast": 8, "proxy-ssl-auto-client-cert": 12,
	"proxy-tls13-ciphers": 10, "proxy-tlsauthtype": 10,
	"proxy-tlspassword": 10, "proxy-tlsuser": 10, "proxy-tlsv1": 10,
	"proxy-user": 7, "proxy1.0": 6, "proxytunnel": 6, "pubkey": 2, "quote": 1,
	"random-file": 4, "range": 4, "rate": 3, "raw": 3, "referer": 3,
	"remote-header-name": 8, "remote-name": 11, "remote-name-all": 12,
	"remote-time": 8, "remove-on-error": 5, "request": 7, "request-target": 8,
	"resolve": 3, "retry": 5, "retry-all-errors": 7, "retry-connrefused": 7,
	"retry-delay": 7, "retry-max-time": 7, "sasl-authzid": 6, "sasl-ir": 2,
	"service-name": 3, "sessionid": 3, "show-error": 2, "silent": 2,
	"socks4": 6, "socks4a": 7, "socks5": 6, "socks5-basic": 8,
	"socks5-gssapi": 13, "socks5-gssapi-nec": 15, "socks5-gssapi-service": 15,
	"socks5-hostname": 8, "speed-limit": 7, "speed-time": 7, "ssl": 3,
	"ssl-allow-beast": 5, "ssl-auto-client-cert": 6, "ssl-no-revoke": 5,
	"ssl-reqd": 5, "ssl-revoke-best-effort": 7, "sslv2": 5, "sslv3": 5,
	"stderr": 3, "styled-output": 3, "suppress-connect-headers": 2,
	"tcp-fastopen": 5, "tcp-nodelay": 5, "telnet-option": 3, "test-event": 3,
	"tftp-blksize": 6, "tftp-no-options": 6, "time-cond": 2, "tls-max": 4,
	"tls13-ciphers": 4, "tlsauthtype": 4, "tlspassword": 4, "tlsuser": 4,
	"tlsv1": 5, "tlsv1.0": 7, "tlsv1.1": 7, "tlsv1.2": 7, "tlsv1.3": 7,
	"tr-encoding": 3, "trace": 5, "trace-ascii": 7, "trace-config": 7,
	"trace-ids": 7, "trace-time": 7, "unix-socket": 2, "upload-file": 2,
	"url": 2, "url-query": 4, "use-ascii": 4, "user": 4, "user-agent": 5,
	"variable": 2, "verbose": 4, "version": 4, "wdebug": 2, "write-out": 2,
	"xattr": 1,
}

// curlLongName returns the long option a curl release reads name as (the
// name after the dashes, a --no- or --expand- prefix removed): the option
// it spells in any case, else the one option it abbreviates
// (curlLongNames). A name no release knows is returned as written.
func curlLongName(name string) string {
	ln := strings.ToLower(name)
	if _, ok := curlLongNames[ln]; ok {
		return ln
	}
	for full, minLen := range curlLongNames {
		if len(ln) >= minLen && strings.HasPrefix(full, ln) {
			return full
		}
	}
	return name
}

// curlOptions walks a curl unit's arguments the way curl's parser does:
// a short cluster ends at the first letter that takes a value (the rest of
// the word, else the next word), a long option takes `--name value` or
// `--name=value` and may be abbreviated (curlLongName), `--no-` switches a
// boolean off, and `--` ends the options. Which options take a value is
// posixHostSpecs' curl table (its valued options and its host options).
func curlOptions(cmd *Command) []curlOption {
	spec := posixHostSpecs["curl"]
	args := cmd.Args()
	var out []curlOption
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			break
		}
		if len(t) < 2 || t[0] != '-' {
			continue
		}
		if strings.HasPrefix(t, "--") {
			name := t[2:]
			if strings.HasPrefix(name, "no-") {
				continue
			}
			o := curlOption{}
			if rest, ok := strings.CutPrefix(name, "expand-"); ok {
				o.expand, name = true, rest
			}
			if n, v, ok := strings.Cut(name, "="); ok {
				o.name, o.val, o.hasVal = curlLongName(n), v, true
				o.arg, o.off = i+1, len(t)-len(v)
			} else {
				o.name = curlLongName(name)
				valued := spec.longValued["--"+o.name] || spec.hostOpts["--"+o.name] != nil
				if valued && i+1 < len(args) {
					i++
					o.val, o.hasVal = args[i], true
					o.arg = i + 1
				}
			}
			out = append(out, o)
			continue
		}
		for k := 1; k < len(t); k++ {
			o := curlOption{name: curlShortNames[t[k]]}
			if o.name == "" {
				o.name = "-" + string(t[k])
			}
			if strings.IndexByte(spec.shortValued, t[k]) >= 0 {
				o.val, o.hasVal = t[k+1:], true
				o.arg, o.off = i+1, k+1
				if o.val == "" {
					o.hasVal = i+1 < len(args)
					o.off = 0
					if o.hasVal {
						i++
						o.val = args[i]
						o.arg = i + 1
					}
				}
				out = append(out, o)
				break
			}
			out = append(out, o)
		}
	}
	return out
}

// curlHasOption reports whether a curl unit gives the option name (its
// long name; a --expand- form counts).
func curlHasOption(cmd *Command, name string) bool {
	for _, o := range curlOptions(cmd) {
		if o.name == name {
			return true
		}
	}
	return false
}

// curlVariableUnseen reports a --variable (or --expand-variable) whose
// content the reader does not see (curl docs/cmdline-opts/variable.md):
// `name@file` and `name@-` read a file or standard input, `%NAME` imports
// the environment (a default after = or @ only applies when it is unset),
// and an --expand-variable may build it from other variables. Only
// `name=content` is seen. A variable reaches a request only through an
// --expand- option, but the default curlrc can hold one the guard never
// reads, so a variable the reader cannot see counts as a hidden body.
func curlVariableUnseen(o curlOption) bool {
	v := o.val
	if !o.hasVal || strings.HasPrefix(v, "%") || (o.expand && strings.Contains(v, "{{")) {
		return true
	}
	i := strings.IndexAny(v, "=@")
	return i < 0 || v[i] == '@'
}

// curlBodyTexts returns the body texts a curl unit sends, as the lexer
// left them (repeated values are separate texts; curl joins them).
func curlBodyTexts(cmd *Command) []string {
	var texts []string
	for _, o := range curlOptions(cmd) {
		if curlTextBodyOptions[o.name] && o.hasVal {
			texts = append(texts, o.val)
		}
	}
	return texts
}

// curlBodyMayDiffer reports a curl unit whose request may carry another
// body than the body text its line spells out, or none (v1.49.2 lane GUARD
// round 3, review M1): --next or -: starts an operation of its own with its
// own body (none unless it gives one); -G or --get moves the data into the
// URL's query and sends no body; --request-target sends the request to
// another path than the URL's; a Content-Length or Transfer-Encoding header
// the line sets can cut the body or change how it is framed, and a header
// read from a file, or expanded from a variable, may be one. A body read as
// an exemption (a top-level dry_run or local_only that is true) never holds
// for such a unit.
func curlBodyMayDiffer(cmd *Command) bool {
	if cmd.Base != "curl" && !psBareCurl(cmd) {
		return false
	}
	for _, o := range curlOptions(cmd) {
		switch o.name {
		case "next", "-:", "get", "request-target":
			return true
		case "-H", "header":
			if !o.hasVal || curlHeaderFrames(o) {
				return true
			}
		}
	}
	return false
}

// curlHeaderFrames reports a -H/--header value that is, or may be, a
// Content-Length or Transfer-Encoding header: curl sends `Name: value`,
// removes the header for `Name:` and sends it empty for `Name;`
// (docs/cmdline-opts/header.md). A value read from a file (`@file`) or
// built from a variable may hold one.
func curlHeaderFrames(o curlOption) bool {
	v := strings.TrimSpace(strings.Trim(strings.TrimSpace(o.val), `'"`))
	if strings.HasPrefix(v, "@") || (o.expand && strings.Contains(v, "{{")) || strings.ContainsAny(v, "$`") {
		return true
	}
	if i := strings.IndexAny(v, ":;"); i >= 0 {
		v = v[:i]
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "content-length", "transfer-encoding":
		return true
	}
	return false
}

// curlRequestTargets returns the path a curl unit's --request-target sends
// in place of each URL's own (review P2): curl keeps the URL's host and
// port, so the request reaches this machine's dashboard at the target's
// path. An origin-form target (`/api/...`) and an absolute-form one (a
// URL, whose path Go's server reads) are read as paths; a target the guard
// cannot read (built from a variable) is unresolved and fails closed on a
// write. An asterisk or an authority names no route.
func curlRequestTargets(cmd *Command) []loopbackPath {
	var out []loopbackPath
	for _, o := range curlOptions(cmd) {
		if o.name != "request-target" {
			continue
		}
		if !o.hasVal || (o.expand && strings.Contains(o.val, "{{")) || strings.ContainsAny(o.val, "$`") {
			out = append(out, loopbackPath{path: "/", why: "a --request-target the guard cannot read"})
			continue
		}
		t := strings.ToLower(strings.TrimSpace(strings.Trim(o.val, `'"`)))
		switch {
		case strings.HasPrefix(t, "/"):
			out = append(out, newLoopbackPath("http://127.0.0.1"+t, false))
		case strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://"):
			out = append(out, newLoopbackPath(t, false))
		}
	}
	return out
}

// curlVariableContents returns the content of every `--variable
// name=content` a curl unit sets: text an --expand-url may build its URL
// from.
func curlVariableContents(cmd *Command) []string {
	var out []string
	for _, o := range curlOptions(cmd) {
		if o.name != "variable" || !o.hasVal {
			continue
		}
		if _, v, ok := strings.Cut(o.val, "="); ok {
			out = append(out, v)
		}
	}
	return out
}

// wget -----------------------------------------------------------------

// wgetReadOptions are the long options the reader takes from a wget unit
// by name, besides wgetUploadOptions, each with the shortest prefix
// getopt accepts (computed from the option table in wget's src/main.c:
// `--meth` because --metalink-* shares `--met`, `--conf` because
// --connect-timeout, --content-* and --continue share `--con`).
var wgetReadOptions = []struct{ long, minPrefix string }{
	{long: "--post-data", minPrefix: "--post-d"},
	{long: "--body-data", minPrefix: "--body-d"},
	{long: "--method", minPrefix: "--meth"},
	{long: "--config", minPrefix: "--conf"},
	{long: wgetExecute, minPrefix: wgetExecuteMin},
}

// wgetOption is one value-taking option of a wget unit: its full long
// name ("--execute" for -e; another short letter as "-" plus the letter)
// and its value.
type wgetOption struct{ long, val string }

// wgetOptions walks wget's arguments the way getopt reads them: a long
// option by any prefix of it getopt accepts (wgetUploadOptions,
// wgetReadOptions) or by its exact name, with `=value` or the next word;
// a short cluster ending at its first valued letter; `--` ending the
// options. Which options take a value is posixHostSpecs' wget table.
func wgetOptions(args []string) []wgetOption {
	spec := posixHostSpecs["wget"]
	resolve := func(name string) string {
		for _, o := range wgetUploadOptions {
			if len(name) >= len(o.minPrefix) && strings.HasPrefix(o.long, name) {
				return o.long
			}
		}
		for _, o := range wgetReadOptions {
			if len(name) >= len(o.minPrefix) && strings.HasPrefix(o.long, name) {
				return o.long
			}
		}
		if spec.longValued[name] {
			return name
		}
		return ""
	}
	var out []wgetOption
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			break
		}
		if len(t) < 2 || t[0] != '-' {
			continue
		}
		if strings.HasPrefix(t, "--") {
			name, val, hasEq := strings.Cut(t, "=")
			long := resolve(name)
			if long == "" {
				continue
			}
			if !hasEq && i+1 < len(args) {
				i++
				val = args[i]
			}
			out = append(out, wgetOption{long: long, val: val})
			continue
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(spec.shortValued, t[k]) < 0 {
				continue
			}
			v := t[k+1:]
			if v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			long := "-" + string(t[k])
			if t[k] == 'e' {
				long = wgetExecute
			}
			out = append(out, wgetOption{long: long, val: v})
			break
		}
	}
	return out
}

// wgetrcCommand splits a wgetrc command (`post_data = x`) into its name,
// normalized the way wget reads it (case, `_` and `-` ignored; src/init.c
// dehyphen), and its value with surrounding blanks trimmed.
func wgetrcCommand(command string) (name, val string, ok bool) {
	n, v, hasEq := strings.Cut(command, "=")
	if !hasEq {
		return "", "", false
	}
	n = strings.Map(func(r rune) rune {
		switch r {
		case '_', '-', ' ', '\t':
			return -1
		}
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, n)
	return n, strings.TrimSpace(v), true
}

// wgetBodyTexts returns the body texts a wget unit sends: --post-data and
// --body-data (any prefix getopt accepts) and the wgetrc commands
// postdata and bodydata given with -e/--execute.
func wgetBodyTexts(cmd *Command) []string {
	var texts []string
	for _, o := range wgetOptions(cmd.Args()) {
		switch o.long {
		case "--post-data", "--body-data":
			texts = append(texts, o.val)
		case wgetExecute:
			if n, v, ok := wgetrcCommand(o.val); ok && (n == "postdata" || n == "bodydata") {
				texts = append(texts, v)
			}
		}
	}
	return texts
}

// wgetMethod reads the method of a wget unit: a startup file named with
// --config or by the unit's environment (wgetEnvConfig) may set any, so it
// counts as a write; else --method or the wgetrc command method (a write
// one wins over another); else POST for --post-data, --post-file or their
// wgetrc commands; else GET.
func wgetMethod(cmd *Command) string {
	var methods []string
	post, config := false, wgetEnvConfig(cmd)
	for _, o := range wgetOptions(cmd.Args()) {
		switch o.long {
		case "--config":
			config = true
		case "--method":
			methods = append(methods, strings.ToUpper(o.val))
		case "--post-data", "--post-file":
			post = true
		case wgetExecute:
			n, v, ok := wgetrcCommand(o.val)
			switch {
			case !ok:
			case n == "method":
				methods = append(methods, strings.ToUpper(v))
			case n == "postdata" || n == "postfile":
				post = true
			}
		}
	}
	if config {
		return "POST"
	}
	for _, m := range methods {
		if httpWriteMethods[m] {
			return m
		}
	}
	if len(methods) > 0 {
		return methods[len(methods)-1]
	}
	if post {
		return "POST"
	}
	return "GET"
}

// PowerShell -----------------------------------------------------------

// psWebParamMinLen is the shortest prefix PowerShell binds to a web cmdlet
// parameter the reader names, where that is shorter than the two-letter
// floor psParamValue uses otherwise: -B is -Body, the only parameter of
// Invoke-WebRequest and Invoke-RestMethod starting with B in PowerShell 5.1
// and 7, the common parameters included.
var psWebParamMinLen = map[string]int{"body": 1}

// psParamValue returns the value of a web cmdlet parameter (by any
// unambiguous prefix PowerShell binds, psParamMatches with a two-letter
// floor or psWebParamMinLen's): an inline `-Body:value` or the next word.
// ok is false when the parameter is not given.
func psParamValue(cmd *Command, full string) (string, bool) {
	minLen := 2
	if n, ok := psWebParamMinLen[full]; ok {
		minLen = n
	}
	args := cmd.Args()
	for i, a := range args {
		name, inline, hasInline := strings.Cut(a, ":")
		if !psParamMatches(name, full, minLen) {
			continue
		}
		if hasInline {
			return inline, true
		}
		if i+1 < len(args) {
			return args[i+1], true
		}
		return "", true
	}
	return "", false
}

// psSplatted reports a web cmdlet called with splatted parameters
// (about_Splatting: `@name` for a hashtable or array variable, anywhere
// among the parameters): its -Body, -InFile, -Method and -Uri may all be
// in the splat.
func psSplatted(cmd *Command) bool {
	for _, a := range cmd.Args() {
		if len(a) > 1 && a[0] == '@' && !strings.ContainsAny(a[1:2], `{('"`) {
			return true
		}
	}
	return false
}

// psDefaultsOnLine reports a command line that sets
// $PSDefaultParameterValues, which can give a web cmdlet a default -Body,
// -Method or -Uri the unit itself never names.
func psDefaultsOnLine(cmd *Command) bool {
	for _, t := range lineTexts(cmd) {
		if strings.Contains(strings.ToLower(t), "psdefaultparametervalues") {
			return true
		}
	}
	return false
}

// HTTPie and xh --------------------------------------------------------

// httpieItemSeps are HTTPie's request item separators
// (httpie/cli/constants.py), longest first, with whether the item is
// request data (SEPARATOR_GROUP_DATA_ITEMS: =, :=, @, =@, :=@). An item's
// separator is the earliest one in it, the longest at that position, and
// a backslash escapes a separator character (KeyValueArgType). `@file`
// alone is an @ item with an empty key: the raw body from a file.
var httpieItemSeps = []struct {
	sep  string
	data bool
}{
	{":=@", true},
	{"==@", false},
	{":=", true},
	{"=@", true},
	{"==", false},
	{":@", false},
	{"=", true},
	{":", false},
	{";", false},
	{"@", true},
}

// httpieItemSep returns the separator HTTPie reads in a request item, ok
// false when it has none.
func httpieItemSep(item string) (string, bool) {
	for i := 0; i < len(item); i++ {
		if item[i] == '\\' && i+1 < len(item) && strings.IndexByte(":=@;", item[i+1]) >= 0 {
			i++
			continue
		}
		for _, s := range httpieItemSeps {
			if strings.HasPrefix(item[i:], s.sep) {
				return s.sep, true
			}
		}
	}
	return "", false
}

// httpieDataItem reports a positional HTTPie (or xh) reads as request
// data: a data field, a raw JSON field, a file field or an @file body.
// A header, a query parameter, a method or a URL is not (a URL's earliest
// separator is the ':' of its scheme or port).
func httpieDataItem(p string) bool {
	sep, ok := httpieItemSep(p)
	if !ok {
		return false
	}
	for _, s := range httpieItemSeps {
		if s.sep == sep {
			return s.data
		}
	}
	return false
}

// httpieValuedShorts are HTTPie's short options that take a value (-a,
// -A, -o, -p, -P, -s): a letter after one in a cluster is its value.
const httpieValuedShorts = "aAopPs"

// httpieLongOption reports the value of a long option given by its full
// name or any prefix of it argparse accepts (allow_abbrev; minPrefix is
// the shortest unambiguous one), `--name=value` or the next word.
func httpieLongOption(cmd *Command, long, minPrefix string) (string, bool) {
	args := cmd.Args()
	for i, a := range args {
		if a == "--" {
			break
		}
		name, v, hasEq := strings.Cut(a, "=")
		if len(name) < len(minPrefix) || !strings.HasPrefix(long, name) {
			continue
		}
		if hasEq {
			return v, true
		}
		if i+1 < len(args) {
			return args[i+1], true
		}
		return "", true
	}
	return "", false
}

// httpieIgnoresStdin reports -I or --ignore-stdin (or a prefix of it
// argparse accepts): HTTPie and xh then read no body from standard input.
func httpieIgnoresStdin(cmd *Command) bool {
	for _, a := range cmd.Args() {
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' {
			for k := 1; k < len(a); k++ {
				if a[k] == 'I' {
					return true
				}
				if strings.IndexByte(httpieValuedShorts, a[k]) >= 0 {
					break
				}
			}
			continue
		}
		if isLongPrefix(a, "--ignore-stdin", len("--ignore-s")) {
			return true
		}
	}
	return false
}

// isLongPrefix reports whether a is the long option long or an
// abbreviation of it at least minLen bytes long (argparse and getopt take
// a unique prefix).
func isLongPrefix(a, long string, minLen int) bool {
	return len(a) >= minLen && len(a) <= len(long) && long[:len(a)] == a
}

// httpieRawBody returns an HTTPie or xh --raw body (HTTPie also takes the
// prefix --ra).
func httpieRawBody(cmd *Command) (string, bool) {
	return httpieLongOption(cmd, "--raw", "--ra")
}

// httpieStdinSources counts the standard-input sources an HTTPie or xh
// unit's own redirects give it: input redirects, here-strings, each heredoc
// on standard input (Command.stdinHeredocs; a heredoc on another
// descriptor, `3<<EOF`, is not one), a descriptor duplication, `<>` or a
// heredoc the pre-pass did not take (stdinDup) and a process substitution
// (`< <(cmd)`, procSubIn). bash reads the last of several, so more than one
// leaves the body unknown.
func httpieStdinSources(cmd *Command) int {
	n := len(cmd.InputRedirects) + len(cmd.hereStrings) + cmd.stdinHeredocs
	for _, b := range []bool{cmd.stdinDup, cmd.procSubIn} {
		if b {
			n++
		}
	}
	return n
}

// httpieStdinOpaque reports a standard-input source of the unit's own whose
// content the reader cannot see: a file (an input redirect), a descriptor
// duplication or `<>`, or a process substitution.
func httpieStdinOpaque(cmd *Command) bool {
	return len(cmd.InputRedirects) > 0 || cmd.stdinDup || cmd.procSubIn
}

// httpieStdinUnread reports standard input HTTPie or xh read as the body
// (HTTPie "Redirected Input": a redirect, a pipe, a here-string) that the
// reader cannot read: an opaque source of the unit's own
// (httpieStdinOpaque), more than one source, or, with none, a standard
// input the line gives it (stdinFromLine: a pipe, `exec <file`, a group's
// or a wrapper's input). A single heredoc or here-string is read
// (httpieStdinBody); a unit's own redirect wins over what the line gives
// it, as in the shell. -I or --ignore-stdin turns standard input off.
func httpieStdinUnread(cmd *Command) bool {
	if httpieIgnoresStdin(cmd) {
		return false
	}
	switch n := httpieStdinSources(cmd); {
	case httpieStdinOpaque(cmd), n > 1:
		return true
	case n == 1:
		return false
	}
	return stdinFromLine(cmd)
}

// httpieStdinBody returns the body an HTTPie or xh unit reads from a
// single heredoc or here-string on standard input (bash appends a newline
// to a here-string, which a JSON decode ignores). A text the shell expands
// is returned as written; the expansion row of unreadableBodyRows then
// refuses to read it.
func httpieStdinBody(cmd *Command) (string, bool) {
	if httpieIgnoresStdin(cmd) || httpieStdinOpaque(cmd) || httpieStdinSources(cmd) != 1 {
		return "", false
	}
	if cmd.stdinHeredocs == 1 {
		return cmd.stdinHeredoc, true
	}
	return cmd.hereStrings[0] + "\n", true
}

// stdinFromLine reports whether cmd may read a standard input that its own
// redirects do not give it, from the line around it (fail closed):
//
//   - it is a later pipeline stage (laterPipeStage);
//   - a bare `exec` with an input redirect runs before it on the line, or
//     before the wrapper it runs in (`exec <file; http ...`);
//   - its line holds a compound command (a group, a loop, a conditional,
//     a function body) and any unit of the line is piped into or has a
//     standard input of its own: the commands of a compound share its
//     input (`cat f | { true; http ...; }`, `while ...; done < f`);
//   - it runs nested in a wrapper (`bash -c '...'`, a substitution) that is
//     itself a later pipeline stage or has a standard input of its own, or
//     whose line passes one of the checks above
//     (`cat f | bash -c 'http ...'`).
func stdinFromLine(cmd *Command) bool {
	if laterPipeStage(cmd) {
		return true
	}
	for q, p := cmd.seq, cmd.seqPos; q != nil; q, p = q.parent, q.parentPos {
		if q.execStdinBefore(p) || q.groupReadsStdin() {
			return true
		}
		parent, pp := q.parent, q.parentPos
		switch {
		case parent == nil:
		case pp < 0 || pp >= len(parent.steps):
			// A substitution runs anywhere in its parent line.
			if parent.anyStdin() {
				return true
			}
		case parent.steps[pp].sep == sepPipe || parent.steps[pp].stdin:
			return true
		}
	}
	return false
}

// execStdinBefore reports a bare `exec` with an input redirect among the
// steps before position p (anywhere when p is unknown, < 0).
func (s *unitSeq) execStdinBefore(p int) bool {
	for i, st := range s.steps {
		if (p < 0 || i < p) && st.execStdin {
			return true
		}
	}
	return false
}

// anyStdin reports a step that is a later pipeline stage or has a standard
// input of its own.
func (s *unitSeq) anyStdin() bool {
	for _, st := range s.steps {
		if st.sep == sepPipe || st.stdin {
			return true
		}
	}
	return false
}

// groupReadsStdin reports a line that holds a compound command (seqStep.
// group) and a step with a standard input (anyStdin): a command inside the
// compound may read that input.
func (s *unitSeq) groupReadsStdin() bool {
	for _, st := range s.steps {
		if st.group {
			return s.anyStdin()
		}
	}
	return false
}

// httpieSendsData reports an HTTPie or xh unit that sends a body: a data
// item, a --raw body or standard input it reads. With no METHOD, HTTPie
// then sends POST (argparser.py _guess_method).
func httpieSendsData(cmd *Command) bool {
	for _, p := range cmd.Positionals() {
		if httpieDataItem(p) {
			return true
		}
	}
	if _, ok := httpieRawBody(cmd); ok {
		return true
	}
	return !httpieIgnoresStdin(cmd) && (httpieStdinSources(cmd) > 0 || stdinFromLine(cmd))
}
