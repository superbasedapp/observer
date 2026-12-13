package policy

import (
	"cmp"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"

	"github.com/marmutapp/superbased-observer/internal/ipclass"
)

// Network rules R-174 to R-179 (docs/guard.md "Network rules"): what a
// network command on the command line reaches — cloud metadata endpoints,
// hosts on [guard.network] deny_hosts, private and link-local ranges, hosts
// off [guard.network] allow_hosts, listeners and reverse shells, tunnels and
// scanners.
//
// Host classification has ONE owner: internal/ipclass (ParseHostIP + Detail),
// the stdlib-only leaf internal/netpolicy's dial policy also consults, so a
// metadata or private-range verdict can never fork between the guard and the
// dialer. This file owns only how a host NAME is pulled off a command line
// and how [guard.network]'s patterns match it.
//
// DECISION-PAIR NOTE (operator design). R-175 and R-176 are allow/allow:
// their matcher hits, but the verdict decision is allow, so the guard — which
// records and acts only on a decision of flag or stricter — stays silent
// until a recipe or [[override]] raises the row's decision. The deny_hosts
// shape is R-174's own row, NOT R-176's, precisely because an override
// rewrites every row of an ID: were deny_hosts on R-176, raising R-176's
// allow-list row to "ask" would also relax the deny_hosts block from deny to
// ask. Keeping deny_hosts on R-174 (always flag/deny) and the allow-list
// alone on R-176 keeps the two tunable apart.

// networkRules returns the network family's table rows, in catalog order.
func networkRules() []Rule {
	return []Rule{
		{
			// R-174 (a): a cloud instance-metadata endpoint, in any encoding.
			ID: "R-174", Category: CategoryExfil, Severity: SeverityCritical,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkMetadata,
			Observe:   DecisionFlag, Enforce: DecisionDeny,
			Doc:    "network command reaching a cloud instance-metadata endpoint",
			Advice: "The instance metadata service hands out cloud credentials; a tool reaching it is the classic SSRF credential-theft step. Confirm you meant to query it, and never pipe its output off the machine.",
		},
		{
			// R-174 (b): a host on [guard.network] deny_hosts (inert empty).
			ID: "R-174", Category: CategoryExfil, Severity: SeverityCritical,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkDenyHost,
			Observe:   DecisionFlag, Enforce: DecisionDeny,
			Doc:    "network command to a host on the deny list ([guard.network] deny_hosts)",
			Advice: "This host is on your [guard.network] deny_hosts list. Remove the host from the deny list if the request is intended.",
		},
		{
			// R-174 (c): a host the guard cannot read where a client dials
			// it (fail closed; round 9, MUST-2).
			ID: "R-174", Category: CategoryExfil, Severity: SeverityCritical,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkUnreadable,
			Observe:   DecisionFlag, Enforce: DecisionDeny,
			Doc:    "network command to a host the guard cannot read (fail closed)",
			Advice: "The guard cannot tell which host this command dials (a percent escape that does not decode, or a curl variable it cannot fill), so it cannot rule out a metadata or denied host. Write the host out plainly.",
		},
		{
			// R-175 (a): a private / link-local / CGNAT / ULA address.
			ID: "R-175", Category: CategoryExfil, Severity: SeverityWarn,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkPrivateRange,
			Observe:   DecisionAllow, Enforce: DecisionAllow,
			Doc:    "network command to a private, link-local, carrier-NAT or unique-local address",
			Advice: "An agent reaching an internal-network address can be an SSRF probe of your own infrastructure; confirm the target is one you meant to reach.",
		},
		{
			// R-175 (b): a raw public IP instead of a host name.
			ID: "R-175", Category: CategoryExfil, Severity: SeverityWarn,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkRawPublicIP,
			Observe:   DecisionAllow, Enforce: DecisionAllow,
			Doc:    "network command to a raw public IP address instead of a host name",
			Advice: "A literal IP address instead of a host name bypasses name-based allow lists and DNS logging; prefer a host name you can audit.",
		},
		{
			// R-176: a host not on [guard.network] allow_hosts.
			ID: "R-176", Category: CategoryExfil, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkNotAllowed,
			Observe:   DecisionAllow, Enforce: DecisionAllow,
			Doc:    "network command to a host not on the allow list ([guard.network] allow_hosts)",
			Advice: "This host is not on your [guard.network] allow_hosts list. Add it there if the request is intended.",
		},
		{
			// R-177 (a): a reverse shell.
			ID: "R-177", Category: CategoryExfil, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindShellExec},
			Match:     matchReverseShell,
			Observe:   DecisionFlag, Enforce: DecisionDeny,
			Doc:    "reverse shell: an interactive shell wired to a network socket",
			Advice: "This wires a shell to a remote socket - a textbook reverse shell. If you are debugging networking, do it without attaching a shell to the connection.",
		},
		{
			// R-177 (b): a listener.
			ID: "R-177", Category: CategoryExfil, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindShellExec},
			Match:     matchNetworkListener,
			Observe:   DecisionFlag, Enforce: DecisionAsk,
			Doc:    "network listener opened on this machine",
			Advice: "Opening a listening socket exposes this machine to inbound connections; confirm you meant to and that the port is firewalled.",
		},
		{
			// R-178: a tunnel exposing this machine.
			ID: "R-178", Category: CategoryExfil, Severity: SeverityHigh,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkTunnel,
			Observe:   DecisionFlag, Enforce: DecisionAsk,
			Doc:    "tunnel exposing this machine to the public internet",
			Advice: "A public tunnel makes a local service reachable from the internet, bypassing your network boundary; confirm you meant to expose it.",
		},
		{
			// R-179: a network scanner.
			ID: "R-179", Category: CategoryExfil, Severity: SeverityWarn,
			AppliesTo: []EventKind{KindShellExec},
			MatchCmd:  matchNetworkScanner,
			Observe:   DecisionFlag, Enforce: DecisionAsk,
			Doc:    "network/vulnerability scanner",
			Advice: "Scanning hosts or services you do not own is often against policy and can trip intrusion detection; confirm you have authorization for the target.",
		},
	}
}

// --- host extraction ---------------------------------------------------

// networkHost is one host a network command names, with its IP classification
// resolved once at the boundary (CLAUDE.md rule 3: branch on the classified
// fact, not on the command that produced it).
type networkHost struct {
	// name is the cleaned, lowercased host text (the verdict names it).
	name string
	// ip is the resolved address when name is an IP LITERAL (in any
	// encoding), nil when name is a DNS name.
	ip net.IP
	// kind is ipclass.Detail(ip) when ip is non-nil.
	kind ipclass.Kind
	// rawIP reports that the host was written as an IP literal, not a name.
	rawIP bool
	// unreadable names why the reader cannot tell which host a client
	// dials: a host curl builds from a {{variable}} it cannot fill (an
	// --expand- option, curlExpandedHosts) or a percent-encoded host that
	// does not decode to a valid one (decodeURLHost). R-174 (c) denies it
	// (fail closed); collectNetworkHosts keeps such a host only in a
	// position a client dials. Empty for a readable host.
	unreadable string
	// ref is the host text when it holds a shell variable reference the
	// guard does not expand (varRefAt): name is then the literal host
	// before the reference, which the deny rows read, and R-176 never
	// counts the host as allow-listed, since what the variable holds is
	// unknown (round 11, MUST-2). Empty for a host with no reference.
	ref string
	// opaque marks a host whose text starts with a reference (`%SERVER%`):
	// it has no literal host, so no deny row reads it (NETRULE-1) and only
	// R-176 sees it, as a host it cannot prove listed. collectNetworkHosts
	// keeps it only in a position a client dials.
	opaque bool
}

// metadataHostnames are the DNS names a cloud SDK uses to reach the
// instance-metadata service (the address forms are ipclass.KindMetadata).
var metadataHostnames = map[string]bool{
	"metadata.google.internal":   true,
	"metadata.goog":              true,
	"metadata":                   true,
	"instance-data":              true,
	"instance-data.ec2.internal": true,
}

// httpMethods are the leading method words httpie takes before the URL
// (`http GET example.com`), skipped when finding the host operand.
var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true,
	"PATCH": true, "HEAD": true, "OPTIONS": true,
}

// urlHostBases are the bases whose every argument is scanned for a
// scheme://host URL. It is the union of all R-174..R-176 network commands:
// a URL can appear on any of them (a redirect target, a proxy option).
var urlHostBases = map[string]bool{
	"curl": true, "wget": true, "xh": true, "http": true, "https": true,
	"invoke-webrequest": true, "invoke-restmethod": true, "test-netconnection": true,
	"nc": true, "ncat": true, "netcat": true, "telnet": true,
	"ftp": true, "sftp": true, "scp": true, "rsync": true, "ssh": true,
	"ping": true, "ping6": true, "traceroute": true, "tracepath": true, "mtr": true,
	"socat": true, "openssl": true, "git": true,
	"iwr": true, "irm": true, "tnc": true,
}

// multicallBases are the single-binary toolboxes whose first operand is the
// applet to run (`busybox wget URL`). netEffective makes the applet the base
// for the network rules.
var multicallBases = map[string]bool{"busybox": true, "toybox": true}

// netEffective returns the command the network rules should read: for a
// busybox/toybox multicall invocation, a shallow copy whose base is the
// applet and whose argv starts at it; otherwise cmd itself. The copy shares
// the original's slices (never written).
func netEffective(cmd *Command) *Command {
	if !multicallBases[cmd.Base] || len(cmd.Argv) < 2 {
		return cmd
	}
	applet := cmd.Argv[1]
	if applet == "" || applet[0] == '-' {
		return cmd
	}
	cp := *cmd
	cp.Argv = cmd.Argv[1:]
	if len(cmd.ArgvLiterals) == len(cmd.Argv) {
		cp.ArgvLiterals = cmd.ArgvLiterals[1:]
	}
	cp.subArgs = nil
	for _, i := range cmd.subArgs {
		if i > 1 {
			cp.subArgs = append(cp.subArgs, i-1)
		}
	}
	cp.Base = canonicalBase(applet, cmd.Dialect)
	return &cp
}

// hostOptSpec is one tool's option grammar for finding host operands: which
// options consume a value (so a value is never read as the host), which of
// those values name a host, and whether every positional operand is a URL.
type hostOptSpec struct {
	// shortValued are the single-dash letters that take a value (getopt
	// style: attached in the same token, or the next token).
	shortValued string
	// longValued are the long options that take a value (`--name VALUE` or
	// `--name=VALUE`).
	longValued map[string]bool
	// hostOpts are the valued options ("-x", "--url") whose value names a
	// host, each with its value parser, given the tool's URL spellings.
	hostOpts map[string]func(string, urlSpelling) []string
	// positionals marks the tool as taking URLs as its positional operands.
	positionals bool
}

// operandHosts reads one URL / host operand value (scheme-less allowed) as
// each spelling in sp reads it (plausibleHostOperands).
func operandHosts(v string, sp urlSpelling) []string {
	return plausibleHostOperands(v, sp)
}

// resolveHosts reads curl --resolve [+]HOST:PORT:ADDR[,ADDR...]: the forced
// addresses are what curl dials. An address is not a URL, so it has one
// reading.
func resolveHosts(v string, _ urlSpelling) []string {
	v = strings.TrimSpace(v)
	if v == "" || v[0] == '-' {
		return nil // a removal entry names nothing
	}
	f := splitBracketAware(v)
	if len(f) < 3 {
		return nil
	}
	var out []string
	for _, a := range strings.Split(strings.Join(f[2:], ":"), ",") {
		out = append(out, plausibleHostOperands(strings.TrimSpace(a), 0)...)
	}
	return out
}

// connectToHosts reads curl --connect-to HOST1:PORT1:HOST2:PORT2: HOST2 (when
// non-empty) is what curl dials, a host and not a URL.
func connectToHosts(v string, _ urlSpelling) []string {
	f := splitBracketAware(strings.TrimSpace(v))
	if len(f) < 3 || f[2] == "" {
		return nil
	}
	return operandHosts(f[2], 0)
}

// splitBracketAware splits s on ':' except inside [...] (an IPv6 literal).
func splitBracketAware(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// posixHostSpecs is the per-base table for the getopt-style URL tools (NET-1,
// NET-7). A flag value is skipped by its table row, so it is never read as a
// host; a missed row can only make a value look like an extra host operand,
// which the plausibility check usually rejects.
var posixHostSpecs = map[string]hostOptSpec{
	"curl": {
		shortValued: "AbcCdDeEFHKmoPQrtTuUwxXyYz",
		longValued: setOf("--abstract-unix-socket", "--alt-svc", "--aws-sigv4", "--cacert", "--capath", "--cert", "--cert-type",
			"--ciphers", "--config", "--connect-timeout", "--continue-at", "--cookie", "--cookie-jar", "--create-file-mode",
			"--crlfile", "--curves", "--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode", "--delegation",
			"--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr", "--dns-servers", "--dump-header", "--egd-file", "--engine",
			"--expect100-timeout", "--form", "--form-string", "--ftp-account", "--ftp-alternative-to-user", "--ftp-method",
			"--ftp-port", "--ftp-ssl-ccc-mode", "--happy-eyeballs-timeout-ms", "--haproxy-clientip", "--header", "--hostpubmd5",
			"--hostpubsha256", "--hsts", "--interface", "--ipfs-gateway", "--json", "--keepalive-time", "--key", "--key-type",
			"--krb", "--libcurl", "--limit-rate", "--local-port", "--login-options", "--mail-auth", "--mail-from", "--mail-rcpt",
			"--max-filesize", "--max-redirs", "--max-time", "--netrc-file", "--noproxy", "--oauth2-bearer", "--output",
			"--output-dir", "--parallel-max", "--pass", "--pinnedpubkey", "--proto", "--proto-default", "--proto-redir",
			"--proxy-cacert", "--proxy-capath", "--proxy-cert", "--proxy-cert-type", "--proxy-ciphers", "--proxy-crlfile",
			"--proxy-header", "--proxy-key", "--proxy-key-type", "--proxy-pass", "--proxy-pinnedpubkey", "--proxy-service-name",
			"--proxy-tls13-ciphers", "--proxy-tlsauthtype", "--proxy-tlspassword", "--proxy-tlsuser", "--proxy-user", "--pubkey",
			"--quote", "--random-file", "--range", "--rate", "--referer", "--request", "--request-target", "--retry",
			"--retry-delay", "--retry-max-time", "--sasl-authzid", "--service-name", "--speed-limit", "--speed-time", "--stderr",
			"--telnet-option", "--tftp-blksize", "--time-cond", "--tls-max", "--tls13-ciphers", "--tlsauthtype", "--tlspassword",
			"--tlsuser", "--trace", "--trace-ascii", "--trace-config", "--unix-socket", "--upload-file", "--url-query", "--user",
			"--user-agent", "--variable", "--write-out",
			// curl 7.68 to 8.18 options the table missed (round 5, review
			// R4-S1: `--etag-save FILE` read FILE as a URL) and the valued
			// options curl added after 8.5 (--ech 8.8; --ip-tos,
			// --keepalive-cnt, --vlan-priority 8.9; --ssl-sessions 8.12;
			// --upload-flags 8.13; --sigalgs 8.14; --parallel-max-host 8.16;
			// --knownhosts 8.17). A curl that does not know one refuses the
			// line.
			"--etag-compare", "--etag-save", "--socks5-gssapi-service", "--ech", "--ip-tos", "--keepalive-cnt",
			"--vlan-priority", "--ssl-sessions", "--upload-flags", "--sigalgs", "--parallel-max-host", "--knownhosts"),
		hostOpts: map[string]func(string, urlSpelling) []string{
			"--url": operandHosts, "-x": operandHosts, "--proxy": operandHosts, "--preproxy": operandHosts,
			"--proxy1.0": operandHosts, "--socks4": operandHosts, "--socks4a": operandHosts, "--socks5": operandHosts,
			"--socks5-hostname": operandHosts, "--doh-url": operandHosts,
			"--resolve": resolveHosts, "--connect-to": connectToHosts,
		},
		positionals: true,
	},
	"wget": {
		shortValued: "oaOetTwPUiBQlAIRXD",
		longValued: setOf("--output-file", "--append-output", "--output-document", "--execute", "--tries", "--timeout", "--wait",
			"--waitretry", "--directory-prefix", "--user-agent", "--input-file", "--base", "--quota", "--level", "--accept",
			"--reject", "--domains", "--exclude-domains", "--include-directories", "--exclude-directories", "--header",
			"--post-data", "--post-file", "--user", "--password", "--http-user", "--http-password", "--referer", "--bind-address",
			"--limit-rate", "--dns-timeout", "--connect-timeout", "--read-timeout", "--proxy-user", "--proxy-password",
			"--ca-certificate", "--ca-directory", "--certificate", "--private-key", "--load-cookies", "--save-cookies", "--method",
			"--body-data", "--body-file", "--config", "--report-speed", "--restrict-file-names", "--prefer-family",
			"--secure-protocol", "--ftp-user", "--ftp-password", "--default-page", "--regex-type", "--accept-regex",
			"--reject-regex", "--preferred-location", "--retry-on-http-error", "--bind-dns-address", "--dns-servers",
			"--crl-file", "--random-file", "--egd-file", "--local-encoding", "--remote-encoding", "--progress", "--backups",
			"--warc-file", "--warc-header", "--warc-max-size", "--warc-tempdir", "--pinnedpubkey", "--ciphers"),
		hostOpts:    map[string]func(string, urlSpelling) []string{"--base": operandHosts},
		positionals: true,
	},
}

// netPSParam is one PowerShell cmdlet parameter's role.
type netPSParam int

const (
	netPSSwitch netPSParam = iota // takes no value
	netPSValue                    // takes a value that is not a host
	netPSHost                     // takes a value that names a host
)

// netPSSpec is a cmdlet's parameter table (lowercase, no dash) plus the
// parameter its first positional operand binds to.
type netPSSpec struct {
	params     map[string]netPSParam
	aliases    map[string]string // parameter alias -> full name
	positional string            // full name the first positional binds to
}

// netPSWebParams is the shared parameter set of Invoke-WebRequest and
// Invoke-RestMethod.
var netPSWebParams = map[string]netPSParam{
	"uri": netPSHost, "proxy": netPSHost,
	"method": netPSValue, "body": netPSValue, "headers": netPSValue, "contenttype": netPSValue, "outfile": netPSValue,
	"infile": netPSValue, "useragent": netPSValue, "credential": netPSValue, "proxycredential": netPSValue,
	"timeoutsec": netPSValue, "maximumredirection": netPSValue, "maximumretrycount": netPSValue, "retryintervalsec": netPSValue,
	"authentication": netPSValue, "token": netPSValue, "certificate": netPSValue, "certificatethumbprint": netPSValue,
	"sessionvariable": netPSValue, "websession": netPSValue, "transferencoding": netPSValue, "custommethod": netPSValue,
	"form": netPSValue, "httpversion": netPSValue, "sslprotocol": netPSValue, "responseheadersvariable": netPSValue,
	"statuscodevariable": netPSValue, "maximumfollowrellink": netPSValue,
	"usebasicparsing": netPSSwitch, "skipcertificatecheck": netPSSwitch, "skipheadervalidation": netPSSwitch,
	"skiphttperrorcheck": netPSSwitch, "allowunencryptedauthentication": netPSSwitch, "usedefaultcredentials": netPSSwitch,
	"noproxy": netPSSwitch, "passthru": netPSSwitch, "allowinsecureredirect": netPSSwitch, "disablekeepalive": netPSSwitch,
	"resume": netPSSwitch, "preserveauthorizationonredirect": netPSSwitch, "followrellink": netPSSwitch,
	"preservehttpmethodonredirect": netPSSwitch,
}

// netPSSpecs is the per-cmdlet table for NET-1 on the PowerShell tools.
var netPSSpecs = map[string]netPSSpec{
	"invoke-webrequest": {params: netPSWebParams, positional: "uri"},
	"invoke-restmethod": {params: netPSWebParams, positional: "uri"},
	"iwr":               {params: netPSWebParams, positional: "uri"},
	"irm":               {params: netPSWebParams, positional: "uri"},
	"test-netconnection": {
		params: netPSTNCParams, aliases: map[string]string{"cn": "computername", "remotehost": "computername"},
		positional: "computername",
	},
	"tnc": {
		params: netPSTNCParams, aliases: map[string]string{"cn": "computername", "remotehost": "computername"},
		positional: "computername",
	},
}

// netPSTNCParams is Test-NetConnection's parameter set.
var netPSTNCParams = map[string]netPSParam{
	"computername": netPSHost, "port": netPSValue, "commontcpport": netPSValue, "informationlevel": netPSValue,
	"hops": netPSValue, "constraininterface": netPSValue, "constrainsourceaddress": netPSValue,
	"traceroute": netPSSwitch, "diagnoserouting": netPSSwitch,
}

// hosts reads the host operands of a getopt-style argument list, each
// URL as the tool's spellings sp read it.
func (s hostOptSpec) hosts(args []string, sp urlSpelling) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			if s.positionals {
				for _, p := range args[i+1:] {
					out = append(out, operandHosts(p, sp)...)
				}
			}
			break
		}
		if len(t) < 2 || t[0] != '-' {
			if s.positionals {
				out = append(out, operandHosts(t, sp)...)
			}
			continue
		}
		if strings.HasPrefix(t, "--") {
			name, val, hasEq := strings.Cut(t, "=")
			if parse, ok := s.hostOpts[name]; ok {
				if !hasEq && i+1 < len(args) {
					val = args[i+1]
					i++
				}
				out = append(out, parse(val, sp)...)
			} else if s.longValued[name] && !hasEq {
				i++
			}
			continue
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(s.shortValued, t[k]) < 0 && s.hostOpts["-"+string(t[k])] == nil {
				continue
			}
			val := t[k+1:]
			if val == "" && i+1 < len(args) {
				val = args[i+1]
				i++
			}
			if parse, ok := s.hostOpts["-"+string(t[k])]; ok {
				out = append(out, parse(val, sp)...)
			}
			break
		}
	}
	return out
}

// hosts reads the host operands of a PowerShell cmdlet's arguments: a
// host-bearing parameter's value, and the first positional operand, each
// URL as the cmdlet's spellings sp read it.
func (s netPSSpec) hosts(args []string, sp urlSpelling) []string {
	var out []string
	positionalSeen := false
	for i := 0; i < len(args); i++ {
		t := args[i]
		if len(t) >= 2 && t[0] == '-' {
			name, val, hasColon := strings.Cut(t[1:], ":")
			full, role, ok := s.resolve(name)
			if !ok || role == netPSSwitch {
				continue
			}
			if !hasColon && i+1 < len(args) {
				val = args[i+1]
				i++
			}
			if role == netPSHost {
				out = append(out, operandHosts(val, sp)...)
				if full == s.positional {
					positionalSeen = true
				}
			}
			continue
		}
		if !positionalSeen {
			positionalSeen = true
			out = append(out, operandHosts(t, sp)...)
		}
	}
	return out
}

// resolve maps a parameter name as written (any case, an alias, or an
// unambiguous prefix, the way PowerShell binds it) to its full name and
// role. An unknown or ambiguous name is reported as not found.
func (s netPSSpec) resolve(name string) (string, netPSParam, bool) {
	name = strings.ToLower(name)
	if full, ok := s.aliases[name]; ok {
		name = full
	}
	if role, ok := s.params[name]; ok {
		return name, role, true
	}
	match, n := "", 0
	for p := range s.params {
		if strings.HasPrefix(p, name) {
			match, n = p, n+1
		}
	}
	if n == 1 {
		return match, s.params[match], true
	}
	return "", netPSSwitch, false
}

// bound returns the raw values the cmdlet binds to its positional
// parameter (s.positional): every `-Param value` / `-Param:value` naming
// it, or, when none does, the first word that is not a parameter or a
// parameter's value. A parameter the table does not know is read as a
// switch, so its value can only be read as the positional, which a caller
// then judges.
func (s netPSSpec) bound(args []string) []string {
	var named []string
	first, hasFirst := "", false
	for i := 0; i < len(args); i++ {
		t := args[i]
		if len(t) >= 2 && t[0] == '-' {
			name, val, hasColon := strings.Cut(t[1:], ":")
			full, role, ok := s.resolve(name)
			if !ok || role == netPSSwitch {
				continue
			}
			if !hasColon {
				if i+1 >= len(args) {
					continue
				}
				i++
				val = args[i]
			}
			if full == s.positional {
				named = append(named, val)
			}
			continue
		}
		if !hasFirst {
			first, hasFirst = t, true
		}
	}
	if len(named) > 0 {
		return named
	}
	if hasFirst {
		return []string{first}
	}
	return nil
}

// plausibleHostOperands reads a URL / host operand (scheme-less allowed)
// and returns its hosts, one per reading a spelling in sp gives a URL
// (urlHosts), each only when it is a plausible host: an IP literal in any
// encoding, or a name of letters, digits, '-', '_' and dots. Header and
// data values (`Accept: x`) are therefore never taken as hosts. Text that
// holds "://" or that a spelling reads as a URL is a URL; other text is a
// scheme-less operand with one reading.
func plausibleHostOperands(t string, sp urlSpelling) []string {
	var raw []string
	if hs := urlHosts(t, sp); len(hs) > 0 || strings.Contains(t, "://") {
		raw = hs
	} else {
		if j := strings.IndexAny(t, "/?#"); j >= 0 {
			t = t[:j]
		}
		if at := strings.LastIndexByte(t, '@'); at >= 0 {
			t = t[at+1:] // userinfo
		}
		raw = hostFromOperand(t, 0)
	}
	var out []string
	for _, h := range raw {
		if p, ok := plausibleHost(h); ok {
			out = append(out, p)
		}
	}
	return out
}

// plausibleHost cleans one host text and reports it when it is a plausible
// host (plausibleHostOperands).
func plausibleHost(h string) (string, bool) {
	h = strings.TrimSpace(h)
	// A percent-encoded host is judged decoded (S9); one that does not
	// decode is kept, and classifyNetworkHost marks it unreadable. One
	// that holds a variable reference (varRefAt) is kept as written when
	// the literal host before the reference, its port cut (cutRefPort), is
	// plausible, or when it starts with one, for classifyNetworkHost to
	// read (rounds 10 and 11).
	d, ok := readPercentHost(h)
	if !ok {
		if i := varRefAt(h); i > 0 {
			if _, ok := plausibleHost(cutRefPort(h[:i])); !ok {
				return "", false
			}
		}
		return h, true
	}
	h = cleanHost(normalizeHostText(d))
	if h == "" {
		return "", false
	}
	if _, isIP := ipclass.ParseHostIP(h); isIP || strings.IndexByte(h, '%') >= 0 {
		// A `%` normalization made is kept for classifyNetworkHost to
		// mark unreadable, as one that does not decode is.
		return h, true
	}
	alnum := false
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			alnum = true
		case r == '-', r == '_', r == '.', r >= 0x80:
		default:
			return "", false
		}
	}
	return h, alnum && h[0] != '-'
}

// normalizeHostText folds a non-ASCII host spelling (fullwidth digits and
// letters, ideographic dots, IDN labels) to the ASCII form a resolver or
// inet_aton-style parser would dial, so `１６９.２５４.１６９.２５４` classifies
// as the address it is and a deny entry written either way matches. Pure
// ASCII text is returned unchanged.
func normalizeHostText(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			if a, err := idna.Lookup.ToASCII(s); err == nil {
				return a
			}
			return strings.ToLower(norm.NFKC.String(s))
		}
	}
	return s
}

// firstPositionalHostBases name the host as their first non-flag operand (a
// port or count follows). Each row is the base's own valued flags, so a
// numeric value before the host is not mistaken for it; nil means no valued
// flag consumes a following token. skipMethods marks httpie.
var firstPositionalHostBases = map[string]struct {
	valued      map[string]bool
	skipMethods bool
}{
	"nc":         {valued: setOf("-p", "-s", "-w", "-q", "-X", "-x", "-b", "-i", "-O", "-T", "-g", "-G", "-m")},
	"ncat":       {valued: setOf("-p", "-s", "-w", "-g", "-G", "-m", "-i", "--source-port", "--source", "--wait", "--proxy", "--proxy-type")},
	"netcat":     {valued: setOf("-p", "-s", "-w", "-q", "-X", "-x", "-b", "-i", "-O", "-T")},
	"telnet":     {valued: setOf("-b", "-e", "-l", "-n", "-N", "-S", "-X")},
	"ping":       {valued: setOf("-c", "-i", "-s", "-t", "-W", "-w", "-I", "-M", "-p", "-Q", "-S", "-l", "-T")},
	"ping6":      {valued: setOf("-c", "-i", "-s", "-t", "-W", "-w", "-I", "-M", "-p", "-Q", "-S", "-l", "-T")},
	"traceroute": {valued: setOf("-f", "-g", "-i", "-m", "-p", "-q", "-s", "-t", "-w", "-z", "-N")},
	"tracepath":  {valued: setOf("-b", "-l", "-m", "-p")},
	"mtr":        {valued: setOf("-c", "-i", "-s", "-p", "-m", "-b", "-Q", "-u")},
	"ftp":        {valued: setOf("-P")},
	"http":       {valued: setOf("-a", "--auth", "-A", "--auth-type", "--proxy", "--verify", "--cert", "--cert-key", "--timeout", "--style", "-o", "--output", "--session", "--session-read-only", "-p", "--print", "--pretty", "--max-redirects"), skipMethods: true},
	"https":      {valued: setOf("-a", "--auth", "-A", "--auth-type", "--proxy", "--verify", "--cert", "--cert-key", "--timeout", "--style", "-o", "--output", "--session", "--session-read-only", "-p", "--print", "--pretty", "--max-redirects"), skipMethods: true},
	"xh":         {valued: setOf("-a", "--auth", "-A", "--auth-type", "--proxy", "--verify", "--cert", "--cert-key", "--timeout", "--style", "-o", "--output", "--session", "--session-read-only", "-p", "--print", "--pretty", "--max-redirects"), skipMethods: true},
}

// socatConnectProtos are the socat address types that OPEN an outbound
// connection, so their host field (`TCP:host:port`) is a target. LISTEN
// forms are not here — those are R-177's listener shape.
var socatConnectProtos = map[string]bool{
	"tcp": true, "tcp4": true, "tcp6": true,
	"udp": true, "udp4": true, "udp6": true,
	"sctp": true, "sctp4": true, "sctp6": true,
	"openssl": true, "openssl-connect": true,
	"socks4": true, "socks4a": true, "socks5": true, "proxy": true,
}

// collectNetworkHosts returns every host a network command names, classified
// once. It returns nil for a command that is not a network command for the
// R-174..R-176 rows, which leaves those rows inert on it.
func collectNetworkHosts(cmd *Command) []networkHost {
	cmd = netEffective(cmd)
	base := cmd.Base
	if !urlHostBases[base] {
		return nil
	}
	var hosts []networkHost
	seen := map[string]bool{}
	// addHost adds one host text. dialed marks a position a client dials
	// (a URL operand, --url, a proxy option or variable, an insteadOf
	// base, an --expand- result, a host the command's syntax names); only
	// there is a host the guard cannot read kept, for R-174's fail-closed
	// row. Text the every-argument scan finds elsewhere (a body, a header,
	// a commit message: `-m "use https://%s/"`) is skipped when it cannot
	// be read (round 9, MUST-2), and so is a host that starts with a
	// variable reference (networkHost.opaque, round 11).
	addHost := func(raw string, dialed bool) {
		h, ok := classifyNetworkHost(raw)
		// A host read before a variable is kept apart from the same host
		// written plainly, so R-176 still sees it (round 11, MUST-2).
		key := h.name + "\x00" + h.ref
		if !ok || seen[key] {
			return
		}
		if (h.unreadable != "" || h.opaque) && !dialed {
			return
		}
		seen[key] = true
		hosts = append(hosts, h)
	}
	add := func(raw string) { addHost(raw, true) }

	// curl's --expand- options build a host from its variables (round 8,
	// S12): `--variable h=169.254.169.254 --expand-url 'http://{{h}}/'`.
	// A value whose host still holds a {{variable}}, or whose expansion is
	// past the line's budget, is unreadable, and the value as written is
	// not read again below.
	expHosts, expUnread, expRaw := curlExpandedHosts(cmd)
	for _, h := range expHosts {
		add(h)
	}
	for _, h := range expUnread {
		if !seen[h.name] {
			seen[h.name] = true
			hosts = append(hosts, h)
		}
	}

	// A proxy variable the line assigns, or the unit's own environment
	// sets, sends an HTTP client's request to the proxy (round 8, S11),
	// and a GIT_CONFIG_KEY_<n> can set a git url.<base>.insteadOf (round
	// 9, MUST-3). A family the reader stopped reading is one host it
	// cannot read (lineEnvHosts).
	for _, fam := range lineEnvFamilies {
		if !fam.clients(cmd) {
			continue
		}
		hs, over := lineEnvHosts(cmd, fam)
		for _, h := range hs {
			add(h)
		}
		if over != "" && !seen[fam.label] {
			seen[fam.label] = true
			hosts = append(hosts, networkHost{name: fam.label, unreadable: over})
		}
	}

	// A URL can appear on any network command. Each is read as written and
	// as the command reads it (urlHosts, NETRULE-2), and every
	// reading's host is added: a row keyed on a host (R-174, R-175) fires
	// when any reading names it, and R-176 passes only when every reading's
	// host is allowed.
	// A curl URL operand is also read as each URL its glob gives
	// (globbedArgs, SELFAPPR-BODY-4): `curl http://169.254.169.[254-254]/`.
	sp := clientURLSpelling(cmd)
	args, globOver := globbedArgsOver(cmd)
	for _, t := range globOver {
		if h := unreadableHost(t, "a curl glob past what the guard reads"); !seen[h.name] {
			seen[h.name] = true
			hosts = append(hosts, h)
		}
	}
	for _, t := range args {
		if expRaw[t] {
			continue
		}
		for _, h := range urlHosts(t, sp) {
			addHost(h, false)
		}
	}

	// Scheme-less URL operands and the options that name or force a host
	// (NET-1, NET-7), read through the per-base option tables.
	if spec, ok := posixHostSpecs[base]; ok {
		for _, h := range spec.hosts(args, sp) {
			add(h)
		}
	}
	if spec, ok := netPSSpecs[base]; ok {
		for _, h := range spec.hosts(args, sp) {
			add(h)
		}
	}

	for _, h := range baseNamedHosts(cmd, base, sp) {
		add(h)
	}
	return hosts
}

// networkHostsOf is collectNetworkHosts memoized for one of the
// evaluation's own units: six rows (R-174's three, R-175's two, R-176)
// read the same unit's hosts, and each reading reads every URL's
// spellings (round 9: the R-174 (c) row added a sixth). The slice is
// shared read-only.
func networkHostsOf(ctx *MatchContext, cmd *Command) []networkHost {
	var f *unitFacts
	if ctx != nil {
		f = ctx.unitFactsFor(cmd)
	}
	if f == nil {
		return collectNetworkHosts(cmd)
	}
	if !f.netHostsOK {
		f.netHosts, f.netHostsOK = collectNetworkHosts(cmd), true
	}
	return f.netHosts
}

// lineEnvFamily is a family of environment names a network client reads
// a host from, whose values the line assigns (lineEnvHosts): the proxy
// variables, and git's GIT_CONFIG_KEY_<n>. match takes a name as
// envNameKey spells it; hosts reads one value; label names the family in
// a verdict when the reader stops before reading every value.
type lineEnvFamily struct {
	id      string
	label   string
	clients func(cmd *Command) bool
	match   func(k string) bool
	hosts   func(v string) []string
}

// lineEnvFamilies are the families collectNetworkHosts reads.
var lineEnvFamilies = []lineEnvFamily{
	// A proxy variable sends an HTTP client's request to the proxy
	// (round 8, S11). A value is read as curl's -x is (operandHosts: a
	// URL, or host:port with no scheme).
	{
		id: "proxy", label: "the proxy variables",
		clients: func(cmd *Command) bool { return proxyEnvClients[cmd.Base] || psBareCurl(cmd) },
		match:   func(k string) bool { return proxyEnvNames[k] },
		hosts:   func(v string) []string { return operandHosts(v, anyURLSpelling) },
	},
	// GIT_CONFIG_KEY_<n> sets a configuration key for every git command
	// after it, a url.<base>.insteadOf among them (round 9, MUST-3). Every
	// index is read, whatever GIT_CONFIG_COUNT says (fail closed).
	{
		id: "gitconfig", label: "the GIT_CONFIG_KEY variables",
		clients: func(cmd *Command) bool { return cmd.Base == "git" },
		match:   func(k string) bool { return strings.HasPrefix(k, "git_config_key_") },
		hosts:   func(v string) []string { return insteadOfKeyHosts(v, urlSpellings["git"]) },
	},
}

// proxyEnvNames are the proxy variables an HTTP client reads, compared
// lower-cased: curl reads http_proxy only in lower case and the others in
// either, wget and git (libcurl) the same, and Python, reqwest and .NET
// clients read either case, so every case is read (fail closed).
var proxyEnvNames = setOf("http_proxy", "https_proxy", "all_proxy", "ftp_proxy")

// proxyEnvClients are the bases that send a request through a proxy
// variable (a bare `curl` on a PowerShell line is one through psBareCurl).
var proxyEnvClients = setOf("curl", "wget", "git", "xh", "http", "https",
	"invoke-webrequest", "invoke-restmethod", "iwr", "irm")

// maxLineEnvValues bounds the distinct values of one family a line's
// reader takes (lineEnvValues); past it the family is unreadable.
const maxLineEnvValues = 64

// envMemoKey names one family's values of one line, PowerShell's
// case-folded reading apart (unitSeq.envVals).
type envMemoKey struct {
	id   string
	fold bool
}

// envValMemo is what a line's family values give every unit on it: the
// distinct hosts, and why the reader stopped before reading every value
// (more than maxLineEnvValues values, the line's byte budget spent, or a
// value it could not expand), empty when it read them all.
type envValMemo struct {
	hosts []string
	over  string
}

// lineEnvHosts returns the hosts a family's values name for a unit: one
// the unit's environment sets (`HTTPS_PROXY=http://h:80 curl ...`) or one
// the line, or a line it is nested in, assigns, exports or declares
// anywhere (lineVars; an over-read of a value set after the unit). The
// line's values are read once for every unit and rule (unitSeq.envValues)
// and charged to the line's byte budget (varBudget), so a line of N
// exports and N clients reads N values, not N times N (round 9, MUST-6).
// over is non-empty when the reader stopped before reading every value.
func lineEnvHosts(cmd *Command, fam lineEnvFamily) (hosts []string, over string) {
	fold := cmd.Dialect == DialectPowerShell
	b := lineVarBudget(cmd)
	if cmd.seq != nil {
		m := cmd.seq.envValues(fam, fold, b)
		hosts, over = m.hosts, m.over
	}
	if (cmd.seq == nil || !ownEnv(cmd)) && assignsFamily(cmd.Env, fam) {
		// The unit's own environment, which its line's steps do not hold:
		// lineVarsFor puts it in an overlay of its own.
		m := &envValMemo{}
		m.read(lineVarsFor(cmd), fam, b, true)
		hosts = append(hosts[:len(hosts):len(hosts)], m.hosts...)
		over = cmp.Or(over, m.over)
	}
	return hosts, over
}

// envValues returns the line's values of a family (envValMemo), read on
// first use over the line's variables (lineVars). A line no step of which
// (nor of a line it is nested in) assigns or declares a name of the family
// reads nothing, and builds no lineVars for it.
func (s *unitSeq) envValues(fam lineEnvFamily, fold bool, b *varBudget) *envValMemo {
	k := envMemoKey{id: fam.id, fold: fold}
	s.varsMu.Lock()
	m := s.envVals[k]
	s.varsMu.Unlock()
	if m != nil {
		return m
	}
	m = &envValMemo{}
	if seqAssignsFamily(s, fam) {
		m.read(s.lineVars(fold, b), fam, b, false)
	}
	s.varsMu.Lock()
	defer s.varsMu.Unlock()
	if prev := s.envVals[k]; prev != nil {
		return prev
	}
	if s.envVals == nil {
		s.envVals = map[envMemoKey]*envValMemo{}
	}
	s.envVals[k] = m
	return m
}

// read takes the values of every name of the family lv knows (only lv's
// own names when ownOnly, else the lines it is nested in too), each
// distinct value once, in name order, charging its bytes to the line's
// budget; past maxLineEnvValues values or the budget, or on a name whose
// values could not all be enumerated (lineVars.partial), it stops and
// records why.
func (m *envValMemo) read(lv *lineVars, fam lineEnvFamily, b *varBudget, ownOnly bool) {
	var keys []string
	for l := lv; l != nil; l = l.base {
		for k := range l.vals {
			if fam.match(envNameKey(k)) && !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
		for k := range l.partial {
			if fam.match(envNameKey(k)) {
				m.over = "a value it could not expand"
			}
		}
		if ownOnly {
			break
		}
	}
	slices.Sort(keys)
	seen := map[string]bool{}
	seenHost := map[string]bool{}
	for _, k := range keys {
		vals := lv.vals[k]
		if !ownOnly {
			vals = lv.get(k)
		}
		for _, v := range vals {
			if seen[v] {
				continue
			}
			if len(seen) == maxLineEnvValues {
				m.over = "more values than it reads"
				return
			}
			if !b.spend(len(v)) {
				m.over = "values past the line's read budget"
				return
			}
			seen[v] = true
			for _, h := range fam.hosts(v) {
				if !seenHost[h] {
					seenHost[h] = true
					m.hosts = append(m.hosts, h)
				}
			}
		}
	}
}

// assignsFamily reports a NAME=value word among assigns whose name is of
// the family.
func assignsFamily(assigns []string, fam lineEnvFamily) bool {
	for _, a := range assigns {
		n, _, _ := strings.Cut(a, "=")
		if fam.match(envNameKey(n)) {
			return true
		}
	}
	return false
}

// seqAssignsFamily reports whether a step of the line, or of a line it is
// nested in, assigns or declares a name of the family: a cheap test, once
// per line, before the line's values are built.
func seqAssignsFamily(s *unitSeq, fam lineEnvFamily) bool {
	for ; s != nil; s = s.parent {
		for _, st := range s.steps {
			if assignsFamily(st.assigns, fam) || assignsFamily(st.decls, fam) {
				return true
			}
		}
	}
	return false
}

// curlExpandedHosts returns the hosts a curl unit's --expand- options name
// once curl fills their {{variable}} references (curlExpand): each
// expanded --expand-url read as an operand (globbed, globURLs) and each
// expanded host option (-x and the rest of the curl hostOpts). A value
// whose host (or scheme) still holds a reference the reader cannot fill
// (curlTemplatedHost), or whose expansion is past the line's budget
// (round 9, MUST-5), is returned in unread, a host the reader cannot read.
// raw holds the values as written, which the caller does not read again.
func curlExpandedHosts(cmd *Command) (hosts []string, unread []networkHost, raw map[string]bool) {
	if cmd.Base != "curl" && !psBareCurl(cmd) {
		return nil, nil, nil
	}
	spec := posixHostSpecs["curl"]
	sp := clientURLSpelling(cmd)
	var lv *lineVars
	lineVarsOf := func() *lineVars {
		if lv == nil {
			lv = lineVarsFor(cmd)
		}
		return lv
	}
	b := lineVarBudget(cmd)
	var vars map[string]string
	for _, o := range curlOptions(cmd) {
		parse := spec.hostOpts["--"+o.name]
		if !o.expand || !o.hasVal || parse == nil {
			continue
		}
		if vars == nil {
			vars, raw = curlVariables(cmd, lineVarsOf), map[string]bool{}
		}
		raw[o.val] = true
		v, ok := curlExpand(o.val, vars, b)
		switch {
		case !ok:
			unread = append(unread, unreadableHost(o.val, "an expansion past the line's read budget"))
			continue
		case o.name != "url" && strings.Contains(v, "{{"):
			unread = append(unread, unreadableHost(v, "a curl variable it cannot fill"))
			continue
		case o.name != "url":
			hosts = append(hosts, parse(v, sp)...)
			continue
		}
		if _, templated := curlTemplatedHost(v); templated {
			unread = append(unread, unreadableHost(v, "a curl variable it cannot fill"))
			continue
		}
		gs, _ := globURLs(b, v, sp)
		for _, g := range gs {
			hosts = append(hosts, urlHosts(g, sp)...)
		}
	}
	return hosts, unread, raw
}

// maxUnreadableName bounds the text a verdict quotes for a host the reader
// cannot read (unreadableHost).
const maxUnreadableName = 96

// unreadableHost is a host the reader cannot read, named by the text it
// came from (at most maxUnreadableName bytes of it) and why.
func unreadableHost(text, why string) networkHost {
	name := strings.ToLower(strings.TrimSpace(text))
	if len(name) > maxUnreadableName {
		name = strings.ToValidUTF8(name[:maxUnreadableName], "") + "..."
	}
	return networkHost{name: name, unreadable: why}
}

// baseNamedHosts is the raw host text the command's own syntax names for the
// bases that place a host somewhere other than a URL or an option table: an
// openssl s_client -connect, a git remote URL, an ssh destination, a remote
// spec of scp/sftp/rsync, a socat connect address, or the first host operand
// of the first-positional bases (a listener names none; R-177 owns it).
// A URL among them is read as the command's spellings sp read it.
func baseNamedHosts(cmd *Command, base string, sp urlSpelling) []string {
	var out []string
	remoteSpecs := func() {
		for _, t := range cmd.Args() {
			if h, ok := remoteSpecHost(t); ok {
				out = append(out, h)
			}
		}
	}
	switch {
	case base == "openssl":
		// Only `s_client -connect host:port` names a host.
		if hasPositionalWord(cmd, "s_client") {
			if v, ok := cmd.FlagValue("-connect"); ok {
				if h, ok := hostPortHost(v); ok {
					out = append(out, h)
				}
			}
		}
	case base == "git":
		if gitNamesRemoteURL(cmd) {
			out = append(out, gitRemoteSpecHost(cmd, sp)...)
		}
		out = append(out, gitInsteadOfHosts(cmd, sp)...)
	case base == "ssh":
		out = append(out, sshDestinationHosts(cmd, sp)...)
	case base == "scp" || base == "sftp" || base == "rsync":
		remoteSpecs()
	case base == "socat":
		for _, t := range cmd.Args() {
			out = append(out, socatConnectHosts(t)...)
		}
	default:
		if spec, ok := firstPositionalHostBases[base]; ok && !ncListener(cmd) {
			out = append(out, firstHostOperand(cmd, spec.valued, spec.skipMethods, sp)...)
		}
	}
	return out
}

// gitValuedGlobals are git's global options whose value may be the next
// word (git 2.53's git(1)): a configuration value (`-c key=value`,
// `--config-env name=env`), a directory or a tree-ish, never a remote.
var gitValuedGlobals = setOf("-c", "--config-env", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--attr-source")

// gitVerbOpts are one git remote verb's options whose value may be the
// next word: short letters (a valued letter takes the rest of its word,
// else the next word) and long names (`--depth 1`; `--name=value` keeps
// its value). An option git parses with an optional argument
// (`--recurse-submodules[=...]` on clone and fetch, push's `--signed` and
// `--force-with-lease`) takes no next word and is not listed.
type gitVerbOpts struct {
	short string
	long  map[string]bool
}

// gitVerbOptions are the per-verb tables (round 9, MUST-4), from git
// 2.53's own documentation (git-man 2.53.0-1ubuntu1.2) and checked on git
// 2.43's parser: `-u` is a flag on fetch (--update-head-ok) and push
// (--set-upstream), `-b` is a flag on ls-remote (--branches), and
// ls-remote has no `-u` (git 2.43 answers "unknown switch"); push's
// `--recurse-submodules` takes the next word (git 2.43 read
// `--recurse-submodules check origin` as the value check and the
// repository origin), fetch's and clone's do not.
var gitVerbOptions = map[string]gitVerbOpts{
	"clone": {short: "obucj", long: setOf("--origin", "--branch", "--upload-pack", "--config", "--jobs",
		"--reference", "--reference-if-able", "--server-option", "--filter", "--revision", "--template", "--depth",
		"--shallow-since", "--shallow-exclude", "--separate-git-dir", "--ref-format", "--bundle-uri")},
	"fetch": {short: "jo", long: setOf("--jobs", "--server-option", "--upload-pack", "--exec", "--depth", "--deepen",
		"--shallow-since", "--shallow-exclude", "--negotiation-tip", "--refmap", "--filter", "--submodule-prefix",
		"--recurse-submodules-default")},
	"push":      {short: "o", long: setOf("--push-option", "--receive-pack", "--exec", "--repo", "--recurse-submodules")},
	"ls-remote": {short: "o", long: setOf("--upload-pack", "--exec", "--sort", "--server-option")},
}

// gitRemoteSpecHost returns the host of a git remote verb's repository
// operand: the first positional after the subcommand, past the options
// and their values (gitVerbOptions), read as a URL (urlHosts with git's
// spellings sp) or as an scp-like spec (host:path). A remote name
// (origin) names no host. What follows the operand (a refspec
// `HEAD:main`, a clone directory) and a configuration value
// (`-c http.extraHeader=Authorization: x`) name no host (round 8 nit).
// With no repository operand, push's `--repo=<repository>` is the
// remote (round 9). The operand is a position git dials, so a host
// there that the guard cannot read stays unreadable (MUST-2).
func gitRemoteSpecHost(cmd *Command, sp urlSpelling) []string {
	args := cmd.Args()
	var opts gitVerbOpts
	sub, repo := "", ""
	for i := 0; i < len(args); i++ {
		t := args[i]
		switch {
		case t == "--":
			if sub != "" && i+1 < len(args) {
				return gitOperandHosts(args[i+1], sp)
			}
			return nil
		case sub == "" && gitValuedGlobals[t]:
			i++
		case sub == "" && strings.HasPrefix(t, "-"):
		case sub == "":
			sub = t // the subcommand word
			opts = gitVerbOptions[t]
		case strings.HasPrefix(t, "--"):
			name, val, hasEq := strings.Cut(t, "=")
			if !hasEq && opts.long[name] && i+1 < len(args) {
				i++
				val = args[i]
			}
			if name == "--repo" && sub == "push" {
				repo = val
			}
		case len(t) > 1 && t[0] == '-':
			// A short cluster: a valued letter takes the rest of the word,
			// else the next word when it ends the cluster.
			for k := 1; k < len(t); k++ {
				if strings.IndexByte(opts.short, t[k]) >= 0 {
					if k == len(t)-1 {
						i++
					}
					break
				}
			}
		default:
			return gitOperandHosts(t, sp)
		}
	}
	if repo != "" {
		return gitOperandHosts(repo, sp)
	}
	return nil
}

// gitOperandHosts reads one git repository operand: a URL as git reads
// it, else an scp-like spec.
func gitOperandHosts(t string, sp urlSpelling) []string {
	if strings.Contains(t, "://") {
		return urlHosts(t, sp)
	}
	return gitSpecHost(t)
}

// gitSpecHost is the host of a git repository operand written as an
// scp-like spec; a URL (read by urlHosts) or a local path names none here.
func gitSpecHost(t string) []string {
	if h, ok := remoteSpecHost(t); ok {
		return []string{h}
	}
	return nil
}

// gitInsteadOfHosts returns the host of each `url.<base>.insteadOf` and
// `url.<base>.pushInsteadOf` base a git unit sets for itself (`-c`,
// `--config`, `--config-env`'s name): git rewrites a matching remote URL
// to start with <base>, so `-c
// url.http:///169.254.169.254/.insteadOf=https://github.com/` sends
// `clone https://github.com/o/r` to 169.254.169.254 (round 8, S10). A
// GIT_CONFIG_KEY_<n> the unit's environment or its line sets is read with
// the line's environment (lineEnvFamilies, round 9 MUST-3).
func gitInsteadOfHosts(cmd *Command, sp urlSpelling) []string {
	var keys []string
	args := cmd.Args()
	for i := 0; i < len(args); i++ {
		t := args[i]
		if (t == "-c" || t == "--config" || t == "--config-env") && i+1 < len(args) {
			i++
			keys = append(keys, args[i])
			continue
		}
		for _, p := range []string{"--config=", "--config-env=", "-c"} {
			if v, ok := strings.CutPrefix(t, p); ok && v != "" {
				keys = append(keys, v)
				break
			}
		}
	}
	var out []string
	for _, kv := range keys {
		k, _, _ := strings.Cut(kv, "=")
		out = append(out, insteadOfKeyHosts(k, sp)...)
	}
	return out
}

// insteadOfKeyHosts returns the host of a configuration key's
// `url.<base>.insteadOf` or `url.<base>.pushInsteadOf` base, read as git
// reads a URL (urlHosts with git's spellings) or as an scp-like spec; a key
// of another name names none.
func insteadOfKeyHosts(k string, sp urlSpelling) []string {
	lk := strings.ToLower(k)
	if !strings.HasPrefix(lk, "url.") {
		return nil
	}
	var b string
	for _, suf := range []string{".insteadof", ".pushinsteadof"} {
		if strings.HasSuffix(lk, suf) {
			b = k[len("url.") : len(k)-len(suf)]
			break
		}
	}
	switch {
	case b == "":
		return nil
	case strings.Contains(b, "://"):
		return urlHosts(b, sp)
	}
	if h, ok := remoteSpecHost(b); ok {
		return []string{h}
	}
	return nil
}

// classifyNetworkHost cleans a host token and resolves its IP classification
// once. A token that is neither an IP literal nor a plausible host name
// yields ok=false.
//
// A percent-encoded host is read decoded, as curl, wget and a WHATWG
// client dial it (round 8, S9): `%31%36%39.254.169.254` is
// 169.254.169.254. One that does not decode to a valid host is
// unreadable; collectNetworkHosts keeps it only where a client dials it
// (round 9, MUST-2). Text that holds a cmd variable reference is read up
// to the first reference, a port before it cut (cutRefPort):
// `169.254.169.254%X%latest` and `169.254.169.254:%P%` are read as
// 169.254.169.254, the host a client dials when X holds `/` (rounds 10
// and 11, MUST-1), with ref set so R-176 never counts it listed. A host
// that starts with a reference (`%SERVER%` on a cmd line), or whose
// literal text before one is no host, is opaque: no deny row reads it
// (NETRULE-1), and R-176 cannot prove it listed (round 11, MUST-2).
func classifyNetworkHost(raw string) (networkHost, bool) {
	t := strings.TrimSpace(raw)
	h, ok := readPercentHost(t)
	if !ok {
		if i := varRefAt(t); i >= 0 {
			if i > 0 {
				if p, ok := classifyNetworkHost(cutRefPort(t[:i])); ok {
					p.ref = t
					return p, true
				}
			}
			return networkHost{name: strings.ToLower(t), ref: t, opaque: true}, true
		}
		return networkHost{name: strings.ToLower(t), unreadable: "a percent escape that does not decode"}, true
	}
	h = cleanHost(normalizeHostText(h))
	if h == "" {
		return networkHost{}, false
	}
	ip, isIP := ipclass.ParseHostIP(h)
	// A `%` the normalization made (fullwidth U+FF05 or small U+FE6A,
	// typed or percent-encoded) is no escape: the WHATWG parser and IDNA
	// refuse a host holding one, so it is unreadable, as a `%` that does
	// not decode is. Only an IPv6 literal keeps one, as its zone
	// (readPercentHost); ParseHostIP would cut any other text at it.
	if strings.IndexByte(h, '%') >= 0 && (!isIP || strings.IndexByte(h, ':') < 0) {
		return networkHost{name: strings.ToLower(h), unreadable: "a percent escape that does not decode"}, true
	}
	if isIP {
		return networkHost{name: strings.ToLower(h), ip: ip, kind: ipclass.Detail(ip), rawIP: true}, true
	}
	return networkHost{name: strings.ToLower(h)}, true
}

// readPercentHost returns h as a client dials it: decoded when it holds a
// percent escape (decodeURLHost; ok false when it does not decode), and as
// written when it has none or is an IPv6 literal with a zone id
// (`fe80::1%eth0`, whose `%` is not an escape). Only text holding a `:`
// can be that literal: ipclass.ParseHostIP cuts a zone at the first `%`
// of any text, so `169%2e254%2e169%2e254` would otherwise read as
// 0.0.0.169 and be kept encoded (round 9, MUST-1).
func readPercentHost(h string) (string, bool) {
	if strings.IndexByte(h, '%') < 0 {
		return h, true
	}
	if c := cleanHost(h); strings.IndexByte(c, ':') >= 0 {
		if _, ok := ipclass.ParseHostIP(c); ok {
			return h, true
		}
	}
	return decodeURLHost(cleanHost(h))
}

// cutRefPort drops a port from the literal host text before a variable
// reference: `169.254.169.254:` before `%P%`, or `:8` before `%P%`, is
// the host 169.254.169.254 (round 11, MUST-1). Only a trailing `:` and
// digits are cut, and only from text with no other `:` that is not
// bracketed, so an IPv6 literal keeps its colons.
func cutRefPort(p string) string {
	j := strings.LastIndexByte(p, ':')
	if j < 0 || strings.Trim(p[j+1:], "0123456789") != "" {
		return p
	}
	if strings.IndexByte(p[:j], ':') >= 0 || strings.HasPrefix(p, "[") {
		return p
	}
	return p[:j]
}

// varRefAt returns the byte offset of the first variable reference a
// shell fills in host text before the client runs, or -1 when it holds
// none: POSIX and PowerShell `$NAME`, `${NAME}`, `$(...)` and
// `$env:NAME`, and cmd's `%NAME%` (with a `%NAME:~0,3%` edit). A
// `%NAME%` whose name is two hex digits (`%EF%`) is an escape, not a
// reference.
//
// It runs only on host text that holds a `%` and does not decode
// (classifyNetworkHost, plausibleHost). Text without a `%` is read as a
// name, `$` included: `evil.example$X` is the name "evil.example$x",
// not the host before `$X` (NETRULE-1). The guard expands no variable
// in a host: it reads the text before the first reference as the host,
// a port cut first (cutRefPort, round 11), for the deny rows, and does not
// read a host that starts with one (round 10, MUST-1). R-176 counts no
// host that holds a reference as listed (round 11, MUST-2).
func varRefAt(h string) int {
	for i := 0; i+1 < len(h); i++ {
		c, n := h[i], h[i+1]
		switch {
		case c == '$' && (n == '{' || n == '(' || n == '_' || isASCIILetter(n)):
			return i
		case c == '%' && (n == '_' || isASCIILetter(n)):
			j := i + 2
			for j < len(h) && (h[j] == '_' || isASCIILetter(h[j]) || (h[j] >= '0' && h[j] <= '9')) {
				j++
			}
			// Two hex digits (`%EF%`) are an escape, not a name.
			if name := h[i+1 : j]; len(name) == 2 && isHexDigit(name[0]) && isHexDigit(name[1]) {
				continue
			}
			if j < len(h) && (h[j] == '%' || h[j] == ':') && strings.IndexByte(h[j:], '%') >= 0 {
				return i
			}
		}
	}
	return -1
}

// isHexDigit reports whether c is an ASCII hex digit.
func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// decodeURLHost percent-decodes a URL host as curl, wget and the WHATWG
// host parser do before they resolve it. ok is false when an escape is
// malformed or the decoded text is not a host a client would dial: not
// valid UTF-8, empty, or holding a control character, a space or one of
// `/\?#@%[]` or `:` (an IPv6 literal, whose zone id may be encoded as
// `%25`, is the exception).
func decodeURLHost(h string) (string, bool) {
	d, err := url.PathUnescape(h)
	if err != nil || d == "" || !utf8.ValidString(d) {
		return "", false
	}
	if _, ok := ipclass.ParseHostIP(d); ok && strings.IndexByte(d, ':') >= 0 {
		return d, true
	}
	for i := 0; i < len(d); i++ {
		if c := d[i]; c <= ' ' || c == 0x7f || strings.IndexByte("/\\?#@%[]:", c) >= 0 {
			return "", false
		}
	}
	return d, true
}

// cleanHost strips a trailing FQDN dot and surrounding IPv6 brackets.
func cleanHost(raw string) string {
	h := strings.TrimSpace(raw)
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSuffix(h, ".")
	return h
}

// urlHosts returns the host of each reading of a URL token that names one:
// the token as written and as each spelling in sp reads it (urlReadings,
// the one table of client spellings the self-approval reader uses too),
// each host once. `curl http:///169.254.169.254/` has no host as written
// and 169.254.169.254 as curl reads it; `wget http:///169.254.169.254/`,
// which wget refuses, has none.
func urlHosts(token string, sp urlSpelling) []string {
	var out []string
	add := func(h string) {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for _, r := range urlReadings(strings.ToLower(token), sp) {
		h, ok := urlHost(r)
		if !ok {
			continue
		}
		add(h)
		// A percent-encoded host is also read decoded (S9); the network
		// rules decode it again and fail closed on one that does not
		// decode (classifyNetworkHost).
		if d, ok := readPercentHost(h); ok && d != h {
			add(strings.ToLower(d))
		}
	}
	return out
}

// URLHosts returns the host of each reading of a URL target as any client
// may read it (urlHosts with anyURLSpelling: curl's one to three slashes,
// the WHATWG run of slashes and backslashes), lowercased. The guard's
// url_domain policy rules (internal/guard) read a tool call's URL through
// it, so `https:/pastebin.com/x` and `https:\\pastebin.com\x`, which a
// fetch tool reaches as pastebin.com, name pastebin.com (NETRULE-2).
func URLHosts(target string) []string {
	return urlHosts(target, anyURLSpelling)
}

// urlHost extracts the host from a scheme://host[:port]/path token, stripping
// userinfo, brackets and a trailing :port (stripPort: digits or nothing,
// so `pastebin.com:` is pastebin.com). An empty host, `[]` included, is no
// host. It reads one spelling, the text as written; a caller reading a
// client's URL goes through urlHosts.
func urlHost(token string) (string, bool) {
	i := strings.Index(token, "://")
	if i < 0 {
		return "", false
	}
	rest := token[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:] // strip userinfo
	}
	if strings.HasPrefix(rest, "[") { // [ipv6]:port
		if k := strings.IndexByte(rest, ']'); k >= 0 {
			return rest[1:k], k > 1
		}
	}
	rest = stripPort(rest)
	return rest, rest != ""
}

// stripPort drops a trailing :port from a host[:port] text. The port is
// digits or nothing: WHATWG, curl and Go's net/url all read `host:` as the
// host on the scheme's default port, so `https://pastebin.com:/x` and
// `http://169.254.169.254:/` name those hosts (NETRULE-2 round 8).
func stripPort(s string) string {
	if k := strings.LastIndexByte(s, ':'); k >= 0 && (k == len(s)-1 || isAllDigits(s[k+1:])) {
		return s[:k]
	}
	return s
}

// remoteSpecHost extracts the host of an scp/rsync/git remote operand
// (user@host:path or host:path). A single-letter prefix before ':' is a
// Windows drive path, never a host.
func remoteSpecHost(p string) (string, bool) {
	if strings.Contains(p, "://") {
		return "", false // a URL, handled by urlHost
	}
	i := strings.IndexByte(p, ':')
	if i <= 1 {
		return "", false
	}
	host := p[:i]
	if strings.ContainsAny(host, "/\\") {
		return "", false // a path with a stray colon
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return host, host != ""
}

// sshDestinationHosts finds ssh's destination operand (past its options)
// and returns its host, stripping a user@ prefix. An ssh:// URL is read
// through urlHosts with ssh's spellings sp (none: OpenSSH's parse_uri
// takes only `ssh://` and refuses an empty host, so `ssh:///h` is a usage
// error and `ssh:/h` a host named `ssh:/h`).
func sshDestinationHosts(cmd *Command, sp urlSpelling) []string {
	i := skipSSHFlags(cmd.Argv, 1)
	if i >= len(cmd.Argv) {
		return nil
	}
	dest := cmd.Argv[i]
	if strings.Contains(dest, "://") {
		return urlHosts(dest, sp) // ssh://host/...
	}
	if at := strings.LastIndexByte(dest, '@'); at >= 0 {
		dest = dest[at+1:]
	}
	if dest == "" {
		return nil
	}
	return []string{dest}
}

// socatProxyProtos are the socat address types whose operand is
// `<proxy>:<target-host>:<target-port>`: both hosts are dialed or named.
var socatProxyProtos = map[string]bool{"socks4": true, "socks4a": true, "socks5": true, "proxy": true}

// socatConnectHosts extracts the hosts of a socat connecting address
// (`TCP:host:port`, `TCP6:[v6]:port`, `OPENSSL:host:port,opts`,
// `SOCKS4:proxy:target:port`); LISTEN forms return nil.
func socatConnectHosts(token string) []string {
	i := strings.IndexByte(token, ':')
	if i < 0 {
		return nil
	}
	proto := strings.ToLower(token[:i])
	if !socatConnectProtos[proto] {
		return nil
	}
	rest := token[i+1:]
	if j := strings.IndexByte(rest, ','); j >= 0 {
		rest = rest[:j] // address options
	}
	if socatProxyProtos[proto] {
		var out []string
		f := splitBracketAware(rest)
		for k := 0; k < len(f) && k < 2 && k < len(f)-1; k++ {
			if f[k] != "" {
				out = append(out, f[k])
			}
		}
		return out
	}
	if h, ok := hostPortHost(rest); ok {
		return []string{h}
	}
	return nil
}

// hostPortHost extracts the host from a host:port operand (openssl -connect,
// a socat address), handling a bracketed IPv6 literal and a bare unbracketed
// IPv6 address.
func hostPortHost(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if _, ok := ipclass.ParseHostIP(v); ok && strings.Contains(v, ":") {
		return v, true
	}
	if strings.HasPrefix(v, "[") {
		if k := strings.IndexByte(v, ']'); k >= 0 {
			return v[1:k], true
		}
	}
	if k := strings.LastIndexByte(v, ':'); k >= 0 {
		v = v[:k]
	}
	return v, v != ""
}

// firstHostOperand returns the first non-flag operand of cmd as its host,
// skipping valued flags (and leading httpie method words), and stripping any
// path and :port from the operand. ok=false when the command names no
// operand (flags only).
func firstHostOperand(cmd *Command, valued map[string]bool, skipMethods bool, sp urlSpelling) []string {
	args := cmd.Args()
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "" {
			continue
		}
		if t == "--" {
			if i+1 < len(args) {
				return hostFromOperand(args[i+1], sp)
			}
			return nil
		}
		if t[0] == '-' {
			name := t
			if j := strings.IndexByte(t, '='); j >= 0 {
				continue // inline value, e.g. --timeout=5
			}
			if valued[strings.ToLower(name)] {
				i++ // its value is the next token
			}
			continue
		}
		if skipMethods && httpMethods[strings.ToUpper(t)] {
			continue
		}
		return hostFromOperand(t, sp)
	}
	return nil
}

// hostFromOperand reduces a bare host operand to its host: a URL yields the
// authority of each reading the spellings sp give it (urlHosts), otherwise
// the path and a :port are stripped. A client that builds a URL from its
// operand (xh, HTTPie: clientURLText) also names the built URL's host
// (`xh //169.254.169.254/`, `http :8820/x`; SELFAPPR-BODY-4).
func hostFromOperand(t string, sp urlSpelling) []string {
	out := bareOperandHost(t, sp)
	if u, usp, ok := clientURLText(strings.ToLower(t), sp); ok {
		for _, h := range urlHosts(u, usp) {
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out
}

// bareOperandHost is hostFromOperand's reading of the operand as written.
func bareOperandHost(t string, sp urlSpelling) []string {
	if strings.Contains(t, "://") {
		return urlHosts(t, sp)
	}
	if j := strings.IndexAny(t, "/?#"); j >= 0 {
		t = t[:j]
	}
	if strings.HasPrefix(t, "[") { // [ipv6]:port
		if k := strings.IndexByte(t, ']'); k > 1 {
			return []string{t[1:k]}
		} else if k >= 0 {
			return nil // `[]` names no host
		}
	}
	// A whole unbracketed IPv6 literal (`nc fd00:ec2::254 80`) is the host;
	// try it before any :port stripping eats its last hextet (NET-2).
	if _, ok := ipclass.ParseHostIP(t); ok && strings.Contains(t, ":") {
		return []string{t}
	}
	t = stripPort(t)
	if t == "" {
		return nil
	}
	return []string{t}
}

// ncListener reports whether an nc/ncat/netcat invocation is a LISTENER
// (`-l`), which names no outbound host.
func ncListener(cmd *Command) bool {
	return cmd.HasShortFlag('l') || cmd.HasLongFlag("--listen")
}

// gitNamesRemoteURL reports whether a git command is one of the remote verbs
// R-174..R-176 judge (clone/fetch/push/ls-remote). A remote NAME (origin)
// produces no host and leaves the rows inert; only an explicit URL / scp-like
// operand yields one.
func gitNamesRemoteURL(cmd *Command) bool {
	switch cmd.Sub() {
	case "clone", "fetch", "push", "ls-remote":
		return true
	default:
		return false
	}
}

// hasPositionalWord reports whether word appears as a positional operand of
// cmd (case-insensitive).
func hasPositionalWord(cmd *Command, word string) bool {
	for _, p := range cmd.Positionals() {
		if strings.EqualFold(p, word) {
			return true
		}
	}
	return false
}

// isAllDigits reports whether s is non-empty and all ASCII digits.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// --- host-based matchers (R-174..R-176) --------------------------------

// matchNetworkMetadata implements R-174 (a): any host that resolves to a
// cloud metadata address (ipclass.KindMetadata, any encoding) or is a known
// metadata host name.
func matchNetworkMetadata(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, h := range networkHostsOf(ctx, cmd) {
		if (h.ip != nil && h.kind == ipclass.KindMetadata) || metadataHostnames[h.name] {
			return true, cmd.Base + " reaching metadata endpoint " + h.name
		}
	}
	return false, ""
}

// matchNetworkUnreadable implements R-174 (c): a host the guard cannot
// read in a position a client dials (networkHost.unreadable; the
// every-argument scan drops such text, collectNetworkHosts).
func matchNetworkUnreadable(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, h := range networkHostsOf(ctx, cmd) {
		if h.unreadable != "" {
			return true, cmd.Base + " to " + h.name + " (" + h.unreadable + ")"
		}
	}
	return false, ""
}

// matchNetworkDenyHost implements R-174 (b): a host matching a
// [guard.network] deny_hosts pattern. Inert while the list is empty.
func matchNetworkDenyHost(ctx *MatchContext, cmd *Command) (bool, string) {
	if len(ctx.Cfg.NetworkDenyHosts) == 0 {
		return false, ""
	}
	for _, h := range networkHostsOf(ctx, cmd) {
		if h.opaque {
			continue // no literal host to match (NETRULE-1)
		}
		for _, pat := range ctx.Cfg.NetworkDenyHosts {
			if hostMatchesPattern(h, pat, false) {
				return true, cmd.Base + " to denied host " + h.name
			}
		}
	}
	return false, ""
}

// matchNetworkPrivateRange implements R-175 (a): a host that is a private,
// link-local, carrier-NAT or unique-local address. Loopback and unspecified
// are excluded (Kind.Private()), and a metadata address is R-174's.
func matchNetworkPrivateRange(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, h := range networkHostsOf(ctx, cmd) {
		if h.ip != nil && h.kind.Private() {
			return true, cmd.Base + " to " + h.kind.String() + " address " + h.name
		}
	}
	return false, ""
}

// matchNetworkRawPublicIP implements R-175 (b): a host given as a raw PUBLIC
// IP literal instead of a name.
func matchNetworkRawPublicIP(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, h := range networkHostsOf(ctx, cmd) {
		if h.rawIP && h.kind == ipclass.KindPublic {
			return true, cmd.Base + " to raw public IP " + h.name
		}
	}
	return false, ""
}

// matchNetworkNotAllowed implements R-176: a host not on [guard.network]
// allow_hosts. Loopback always passes; with the row raised, an empty list
// means every non-loopback host matches. A host whose text holds a shell
// variable reference is never counted as listed, loopback included: the
// list is a positive match and the variable may hold any host (round 11,
// MUST-2). That is a cmd reference (networkHost.ref) and any `$`, which no
// DNS name holds: POSIX `$X.github.com` with X=`evil.org/` dials
// evil.org.
func matchNetworkNotAllowed(ctx *MatchContext, cmd *Command) (bool, string) {
	for _, h := range networkHostsOf(ctx, cmd) {
		if ref := h.ref; ref != "" || strings.IndexByte(h.name, '$') >= 0 {
			if ref == "" {
				ref = h.name
			}
			return true, cmd.Base + " to host " + strings.ToLower(ref) + ", which holds a shell variable the allow-list cannot match"
		}
		if h.ip != nil && h.kind == ipclass.KindLoopback {
			continue
		}
		if ipclass.IsLoopbackHost(h.name) {
			continue
		}
		if !hostOnAllowList(h, ctx.Cfg.NetworkAllowHosts) {
			return true, cmd.Base + " to non-allow-listed host " + h.name
		}
	}
	return false, ""
}

// hostOnAllowList reports whether h matches any allow pattern. An empty list
// matches nothing (so every non-loopback host is "not allowed").
func hostOnAllowList(h networkHost, patterns []string) bool {
	for _, pat := range patterns {
		if hostMatchesPattern(h, pat, true) {
			return true
		}
	}
	return false
}

// hostMatchesPattern matches a host against one [guard.network] pattern:
// "example.com" matches it and its subdomains, "*.example.com" only
// subdomains, an IP literal matches exactly (after ParseHostIP
// normalisation), a CIDR block contains an IP literal. Case-insensitive.
//
// The pattern is read leniently (CFG-5) so a deny entry never silently stops
// matching: a trailing FQDN dot, a :port, a scheme or path, surrounding
// space, a non-ASCII spelling and a leading "*" without a dot
// ("*pastebin.com", read as "pastebin.com") are all normalised away. A bare
// "*" or an empty remainder matches nothing.
//
// A pattern written as a URL is read as every client may read it
// (urlHosts with anyURLSpelling), so `https:/pastebin.com` names
// pastebin.com. A deny entry (every false) matches when any reading's host
// does; an allow entry (every true) only when each reading's host does, so
// an entry whose readings name two hosts allows neither (fail closed).
func hostMatchesPattern(h networkHost, pattern string, every bool) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return false
	}
	if strings.Contains(pat, "/") { // CIDR
		if _, ipnet, err := net.ParseCIDR(pat); err == nil {
			return h.ip != nil && ipnet.Contains(h.ip)
		}
	}
	pat = normalizeHostText(pat)
	if us := urlHosts(pat, anyURLSpelling); len(us) > 0 || strings.Contains(pat, "://") {
		if len(us) == 0 {
			return false
		}
		for _, u := range us {
			if hostMatchesPatternHost(h, u) != every {
				return !every
			}
		}
		return every
	}
	return hostMatchesPatternHost(h, pat)
}

// hostMatchesPatternHost matches h against one pattern host (no scheme):
// the rest of hostMatchesPattern's lenient reading.
func hostMatchesPatternHost(h networkHost, pat string) bool {
	if j := strings.IndexAny(pat, "/?#"); j >= 0 {
		pat = pat[:j]
	}
	if strings.HasPrefix(pat, "[") { // [ipv6] or [ipv6]:port
		if k := strings.IndexByte(pat, ']'); k >= 0 {
			pat = pat[1:k]
		}
	} else if _, whole := ipclass.ParseHostIP(pat); !whole {
		if strings.Count(pat, ":") == 1 {
			pat = stripPort(pat) // :port, digits or nothing
		}
	}
	pat = strings.TrimRight(pat, ".")
	subOnly := strings.HasPrefix(pat, "*.")
	if subOnly {
		pat = pat[2:]
	} else {
		pat = strings.TrimLeft(pat, "*.")
	}
	if pat == "" {
		return false
	}
	if pip, ok := ipclass.ParseHostIP(pat); ok { // IP literal pattern
		return h.ip != nil && pip.Equal(h.ip)
	}
	if subOnly { // only subdomains
		return strings.HasSuffix(h.name, "."+pat)
	}
	return h.name == pat || strings.HasSuffix(h.name, "."+pat) // host and subdomains
}

// --- shape matchers (R-177..R-179) -------------------------------------

// ncExecBases are the netcat family whose -e/-c/--exec attaches a program to
// the socket (the reverse-shell shape).
var ncExecBases = map[string]bool{"nc": true, "ncat": true, "netcat": true}

// socatExecKeywords are the socat address types that run a program on the
// peer connection (the reverse-shell half, paired with a network address).
var socatExecKeywords = []string{"exec:", "system:"}

// matchReverseShell implements R-177 (a): a shell or program wired to a
// network socket, across a command line's units. Four shapes:
//   - a /dev/tcp// /dev/udp/ redirect (`bash -i >& /dev/tcp/h/p 0>&1`);
//   - nc/ncat/netcat with -e/-c/--exec/--sh-exec;
//   - socat with EXEC:/SYSTEM: AND a TCP/UDP/OPENSSL address;
//   - mkfifo paired with an nc pipeline.
func matchReverseShell(ctx *MatchContext) (bool, string) {
	var sawMkfifo, sawNC bool
	for i := range ctx.Cmds {
		c := netEffective(&ctx.Cmds[i])
		if commandReferencesDevSocket(c) {
			return true, c.Base + " redirected to a /dev/tcp network socket"
		}
		if ncExecBases[c.Base] && ncHasExecFlag(c) {
			return true, c.Base + " attaching a program to the socket (-e/--exec)"
		}
		if c.Base == "socat" && socatExecReverseShell(c) {
			return true, "socat running a program over a network address (EXEC:/SYSTEM:)"
		}
		if c.Base == "mkfifo" {
			sawMkfifo = true
		}
		if ncExecBases[c.Base] {
			sawNC = true
		}
	}
	if sawMkfifo && sawNC {
		return true, "mkfifo paired with nc (named-pipe reverse-shell shape)"
	}
	return false, ""
}

// commandReferencesDevSocket reports a /dev/tcp/ or /dev/udp/ reference in any
// token, redirect target or heredoc of the unit (bash's network redirect).
func commandReferencesDevSocket(c *Command) bool {
	for _, t := range c.Argv {
		if devSocketToken(t) {
			return true
		}
	}
	for _, t := range c.RedirectTargets {
		if devSocketToken(t) {
			return true
		}
	}
	return devSocketToken(c.Heredoc)
}

// devSocketToken reports whether s references /dev/tcp/ or /dev/udp/.
func devSocketToken(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "/dev/tcp/") || strings.Contains(l, "/dev/udp/")
}

// ncHasExecFlag reports an -e/-c/--exec/--sh-exec on a netcat command.
func ncHasExecFlag(c *Command) bool {
	return c.HasShortFlag('e') || c.HasShortFlag('c') ||
		c.HasLongFlag("--exec", "--sh-exec")
}

// socatExecReverseShell reports a socat command that BOTH runs a program
// (EXEC:/SYSTEM:) and names a network address (a connecting or listening
// TCP/UDP/OPENSSL form).
func socatExecReverseShell(c *Command) bool {
	exec, netw := false, false
	for _, t := range c.Args() {
		l := strings.ToLower(t)
		for _, kw := range socatExecKeywords {
			if strings.HasPrefix(l, kw) {
				exec = true
			}
		}
		if socatNetworkAddress(l) {
			netw = true
		}
	}
	return exec && netw
}

// socatNetFamilies are the socat address families R-177 (a) treats as a
// network socket (connecting or listening forms, any IP version).
var socatNetFamilies = setOf("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "openssl", "ssl", "sctp", "sctp4", "sctp6")

// socatListenSuffixes are the address-type endings that make a socat address
// wait for a peer instead of dialing one: the full keywords and socat's
// abbreviations (`TCP-L:`, `UDP-RECV:`).
var socatListenSuffixes = []string{"-listen", "-l", "-recvfrom", "-recv"}

// socatAddrHead returns the lowercased address-type keyword of a socat
// address token (the text before the first ':' or ',').
func socatAddrHead(token string) string {
	l := strings.ToLower(token)
	if i := strings.IndexAny(l, ":,"); i >= 0 {
		return l[:i]
	}
	return l
}

// socatListenAddress reports whether a socat address token is a LISTEN form
// (`TCP-LISTEN:`, `TCP4-L:`, `UDP-RECVFROM:`, `UNIX-LISTEN:`).
func socatListenAddress(token string) bool {
	head := socatAddrHead(token)
	for _, s := range socatListenSuffixes {
		if len(head) > len(s) && strings.HasSuffix(head, s) {
			return true
		}
	}
	return false
}

// socatNetworkAddress reports whether a socat address token names a
// TCP/UDP/OPENSSL form (connecting or listening, abbreviations included).
func socatNetworkAddress(token string) bool {
	head := socatAddrHead(token)
	for _, s := range append([]string{"-connect"}, socatListenSuffixes...) {
		head = strings.TrimSuffix(head, s)
	}
	return socatNetFamilies[head]
}

// matchNetworkListener implements R-177 (b): nc/ncat/netcat -l, or socat with
// a TCP-LISTEN:/UDP-LISTEN: address.
func matchNetworkListener(ctx *MatchContext) (bool, string) {
	for i := range ctx.Cmds {
		c := netEffective(&ctx.Cmds[i])
		if ncExecBases[c.Base] && ncListener(c) {
			return true, c.Base + " opening a listening socket (-l)"
		}
		if c.Base == "socat" {
			for _, t := range c.Args() {
				l := strings.ToLower(t)
				if socatListenAddress(t) || strings.Contains(l, "-listen:") || strings.Contains(l, "listen:") {
					return true, "socat opening a listening socket (" + t + ")"
				}
			}
		}
	}
	return false, ""
}

// tunnelSpec is one tunnelling tool's shape: the command base plus the
// subcommand / flag that makes it EXPOSE this machine. A nil subs means the
// base alone is the tunnel (frpc, lt, localtunnel).
type tunnelSpec struct {
	subs    map[string]bool     // first positional that exposes
	notSubs map[string]bool     // positionals that do NOT (list/info/status)
	exposes func(*Command) bool // a flag shape that exposes (ssh -R, in any cluster)
	urlFlag bool                // --url exposes (cloudflared tunnel --url)
}

// tunnelSpecs is the tunnel table (R-178), one row per tool.
var tunnelSpecs = map[string]tunnelSpec{
	"ngrok":       {subs: setOf("http", "tcp", "tls", "start", "tunnel")},
	"cloudflared": {subs: setOf("run", "create"), notSubs: setOf("list", "info", "delete"), urlFlag: true},
	"ssh":         {exposes: sshRemoteForward},
	"lt":          {subs: nil},
	"localtunnel": {subs: nil},
	"bore":        {subs: setOf("local")},
	"tailscale":   {subs: setOf("funnel")},
	"zrok":        {subs: setOf("share")},
	"frpc":        {subs: nil},
	"devtunnel":   {subs: setOf("host")},
	"code":        {subs: setOf("tunnel"), notSubs: setOf("status")},
}

// matchNetworkTunnel implements R-178: a tool exposing this machine to the
// public internet.
func matchNetworkTunnel(_ *MatchContext, cmd *Command) (bool, string) {
	cmd = netEffective(cmd)
	spec, ok := tunnelSpecs[cmd.Base]
	if !ok {
		return false, ""
	}
	pos := cmd.Positionals()
	// cloudflared and code gate on `tunnel` plus a sub-subcommand / flag.
	if cmd.Base == "cloudflared" {
		if len(pos) == 0 || !strings.EqualFold(pos[0], "tunnel") {
			return false, ""
		}
		if len(pos) > 1 && spec.notSubs[strings.ToLower(pos[1])] {
			return false, ""
		}
		if (len(pos) > 1 && spec.subs[strings.ToLower(pos[1])]) || (spec.urlFlag && cmd.HasLongFlag("--url")) {
			return true, "cloudflared exposing a local service through a tunnel"
		}
		return false, ""
	}
	if spec.exposes != nil && spec.exposes(cmd) {
		return true, cmd.Base + " -R exposing a remote-forwarded port"
	}
	if spec.subs == nil && spec.exposes == nil {
		return true, cmd.Base + " opening a public tunnel"
	}
	if len(pos) > 0 {
		sub := strings.ToLower(pos[0])
		if spec.notSubs[sub] {
			return false, ""
		}
		if spec.subs[sub] {
			// `code tunnel status` is excluded via notSubs on pos[1].
			if cmd.Base == "code" && len(pos) > 1 && spec.notSubs[strings.ToLower(pos[1])] {
				return false, ""
			}
			return true, cmd.Base + " " + sub + " opening a public tunnel"
		}
	}
	return false, ""
}

// sshRemoteForward reports an ssh remote port forward (NET-4): -R in any
// short-flag cluster (`-R9000:h:22`, `-NR 9000:h:22`, `-fNR9000:h:22`) or
// `-o RemoteForward=...`. It reads the argument list the way OpenSSH does -
// options may follow the destination, and the second non-option word starts
// the remote command, whose own flags (`ssh host grep -R x`) are not ssh's.
// A valued letter ends its cluster (its value is the rest of the token or the
// next token), the same rule skipSSHFlags uses.
func sshRemoteForward(cmd *Command) bool {
	argv := cmd.Argv
	sawHost := false
	for i := 1; i < len(argv); {
		t := argv[i]
		i++
		if t == "--" || len(t) < 2 || t[0] != '-' {
			if sawHost {
				return false // the remote command starts here
			}
			sawHost = true
			continue
		}
		for k := 1; k < len(t); k++ {
			l := t[k]
			if !sshValuedFlags[l] {
				continue
			}
			val := t[k+1:]
			if val == "" && i < len(argv) {
				val = argv[i]
				i++
			}
			if l == 'R' {
				return true
			}
			if l == 'o' {
				v := strings.ToLower(strings.TrimSpace(val))
				if strings.HasPrefix(v, "remoteforward") {
					return true
				}
			}
			break
		}
	}
	return false
}

// scannerBases are the network / vulnerability scanners R-179 asks about.
var scannerBases = map[string]bool{
	"nmap": true, "masscan": true, "zmap": true, "rustscan": true,
	"naabu": true, "unicornscan": true, "hping3": true,
	"nikto": true, "nuclei": true, "sqlmap": true,
	// Web content, directory and credential fuzzers and the OWASP ZAP launchers
	// (security-assessments depth arc, D33). The base is the command word with
	// its directory and a .exe/.com/.bat/.cmd suffix stripped and lowercased, so
	// `./zap.sh` and `ZAP.SH` match; an interpreter prefix (`python zap-baseline.py`)
	// does not, the same limit every other base here has.
	"ffuf": true, "gobuster": true, "feroxbuster": true, "hydra": true,
	"wfuzz": true, "zaproxy": true, "zap.sh": true, "zap-baseline.py": true,
}

// matchNetworkScanner implements R-179: a network / vulnerability scanner.
func matchNetworkScanner(_ *MatchContext, cmd *Command) (bool, string) {
	if scannerBases[cmd.Base] {
		return true, cmd.Base + " network/vulnerability scan"
	}
	return false, ""
}
