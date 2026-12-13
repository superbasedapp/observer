package policy

import (
	"path"
	"strings"
)

// Download and extract writes (v1.49.2 lane GUARD round 4, review P6, the
// lead's ruling: fix in this release). A downloader writes a file the
// command line names in an option (`curl -o`, `wget -O`, `aria2c -d -o`,
// Invoke-WebRequest -OutFile, Start-BitsTransfer -Destination, certutil's
// last operand), or one it names after the URL (`curl -O`, a bare `wget
// URL`); an archive extractor writes the members of the archive under a
// directory (`tar -x -C`, `unzip -d`, `7z x -o`). Each such target is a
// write token (pathToken.write), so every write row that reads a unit's
// path tokens (R-152, R-154, R-155, R-156, R-160, R-114 and the rest)
// judges it as it judges `cp x TARGET`. A name the guard cannot read (the
// server's Content-Disposition, an archive member, a recursive download, an
// output template it cannot expand) makes the target a directory token
// (pathToken.dir), which a write row judges by what the directory holds
// (dirCovers): deny-biased, a download into a protected directory is a
// write to what it protects.

// writeTo is a write token for a file the unit writes.
func writeTo(p string) pathToken {
	w := true
	return pathToken{text: p, write: &w}
}

// writeInto is a write token for a directory the unit writes names into
// that the guard cannot read; deep when the names may hold subdirectories
// (an archive, a recursive download).
func writeInto(dir string, deep bool) pathToken {
	w := true
	return pathToken{text: dir, write: &w, dir: true, deep: deep}
}

// extractInto is writeInto at any depth for an archive's or a clone's
// members (pathToken.members).
func extractInto(dir string) pathToken {
	t := writeInto(dir, true)
	t.members = true
	return t
}

// writeAnywhere is a write token for a file the unit writes whose name the
// guard cannot read at all (a curl write-out format read from a file or
// expanded by the shell): every write row with a pattern table judges it
// as a write to what it protects (pathToken.anywhere; deny-biased).
func writeAnywhere(what string) pathToken {
	w := true
	return pathToken{text: what, write: &w, anywhere: true}
}

// stdStream reports a downloader's output operand that is standard output
// (or, for curl's --stderr, standard error), not a file.
func stdStream(v string) bool { return v == "-" || v == "" }

// downloadWriteTokens returns the write tokens of a downloader unit, empty
// for any other command. PowerShell's bare curl and wget are the web
// cmdlet in Windows PowerShell 5.1 and the program in PowerShell 7, so
// both readings count (psBareCurl).
func downloadWriteTokens(cmd *Command) []pathToken {
	switch cmd.Base {
	case "curl":
		return curlWriteTokens(cmd)
	case "wget", "wget2":
		return wgetWriteTokens(cmd)
	case "aria2c":
		return aria2WriteTokens(cmd)
	case "invoke-webrequest", "invoke-restmethod":
		out := psOutFileTokens(cmd)
		if len(cmd.Argv) > 0 {
			switch canonicalBase(cmd.Argv[0], DialectPosix) {
			case "curl":
				out = append(out, curlWriteTokens(cmd)...)
			case "wget":
				out = append(out, wgetWriteTokens(cmd)...)
			}
		}
		return out
	case "start-bitstransfer":
		return bitsTransferTokens(cmd)
	case "certutil":
		return certutilWriteTokens(cmd)
	case "bitsadmin":
		return bitsadminWriteTokens(cmd)
	case "http", "https", "xh", "xhs":
		return httpieWriteTokens(cmd)
	case "7z", "7za", "7zr", "7zz":
		return sevenZipWriteTokens(cmd)
	case "expand-archive":
		return expandArchiveTokens(cmd)
	}
	if why := shellConfigWrite(cmd); why != "" {
		return []pathToken{writeAnywhere(why)}
	}
	return nil
}

// expandArchiveValued are the parameters Expand-Archive (and the common
// parameters) take a value for: a word after one is its value, not a
// positional operand.
var expandArchiveValued = []struct {
	full   string
	minLen int
}{
	{"path", 1},
	{"literalpath", 1},
	{"lp", 2},
	{"destinationpath", 3},
	{"erroraction", 2},
	{"ea", 2},
	{"errorvariable", 6},
	{"ev", 2},
	{"warningaction", 8},
	{"wa", 2},
	{"warningvariable", 8},
	{"wv", 2},
	{"informationaction", 12},
	{"infa", 4},
	{"informationvariable", 12},
	{"iv", 2},
	{"outvariable", 4},
	{"ov", 2},
	{"outbuffer", 4},
	{"ob", 2},
	{"pipelinevariable", 2},
	{"pv", 2},
	{"progressaction", 2},
	{"proga", 5},
}

// expandArchiveTokens reads PowerShell's Expand-Archive (v1.49.2 lane GUARD
// round 6, review R5-M1(b), the extract half of the P6 ruling): the
// archive's members land under -DestinationPath (any prefix PowerShell can
// bind it by; -De is shared with -Debug, so -Des), else the second
// positional operand, else the current directory (Expand-Archive puts them
// in a folder named after the archive there; the current directory is the
// deny-biased reading), at any depth, as `tar -x -C` is.
func expandArchiveTokens(cmd *Command) []pathToken {
	var out []pathToken
	for _, v := range psParamValues(cmd, "destinationpath", 3) {
		out = append(out, extractInto(v))
	}
	if len(out) > 0 {
		return out
	}
	args := cmd.Args()
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "" || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		name, _, inline := strings.Cut(a, ":")
		if inline {
			continue
		}
		for _, p := range expandArchiveValued {
			if psParamMatches(name, p.full, p.minLen) {
				if p.full == "path" || p.full == "literalpath" || p.full == "lp" {
					pos = append(pos, "")
				}
				i++
				break
			}
		}
	}
	if len(pos) > 1 && pos[1] != "" {
		return []pathToken{extractInto(pos[1])}
	}
	return []pathToken{extractInto(".")}
}

// urlFileName returns the file name a downloader gives a URL: the last
// segment of its path, with no query or fragment (curl, aria2c, certutil)
// and with the query (wget keeps it); a path ending in "/" or empty gives
// dflt. ok is false when the URL carries an expansion, so the guard cannot
// read the name.
func urlFileName(u, dflt string) (names []string, ok bool) {
	if hasExpansion(u) || strings.ContainsAny(u, "`") {
		return nil, false
	}
	rest := u
	if _, after, found := strings.Cut(rest, "://"); found {
		rest = after
	}
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return []string{dflt}, true
	}
	p := rest[i:]
	full := p
	if j := strings.IndexAny(p, "?#"); j >= 0 {
		p = p[:j]
	}
	if j := strings.IndexByte(full, '#'); j >= 0 {
		full = full[:j]
	}
	for _, s := range []string{p, full} {
		n := s[strings.LastIndexAny(s, `/\`)+1:]
		if n == "" {
			n = dflt
		}
		if !containsString(names, n) {
			names = append(names, n)
		}
	}
	return names, true
}

// joinOut returns name under dir, the way a downloader stores a relative
// name under its output directory; an absolute name, or no directory,
// stays as written.
func joinOut(dir, name string) string {
	if dir == "" || dir == "." || path.IsAbs(name) || (len(name) > 1 && name[1] == ':') || strings.HasPrefix(name, "~") {
		return name
	}
	return strings.TrimRight(dir, `/\`) + "/" + name
}

// curlWriteTokens reads a curl unit's output files (curlOptions):
// -o/--output (under --output-dir, which curl 7.73 and later applies to
// it), -O/--remote-name and --remote-name-all, each URL's file name
// (urlFileName, every URL a glob gives), -J/--remote-header-name (the
// server names the file: the directory is the token), and the files curl
// writes on the side (-D/--dump-header, -c/--cookie-jar, --trace,
// --trace-ascii, --stderr, --etag-save, --hsts, --alt-svc, --libcurl,
// --ssl-sessions), and the files its write-out format names
// (curlWriteOutTokens). An
// -o value with a #N template is expanded with every glob alternative of
// the unit's URLs; when the guard cannot expand it, the template's
// directory is the token, deep (an alternative may hold "/" or "..").
// A unit that reads a config file the agent can write writes anywhere
// (curlConfigWrite).
func curlWriteTokens(cmd *Command) []pathToken {
	var w curlWrites
	if why := curlConfigWrite(cmd); why != "" {
		w.out = append(w.out, writeAnywhere(why))
	}
	for _, opt := range curlOptions(cmd) {
		if !curlWriteOptionNames[opt.name] || !opt.hasVal {
			w.option(cmd, opt)
			continue
		}
		if opt.expand && strings.Contains(opt.val, "{{") && opt.name != "-w" && opt.name != "write-out" {
			filled, ok := curlFillVariables(cmd, opt.val)
			if !ok {
				w.out = append(w.out, writeAnywhere("curl --expand-"+opt.name+" "+opt.val+", a --variable the guard cannot fill"))
				continue
			}
			for _, v := range filled {
				o := opt
				o.val = v
				w.option(cmd, o)
			}
			continue
		}
		w.option(cmd, opt)
	}
	out, dir, remote, header := w.out, w.dir, w.remote, w.header
	urls := curlOutputURLs(cmd)
	for _, o := range w.outputs {
		if !strings.Contains(o.text, "#") {
			out = append(out, writeTo(joinOut(dir, o.text)), writeTo(o.text))
			continue
		}
		names, ok := curlTemplateNames(o.text, urls)
		if !ok {
			out = append(out, writeInto(joinOut(dir, templateDir(o.text)), true))
			continue
		}
		for _, n := range names {
			out = append(out, writeTo(joinOut(dir, n)))
		}
	}
	if dir != "" {
		out = append(out, writeInto(dir, false))
	}
	if !remote {
		return out
	}
	into := dir
	if into == "" {
		into = "."
	}
	if header {
		return append(out, writeInto(into, false))
	}
	for _, u := range urls.all {
		names, ok := urlFileName(u, "curl_response")
		if !ok {
			return append(out, writeInto(into, false))
		}
		for _, n := range names {
			out = append(out, writeTo(joinOut(dir, n)))
		}
	}
	if !urls.read {
		out = append(out, writeInto(into, false))
	}
	return out
}

// curlConfigWrite returns why a curl unit may write any file through a
// config file the agent can write (v1.49.2 lane GUARD round 6, review
// R5-S1), "" when it reads none: a config file sets any option, so its
// `output = FILE` or `write-out = "%output{FILE}"` writes a file the unit's
// own words never name (curl docs/cmdline-opts/config.md). The unit reads
// one through -K/--config FILE (any FILE but the null device; -q does not
// turn that off), or, unless its first argument is -q or --disable (no
// default config, curlEnvConfig), through its default .curlrc when its
// own environment or an assignment elsewhere on the line points CURL_HOME,
// XDG_CONFIG_HOME, HOME, APPDATA or USERPROFILE at a directory the agent
// may have written (curlLineConfig). Deny-biased: the guard does not read
// the file, which the agent may have written earlier on the line or in an
// earlier call.
func curlConfigWrite(cmd *Command) string {
	for _, o := range curlOptions(cmd) {
		if o.name == "config" && o.hasVal && !nullDevice(o.val) {
			return "curl --config " + o.val + ", a config file that may set output or write-out"
		}
	}
	if curlEnvConfig(cmd) {
		return "curl with a config directory set on it, a default config file that may set output or write-out"
	}
	if curlLineConfig(cmd) {
		return "curl after a config directory set on the line, a default config file that may set output or write-out"
	}
	return ""
}

// nullDevice reports a file name that is the null device on POSIX or
// Windows (/dev/null, NUL, NUL:).
func nullDevice(v string) bool {
	switch strings.ToLower(v) {
	case "/dev/null", "nul", "nul:":
		return true
	}
	return false
}

// curlLineConfig reports an assignment on cmd's line, or on a line it is
// nested in, to one of the names clientConfigEnv lists for curl, unless
// cmd's first argument is -q or --disable: a bare or exported POSIX
// assignment, a declaration (`export CURL_HOME=.`), cmd's `set`, and
// PowerShell's environment setters (`$env:CURL_HOME = '.'`; a plain
// PowerShell variable such as `$appdata = ...` does not reach curl's
// environment and does not count). Deny-biased: an assignment after the
// unit counts, and a bare POSIX one counts whether or not it is exported.
// A prefix assignment on another unit does not (it is that unit's own
// environment), except the prefix environment of the shell or wrapper a
// nested line runs in (`CURL_HOME=. bash -c 'curl URL'`: the child inherits
// it, V1492-GUARD-54). A sourced file or code an eval runs from an
// expansion is read as setting every name (V1492-GUARD-40).
func curlLineConfig(cmd *Command) bool {
	if args := cmd.Args(); len(args) > 0 && (strings.HasPrefix(args[0], "-q") || args[0] == "--disable") {
		return false
	}
	for s := cmd.seq; s != nil; s = s.parent {
		if s.assignsCurlConfig() || wrapperEnvNames(s, clientConfigEnv["curl"]) {
			return true
		}
	}
	return false
}

// wrapperEnvNames reports a nested line whose wrapper unit (the shell or
// runner at its position in the enclosing line) carries, in its own prefix
// environment, a name of names: the nested commands inherit it.
func wrapperEnvNames(s *unitSeq, names map[string]bool) bool {
	if s.parent == nil || s.parentPos < 0 || s.parentPos >= len(s.parent.steps) {
		return false
	}
	return envNamesAny(s.parent.steps[s.parentPos].env, names)
}

// envNamesAny reports a NAME=value assignment among env whose name is one
// of names.
func envNamesAny(env []string, names map[string]bool) bool {
	for _, e := range env {
		if n, _, ok := strings.Cut(e, "="); ok && names[n] {
			return true
		}
	}
	return false
}

// lineAssignsConfig reports, for a client other than curl (whose reading
// is cached, assignsCurlConfig), a step of cmd's line or an enclosing one
// that assigns one of names, or a wrapper environment that does
// (curlLineConfig's reading).
func lineAssignsConfig(cmd *Command, names map[string]bool) bool {
	for s := cmd.seq; s != nil; s = s.parent {
		if stepsAssignConfig(s.steps, names) || wrapperEnvNames(s, names) {
			return true
		}
	}
	return false
}

// wgetConfigWrite is curlConfigWrite for wget (V1492-GUARD-40): a
// --config FILE (any prefix of it wget accepts) other than the null
// device, or, unless --no-config is given, WGETRC, SYSTEM_WGETRC or HOME
// set on the unit or the line, reads a wgetrc file that may set
// output_document or dir_prefix.
func wgetConfigWrite(cmd *Command) string {
	args := cmd.Args()
	noConfig := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, val, hasVal := strings.Cut(a, "=")
		if abbreviates(name, "--config", len("--conf")) {
			if !hasVal && i+1 < len(args) {
				val, hasVal = args[i+1], true
				i++
			}
			if hasVal && !nullDevice(val) {
				return "wget --config " + val + ", a wgetrc file that may set an output"
			}
		}
		if abbreviates(name, "--no-config", len("--no-c")) {
			noConfig = true
		}
	}
	if noConfig {
		return ""
	}
	if envConfigSet(cmd) || lineAssignsConfig(cmd, clientConfigEnv["wget"]) {
		return "wget after its config file's location was set, a wgetrc file that may set an output"
	}
	return ""
}

// abbreviates reports whether name is an abbreviation of the long option
// full at least min bytes long, as getopt_long accepts one.
func abbreviates(name, full string, min int) bool {
	return len(name) >= min && strings.HasPrefix(full, name)
}

// aria2ConfigWrite is curlConfigWrite for aria2c (V1492-GUARD-40): a
// --conf-path FILE other than the null device, or, unless --no-conf is
// given, HOME or XDG_CONFIG_HOME set on the unit or the line (its default
// aria2.conf), reads a config file that may set dir or out.
func aria2ConfigWrite(cmd *Command) string {
	args := cmd.Args()
	noConf := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, val, hasVal := strings.Cut(a, "=")
		if abbreviates(name, "--conf-path", len("--conf")) {
			if !hasVal && i+1 < len(args) {
				val, hasVal = args[i+1], true
				i++
			}
			if hasVal && !nullDevice(val) {
				return "aria2c --conf-path " + val + ", a config file that may set dir or out"
			}
		}
		if name == "--no-conf" || name == "--no-conf=true" {
			noConf = true
		}
	}
	if noConf {
		return ""
	}
	names := clientConfigEnv["aria2c"]
	if envNamesAny(cmd.Env, names) || lineAssignsConfig(cmd, names) {
		return "aria2c after its config file's location was set, an aria2.conf that may set dir or out"
	}
	return ""
}

// shellConfigWrite reports a shell that runs a script file or its standard
// input with a download client's config location in its own environment
// (`CURL_HOME=. sh x.sh`, V1492-GUARD-54): the script may run that client,
// whose config file then sets an output. Deny-biased: the script is not
// read. A -c line is read instead (its units inherit the environment,
// curlLineConfig).
func shellConfigWrite(cmd *Command) string {
	if !posixShellBases[cmd.Base] || len(cmd.Env) == 0 {
		return ""
	}
	if _, ok := dashCPayload(cmd.Argv); ok {
		return ""
	}
	for _, client := range []string{"curl", "wget", "aria2c"} {
		if envNamesAny(cmd.Env, clientConfigEnv[client]) {
			return cmd.Base + " with a download client's config location in its environment, a script that may download through a planted config file"
		}
	}
	return ""
}

// assignsCurlConfig reports whether one of the line's own steps assigns a
// name clientConfigEnv lists for curl (curlLineConfig). It is read once per
// line: every curl unit of a line asks, so a line of many curls would
// otherwise scan its steps once for each.
func (s *unitSeq) assignsCurlConfig() bool {
	s.varsMu.Lock()
	defer s.varsMu.Unlock()
	if !s.curlCfgDone {
		s.curlCfg, s.curlCfgDone = stepsAssignCurlConfig(s.steps), true
	}
	return s.curlCfg
}

// stepsAssignCurlConfig reports a step that assigns a name clientConfigEnv
// lists for curl: a unit of assignments, or a command's declarations other
// than its own environment (a prefix assignment is that unit's own).
func stepsAssignCurlConfig(steps []seqStep) bool {
	return stepsAssignConfig(steps, clientConfigEnv["curl"])
}

// stepsAssignConfig reports a step that assigns one of names (as
// stepsAssignCurlConfig reads curl's), or runs code the guard does not read
// that may set any name (seqStep.unreadEnv, V1492-GUARD-40).
func stepsAssignConfig(steps []seqStep, names map[string]bool) bool {
	named := func(kv string, d Dialect) bool {
		n, _, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		env, isEnv := strings.CutPrefix(strings.ToLower(n), "env:")
		if d == DialectPowerShell && !isEnv {
			return false
		}
		return names[strings.ToUpper(env)]
	}
	for _, st := range steps {
		if st.unreadEnv {
			return true
		}
		for _, a := range st.assigns {
			if named(a, st.dialect) {
				return true
			}
		}
		decls := st.decls
		if n := len(st.env); n <= len(decls) {
			decls = decls[:len(decls)-n]
		}
		for _, a := range decls {
			if named(a, st.dialect) {
				return true
			}
		}
	}
	return false
}

// curlWriteOptionNames are the curl options whose value names a file the
// unit writes, or the directory its output goes to (curlWrites.option).
var curlWriteOptionNames = map[string]bool{
	"-o": true, "output": true, "output-dir": true,
	"-D": true, "dump-header": true, "-c": true, "cookie-jar": true,
	"trace": true, "trace-ascii": true, "stderr": true, "etag-save": true,
	"hsts": true, "alt-svc": true, "libcurl": true, "ssl-sessions": true,
	"-w": true, "write-out": true,
}

// curlWrites gathers what curlWriteTokens reads of a curl unit's options:
// the write tokens so far, the -o values (expanded with --output-dir once
// every option is read), the --output-dir, and whether -O or -J is given.
type curlWrites struct {
	out, outputs   []pathToken
	dir            string
	remote, header bool
}

// option reads one curl option into w.
func (w *curlWrites) option(cmd *Command, o curlOption) {
	switch o.name {
	case "-o", "output":
		if o.hasVal && !stdStream(o.val) {
			w.outputs = append(w.outputs, pathToken{text: o.val})
		}
	case "output-dir":
		if o.hasVal {
			w.dir = o.val
		}
	case "-O", "remote-name", "remote-name-all":
		w.remote = true
	case "-J", "remote-header-name":
		w.header = true
	case "-D", "dump-header", "-c", "cookie-jar", "trace", "trace-ascii", "stderr", "etag-save", "hsts", "alt-svc", "libcurl", "ssl-sessions":
		if o.hasVal && !stdStream(o.val) && o.val != "%" {
			w.out = append(w.out, writeTo(o.val))
		}
	case "-w", "write-out":
		if o.hasVal {
			w.out = append(w.out, curlWriteOutTokens(cmd, o)...)
		}
	}
}

// maxCurlFilled bounds the values curlFillVariables gives for one option
// (a variable set more than once gives each of its contents).
const maxCurlFilled = 16

// curlFillVariables fills the {{name}} references of an --expand- option's
// value with the unit's --variable contents (v1.49.2 lane GUARD round 6,
// review R5-M1 and N-R5-3), the way curl's varexpand does (src/var.c,
// docs/cmdline-opts/variable.md): {{name}} is the variable's content and
// {{name:trim}} its content trimmed, so `--variable
// f=$HOME/.claude/settings.json --expand-output '{{f}}'` writes the settings
// file; a backslash before {{ keeps the braces as written, and a reference
// whose name is not letters, digits and underscores stays as written. A
// variable set more than once gives each of its contents (a superset of what
// curl writes). ok is false, and the caller reads the value as naming any
// file (deny-biased), when the guard cannot fill a reference: a name the
// line does not set (the default curlrc may set it), one set from a file or
// standard input (`name@file`, `name@-`), one an --expand-variable builds,
// one imported from the environment other than HOME (`%HOME` reads as the
// home spelling $HOME), a function other than trim (json, url, b64 and
// 64dec change the text), or more than maxCurlFilled values.
func curlFillVariables(cmd *Command, v string) ([]string, bool) {
	vars := curlVariableValues(cmd)
	vals := []string{""}
	add := func(text string) {
		for k := range vals {
			vals[k] += text
		}
	}
	for rest := v; ; {
		i := strings.Index(rest, "{{")
		if i < 0 {
			add(rest)
			return vals, true
		}
		if i > 0 && rest[i-1] == '\\' {
			add(rest[:i-1] + "{{")
			rest = rest[i+2:]
			continue
		}
		end := strings.Index(rest[i+2:], "}}")
		if end < 0 {
			add(rest)
			return vals, true
		}
		ref := rest[i+2 : i+2+end]
		name, fns, _ := strings.Cut(ref, ":")
		if !curlVariableName(name) {
			add(rest[:i+2+end+2])
			rest = rest[i+2+end+2:]
			continue
		}
		if fns != "" && strings.Trim(strings.ReplaceAll(fns, "trim", ""), ":") != "" {
			return nil, false
		}
		contents := vars[name]
		if contents == nil || len(vals)*len(contents) > maxCurlFilled {
			return nil, false
		}
		var next []string
		for _, pre := range vals {
			for _, c := range contents {
				if fns != "" {
					c = strings.TrimSpace(c)
				}
				next = append(next, pre+rest[:i]+c)
			}
		}
		vals = next
		rest = rest[i+2+end+2:]
	}
}

// curlVariableName reports a name curl's varexpand accepts: one or more
// letters, digits or underscores.
func curlVariableName(n string) bool {
	if n == "" {
		return false
	}
	for _, r := range n {
		if r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// curlVariableValues returns each variable a curl unit sets with the
// contents the guard reads for it: `name=content` its content, `%HOME`
// (with or without a default) the home spelling $HOME and the default; a
// variable whose content the guard cannot read (curlVariableUnseen, an
// imported variable other than HOME, a value a command substitution was
// stripped from) maps to nil.
func curlVariableValues(cmd *Command) map[string][]string {
	vars := map[string][]string{}
	for _, o := range curlOptions(cmd) {
		if o.name != "variable" || !o.hasVal {
			continue
		}
		v := o.val
		if imported, ok := strings.CutPrefix(v, "%"); ok {
			name, dflt, hasDflt := strings.Cut(imported, "=")
			if at := strings.IndexByte(name, '@'); at >= 0 {
				vars[name[:at]] = nil
				continue
			}
			if name != "HOME" {
				vars[name] = nil
				continue
			}
			if c, seen := vars[name]; !seen || c != nil {
				vars[name] = append(vars[name], "$HOME")
				if hasDflt {
					vars[name] = append(vars[name], dflt)
				}
			}
			continue
		}
		i := strings.IndexAny(v, "=@")
		if i < 0 {
			continue
		}
		name := v[:i]
		if curlVariableUnseen(o) || (o.arg > 0 && cmd.argLostSub(o.arg)) {
			vars[name] = nil
			continue
		}
		if c, seen := vars[name]; !seen || c != nil {
			vars[name] = append(vars[name], v[i+1:])
		}
	}
	return vars
}

// curlWriteOutTokens reads the files a curl write-out format writes (round
// 5, review R4-M1): from curl 8.3, %output{FILE} sends the rest of the
// output to FILE and %output{>>FILE} appends to it (tool_writeout.c: the
// name runs to the first "}", opened with fopen, no "~" expansion), so
// `-w '%output{/home/me/.claude/settings.json}{}'` replaces the file with
// text the agent chose; a "~" spelling is read as the home directory too
// (deny-biased). Every %output{ in the value is read, a %% or a backslash in
// front of it included (a superset of what curl writes). A format the guard
// cannot read may name any file, deny-biased (writeAnywhere): one read from
// a file or standard input (`-w @fmt`, `-w @-`), one the shell expands
// (shellExpansions over the value, literal characters excepted) or a
// substitution was stripped out of (Command.argLostSub), and an
// --expand-write-out value naming a --variable ({{name}}).
func curlWriteOutTokens(cmd *Command, o curlOption) []pathToken {
	what := "curl write-out " + o.val
	if strings.HasPrefix(o.val, "@") {
		return []pathToken{writeAnywhere(what + ", a format read from a file")}
	}
	if o.arg > 0 && cmd.argLostSub(o.arg) {
		return []pathToken{writeAnywhere(what + ", a format a command substitution writes")}
	}
	if o.arg > 0 && o.arg < len(cmd.Argv) {
		op := cmd.operandAt(o.arg, o.val, o.off)
		if len(shellExpansions(o.val, op.lit, cmd.Dialect)) > 0 {
			return []pathToken{writeAnywhere(what + ", a format the shell expands")}
		}
	} else if hasExpansion(o.val) {
		return []pathToken{writeAnywhere(what + ", a format the shell expands")}
	}
	if o.expand && strings.Contains(o.val, "{{") {
		filled, ok := curlFillVariables(cmd, o.val)
		if !ok {
			return []pathToken{writeAnywhere(what + ", a format that names a --variable the guard cannot fill")}
		}
		var out []pathToken
		for _, f := range filled {
			if strings.ContainsAny(f, "$`") {
				return []pathToken{writeAnywhere(what + ", a format a --variable fills with text the shell expands")}
			}
			out = append(out, curlOutputNames(f)...)
		}
		return out
	}
	return curlOutputNames(o.val)
}

// curlOutputNames returns a write token for each file a write-out format
// names in %output{FILE} or %output{>>FILE}.
func curlOutputNames(format string) []pathToken {
	var out []pathToken
	for rest := format; ; {
		i := strings.Index(rest, "%output{")
		if i < 0 {
			return out
		}
		rest = rest[i+len("%output{"):]
		name := strings.TrimPrefix(rest, ">>")
		end := strings.IndexByte(name, '}')
		if end < 0 {
			return out
		}
		if end > 0 {
			out = append(out, writeTo(name[:end]))
		}
		rest = name[end+1:]
	}
}

// curlURLSet is what curlOutputURLs reads of a curl unit's URLs: every URL
// a glob gives (all), each glob's alternatives (alts), and read, false
// when the guard cannot expand one (an expansion, a glob past its bound).
type curlURLSet struct {
	all  []string
	alts [][]string
	read bool
}

// curlOutputURLs reads a curl unit's URL operands (curlURLOperands) with
// curl's globbing (curlGlob) unless --globoff turns it off.
func curlOutputURLs(cmd *Command) curlURLSet {
	set := curlURLSet{read: true}
	globs := curlGlobsOn(cmd)
	for u := range curlURLOperands(cmd) {
		if hasExpansion(u) || strings.ContainsAny(u, "`") || strings.Contains(u, "{{") {
			set.read = false
			continue
		}
		if !globs {
			set.all = append(set.all, u)
			continue
		}
		urls, first, over, ok := curlGlob(u)
		switch {
		case !ok || over:
			set.read = false
		case first < 0 && len(urls) == 0:
			set.all = append(set.all, u)
		default:
			set.all = append(set.all, urls...)
			if parts, _, ok := curlGlobParts(u); ok {
				for _, p := range parts {
					set.alts = append(set.alts, p)
				}
			}
		}
	}
	return set
}

// curlTemplateNames expands an -o template's #N with every alternative of
// every part of the unit's globbed URLs (a superset of what curl writes:
// the guard does not pair #N with its glob), bounded by maxCurlGlobURLs.
func curlTemplateNames(tmpl string, urls curlURLSet) ([]string, bool) {
	if !urls.read {
		return nil, false
	}
	var alts []string
	for _, p := range urls.alts {
		alts = append(alts, p...)
	}
	names := []string{tmpl}
	for {
		i := templateRef(names[0])
		if i < 0 {
			return names, true
		}
		var next []string
		for _, n := range names {
			j := templateRef(n)
			k := j + 1
			for k < len(n) && n[k] >= '0' && n[k] <= '9' {
				k++
			}
			for _, a := range alts {
				next = append(next, n[:j]+a+n[k:])
			}
			if len(alts) == 0 {
				next = append(next, n[:j]+n[k:])
			}
		}
		if len(next) > maxCurlGlobURLs {
			return nil, false
		}
		names = next
	}
}

// templateRef returns the index of the first #N in s (a # followed by a
// digit), or -1.
func templateRef(s string) int {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '#' && s[i+1] >= '0' && s[i+1] <= '9' {
			return i
		}
	}
	return -1
}

// templateDir returns the directory part of an output template before its
// first #N: what is literal of the path curl writes.
func templateDir(tmpl string) string {
	lit := tmpl
	if i := templateRef(tmpl); i >= 0 {
		lit = tmpl[:i]
	}
	if j := strings.LastIndexAny(lit, `/\`); j >= 0 {
		if j == 0 {
			return "/"
		}
		return lit[:j]
	}
	return "."
}

// wgetWriteOptions are wget's options that name what it writes, each with
// the shortest prefix this reader takes for it (deny-biased: a shorter
// prefix getopt would refuse as ambiguous is read as the option too).
var wgetWriteOptions = []struct{ long, minPrefix string }{
	{long: "--output-document", minPrefix: "--output-d"},
	{long: "--output-file", minPrefix: "--output-f"},
	{long: "--append-output", minPrefix: "--ap"},
	{long: "--directory-prefix", minPrefix: "--di"},
	{long: "--save-cookies", minPrefix: "--save-c"},
	{long: "--warc-file", minPrefix: "--warc-f"},
	{long: "--default-page", minPrefix: "--def"},
	{long: "--input-file", minPrefix: "--inp"},
}

// wgetNameSwitches are wget's switches after which the guard cannot read
// the names it writes: the server names them (content-disposition,
// trust-server-names), or they are many, under subdirectories
// (recursive, mirror, page-requisites, force-directories); deep is the
// second set. Each with the shortest prefix this reader takes, plus its
// short letter and its wgetrc command (-e).
var wgetNameSwitches = []struct {
	long, minPrefix, rc string
	short               byte
	deep                bool
}{
	{long: "--content-disposition", minPrefix: "--content-d", rc: "contentdisposition"},
	{long: "--trust-server-names", minPrefix: "--tru", rc: "trustservernames"},
	{long: "--recursive", minPrefix: "--rec", rc: "recursive", short: 'r', deep: true},
	{long: "--mirror", minPrefix: "--mi", rc: "mirror", short: 'm', deep: true},
	{long: "--page-requisites", minPrefix: "--pag", rc: "pagerequisites", short: 'p', deep: true},
	{long: "--force-directories", minPrefix: "--force-d", rc: "dirstruct", short: 'x', deep: true},
}

// wgetRCOptions maps the wgetrc commands (-e, wgetrcCommand's names) that
// name what wget writes to the option each one sets.
var wgetRCOptions = map[string]string{
	"outputdocument": "--output-document", "logfile": "--output-file", "savecookies": "--save-cookies",
	"warcfile": "--warc-file", "dirprefix": "--directory-prefix", "defaultpage": "--default-page",
	"inputfile": "--input-file",
}

// wgetWrites is what wgetWriteTokens has read of a wget unit so far.
type wgetWrites struct {
	out                     []pathToken
	dir, page               string
	document, unnamed, deep bool
}

// option records one valued option (its long name, or "-" and its short
// letter) and its value.
func (w *wgetWrites) option(long, val string) {
	switch long {
	case "--output-document", "-O":
		if !stdStream(val) {
			w.out = append(w.out, writeTo(val))
		}
		w.document = true
	case "--output-file", "-o", "--append-output", "-a", "--save-cookies":
		if !stdStream(val) {
			w.out = append(w.out, writeTo(val))
		}
	case "--warc-file":
		w.out = append(w.out, writeTo(val), writeTo(val+".warc.gz"), writeTo(val+".warc"))
	case "--directory-prefix", "-P":
		w.dir = val
	case "--default-page":
		w.page = val
	case "--input-file", "-i":
		w.unnamed, w.deep = true, true
	}
}

// command records one wgetrc command given with -e.
func (w *wgetWrites) command(text string) {
	n, v, ok := wgetrcCommand(text)
	if !ok {
		return
	}
	if long, ok := wgetRCOptions[n]; ok {
		w.option(long, v)
	}
	off := strings.EqualFold(v, "off") || strings.EqualFold(v, "no") || v == "0"
	for _, s := range wgetNameSwitches {
		if n == s.rc && !off {
			w.unnamed, w.deep = true, w.deep || s.deep
		}
	}
}

// wgetWriteTokens reads a wget unit's output files: -O/--output-document
// (one file for every URL), else each URL's file name (urlFileName, the
// query kept, index.html for a directory URL or --default-page) under
// -P/--directory-prefix; the log files (-o, -a), --save-cookies and
// --warc-file; the same set as wgetrc commands given with -e. After a
// wgetNameSwitches switch, or with -i/--input-file (URLs from a file), the
// directory is the token.
func wgetWriteTokens(cmd *Command) []pathToken {
	args := cmd.Args()
	w := &wgetWrites{page: "index.html"}
	if why := wgetConfigWrite(cmd); why != "" {
		w.out = append(w.out, writeAnywhere(why))
	}
	for _, o := range wgetWriteOptionsOf(args) {
		if o.long == wgetExecute {
			w.command(o.val)
		} else {
			w.option(o.long, o.val)
		}
	}
	for _, s := range wgetNameSwitches {
		if wgetHasSwitch(args, s.long, s.minPrefix, s.short) {
			w.unnamed, w.deep = true, w.deep || s.deep
		}
	}
	into := w.dir
	if into == "" {
		into = "."
	}
	out := w.out
	if w.dir != "" {
		out = append(out, writeInto(w.dir, w.deep))
	}
	switch {
	case w.document && !w.deep:
		return out
	case w.unnamed:
		return append(out, writeInto(into, w.deep))
	}
	spec := posixHostSpecs["wget"]
	for _, u := range getoptOperands(args, spec.shortValued, spec.longValued) {
		names, ok := urlFileName(u, w.page)
		if !ok {
			return append(out, writeInto(into, false))
		}
		for _, n := range names {
			out = append(out, writeTo(joinOut(w.dir, n)))
		}
	}
	return out
}

// wgetWriteOptionsOf is wgetOptions with wgetWriteOptions' prefixes read
// as well: the options of a wget unit that take a value.
func wgetWriteOptionsOf(args []string) []wgetOption {
	out := wgetOptions(args)
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			break
		}
		if !strings.HasPrefix(t, "--") {
			continue
		}
		name, val, hasEq := strings.Cut(t, "=")
		for _, o := range wgetWriteOptions {
			if len(name) < len(o.minPrefix) || !strings.HasPrefix(o.long, name) || name == o.long {
				continue
			}
			if !hasEq && i+1 < len(args) {
				val = args[i+1]
			}
			out = append(out, wgetOption{long: o.long, val: val})
		}
	}
	return out
}

// wgetHasSwitch reports a wget switch on the line: by its long name or a
// prefix of it at least minPrefix long (with no --no- before it), or by
// its short letter in a cluster before the cluster's first valued letter.
func wgetHasSwitch(args []string, long, minPrefix string, short byte) bool {
	valued := posixHostSpecs["wget"].shortValued
	for _, t := range args {
		if t == "--" {
			return false
		}
		if strings.HasPrefix(t, "--") {
			name, _, _ := strings.Cut(t, "=")
			if len(name) >= len(minPrefix) && strings.HasPrefix(long, name) {
				return true
			}
			continue
		}
		if short == 0 || len(t) < 2 || t[0] != '-' {
			continue
		}
		for k := 1; k < len(t); k++ {
			if t[k] == short {
				return true
			}
			if strings.IndexByte(valued, t[k]) >= 0 {
				break
			}
		}
	}
	return false
}

// getoptOperands returns the operands of a getopt-style argument list: an
// argument that is not an option, not a valued option's value (a short
// cluster ends at its first letter in shortValued; a long option in
// longValued with no "=" takes the next word), and every argument after
// "--". An option it does not know takes no value (deny-biased: its value
// is read as one more operand).
func getoptOperands(args []string, shortValued string, longValued map[string]bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			return append(out, args[i+1:]...)
		}
		if len(t) < 2 || t[0] != '-' {
			out = append(out, t)
			continue
		}
		if strings.HasPrefix(t, "--") {
			if name, _, hasEq := strings.Cut(t, "="); !hasEq && longValued[name] {
				i++
			}
			continue
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(shortValued, t[k]) >= 0 {
				if k == len(t)-1 {
					i++
				}
				break
			}
		}
	}
	return out
}

// aria2Valued is the reader's set of aria2c's short options that take a
// value, and aria2Long the long ones it reads.
var (
	aria2Valued = "dolisxkjTMUtmu"
	aria2Long   = map[string]bool{
		"--dir": true, "--out": true, "--log": true, "--save-session": true, "--input-file": true,
		"--torrent-file": true, "--metalink-file": true, "--conf-path": true,
	}
)

// aria2WriteTokens reads an aria2c unit's output files: -o/--out under
// -d/--dir, the log (-l/--log) and --save-session. The directory itself is
// always a deep token: without -o the server names the file, and a URL
// that serves a torrent or a metalink is followed by default (its files,
// in subdirectories, land under the directory). A long option is read by
// any prefix of it at least four letters long (aria2 takes an unambiguous
// prefix; deny-biased).
func aria2WriteTokens(cmd *Command) []pathToken {
	args := cmd.Args()
	dir := "."
	var outs, out []pathToken
	if why := aria2ConfigWrite(cmd); why != "" {
		out = append(out, writeAnywhere(why))
	}
	set := func(long, val string) {
		switch long {
		case "--dir", "-d":
			dir = val
		case "--out", "-o":
			outs = append(outs, pathToken{text: val})
		case "--log", "-l", "--save-session":
			if !stdStream(val) {
				out = append(out, writeTo(val))
			}
		}
	}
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
			for long := range aria2Long {
				if name == long || (len(name) >= 4 && strings.HasPrefix(long, name)) {
					if !hasEq && i+1 < len(args) {
						val = args[i+1]
					}
					set(long, val)
				}
			}
			if !hasEq && aria2LongValued(name) {
				i++
			}
			continue
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(aria2Valued, t[k]) < 0 {
				continue
			}
			v := t[k+1:]
			if v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			set("-"+string(t[k]), v)
			break
		}
	}
	for _, o := range outs {
		out = append(out, writeTo(joinOut(dir, o.text)))
	}
	return append(out, writeInto(dir, true))
}

// aria2LongValued reports a long aria2c option (or a prefix of one) the
// reader knows takes a value.
func aria2LongValued(name string) bool {
	for long := range aria2Long {
		if name == long || (len(name) >= 4 && strings.HasPrefix(long, name)) {
			return true
		}
	}
	return false
}

// psOutFileTokens reads Invoke-WebRequest's and Invoke-RestMethod's
// -OutFile (any prefix PowerShell could bind, deny-biased down to -O):
// the file, and the directory too, since PowerShell 7.4 writes a
// server-named file into a directory given there.
func psOutFileTokens(cmd *Command) []pathToken {
	var out []pathToken
	for _, v := range psParamValues(cmd, "outfile", 1) {
		out = append(out, writeTo(v), writeInto(v, false))
	}
	return out
}

// psParamValues returns every value of a PowerShell parameter on the line
// (psParamMatches with minLen): an inline `-Name:value` or the next word.
func psParamValues(cmd *Command, full string, minLen int) []string {
	args := cmd.Args()
	var out []string
	for i, a := range args {
		name, inline, hasInline := strings.Cut(a, ":")
		if !psParamMatches(name, full, minLen) {
			continue
		}
		switch {
		case hasInline:
			out = append(out, inline)
		case i+1 < len(args):
			out = append(out, args[i+1])
		}
	}
	return out
}

// bitsTransferTokens reads Start-BitsTransfer: -Destination (any prefix
// PowerShell could bind) and, deny-biased, every argument that is not a
// parameter name, since Source and Destination bind by position and the
// guard does not read which other parameters take a value. A destination
// may be a directory, the file named after the source: both are tokens.
func bitsTransferTokens(cmd *Command) []pathToken {
	var out []pathToken
	vals := psParamValues(cmd, "destination", 1)
	for _, a := range cmd.Args() {
		if len(a) > 0 && a[0] != '-' {
			vals = append(vals, a)
		}
	}
	for _, v := range vals {
		out = append(out, writeTo(v), writeInto(v, false))
	}
	return out
}

// winSwitch reports a Windows tool's switch: "-x" or "/x", the "/" form
// only when it holds no other separator (a path is not a switch).
func winSwitch(a string) bool {
	if len(a) < 2 {
		return false
	}
	if a[0] == '-' {
		return true
	}
	return a[0] == '/' && !strings.ContainsAny(a[1:], `/\.:`)
}

// certutilWriteTokens reads certutil's file-writing verbs (-urlcache,
// -decode, -encode, -decodehex, -encodehex, either switch spelling, any
// case): the last operand is the file written; -urlcache with only the
// URL writes the URL's file name in the current directory.
func certutilWriteTokens(cmd *Command) []pathToken {
	verb := false
	var ops []string
	for _, a := range cmd.Args() {
		if winSwitch(a) {
			switch strings.ToLower(a[1:]) {
			case "urlcache", "decode", "encode", "decodehex", "encodehex":
				verb = true
			}
			continue
		}
		ops = append(ops, a)
	}
	if !verb || len(ops) == 0 {
		return nil
	}
	if len(ops) >= 2 {
		last := ops[len(ops)-1]
		return []pathToken{writeTo(last), writeInto(last, false)}
	}
	names, ok := urlFileName(ops[0], "")
	if !ok {
		return []pathToken{writeInto(".", false)}
	}
	var out []pathToken
	for _, n := range names {
		if n != "" {
			out = append(out, writeTo(n))
		}
	}
	return out
}

// bitsadminWriteTokens reads bitsadmin /transfer and /addfile: each
// operand after a URL is the local file it is saved to.
func bitsadminWriteTokens(cmd *Command) []pathToken {
	args := cmd.Args()
	var out []pathToken
	for i := 0; i+1 < len(args); i++ {
		if strings.Contains(args[i], "://") && !winSwitch(args[i+1]) {
			out = append(out, writeTo(args[i+1]))
		}
	}
	return out
}

// httpieWriteTokens reads HTTPie's and xh's -o/--output (the file the
// response is written to) and -d/--download without it (the server or
// the URL names the file, in the current directory).
func httpieWriteTokens(cmd *Command) []pathToken {
	args := cmd.Args()
	var out []pathToken
	download, output := false, false
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			break
		}
		switch {
		case t == "--download":
			download = true
		case t == "--output" && i+1 < len(args):
			out = append(out, writeTo(args[i+1]))
			output = true
			i++
		case strings.HasPrefix(t, "--output="):
			out = append(out, writeTo(strings.TrimPrefix(t, "--output=")))
			output = true
		case len(t) > 1 && t[0] == '-' && t[1] != '-':
			for k := 1; k < len(t); k++ {
				if t[k] == 'd' {
					download = true
				}
				if t[k] == 'o' {
					v := t[k+1:]
					if v == "" && i+1 < len(args) {
						i++
						v = args[i]
					}
					out = append(out, writeTo(v))
					output = true
					break
				}
			}
		}
	}
	if download && !output {
		out = append(out, writeInto(".", false))
	}
	return out
}

// sevenZipWriteTokens reads 7-Zip's extract commands (x, e): the -o
// output directory (written with no space: -oDIR), else the current
// directory, a deep token either way.
func sevenZipWriteTokens(cmd *Command) []pathToken {
	args := cmd.Args()
	if len(args) == 0 || (args[0] != "x" && args[0] != "e") {
		return nil
	}
	for _, a := range args[1:] {
		if d, ok := strings.CutPrefix(a, "-o"); ok && d != "" {
			return []pathToken{extractInto(d)}
		}
	}
	return []pathToken{extractInto(".")}
}
