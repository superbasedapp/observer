package policy

import "strings"

// The matchers of the R-165 rows for an agent's write of an HTTP client's
// default config file (lane F-GUARDBODY, v1.49.1, ledger SELFAPPR-BODY-1);
// the rows themselves are in selfApprovalRules, beside every other R-165
// row (one rule id, one file: TestGuardRuleIDsAreAllocatedOnce).
//
// curl reads a default config file before every run unless -q/--disable is
// its first argument (curl docs/cmdline-opts/config.md, disable.md):
// $CURL_HOME/.curlrc, $XDG_CONFIG_HOME/curlrc, ~/.curlrc and on Windows
// %USERPROFILE% and %APPDATA% and the executable's directory, under the
// names .curlrc and _curlrc. GNU Wget reads the system wgetrc, then
// $WGETRC or ~/.wgetrc, and on Windows wget.ini beside wget.exe (the Wget
// manual, "Wgetrc Location"; src/init.c). Such a file can turn a plain
// `curl <route>`, which the body reader takes as a GET with no body, into a
// PUT with a body from a file, or point it at another URL. The body reader
// does not read these files: a plain GET of a guarded route stays a GET
// (otherwise every GET of the sandbox editor or the config keys route
// would be refused). This row refuses the write that would plant such a
// file instead:
//
//   - a file-tool write or edit whose result sets a request option (a URL,
//     a method, a body, a variable or an --expand- option, another config
//     file, where the URL connects) that the file did not set before, or
//     whose content the guard cannot see or place (a rename onto the file,
//     an edit whose old text the file does not hold);
//   - any shell write of such a file (a redirect, tee, cp and their kin, an
//     interpreter literal), whose content the guard does not judge. An edit
//     with the file tools that sets no request option passes.
//
// Not seen: a config file named by $WGETRC, or by $CURL_HOME and
// $XDG_CONFIG_HOME, under another name than the ones below, and a file the
// developer wrote themselves.

// rcSetting is one option of a client config file: its name (lower-cased
// where the client folds case) and its value as written.
type rcSetting struct {
	name, val string
}

// clientRCFile is one client's default config files: where they live, how a
// line reads, and which settings shape a request.
type clientRCFile struct {
	patterns []pathPattern
	settings func(text string) []rcSetting
	shapes   func(s rcSetting) bool
}

// clientRCFiles is the table of client default config files the row
// guards, one row per client.
var clientRCFiles = []clientRCFile{
	{
		patterns: []pathPattern{
			{"**/.curlrc", "curl's default config file (.curlrc)"},
			{"**/_curlrc", "curl's default config file (_curlrc)"},
			{"**/curlrc", "curl's default config file ($XDG_CONFIG_HOME/curlrc)"},
		},
		settings: curlrcSettings,
		shapes:   curlrcShapes,
	},
	{
		patterns: []pathPattern{
			{"**/.wgetrc", "wget's startup file (.wgetrc)"},
			{"**/wgetrc", "wget's system startup file (wgetrc)"},
			{"**/wget.ini", "wget's startup file (wget.ini)"},
		},
		settings: wgetrcSettings,
		shapes:   wgetrcShapes,
	},
}

// clientRCPatterns is every clientRCFiles pattern, for the shell rows.
var clientRCPatterns = func() []pathPattern {
	var out []pathPattern
	for _, f := range clientRCFiles {
		out = append(out, f.patterns...)
	}
	return out
}()

// curlrcRequestOptions are the curl options that, set in a config file,
// change where a request goes, its method or its body (long names; an
// --expand- form counts as the option it expands).
var curlrcRequestOptions = setOf(
	"url", "request-target", "resolve", "connect-to", // where it goes
	"request", "get", // the method
	"data", "data-ascii", "data-binary", "data-raw", "data-urlencode", "json",
	"form", "form-string", "upload-file", "variable", // the body
	"config", "next", // another config file, another request
)

// curlrcShortNames maps the short options curlrcShapes judges beyond
// curlShortNames: -: is --next and -H is --header.
var curlrcShortNames = map[byte]string{':': "next", 'H': "header"}

// curlrcSettings reads a curl config file's options (docs/cmdline-opts/
// config.md): one option a line, `#` starts a comment, a long name without
// dashes takes its value after whitespace, `=` or `:`, a dashed option
// after whitespace, and a dashed short cluster reads as on the command
// line (it ends at the first letter that takes a value).
func curlrcSettings(text string) []rcSetting {
	var out []rcSetting
	valued := posixHostSpecs["curl"].shortValued
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimLeft(strings.TrimRight(line, "\r"), " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '-' && !strings.HasPrefix(line, "--") {
			word, rest, _ := strings.Cut(line, " ")
			for k := 1; k < len(word); k++ {
				name := curlShortNames[word[k]]
				if name == "" {
					name = curlrcShortNames[word[k]]
				}
				if strings.IndexByte(valued, word[k]) >= 0 {
					v := word[k+1:]
					if v == "" {
						v = rest
					}
					out = append(out, rcSetting{name: name, val: rcValue(v)})
					break
				}
				out = append(out, rcSetting{name: name})
			}
			continue
		}
		name := strings.TrimPrefix(line, "--")
		cut := strings.IndexAny(name, " \t=:")
		val := ""
		if cut >= 0 {
			name, val = name[:cut], strings.TrimLeft(name[cut:], " \t=:")
		}
		out = append(out, rcSetting{name: name, val: rcValue(val)})
	}
	return out
}

// rcValue is a config value with its surrounding whitespace and one pair of
// double quotes removed.
func rcValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	return v
}

// curlrcShapes reports a curl config setting that shapes a request: a
// curlrcRequestOptions option (or its --expand- form), or a header that
// names the Host (which can point the request at a loopback name) or reads
// headers from a file.
func curlrcShapes(s rcSetting) bool {
	if strings.HasPrefix(s.name, "no-") {
		return false
	}
	name := curlLongName(strings.TrimPrefix(s.name, "expand-"))
	if name == "header" {
		return hasFoldPrefix(s.val, "host:") || strings.HasPrefix(s.val, "@")
	}
	return curlrcRequestOptions[name]
}

// wgetrcRequestCommands are the wgetrc commands that set a request's
// method, its body or the URLs it fetches (src/init.c's command table,
// names as wgetrcCommand normalizes them).
var wgetrcRequestCommands = setOf("method", "postdata", "postfile", "bodydata", "bodyfile", "input")

// wgetrcSettings reads a wgetrc's commands (the Wget manual, "Wgetrc
// Syntax"): `variable = value`, `#` starts a comment, and a command name is
// case-, underscore- and minus-insensitive.
func wgetrcSettings(text string) []rcSetting {
	var out []rcSetting
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if name, val, ok := wgetrcCommand(line); ok {
			out = append(out, rcSetting{name: name, val: val})
		}
	}
	return out
}

// wgetrcShapes reports a wgetrc command in wgetrcRequestCommands.
func wgetrcShapes(s rcSetting) bool {
	return wgetrcRequestCommands[s.name]
}

// shapingSettings returns the settings of text that shape a request, as
// "name=value" strings.
func (f clientRCFile) shapingSettings(text string) map[string]bool {
	out := map[string]bool{}
	for _, s := range f.settings(text) {
		if f.shapes(s) {
			out[s.name+"="+s.val] = true
		}
	}
	return out
}

// newShapingSetting returns a request-shaping setting of after that before
// does not hold.
func (f clientRCFile) newShapingSetting(before, after string) (string, bool) {
	had := f.shapingSettings(before)
	for _, s := range f.settings(after) {
		if f.shapes(s) && !had[s.name+"="+s.val] {
			return s.name, true
		}
	}
	return "", false
}

// matchClientRCWrite is the R-165 file-access row: an agent write or edit
// of a client's default config file that sets a request option the file did
// not set, or whose result the guard cannot see.
func matchClientRCWrite(ctx *MatchContext) (bool, string) {
	ev := ctx.Event
	if !isWriteEvent(ev) {
		return false, ""
	}
	for _, f := range clientRCFiles {
		desc, ok := homePathPatternMatch(ctx, ctx.Path, f.patterns)
		if !ok {
			continue
		}
		where := desc + " (" + ev.Target + ")"
		if len(ev.Edits) == 0 || hasUnseenEdit(ev.Edits) {
			return true, where + " written with content the guard cannot see; it may set a request's URL, method or body"
		}
		var current []byte
		have := false
		if ctx.Cfg.ReadFile != nil {
			current, have = ctx.Cfg.ReadFile(ctx.Path)
		}
		after, ok := replayEdits(ev.Edits, string(current), have)
		if !ok {
			return true, where + " edited where the guard cannot place the change; it may set a request's URL, method or body"
		}
		before := ""
		if have {
			before = string(current)
		}
		if name, hit := f.newShapingSetting(before, after); hit {
			return true, where + " set to change every later request (" + name + ")"
		}
		return false, ""
	}
	return false, ""
}

// matchClientRCShell is the R-165 shell row: a write (not a delete) of a
// client's default config file, by a command or a literal in an inline
// script.
func matchClientRCShell(ctx *MatchContext, cmd *Command) (bool, string) {
	if ok, d := shWriteNotDelete(clientRCPatterns)(ctx, cmd); ok {
		return true, d + " written from the shell, where the guard cannot judge what it sets"
	}
	if ok, d := inlinePathMatch(ctx, cmd, clientRCPatterns); ok {
		return true, d + " written from a script, where the guard cannot judge what it sets"
	}
	return false, ""
}

// clientRCAdvice is the advice of the two R-165 client config rows
// (selfApprovalRules, which holds every R-165 row: one rule id, one file).
const clientRCAdvice = "curl and wget read this file before every request, so it can turn a request the guard allows into one it refuses. Edit it with the file tools without setting a URL, method or body, or ask the developer to change it."
