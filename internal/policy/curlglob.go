package policy

import (
	"net"
	"strconv"
	"strings"
)

// curl's URL globbing (src/tool_urlglob.c, SELFAPPR-BODY-4). Unless -g or
// --globoff is given, curl reads `{a,b}` in a URL as a set and `[x-y]` as
// a range, and fetches every URL they give: `curl -X POST
// 'http://127.0.0.[1-1]:8820/api/guard/...'` and `http://{127.0.0.1}:8820/`
// reach this machine's dashboard. Each spelling was run against a listener
// on 127.0.0.1 with curl 8.5.0 on 2026-12-08: sets and ranges in the host,
// the port and the path, `[1-3:2]` steps, `[01-02]` zero padding, `[a-c]`
// letters, `{a,}` (an empty element), `\{` and `\[` as literals, `[]` and
// an IPv6 literal (`[::1]`) left as written, and `--no-globoff` after -g
// turning globbing back on; a nested or unmatched brace is an error and
// nothing is sent. A proxy (-x) is not globbed.

// maxCurlGlobURLs bounds the URLs one glob may give before the reader
// stops expanding it (curlGlob); maxLineGlobURLs bounds them on one parsed
// line, every rule's reading together (varBudget). The bytes a glob builds
// are bounded too (round 9, SHOULD-1): its URL count times the text's
// length, at most maxCurlGlobBytes for one glob and, charged to the
// line's byte budget, at most what the line has left (globURLs).
const (
	maxCurlGlobURLs  = 256
	maxLineGlobURLs  = 4096
	maxCurlGlobBytes = maxLineVarCopy
)

// curlGlob expands text as curl's URL globbing does. urls is nil when curl
// sends text as written (no set, range or escaped brace or bracket); ok is
// false when curl refuses the text (an unmatched or nested brace, a bad
// range), so it sends nothing; over is set when the glob gives more than
// maxCurlGlobURLs URLs, and first is the byte offset of its first set or
// range (globRouteDecided), -1 when there is none.
func curlGlob(text string) (urls []string, first int, over, ok bool) {
	return curlGlobWithin(text, maxCurlGlobBytes)
}

// curlGlobWithin is curlGlob that also reports over, building nothing,
// when the URL count times the text's length (each URL a glob gives is no
// longer than the text) is past maxBytes.
func curlGlobWithin(text string, maxBytes int) (urls []string, first int, over, ok bool) {
	parts, first, ok := curlGlobParts(text)
	if !ok || len(parts) == 0 {
		return nil, first, false, ok
	}
	if first < 0 {
		// Only literals: an escape (`\{`) is the one thing curl changes.
		if lit := parts[0][0]; len(parts) == 1 && lit != text {
			return []string{lit}, first, false, true
		}
		return nil, first, false, true
	}
	n := 1
	for _, p := range parts {
		if n *= len(p); n > maxCurlGlobURLs {
			return nil, first, true, true
		}
	}
	if n*len(text) > maxBytes {
		return nil, first, true, true
	}
	urls = []string{""}
	for _, p := range parts {
		next := make([]string, 0, len(urls)*len(p))
		for _, u := range urls {
			for _, alt := range p {
				next = append(next, u+alt)
			}
		}
		urls = next
	}
	return urls, first, false, true
}

// curlGlobParts splits text into curl's glob parts, each the list of its
// alternatives (a literal has one). first is the offset of the first set
// or range, -1 when there is none. A range's alternatives are counted, and
// one past maxCurlGlobURLs is not listed (curlGlob then reports over).
func curlGlobParts(s string) (parts [][]string, first int, ok bool) {
	first = -1
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, []string{lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '[':
			if n := ipv6LiteralLen(s[i:]); n > 0 {
				lit.WriteString(s[i : i+n])
				i += n
				continue
			}
			if i+1 < len(s) && s[i+1] == ']' {
				lit.WriteString("[]")
				i += 2
				continue
			}
			flush()
			if first < 0 {
				first = i
			}
			alts, end, good := curlGlobRange(s, i+1)
			if !good {
				return nil, first, false
			}
			parts = append(parts, alts)
			i = end
		case c == '{':
			flush()
			if first < 0 {
				first = i
			}
			alts, end, good := curlGlobSet(s, i+1)
			if !good {
				return nil, first, false
			}
			parts = append(parts, alts)
			i = end
		case c == '}' || c == ']':
			return nil, first, false
		case c == '\\' && i+1 < len(s) && strings.IndexByte("{[}]", s[i+1]) >= 0:
			lit.WriteByte(s[i+1])
			i += 2
		default:
			lit.WriteByte(c)
			i++
		}
	}
	flush()
	return parts, first, true
}

// curlGlobSet reads a set from just after its `{` to its `}`: elements
// split at `,`, a backslash taking the next byte as written; `{}`, an
// unclosed set and a nested `{` or `[` are errors. end is the offset after
// the `}`.
func curlGlobSet(s string, i int) (alts []string, end int, ok bool) {
	var el strings.Builder
	start := i
	for i < len(s) {
		switch c := s[i]; c {
		case '{', '[', ']':
			return nil, 0, false
		case '}':
			if i == start {
				return nil, 0, false
			}
			return append(alts, el.String()), i + 1, true
		case ',':
			alts = append(alts, el.String())
			el.Reset()
			i++
		case '\\':
			if i+1 < len(s) {
				i++
			}
			el.WriteByte(s[i])
			i++
		default:
			el.WriteByte(c)
			i++
		}
	}
	return nil, 0, false
}

// curlGlobRange reads a range from just after its `[`: `a-z` or `A-Z`
// (letters at most 25 apart) or `n-m`, each with an optional `:step`, and
// zero padding when the first number starts with 0, as glob_range parses
// them (strtoul: blanks before the second number, and white space and a
// `+` before the step, are accepted). end is the offset after the `]`.
func curlGlobRange(s string, i int) (alts []string, end int, ok bool) {
	switch {
	case i >= len(s):
		return nil, 0, false
	case isASCIILetter(s[i]):
		return curlGlobLetterRange(s, i)
	case s[i] >= '0' && s[i] <= '9':
		return curlGlobNumberRange(s, i)
	default:
		return nil, 0, false
	}
}

// curlGlobLetterRange reads `a-z[:step]]` from s[i], a letter.
func curlGlobLetterRange(s string, i int) (alts []string, end int, ok bool) {
	if i+3 >= len(s) || s[i+1] != '-' {
		return nil, 0, false
	}
	lo, hi, step, j := s[i], s[i+2], uint64(1), i+4
	switch s[i+3] {
	case ']':
	case ':':
		var good bool
		if step, j, good = curlStrtoul(s, i+4); !good || j >= len(s) || s[j] != ']' {
			return nil, 0, false
		}
		j++
	default:
		return nil, 0, false
	}
	if step == 0 || lo > hi || (lo == hi && step != 1) || (lo != hi && step > uint64(hi-lo)) || hi-lo > 'z'-'a' {
		return nil, 0, false
	}
	for c := uint64(lo); c <= uint64(hi); c += step {
		if alts = append(alts, string(rune(c))); len(alts) > maxCurlGlobURLs {
			break
		}
	}
	return alts, j, true
}

// curlGlobNumberRange reads `n-m[:step]]` from s[i], a digit; the
// numbers are zero padded to the first one's width when it starts with 0.
func curlGlobNumberRange(s string, i int) (alts []string, end int, ok bool) {
	pad := 0
	if s[i] == '0' {
		for k := i; k < len(s) && s[k] >= '0' && s[k] <= '9'; k++ {
			pad++
		}
	}
	lo, j, good := curlStrtoul(s, i)
	if !good || j >= len(s) || s[j] != '-' {
		return nil, 0, false
	}
	j++
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j >= len(s) || s[j] < '0' || s[j] > '9' {
		return nil, 0, false
	}
	hi, j, good := curlStrtoul(s, j)
	if !good {
		return nil, 0, false
	}
	step := uint64(1)
	if j < len(s) && s[j] == ':' {
		if step, j, good = curlStrtoul(s, j+1); !good {
			return nil, 0, false
		}
	}
	if j >= len(s) || s[j] != ']' {
		return nil, 0, false
	}
	if step == 0 || (lo == hi && step != 1) || (lo != hi && (lo > hi || step > hi-lo)) {
		return nil, 0, false
	}
	for n := lo; n <= hi; n += step {
		v := strconv.FormatUint(n, 10)
		if len(v) < pad {
			v = strings.Repeat("0", pad-len(v)) + v
		}
		if alts = append(alts, v); len(alts) > maxCurlGlobURLs || hi-n < step {
			break
		}
	}
	return alts, j + 1, true
}

// curlStrtoul reads an unsigned decimal at s[i:] as strtoul does: white
// space and a `+` before it are skipped. ok is false for no digits, a `-`
// (curl then refuses the range) or an overflow.
func curlStrtoul(s string, i int) (n uint64, end int, ok bool) {
	for i < len(s) && strings.IndexByte(" \t\n\v\f\r", s[i]) >= 0 {
		i++
	}
	if i < len(s) && s[i] == '+' {
		i++
	}
	j := i
	for j < len(s) && s[j] >= '0' && s[j] <= '9' {
		j++
	}
	if j == i {
		return 0, i, false
	}
	n, err := strconv.ParseUint(s[i:j], 10, 64)
	return n, j, err == nil
}

// ipv6LiteralLen returns the length of an IPv6 literal at the start of s
// (`[::1]`, `[fe80::1%25eth0]`), which curl leaves as written
// (peek_ipv6); 0 when s does not start with one.
func ipv6LiteralLen(s string) int {
	end := strings.IndexByte(s, ']')
	if end < 0 || end+1 >= 128 {
		return 0
	}
	addr := s[1:end]
	if z := strings.IndexByte(addr, '%'); z >= 0 {
		addr = addr[:z]
	}
	if !strings.Contains(addr, ":") || net.ParseIP(addr) == nil {
		return 0
	}
	return end + 1
}

// globURLs returns the URL texts a client builds from u before it reads
// the slashes after the scheme: u itself and, for a client that globs
// (spellGlob: curl unless -g), every URL its glob gives. over is set when
// the glob gives more than maxCurlGlobURLs URLs or more than the line has
// left, in URLs or in bytes (b, shared by every rule's reading and kept
// per text); u is then read as written only, and a caller fails closed
// unless text before the glob decides a foreign route (globRouteDecided).
// b may be nil.
func globURLs(b *varBudget, u string, sp urlSpelling) (texts []string, over bool) {
	if sp&spellGlob == 0 || !strings.ContainsAny(u, "{[") {
		return []string{u}, false
	}
	if b != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		if g, ok := b.globs[u]; ok {
			return g.texts, g.over
		}
	}
	limit := maxCurlGlobBytes
	if b != nil {
		limit = min(limit, b.bytes)
	}
	urls, _, over, _ := curlGlobWithin(u, limit)
	if b != nil && !over {
		if len(urls) > b.globLeft {
			over = true
		} else {
			b.globLeft -= len(urls)
			b.bytes -= len(urls) * len(u)
		}
	}
	texts = []string{u}
	if !over {
		texts = append(texts, urls...)
	}
	if b != nil {
		if b.globs == nil {
			b.globs = map[string]globMemo{}
		}
		b.globs[u] = globMemo{texts: texts, over: over}
	}
	return texts, over
}

// globMemo is one text's globURLs result, kept on the line's budget.
type globMemo struct {
	texts []string
	over  bool
}

// globRouteDecided reports a URL whose text in front of its first set or
// range already names a foreign scheme and host with the path begun
// (literalForeignHost), so no URL its glob gives reaches this machine.
func globRouteDecided(u string) bool {
	_, first, _ := curlGlobParts(u)
	if first <= 0 {
		return false
	}
	prefix := strings.ToLower(u[:first])
	_, rest, ok := strings.Cut(prefix, "://")
	return ok && strings.Contains(rest, "/") && literalForeignHost(prefix)
}

// curlGlobsOn reports a curl unit that globs its URLs: no -g/--globoff,
// or one turned back on (a --no-g... option) or reset (--next starts
// options anew). A config file that sets globoff is not read, so the unit
// is still read as globbing (more readings, never fewer).
func curlGlobsOn(cmd *Command) bool {
	if !curlHasOption(cmd, "globoff") {
		return true
	}
	for _, a := range cmd.Args() {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "--no-g") || a == "-:" || strings.HasPrefix(a, "--next") {
			return true
		}
	}
	return false
}

// curlURLOperands returns the arguments a curl unit reads as URLs, the
// ones it globs: each operand (an argument that is neither an option nor
// an option's value, as curlOptions walks them) and each --url value. A
// body, a header or any other option's value is not a URL and is never
// globbed.
func curlURLOperands(cmd *Command) map[string]bool {
	spec := posixHostSpecs["curl"]
	args := cmd.Args()
	out := map[string]bool{}
	for i := 0; i < len(args); i++ {
		t := args[i]
		if t == "--" {
			for _, r := range args[i+1:] {
				out[r] = true
			}
			break
		}
		if len(t) < 2 || t[0] != '-' {
			out[t] = true
			continue
		}
		if name, ok := strings.CutPrefix(t, "--"); ok {
			if strings.HasPrefix(name, "no-") {
				continue
			}
			name = strings.TrimPrefix(name, "expand-")
			if n, v, ok := strings.Cut(name, "="); ok {
				if curlLongName(n) == "url" {
					out[v] = true
				}
				continue
			}
			long := curlLongName(name)
			if (spec.longValued["--"+long] || spec.hostOpts["--"+long] != nil) && i+1 < len(args) {
				i++
				if long == "url" {
					out[args[i]] = true
				}
			}
			continue
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(spec.shortValued, t[k]) >= 0 {
				if k+1 == len(t) {
					i++
				}
				break
			}
		}
	}
	return out
}

// globUnresolvedPath is the route of a curl URL whose glob gives more URLs
// than the guard reads (globURLs), when text before the glob does not
// decide a foreign route: R-165, R-167 and R-168 fail closed on a write.
var globUnresolvedPath = loopbackPath{path: "/", why: "a curl URL glob that gives more URLs than the guard reads"}

// globbedArgs returns cmd's arguments with each URL a curl glob gives put
// after the operand it comes from (globURLs, the line's budget), for the
// readers that take a command's arguments as a list (the network rules,
// R-170). Only curl's URL operands are globbed (curlURLOperands), so an
// option keeps its value; a glob past the bounds is read as written.
func globbedArgs(cmd *Command) []string {
	out, _ := globbedArgsOver(cmd)
	return out
}

// globbedArgsOver is globbedArgs that also returns each operand whose
// glob is past the bounds with a set or range before its host ends
// (globHostDecided): the host the client dials is one of URLs the guard
// did not build, which the network rules cannot read (round 9).
func globbedArgsOver(cmd *Command) (out, overHosts []string) {
	args := cmd.Args()
	sp := clientURLSpelling(cmd)
	if sp&spellGlob == 0 {
		return args, nil
	}
	operands := curlURLOperands(cmd)
	b := lineVarBudget(cmd)
	for _, a := range args {
		if !operands[a] {
			out = append(out, a)
			continue
		}
		gs, over := globURLs(b, a, sp)
		out = append(out, gs...)
		if over && !globHostDecided(a) {
			overHosts = append(overHosts, a)
		}
	}
	return out, overHosts
}

// globHostDecided reports a URL whose text in front of its first set or
// range ends the host: after the scheme and the slashes that follow it
// (any count, either slash), a '/', '\', '?' or '#'. A scheme-less text
// is read from its start (`example.com/[1-1000]`).
func globHostDecided(u string) bool {
	_, first, _ := curlGlobParts(u)
	if first < 0 {
		return true
	}
	rest := u[:first]
	if i := strings.IndexByte(rest, ':'); i > 0 && isURLScheme(rest[:i]) && i+1 < len(rest) && (rest[i+1] == '/' || rest[i+1] == '\\') {
		rest = strings.TrimLeft(rest[i+1:], `/\`)
	}
	return strings.ContainsAny(rest, `/\?#`)
}

// isURLScheme reports a URL scheme: a letter, then letters, digits, '+',
// '-' or '.'.
func isURLScheme(s string) bool {
	if s == "" || !isASCIILetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIILetter(c) && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
