package secaffectedmatch

import "strings"

// chain is the expression a call is made on, read backwards from the
// callee's name: `a.b.c(...)` is parts [a b] before the name c;
// `require('m').x(...)` is a root call (parts [require], args 'm') and
// parts [x] before... the name; `new Foo().bar()` is a root call [Foo].
type chain struct {
	// parts are the identifiers after the root (or from the start).
	parts []string
	// root, when set, is the call the chain starts with: its own chain
	// (callee name last) and its argument text.
	root *chain
	args string
	// start is the offset where the whole expression starts.
	start int
}

// maxChainParts bounds the backward scan.
const maxChainParts = 12

// readChain reads the chain ending at nameStart (the callee name's first
// byte). Member operators are `.` and `?.`; `..` (spread) is not one.
func readChain(src []byte, nameStart, depth int) chain {
	ch := chain{start: nameStart}
	i := nameStart
	var rev []string
scan:
	for n := 0; n < maxChainParts; n++ {
		j := skipSpaceBack(src, i)
		op := 0
		switch {
		case j >= 2 && src[j-1] == '.' && src[j-2] == '?':
			op = 2
		case j >= 1 && src[j-1] == '.' && !(j >= 2 && src[j-2] == '.'):
			op = 1
		}
		if op == 0 {
			break
		}
		k := skipSpaceBack(src, j-op)
		switch {
		case k > 0 && isIdentByte(src[k-1]):
			s := identStart(src, k)
			if s == k || isDigit(src[s]) {
				break scan
			}
			rev = append(rev, string(src[s:k]))
			i, ch.start = s, s
		case k > 0 && src[k-1] == ')' && depth < 4:
			open := matchOpen(src, k-1)
			if open < 0 {
				break scan
			}
			ne := skipSpaceBack(src, open)
			ns := identStart(src, ne)
			if ns == ne || isDigit(src[ns]) {
				break scan
			}
			inner := readChain(src, ns, depth+1)
			inner.parts = append(inner.parts, string(src[ns:ne]))
			ch.root = &inner
			ch.args = string(src[open+1 : k-1])
			ch.start = inner.start
			break scan
		default:
			break scan
		}
	}
	for l, r := 0, len(rev)-1; l < r; l, r = l+1, r-1 {
		rev[l], rev[r] = rev[r], rev[l]
	}
	ch.parts = rev
	return ch
}

// requireSpec reports the module a root call names when it is
// require('m') (a CommonJS import used in place).
func requireSpec(root *chain, args string) (string, bool) {
	if root == nil || root.root != nil || len(root.parts) != 1 || root.parts[0] != "require" {
		return "", false
	}
	s := strings.TrimSpace(args)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"' || s[0] == '`') && s[len(s)-1] == s[0] && !strings.ContainsAny(s[1:len(s)-1], "'\"`$") {
		return s[1 : len(s)-1], true
	}
	return "", false
}

// maxParenScan bounds the backward search for an opening parenthesis.
const maxParenScan = 4000

// matchOpen returns the index of the '(' that the ')' at close matches,
// or -1. Strings are not skipped: a parenthesis inside a string argument
// can mislead it, and then the chain is simply not followed.
func matchOpen(src []byte, close int) int {
	depth := 0
	for i := close; i >= 0 && close-i < maxParenScan; i-- {
		switch src[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func skipSpaceBack(src []byte, i int) int {
	for i > 0 {
		switch src[i-1] {
		case ' ', '\t', '\r', '\n':
			i--
		default:
			return i
		}
	}
	return i
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || isDigit(c)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func identStart(src []byte, k int) int {
	for k > 0 && isIdentByte(src[k-1]) {
		k--
	}
	return k
}

// splitChainText splits "a.b?.c" into [a b c]; nil when a part is not an
// identifier.
func splitChainText(s string) []string {
	s = strings.ReplaceAll(s, "?.", ".")
	var out []string
	for _, p := range strings.Split(s, ".") {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil
		}
		for i := 0; i < len(p); i++ {
			if !isIdentByte(p[i]) {
				return nil
			}
		}
		out = append(out, p)
	}
	return out
}
