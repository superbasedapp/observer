package policy

import (
	"reflect"
	"testing"
)

// TestParseStdinSources pins what the lexer records about a unit's
// standard input (SELFAPPR-BODY-1 round 2): a descriptor dup or `<>` on
// fd 0 sets stdinDup without adding a path to InputRedirects (R-126 reads
// that list as files), a heredoc is the unit's stdin body only on fd 0,
// the fd word before `<&` or `<<` is not an argument, and an unspaced
// `<<<word` is a here-string.
func TestParseStdinSources(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line     string
		argv     []string
		inputs   []string
		redirs   []string
		here     []string
		heredoc  string
		stdinHD  string
		dup      bool
		hadSub   bool
		units    int
		lastBase string
	}{
		// Descriptor dups.
		{line: `cat <&3`, argv: []string{"cat"}, dup: true, units: 1},
		{line: `cat <& 3 foo`, argv: []string{"cat", "foo"}, dup: true, units: 1},
		{line: `cat 0<&3 foo`, argv: []string{"cat", "foo"}, dup: true, units: 1},
		{line: `cat <&3- foo`, argv: []string{"cat", "foo"}, dup: true, units: 1},
		{line: `cat <&- foo`, argv: []string{"cat", "foo"}, dup: true, units: 1},
		{line: `cat 2<&3 foo`, argv: []string{"cat", "foo"}, units: 1},
		{line: `cat > out <&3`, argv: []string{"cat"}, redirs: []string{"out"}, dup: true, units: 1},
		{line: `sort <f >g 2>&1`, argv: []string{"sort"}, inputs: []string{"f"}, redirs: []string{"g"}, units: 1},
		// `<>` opens a file read-write: on fd 0 it is stdin.
		{line: `cat <>f`, argv: []string{"cat"}, redirs: []string{"f"}, dup: true, units: 1},
		{line: `cat 0<>f`, argv: []string{"cat"}, redirs: []string{"f"}, dup: true, units: 1},
		{line: `cat 3<>f`, argv: []string{"cat"}, redirs: []string{"f"}, units: 1},
		// A heredoc's descriptor.
		{line: "cat <<EOF\nx\nEOF", argv: []string{"cat"}, heredoc: "x\n", stdinHD: "x\n", units: 1},
		{line: "cat 0<<EOF\nx\nEOF", argv: []string{"cat"}, heredoc: "x\n", stdinHD: "x\n", units: 1},
		{line: "cat 3<<EOF\nx\nEOF", argv: []string{"cat"}, heredoc: "x\n", units: 1},
		{line: "cat {fd}<<EOF\nx\nEOF", argv: []string{"cat"}, heredoc: "x\n", units: 1},
		{line: "cat a3<<EOF\nx\nEOF", argv: []string{"cat", "a3"}, heredoc: "x\n", stdinHD: "x\n", units: 1},
		{line: "cat 3 <<EOF\nx\nEOF", argv: []string{"cat", "3"}, heredoc: "x\n", stdinHD: "x\n", units: 1},
		// Here-strings.
		{line: `cat <<< $(x) word`, argv: []string{"cat", "word"}, here: []string{""}, hadSub: true, units: 2, lastBase: "x"},
		{line: "true <<<EOF\nls -la\nEOF", argv: []string{"true"}, here: []string{"EOF"}, units: 3, lastBase: "eof"},
		{line: "true <<<'EOF'\nls -la\nEOF", argv: []string{"true"}, here: []string{"EOF"}, units: 3, lastBase: "eof"},
		{line: "true <<EOF\nls -la\nEOF", argv: []string{"true"}, heredoc: "ls -la\n", stdinHD: "ls -la\n", units: 1},
	}
	for _, tc := range cases {
		cmds := ParseCommand(tc.line, DialectPosix)
		if len(cmds) != tc.units {
			t.Errorf("%q: %d units, want %d", tc.line, len(cmds), tc.units)
			continue
		}
		c := cmds[0]
		if !reflect.DeepEqual(c.Argv, tc.argv) {
			t.Errorf("%q: argv %q, want %q", tc.line, c.Argv, tc.argv)
		}
		if len(c.InputRedirects) != len(tc.inputs) || (len(tc.inputs) > 0 && !reflect.DeepEqual(c.InputRedirects, tc.inputs)) {
			t.Errorf("%q: inputs %q, want %q", tc.line, c.InputRedirects, tc.inputs)
		}
		if len(c.RedirectTargets) != len(tc.redirs) || (len(tc.redirs) > 0 && !reflect.DeepEqual(c.RedirectTargets, tc.redirs)) {
			t.Errorf("%q: redirect targets %q, want %q", tc.line, c.RedirectTargets, tc.redirs)
		}
		if len(c.hereStrings) != len(tc.here) || (len(tc.here) > 0 && !reflect.DeepEqual(c.hereStrings, tc.here)) {
			t.Errorf("%q: here-strings %q, want %q", tc.line, c.hereStrings, tc.here)
		}
		if c.Heredoc != tc.heredoc || c.stdinHeredoc != tc.stdinHD {
			t.Errorf("%q: heredoc %q stdin %q, want %q stdin %q", tc.line, c.Heredoc, c.stdinHeredoc, tc.heredoc, tc.stdinHD)
		}
		if c.stdinDup != tc.dup || c.hadSub != tc.hadSub {
			t.Errorf("%q: dup %v sub %v, want %v %v", tc.line, c.stdinDup, c.hadSub, tc.dup, tc.hadSub)
		}
		if tc.lastBase != "" && cmds[len(cmds)-1].Base != tc.lastBase {
			t.Errorf("%q: last unit %q, want %q", tc.line, cmds[len(cmds)-1].Base, tc.lastBase)
		}
	}
}

// TestCurlLongNamesUnambiguous pins curlLongNames' shape: every prefix of a
// name at or past its minimum length resolves to that name alone (an exact
// name wins), so curlLongName never picks one of two names by map order.
func TestCurlLongNamesUnambiguous(t *testing.T) {
	t.Parallel()
	for name, minLen := range curlLongNames {
		if minLen < 1 || minLen > len(name) {
			t.Errorf("%s: minimum length %d out of range", name, minLen)
			continue
		}
		for l := minLen; l < len(name); l++ {
			w := name[:l]
			if _, exact := curlLongNames[w]; exact {
				continue
			}
			for other, otherMin := range curlLongNames {
				if other != name && l >= otherMin && len(other) >= l && other[:l] == w {
					t.Errorf("prefix %q resolves to both %s and %s", w, name, other)
				}
			}
		}
	}
}

// TestCurlLongNameResolution: a unique prefix resolves in any case, an
// exact name wins, an ambiguous or unknown prefix stays as written.
func TestCurlLongNameResolution(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"upload":      "upload-file",
		"up":          "upload-file",
		"conf":        "config",
		"DATA":        "data",
		"Data-Raw":    "data-raw",
		"data-r":      "data-raw",
		"form-":       "form-string",
		"url":         "url",
		"ur":          "url",
		"js":          "json",
		"va":          "variable",
		"RES":         "resolve",
		"connect-ti":  "connect-timeout",
		"connect-t":   "connect-t",
		"dat":         "dat",
		"con":         "con",
		"no-such-opt": "no-such-opt",
	}
	for in, want := range cases {
		if got := curlLongName(in); got != want {
			t.Errorf("curlLongName(%q) = %q, want %q", in, got, want)
		}
	}
}
