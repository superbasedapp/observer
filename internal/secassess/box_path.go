package secassess

import (
	"fmt"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

// box_path.go is the one place a finding's file name is judged and shown.
//
// A box reports places as project-relative slash paths, and a path is data from a
// repository: a hostile one can hold a direction-changing character, a control
// character or an invisible one, so that a report line reads as another file (the
// "Trojan Source" effect), or can carry one so that a finding is thrown away and
// never shown. Neither is acceptable, so the rule has two halves:
//
//   - cleanBoxPath refuses only what is structurally not a project path (empty,
//     absolute, a parent segment, a NUL, over 4096 bytes, and a backslash where the
//     backslash is a path separator, which is a Windows daemon). Those are counted as
//     malformed; they name no file in the project. On any other machine a backslash is
//     a letter of a file's name, so a hostile repository can use it to hide a finding
//     and it is kept like the other hidden characters.
//   - every other path is kept. BoxEscapePath spells out each character that would
//     hide or reorder something (<U+202E>, <U+0007>, <0xFF>) and says it did, the
//     finding carries SuspiciousPath, and the step counts it and says so. The reference
//     check runs on the raw path first (it opens the file on this machine); only what
//     is stored, written to report.md and findings.sarif is the spelled-out form.

// BoxMaxPath is the longest raw path, in bytes, a finding may cite.
const BoxMaxPath = 4096

// isBoxBidiControl says r is a Unicode bidirectional control: the marks and the
// embedding, override and isolate controls. They change the order a path is drawn in
// without changing the path, so a name can read as another file in a report.
func isBoxBidiControl(r rune) bool {
	switch {
	case r == 0x061C, r == 0x200E, r == 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// cleanBoxPath keeps a project-relative slash path and refuses only a structural
// fault: empty, longer than BoxMaxPath, absolute, a NUL (no file has one), a ".." or
// empty segment, or a backslash on a machine where it separates path elements. It never
// changes the path. A control character, a bidirectional control, a backslash on any
// other machine or any other hidden character is NOT a reason to refuse: such a file is
// real and its finding must be kept, so BoxEscapePath shows it spelled out.
func cleanBoxPath(p string) string { return cleanBoxPathOn(p, runtime.GOOS == "windows") }

// cleanBoxPathOn is cleanBoxPath for a machine whose backslash does (true) or does not
// (false) separate path elements. On such a machine the reference check would open
// another file than the one the name spells, so a backslash is a structural fault there.
func cleanBoxPathOn(p string, backslashSeparates bool) string {
	if p == "" || len(p) > BoxMaxPath || strings.HasPrefix(p, "/") || strings.IndexByte(p, 0) >= 0 {
		return ""
	}
	if backslashSeparates && strings.IndexByte(p, '\\') >= 0 {
		return ""
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "" {
			return ""
		}
	}
	return p
}

// boxEscapeRune says r is shown spelled out: a control character (C0, DEL and C1), a
// format character (zero width, bidirectional, soft hyphen), a line or paragraph
// separator, a space other than the plain one, a backtick (it would end a code span
// in any text that quotes the path) or a backslash (the SARIF import reads it as a
// separator, so a name that holds one must not show it as one). The set covers
// everything the SARIF import refuses in a place (hiddenPathRune) and every character
// CleanText would delete or turn into a space. It also covers every character
// strconv.Quote would escape (private-use, unassigned and surrogate characters among
// them), because the review prompt shows the name quoted and a model that repeats a
// "\U000f0000" escape writes JSON no parser reads.
func boxEscapeRune(r rune) bool {
	switch {
	case r != ' ' && !unicode.IsPrint(r):
		return true
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f, r == '`', r == '\\', r == 0x2028, r == 0x2029:
		return true
	case isBoxBidiControl(r), unicode.Is(unicode.Cf, r):
		return true
	case r != ' ' && unicode.Is(unicode.Zs, r):
		return true
	}
	return false
}

// BoxEscapePath returns the path as it is shown and stored: each character of
// boxEscapeRune as <U+XXXX> and each byte that is not valid UTF-8 as <0xNN>, the
// second result true when anything was spelled out. A name with none comes back
// unchanged. Escaping the result again changes nothing, so every writer may apply it.
func BoxEscapePath(p string) (shown string, suspicious bool) {
	clean := true
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRuneInString(p[i:])
		if (r == utf8.RuneError && n == 1) || boxEscapeRune(r) {
			clean = false
			break
		}
		i += n
	}
	if clean {
		return p, false
	}
	var b strings.Builder
	for i := 0; i < len(p); {
		r, n := utf8.DecodeRuneInString(p[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, "<0x%02X>", p[i])
		case boxEscapeRune(r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteString(p[i : i+n])
		}
		i += n
	}
	return b.String(), true
}

// boxFencePath is a path for a code span in report.md. It is deliberately not passed
// through boxFence or CleanText, which delete format characters and turn controls into
// spaces and would show another name; the spelled-out form has nothing left to hide
// and no backtick.
func boxFencePath(p string) string {
	s, _ := BoxEscapePath(p)
	return s
}

// boxShowFindingPath is the last thing a kept finding goes through: its raw path
// (already used by the reference check) becomes the spelled-out form, SuspiciousPath
// is set from what was found (a box cannot set it), and the step counts it.
func boxShowFindingPath(res *BoxStepResult, f *BoxFinding) {
	f.Path, f.SuspiciousPath = BoxEscapePath(f.Path)
	if f.SuspiciousPath {
		res.SuspiciousPaths++
	}
}

// boxSuspiciousNote is the sentence a step carries when n of its kept items are about
// a file whose name was spelled out; noun is "finding" or "comment".
func boxSuspiciousNote(n int, noun string) string {
	if n == 1 {
		return "1 " + noun + " is about a file whose name holds hidden or direction-changing characters; the name is shown spelled out."
	}
	return fmt.Sprintf("%d %ss are about files whose names hold hidden or direction-changing characters; the names are shown spelled out.", n, noun)
}
