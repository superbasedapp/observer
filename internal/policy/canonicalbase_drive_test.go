package policy

import "testing"

// TestCanonicalBaseDriveLetter (v1.49.1 SANDHOLD-P5-CLI round 3, nit 4): a
// drive-relative path names the program after its drive letter, in every
// dialect, so every rule that reads Command.Base sees it.
func TestCanonicalBaseDriveLetter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		word    string
		dialect Dialect
		want    string
	}{
		{`C:observer.exe`, DialectPosix, "observer"},
		{`c:observer`, DialectPosix, "observer"},
		{`C:observer.exe`, DialectPowerShell, "observer"},
		{`D:curl.exe`, DialectCmd, "curl"},
		{`C:\tools\observer.exe`, DialectPowerShell, "observer"},
		{`C:/tools/observer.exe`, DialectPosix, "observer"},
		// What POSIX unquoting makes of C:\tools\observer.exe: another
		// program, observer's name only inside it.
		{`C:toolsobserver.exe`, DialectPosix, "toolsobserver"},
		// A drive alone, or a word with a colon elsewhere, keeps its name.
		{`C:`, DialectPosix, "c:"},
		{`ab:observer`, DialectPosix, "ab:observer"},
		{`1:observer`, DialectPosix, "1:observer"},
	} {
		if got := canonicalBase(tc.word, tc.dialect); got != tc.want {
			t.Errorf("canonicalBase(%q, %s) = %q, want %q", tc.word, tc.dialect, got, tc.want)
		}
	}
}
