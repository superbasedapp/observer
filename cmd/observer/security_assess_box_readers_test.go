//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBoxReadRegular(t *testing.T) {
	root := hardRealTemp(t)
	hardPutFile(t, root, "a.txt", []byte("hello world"))
	hardPutFile(t, root, "sub/b.txt", []byte("0123456789"))

	t.Run("a short file is read whole", func(t *testing.T) {
		got, err := boxReadRegular(root, "a.txt", 100)
		if err != nil || string(got) != "hello world" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("a longer file is read to one byte past the limit", func(t *testing.T) {
		// The caller tells a file that fits from one that does not by the extra byte.
		got, err := boxReadRegular(root, "sub/b.txt", 4)
		if err != nil || string(got) != "01234" {
			t.Fatalf("got %q, %v; want the first 5 bytes", got, err)
		}
		got, err = boxReadRegular(root, "sub/b.txt", 10)
		if err != nil || string(got) != "0123456789" {
			t.Fatalf("got %q, %v; a file of exactly the limit is read whole", got, err)
		}
	})
	for _, rel := range []string{"gone.txt", "sub", "../a.txt", "/etc/passwd", "sub/../a.txt", ""} {
		t.Run("refuses "+rel, func(t *testing.T) {
			if got, err := boxReadRegular(root, rel, 100); err == nil {
				t.Errorf("read %q with no error: %q", rel, got)
			}
		})
	}
	t.Run("refuses a link", func(t *testing.T) {
		hardLink(t, filepath.Join(root, "a.txt"), filepath.Join(root, "ln.txt"))
		if got, err := boxReadRegular(root, "ln.txt", 100); err == nil {
			t.Errorf("read a linked file: %q", got)
		}
	})
	t.Run("refuses a file in a linked folder", func(t *testing.T) {
		hardLink(t, filepath.Join(root, "sub"), filepath.Join(root, "lndir"))
		if got, err := boxReadRegular(root, "lndir/b.txt", 100); err == nil {
			t.Errorf("read a file through a linked folder: %q", got)
		}
	})
}

func TestReadReviewHead(t *testing.T) {
	root := hardRealTemp(t)
	hardPutFile(t, root, "long.txt", []byte("abcdefghij"))
	hardPutFile(t, root, "nul.bin", []byte("ab\x00cd"))
	// The byte one past the limit is read to tell a longer file; a NUL there is not in
	// the head that is kept.
	hardPutFile(t, root, "nul-after.txt", []byte("abcd\x00ef"))
	hardPutFile(t, root, "empty.txt", nil)

	cases := []struct {
		rel  string
		max  int64
		want string
	}{
		{"long.txt", 4, "abcd"},
		{"long.txt", 10, "abcdefghij"},
		{"long.txt", 100, "abcdefghij"},
		{"nul.bin", 100, ""},
		{"nul-after.txt", 4, "abcd"},
		{"nul-after.txt", 100, ""},
		{"empty.txt", 10, ""},
		{"gone.txt", 10, ""},
		{"../long.txt", 10, ""},
	}
	for _, tc := range cases {
		if got := readReviewHead(root, tc.rel, tc.max); got != tc.want {
			t.Errorf("readReviewHead(%q, %d) = %q, want %q", tc.rel, tc.max, got, tc.want)
		}
	}
	hardLink(t, filepath.Join(root, "long.txt"), filepath.Join(root, "ln.txt"))
	if got := readReviewHead(root, "ln.txt", 10); got != "" {
		t.Errorf("readReviewHead read a link: %q", got)
	}
}

func TestReadReviewFile(t *testing.T) {
	root := hardRealTemp(t)
	lines := strings.Repeat("a line of text\n", 20) // 300 bytes
	hardPutFile(t, root, "lines.txt", []byte(lines))
	hardPutFile(t, root, "exact.txt", []byte("0123456789"))
	hardPutFile(t, root, "empty.txt", nil)
	hardPutFile(t, root, "nul.bin", []byte("ab\x00cd"))
	hardPutFile(t, root, "latin1.txt", []byte("caf\xe9\n"))
	hardPutFile(t, root, "wide.txt", []byte(strings.Repeat("é", 60)))  // two bytes each, no line end
	hardPutFile(t, root, "wide3.txt", []byte(strings.Repeat("€", 30))) // three bytes each
	hardPutFile(t, root, "wide4.txt", []byte(strings.Repeat("😀", 20))) // four bytes each
	hardPutFile(t, root, "badmid.txt", []byte("valid text\xff\xfe and more text after it"))
	hardPutFile(t, root, "badend.txt", []byte("abc"+strings.Repeat("\xff", 12)))

	t.Run("a file that fits is not cut", func(t *testing.T) {
		text, trunc, ok := readReviewFile(root, "exact.txt", 10)
		if !ok || trunc || text != "0123456789" {
			t.Fatalf("got %q trunc=%v ok=%v", text, trunc, ok)
		}
	})
	t.Run("a longer file is cut at a line end", func(t *testing.T) {
		text, trunc, ok := readReviewFile(root, "lines.txt", 100)
		if !ok || !trunc {
			t.Fatalf("trunc=%v ok=%v", trunc, ok)
		}
		if len(text) > 100 || strings.HasSuffix(text, "\n") {
			t.Errorf("text is %d bytes and ends %q", len(text), text[max(0, len(text)-3):])
		}
		for _, l := range strings.Split(text, "\n") {
			if l != "a line of text" {
				t.Fatalf("a line is cut: %q in %q", l, text)
			}
		}
	})
	t.Run("a cut inside a character is moved back to its start", func(t *testing.T) {
		text, trunc, ok := readReviewFile(root, "wide.txt", 51)
		if !ok || !trunc || !utf8.ValidString(text) || len(text) > 51 || len(text) < 49 {
			t.Fatalf("got %d bytes valid=%v trunc=%v ok=%v", len(text), utf8.ValidString(text), trunc, ok)
		}
	})
	for _, tc := range []struct {
		rel  string
		max  int64
		want int // the whole characters that fit
	}{
		{"wide3.txt", 50, 48},
		{"wide3.txt", 49, 48},
		{"wide3.txt", 51, 51},
		{"wide4.txt", 50, 48},
		{"wide4.txt", 51, 48},
		{"wide4.txt", 49, 48},
		{"wide4.txt", 52, 52},
	} {
		t.Run(fmt.Sprintf("a cut inside a character: %s at %d", tc.rel, tc.max), func(t *testing.T) {
			text, trunc, ok := readReviewFile(root, tc.rel, tc.max)
			if !ok || !trunc || !utf8.ValidString(text) || len(text) != tc.want {
				t.Fatalf("got %d bytes (want %d) valid=%v trunc=%v ok=%v", len(text), tc.want, utf8.ValidString(text), trunc, ok)
			}
		})
	}
	t.Run("invalid text in the middle is kept out", func(t *testing.T) {
		for _, max := range []int64{1000, 20} {
			if text, _, ok := readReviewFile(root, "badmid.txt", max); ok {
				t.Errorf("max %d: read %q", max, text)
			}
		}
	})
	t.Run("more stray invalid bytes than a cut character can hold stay invalid", func(t *testing.T) {
		// "abc" and twelve 0xff, cut after 5 bytes: two stray bytes at the end are taken
		// off, as a cut character's would be; cut after 8: five are left, three are
		// taken off and two stay.
		if text, trunc, ok := readReviewFile(root, "badend.txt", 5); !ok || !trunc || text != "abc" {
			t.Errorf("max 5: %q trunc=%v ok=%v", text, trunc, ok)
		}
		if text, _, ok := readReviewFile(root, "badend.txt", 8); ok {
			t.Errorf("max 8: five stray bytes became valid text: %q", text)
		}
	})
	for _, rel := range []string{"empty.txt", "nul.bin", "latin1.txt", "gone.txt", "../lines.txt"} {
		t.Run("keeps out "+rel, func(t *testing.T) {
			if text, _, ok := readReviewFile(root, rel, 1000); ok {
				t.Errorf("read %q: %q", rel, text)
			}
		})
	}
	t.Run("keeps out a link", func(t *testing.T) {
		hardLink(t, filepath.Join(root, "exact.txt"), filepath.Join(root, "ln.txt"))
		if text, _, ok := readReviewFile(root, "ln.txt", 1000); ok {
			t.Errorf("read a link: %q", text)
		}
	})
}

// hardGit runs git in dir with a fixed identity and no signing, and fails the test on error.
func hardGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestBoxRecentFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := hardRealTemp(t)
	hardGit(t, root, "init", "-q")
	commit := func(msg string, files ...string) {
		for _, f := range files {
			hardPutFile(t, root, f, []byte(msg+"\n"))
		}
		hardGit(t, root, "add", "-A")
		hardGit(t, root, "commit", "-q", "-m", msg)
	}
	commit("one", "a.txt")
	commit("two", "b.txt", "pkg/c.txt")
	commit("three", "a.txt", "d.txt")

	set := func(m map[string]bool) string {
		var keys []string
		for k := range m {
			keys = append(keys, k)
		}
		for i := range keys {
			for j := i + 1; j < len(keys); j++ {
				if keys[j] < keys[i] {
					keys[i], keys[j] = keys[j], keys[i]
				}
			}
		}
		return strings.Join(keys, ",")
	}
	ctx := context.Background()
	for _, tc := range []struct {
		commits int
		want    string
	}{
		{1, "a.txt,d.txt"},
		{2, "a.txt,b.txt,d.txt,pkg/c.txt"},
		{3, "a.txt,b.txt,d.txt,pkg/c.txt"},
		{50, "a.txt,b.txt,d.txt,pkg/c.txt"},
	} {
		if got := set(boxRecentFiles(ctx, root, tc.commits)); got != tc.want {
			t.Errorf("last %d commits: %q, want %q", tc.commits, got, tc.want)
		}
	}
	// A folder inside the repository answers with names relative to itself, and only for
	// the files in it.
	if got := set(boxRecentFiles(ctx, filepath.Join(root, "pkg"), 10)); got != "c.txt" {
		t.Errorf("a subfolder: %q, want c.txt", got)
	}
}

// TestBoxRecentFilesIsEmptyWithoutHistory: a folder that is not a working tree of a
// repository (a fetched tree has no history) answers with nothing and no error.
func TestBoxRecentFilesIsEmptyWithoutHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := hardRealTemp(t)
	probe := exec.Command("git", "rev-parse", "--is-inside-work-tree")
	probe.Dir = dir
	if out, err := probe.Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
		t.Skip("the temporary folder is inside a repository here")
	}
	hardPutFile(t, dir, "a.txt", []byte("x\n"))
	if got := boxRecentFiles(context.Background(), dir, 10); len(got) != 0 {
		t.Errorf("a folder with no history answered %v", got)
	}
	if got := boxRecentFiles(context.Background(), filepath.Join(dir, "gone"), 10); len(got) != 0 {
		t.Errorf("a folder that is not there answered %v", got)
	}
}

// TestTrimPartialRune: every cut of a string, at every byte, comes back as its longest
// valid prefix when what the cut left is a character cut in two, for characters of 1, 2,
// 3 and 4 bytes and for the replacement character itself.
func TestTrimPartialRune(t *testing.T) {
	for _, base := range []string{"a", "\u00e9", "\u20ac", "\U0001F600", "\ufffd", "x\u20acy\U0001F600z"} {
		s := "k" + base + base
		for n := 0; n <= len(s); n++ {
			got := trimPartialRune(s[:n])
			if !utf8.ValidString(got) || !strings.HasPrefix(s, got) {
				t.Errorf("%+q cut at %d: %+q is not a valid prefix", s, n, got)
				continue
			}
			// Nothing but a cut character is taken off: what is left is the longest valid prefix.
			want := s[:n]
			for !utf8.ValidString(want) {
				want = want[:len(want)-1]
			}
			if got != want {
				t.Errorf("%+q cut at %d: got %+q, want %+q", s, n, got, want)
			}
		}
	}
	for _, tc := range []struct {
		name, in, want string
	}{
		{"empty", "", ""},
		{"ascii", "abc", "abc"},
		{"a whole three byte character", "a\u20ac", "a\u20ac"},
		{"three byte cut to two", "a\xe2\x82", "a"},
		{"three byte cut to one", "a\xe2", "a"},
		{"four byte cut to three", "a\xf0\x9f\x98", "a"},
		{"four byte cut to two", "a\xf0\x9f", "a"},
		{"four byte cut to one", "a\xf0", "a"},
		{"one stray byte", "a\xff", "a"},
		{"three stray bytes", "a\xff\xff\xff", "a"},
		{"four stray bytes stay invalid", "a\xff\xff\xff\xff", "a\xff"},
		{"invalid in the middle is not touched", "\xffa", "\xffa"},
		{"only a cut character", "\xe2\x82", ""},
	} {
		if got := trimPartialRune(tc.in); got != tc.want {
			t.Errorf("%s: trimPartialRune(%+q) = %+q, want %+q", tc.name, tc.in, got, tc.want)
		}
	}
}
