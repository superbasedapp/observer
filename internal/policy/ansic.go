package policy

import (
	"strings"
	"unicode/utf8"
)

// Bash's ANSI-C quoting (`$'...'`) and locale quoting (`$"..."`) in the
// POSIX dialect (SELFAPPR-BODY-4). Inside `$'...'` a backslash escapes the
// next byte, so `\'` does not close the string, and the shell decodes the
// escapes bash's ansicstr (lib/sh/strtrans.c) knows: `$'http://h/pol\ticy'`
// is a URL holding a tab, and `$'\x2fapi'` is `/api`. `$"..."` is a
// double-quoted string (its translation is the string itself when no
// message catalog is installed). Every pass over a POSIX line that tracks
// quotes reads them alike (scanHeredocs, the substitution pass, the
// lexer): a pass that read `$'\' <<EOF'` as a single-quoted `\` followed
// by a heredoc took the next line for heredoc data, which bash runs.

// dollarQuote reports how the run of unquoted, unescaped `$` at s[i]
// meets a quote: n bytes of the run are plain text to copy (a `$$` is the
// shell's PID parameter, so the run pairs from the left), and kind is the
// quote the last `$` opens with the byte after it (`'` or `"`), or 0 when
// the quote after the run is a plain one. ok is false when no quote
// follows the run; the caller then reads s[i] as before.
func dollarQuote(s string, i int) (n int, kind byte, ok bool) {
	j := i
	for j < len(s) && s[j] == '$' {
		j++
	}
	if j >= len(s) || (s[j] != '\'' && s[j] != '"') {
		return 0, 0, false
	}
	if (j-i)%2 == 0 {
		return j - i, 0, true
	}
	return j - i - 1, s[j], true
}

// dollarQuoteOpens reports a `$` run at s[i] that dollarQuote reads (a
// quote follows it) and that is not plain text to copy: the caller has a
// quote to open, or `$` bytes to copy before a plain quote.
func dollarQuoteOpens(s string, i int) bool {
	_, _, ok := dollarQuote(s, i)
	return ok
}

// ansiCQuoteStep copies the byte at s[i] of an open `$'...'` string to
// out, with the byte after a backslash (which it escapes). It returns the
// next index and whether the string is still open.
func ansiCQuoteStep(out *strings.Builder, s string, i int) (int, bool) {
	c := s[i]
	out.WriteByte(c)
	if c == '\\' && i+1 < len(s) {
		out.WriteByte(s[i+1])
		return i + 2, true
	}
	return i + 1, c != '\''
}

// copyDollarQuote copies the `$` run at s[i] that dollarQuoteOpens reads
// to out, for a pass that keeps quotes as written. A `$'` is copied and
// opens the string (inA); for `$"` and a plain quote it stops before the
// quote, which the caller's quote case then reads.
func copyDollarQuote(out *strings.Builder, s string, i int) (next int, inA bool) {
	n, kind, _ := dollarQuote(s, i)
	out.WriteString(s[i : i+n])
	i += n
	switch kind {
	case '\'':
		out.WriteString("$'")
		return i + 2, true
	case '"':
		out.WriteByte('$')
		return i + 1, false
	}
	return i, false
}

// ansiCDecode decodes the text of a `$'...'` string starting at s[i]
// (after the opening `$'`) the way bash's ansicstr does, calling emit for
// each byte of the result. It returns the index just past the closing
// quote (len(s) when it is not closed). A decoded NUL ends the string's
// value, as in bash, so emit is not called for it or for anything after
// it.
func ansiCDecode(s string, i int, emit func(byte)) int {
	nul := false
	out := func(b byte) {
		if b == 0 {
			nul = true
		}
		if !nul {
			emit(b)
		}
	}
	for i < len(s) {
		c := s[i]
		if c == '\'' {
			return i + 1
		}
		if c != '\\' || i+1 >= len(s) {
			out(c)
			i++
			continue
		}
		e := s[i+1]
		i += 2
		if b, ok := ansiCSimple[e]; ok {
			out(b)
			continue
		}
		switch {
		case e >= '0' && e <= '7':
			v := int(e - '0')
			for k := 0; k < 2 && i < len(s) && s[i] >= '0' && s[i] <= '7'; k++ {
				v = v*8 + int(s[i]-'0')
				i++
			}
			out(byte(v & 0xFF))
		case e == 'x':
			v, n := hexRun(s, i, 2)
			if n == 0 {
				out('\\')
				out('x')
				continue
			}
			i += n
			out(byte(v & 0xFF))
		case e == 'u' || e == 'U':
			limit := 4
			if e == 'U' {
				limit = 8
			}
			v, n := hexRun(s, i, limit)
			if n == 0 {
				out('\\')
				out(e)
				continue
			}
			i += n
			if v <= 0x7f {
				out(byte(v))
				continue
			}
			var buf [utf8.UTFMax]byte
			r := rune(v)
			if v > utf8.MaxRune {
				r = utf8.RuneError
			}
			for _, b := range buf[:utf8.EncodeRune(buf[:], r)] {
				out(b)
			}
		case e == 'c' && i < len(s):
			x := s[i]
			i++
			if x == '?' {
				out(0x7f)
				continue
			}
			if x >= 'a' && x <= 'z' {
				x -= 'a' - 'A'
			}
			out(x & 31)
		default:
			out('\\')
			out(e)
		}
	}
	return len(s)
}

// ansiCSimple are the single-character escapes of `$'...'`.
var ansiCSimple = map[byte]byte{
	'a': '\a', 'b': '\b', 'e': 0x1b, 'E': 0x1b, 'f': '\f', 'n': '\n', 'r': '\r',
	't': '\t', 'v': '\v', '\\': '\\', '\'': '\'', '"': '"', '?': '?',
}

// hexRun reads up to limit hex digits at s[i], returning their value and
// how many it read.
func hexRun(s string, i, limit int) (v, n int) {
	for n < limit && i+n < len(s) {
		d, ok := hexDigit(s[i+n])
		if !ok {
			break
		}
		v = v*16 + d
		n++
	}
	return v, n
}

// hexDigit is one hex digit's value.
func hexDigit(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}
