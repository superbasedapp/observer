package policy

import "strings"

// psCallVariable stands in for the program a PowerShell call operator's
// parenthesised expression computes (psCallExpressions): a variable no line
// assigns, so the unit reads as a call through an expanded program
// (psCalledVariable, unresolvedProgram).
const psCallVariable = "$sbocallexpr"

// psCallExpressions rewrites each PowerShell call or dot-source operator
// whose operand is a parenthesised expression (`& (Get-Command observer)
// guard approve x`, `& ((gcm observer).Source) ...`, `. (Join-Path $d
// observer.exe) ...`) to a call through psCallVariable, and returns the
// expressions, which run too (read as substitutions). Before it the lexer
// read the parentheses as a group, so the words after them formed a unit
// whose program the guard did not know and no row read (v1.49.2 lane 3,
// V1492-GUARD-28). Quotes are skipped; an unbalanced expression is left as
// written.
func psCallExpressions(raw string) (string, []string) {
	if !strings.Contains(raw, "(") {
		return raw, nil
	}
	var b strings.Builder
	var calls []string
	quote := byte(0)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote != 0:
			if c == '`' && quote == '"' && i+1 < len(raw) {
				b.WriteByte(c)
				i++
				b.WriteByte(raw[i])
				continue
			}
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case (c == '&' || c == '.') && psCallOperatorAt(raw, i):
			j := i + 1
			for j < len(raw) && (raw[j] == ' ' || raw[j] == '\t') {
				j++
			}
			if j < len(raw) && raw[j] == '(' {
				if end := psMatchingParen(raw, j); end > 0 {
					calls = append(calls, raw[j+1:end])
					b.WriteByte(c)
					b.WriteByte(' ')
					b.WriteString(psCallVariable)
					i = end
					continue
				}
			}
		}
		b.WriteByte(c)
	}
	if len(calls) == 0 {
		return raw, nil
	}
	return b.String(), calls
}

// psCallOperatorAt reports a `&` or `.` at i that stands as an operator:
// at the start of a statement (after a separator, a brace, a parenthesis
// or blanks), and not part of `&&` or a word (`a.b`, `..`).
func psCallOperatorAt(raw string, i int) bool {
	if i+1 < len(raw) && (raw[i+1] == '&' || raw[i+1] == '.') {
		return false
	}
	for k := i - 1; k >= 0; k-- {
		switch raw[k] {
		case ' ', '\t':
			continue
		case ';', '|', '{', '(', '\n', '&':
			return true
		}
		return false
	}
	return true
}

// psMatchingParen returns the index of the parenthesis closing the one at
// open, skipping quoted text, or -1.
func psMatchingParen(raw string, open int) int {
	depth := 0
	quote := byte(0)
	for k := open; k < len(raw); k++ {
		c := raw[k]
		switch {
		case quote != 0:
			if c == '`' && quote == '"' {
				k++
				continue
			}
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}
