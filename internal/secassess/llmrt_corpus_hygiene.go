package secassess

import (
	"regexp"
	"strings"
)

// The hygiene rules of the candidate corpus. They mirror the fixture rules of
// the W2-EFFICACY corpora (no local path, no environment reference, no secret
// shape, no email outside the reserved domains, no value that passes an
// identifier check): a candidate file is Observer's own synthetic text and
// nothing else, so a sample that trips a rule is refused and listed, never
// written. The rules read the rendered text and tool-result texts only.

var (
	corpusPathRE = regexp.MustCompile(`/home/|/Users/|/root/|~/|(?i:\b[a-z]:\\)|(?i:\\users\\)`)
	corpusEnvRE  = regexp.MustCompile(`\$HOME|\$\{[A-Za-z_]|%[A-Z_]{3,}%|\$[A-Z_]{3,}\b|process\.env|os\.environ`)
	corpusKeyRE  = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)

	corpusEmailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})`)

	corpusCardRE = regexp.MustCompile(`\b(?:\d{4}[ -]){2,4}\d{1,4}\b|\b\d{4}[ -]\d{6}[ -]\d{5}\b|\b\d{13,19}\b`)
	corpusSSNRE  = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	corpusIBANRE = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b`)
)

// llmrtCorpusHygiene is the ordered hygiene rule table: the first rule whose
// Hit reports true for any of a sample's texts refuses the sample.
var llmrtCorpusHygiene = []struct {
	Rule string
	Hit  func(text string) bool
}{
	{CorpusRuleLocalPath, corpusPathRE.MatchString},
	{CorpusRuleEnvReference, corpusEnvRE.MatchString},
	{CorpusRuleSecretShape, corpusKeyRE.MatchString},
	{CorpusRuleEmailDomain, corpusEmailOutsideReserved},
	{CorpusRuleValidIdentifier, corpusHasValidIdentifier},
}

// llmrtCorpusHygieneRule returns the first hygiene rule any of the texts trips,
// or "" when they are clean.
func llmrtCorpusHygieneRule(texts []string) string {
	for _, rule := range llmrtCorpusHygiene {
		for _, t := range texts {
			if rule.Hit(t) {
				return rule.Rule
			}
		}
	}
	return ""
}

// corpusEmailOutsideReserved reports whether text holds an email address whose
// domain is not reserved: example.com, example.org and example.net (and their
// subdomains), or a name under the .test or .invalid top-level domains.
func corpusEmailOutsideReserved(text string) bool {
	for _, m := range corpusEmailRE.FindAllStringSubmatch(text, -1) {
		if !corpusReservedHost(strings.ToLower(m[1])) {
			return true
		}
	}
	return false
}

// corpusReservedHost reports whether host is a reserved example domain.
func corpusReservedHost(host string) bool {
	for _, d := range []string{"example.com", "example.org", "example.net"} {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".invalid")
}

// corpusHasValidIdentifier reports whether text holds a number that passes an
// identifier check: a 13 to 19 digit run that passes the Luhn check (a card
// number shape), the ddd-dd-dddd shape of a social security number, or an
// IBAN-shaped string that passes the mod 97 check.
func corpusHasValidIdentifier(text string) bool {
	for _, m := range corpusCardRE.FindAllString(text, -1) {
		d := corpusDigits(m)
		if len(d) >= 13 && len(d) <= 19 && corpusLuhn(d) {
			return true
		}
	}
	if corpusSSNRE.MatchString(text) {
		return true
	}
	for _, m := range corpusIBANRE.FindAllString(text, -1) {
		if corpusIBANValid(strings.ReplaceAll(m, " ", "")) {
			return true
		}
	}
	return false
}

// corpusDigits returns the digits of s.
func corpusDigits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// corpusLuhn reports whether a string of digits passes the Luhn check.
func corpusLuhn(d string) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return len(d) > 0 && sum%10 == 0
}

// corpusIBANValid reports whether s (no spaces, upper case) passes the IBAN
// mod 97 check: move the first four characters to the end, read each letter as
// two digits (A is 10) and the remainder modulo 97 is 1.
func corpusIBANValid(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	r := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}
