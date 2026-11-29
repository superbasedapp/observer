package scrub

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// phi_dos.go is the date-of-service rule of the PHI table (M40). A date is
// everywhere in ordinary text, so the rule is "a real calendar date in one
// of the written shapes below + a REQUIRED context word naming a clinical
// encounter": a date alone is never a date of service.

// dosRE is the date-of-service shape, one alternation per written form:
//
//   - MM/DD/YYYY and M/D/YY (US numeric, slash separated);
//   - YYYY-MM-DD (ISO 8601 calendar date);
//   - "Mon D, YYYY" and "Month D YYYY" (an English month name or its
//     three-letter abbreviation, an optional period after the
//     abbreviation, an optional comma after the day), case-insensitive.
var dosRE = regexp.MustCompile(`\b(?:\d{1,2}/\d{1,2}/(?:\d{4}|\d{2})|\d{4}-\d{2}-\d{2}|(?i:(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.? \d{1,2},? \d{4}))\b`)

// dosContextWords are the phrases (substring match) one of which must sit
// within phiContextRadius bytes of a date-of-service candidate. Each one
// names the date of a clinical encounter; a birth date ("dob") is not a
// date of service and is deliberately absent.
var dosContextWords = []string{
	"date of service",
	"service date",
	"date of visit",
	"visit date",
	"admission date",
	"admitted",
	"discharge date",
	"discharged",
	"encounter date",
	"seen on",
}

// dosContextTokens are the abbreviations matched as whole words only:
// "dos" is a substring of "windows", "dosage" and "doses".
var dosContextTokens = []string{"dos"}

// dosMinYear and dosMaxYear bound a date of service's year.
const (
	dosMinYear = 1900
	dosMaxYear = 2100
)

// dosMonths maps a lowercased month name or abbreviation ("sept" too) to
// its number.
var dosMonths = map[string]int{
	"jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
	"apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
	"aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9,
	"oct": 10, "october": 10, "nov": 11, "november": 11, "dec": 12, "december": 12,
}

// dosValid reports whether a dosRE candidate is a real calendar date (month
// 1-12, a day that exists in that month, February 29 only in a leap year)
// with a year in [dosMinYear, dosMaxYear]. A two-digit year YY reads as
// 20YY when YY <= 68 and 19YY otherwise (the POSIX strptime %y pivot).
func dosValid(v string) bool {
	y, m, d, ok := parseDOS(v)
	if !ok || y < dosMinYear || y > dosMaxYear || m < 1 || m > 12 || d < 1 {
		return false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	return t.Year() == y && int(t.Month()) == m && t.Day() == d
}

// parseDOS splits a dosRE candidate into year, month and day by its
// written form.
func parseDOS(v string) (y, m, d int, ok bool) {
	switch {
	case strings.Contains(v, "/"):
		parts := strings.Split(v, "/")
		if len(parts) != 3 {
			return 0, 0, 0, false
		}
		m, ok1 := atoiDigits(parts[0])
		d, ok2 := atoiDigits(parts[1])
		y, ok3 := atoiDigits(parts[2])
		if !ok1 || !ok2 || !ok3 {
			return 0, 0, 0, false
		}
		if len(parts[2]) == 2 {
			if y <= 68 {
				y += 2000
			} else {
				y += 1900
			}
		}
		return y, m, d, true
	case strings.Contains(v, "-"):
		parts := strings.Split(v, "-")
		if len(parts) != 3 {
			return 0, 0, 0, false
		}
		y, ok1 := atoiDigits(parts[0])
		m, ok2 := atoiDigits(parts[1])
		d, ok3 := atoiDigits(parts[2])
		return y, m, d, ok1 && ok2 && ok3
	default:
		fields := strings.Fields(strings.ToLower(strings.ReplaceAll(v, ",", " ")))
		if len(fields) != 3 {
			return 0, 0, 0, false
		}
		month, known := dosMonths[strings.TrimSuffix(fields[0], ".")]
		d, ok1 := atoiDigits(fields[1])
		y, ok2 := atoiDigits(fields[2])
		return y, month, d, known && ok1 && ok2
	}
}

// atoiDigits parses a non-empty run of ASCII digits.
func atoiDigits(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}
