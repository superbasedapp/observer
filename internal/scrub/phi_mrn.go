package scrub

import "regexp"

// phi_mrn.go is the medical record number (MRN) rule of the PHI table
// (M40). An MRN has no checksum and no national format: each hospital or
// EHR mints its own. The rule is therefore "validated shape + a REQUIRED
// context word": a bare 6-10 digit number is never an MRN on its own.

// mrnRE is the MRN shape: an optional 1-3 letter facility prefix, an
// optional hyphen after it, and 6 to 10 digits, on word boundaries
// ("MRN12345678", "AB-1234567", "00482913").
var mrnRE = regexp.MustCompile(`\b(?:[A-Za-z]{1,3}-?)?\d{6,10}\b`)

// mrnContextWords are the phrases (substring match) one of which must sit
// within phiContextRadius bytes of an MRN candidate. Each one names a
// patient's record identifier; none is a generic word like "number" or
// "id" alone, which would turn every order or ticket number near them into
// PHI. "patient id" also covers "patient identifier", "medical record"
// also covers "medical records".
var mrnContextWords = []string{
	"medical record",
	"med rec",
	"record number",
	"record no",
	"chart number",
	"chart no",
	"patient id",
	"patient number",
	"patient no",
	"hospital number",
	"hospital no",
}

// mrnContextTokens are the abbreviations matched as whole words only:
// "mrn" is a substring of "mRNA", which is not a record number.
var mrnContextTokens = []string{"mrn"}

// mrnValid checks an MRN candidate: an optional 1-3 letter prefix and
// hyphen, then 6 to 10 digits that are not one repeated digit ("000000")
// and not a strictly ascending ("123456") or descending ("987654") run, the
// placeholder shapes. Published test values are suppressed separately
// (isTestValue, applied by findPHI to every rule).
func mrnValid(v string) bool {
	i := 0
	for i < len(v) && i < 3 && isASCIILetterAt(v, i) {
		i++
	}
	if i > 0 && i < len(v) && v[i] == '-' {
		i++
	}
	digits := v[i:]
	if len(digits) < 6 || len(digits) > 10 {
		return false
	}
	for j := 0; j < len(digits); j++ {
		if digits[j] < '0' || digits[j] > '9' {
			return false
		}
	}
	return !allIdenticalDigits(digits) && !strictlyAscendingDigits(digits) && !strictlyDescendingDigits(digits)
}

// strictlyDescendingDigits reports whether d is a strictly descending run
// of digits, each exactly one less than the previous (e.g. "987654").
func strictlyDescendingDigits(d string) bool {
	for i := 1; i < len(d); i++ {
		if int(d[i]-'0') != int(d[i-1]-'0')-1 {
			return false
		}
	}
	return true
}
