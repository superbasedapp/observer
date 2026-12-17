package secassess

import (
	"strconv"
	"strings"
)

// The words of a derived finding (F6). A result's message is the title the
// Findings tab lists, so it is built here, from closed tables and from values
// that already passed the id grammar and the place check, and never from text
// an agent wrote. A value that comes from the project (an operation of the
// OpenAPI file) goes through CleanText, the cleaning every other stored text
// gets.

// apiCheckWords is the title of each check of the API access test, by the id
// prefix of its finding (secassessapi's checkInfo prefixes).
var apiCheckWords = map[string]string{
	"nl":   "A call that needs a login answers without one",
	"bola": "One account can read another account's record",
	"bfla": "An ordinary account can call an admin operation",
}

// maxOpWords is the most characters of an operation a title carries.
const maxOpWords = 160

// maxPathWords is the most characters of a place a title carries.
const maxPathWords = 200

// ptWords is the words of a penetration test finding: the check and operation
// for the API access test (which Observer made), the test category and the
// place for an agent's finding.
func ptWords(f PTFinding, maker Maker, ref Ref) string {
	if maker == MakerObserver && f.Category == "APIT" {
		prefix, _, _ := strings.Cut(f.ID, "-")
		if w, ok := apiCheckWords[prefix]; ok {
			if op := CleanText(f.Route, maxOpWords); op != "" {
				return w + ": " + op
			}
			return w
		}
	}
	name := f.Category
	if c, ok := WSTGCategoryByID(f.Category); ok {
		name = c.Title
	} else if c, ok := LLMRTCategoryByID(f.Category); ok {
		name = c.Title
	}
	return name + ", a reported weakness" + wordsPlace(ref)
}

// tmWords is the words of a threat model finding: the category in words and the place.
func tmWords(t Threat, ref Ref) string {
	name := t.Category
	switch t.Framework {
	case FrameworkSTRIDE:
		if c, ok := StrideCategoryByID(t.Category); ok {
			name = c.Name
		}
	case FrameworkLINDDUN:
		if c, ok := LinddunCategoryByID(t.Category); ok {
			name = c.Name
		}
	}
	return name + ", a missing mitigation" + wordsPlace(ref)
}

// wordsPlace is " at path:line" for a place that passed the path check.
func wordsPlace(r Ref) string {
	p := CleanText(r.Path, maxPathWords)
	if p == "" {
		return ""
	}
	if r.Line > 0 {
		return " at " + p + ":" + strconv.Itoa(r.Line)
	}
	return " at " + p
}
