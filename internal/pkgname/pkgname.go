package pkgname

import (
	"regexp"
	"strings"
)

// rule is one ecosystem's registry rule: the OSV base ecosystem it applies
// to and how a name is folded.
type rule struct {
	base string
	fold func(string) string
}

// rules is THE table, one test case per row. An ecosystem with no row
// compares names exactly (Go module paths, Maven coordinates, npm, the OS
// package ecosystems and the rest are case-sensitive or already
// canonical in every source). Each row is the registry's own rule:
//   - PyPI: PEP 503, lower case and every run of '-', '_' and '.' one '-'.
//   - NuGet: package ids are case-insensitive.
//   - Packagist: vendor/package names are lower case by rule.
//   - crates.io: case-insensitive, and '-' and '_' name the same crate.
//   - Pub and Hex: names are lower case by rule.
var rules = []rule{
	{base: "PyPI", fold: PEP503},
	{base: "NuGet", fold: strings.ToLower},
	{base: "Packagist", fold: strings.ToLower},
	{base: "crates.io", fold: func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }},
	{base: "Pub", fold: strings.ToLower},
	{base: "Hex", fold: strings.ToLower},
}

var pep503Run = regexp.MustCompile(`[-_.]+`)

// PEP503 is PEP 503's name normalisation: lower case, every run of '-',
// '_' and '.' a single '-'.
func PEP503(name string) string {
	return pep503Run.ReplaceAllString(strings.ToLower(name), "-")
}

// Canon is name in its registry's comparable form for ecosystem (an OSV
// ecosystem, its base before the first ':' deciding the row): two
// spellings of one package give the same string. An ecosystem with no row
// gives name unchanged.
func Canon(ecosystem, name string) string {
	base, _, _ := strings.Cut(ecosystem, ":")
	for _, r := range rules {
		if r.base == base {
			return r.fold(name)
		}
	}
	return name
}
