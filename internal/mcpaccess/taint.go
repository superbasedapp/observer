package mcpaccess

import (
	"strings"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// Detector and taint names (lane W2-MCPARGS). A tool result is scanned with
// the scrub detector library (internal/scrub FindPIIScan / FindSecrets, the
// W1-DETECT-VOCAB export surface); a detector is named as a family ("pii",
// "secrets") or one member ("pii.card", "secrets.github_pat"). The SAME
// names are taint names: a result that matches "pii.card" taints the
// caller's session with "pii.card" and its family "pii", so a grant naming
// either refuses a later call. Names are a closed vocabulary drawn from the
// library, so taint state never holds anything but these strings.
const (
	DetectorFamilyPII     = "pii"
	DetectorFamilySecrets = "secrets"
)

// ResultAction is what a grant's result scan does when a detector matches.
type ResultAction string

// Result actions.
const (
	// ResultTaint records the matched detectors' taint names on the session
	// and releases the result unchanged.
	ResultTaint ResultAction = "taint"
	// ResultRedact replaces each matched span with a redaction marker (the
	// session is tainted too).
	ResultRedact ResultAction = "redact"
	// ResultBlock withholds the result: the caller receives a JSON-RPC error
	// (the session is tainted too).
	ResultBlock ResultAction = "block"
)

// ResultActions is the closed result-action vocabulary.
var ResultActions = []ResultAction{ResultTaint, ResultRedact, ResultBlock}

// MaxResultDetectors and MaxGrantTaints bound a grant's lists.
const (
	MaxResultDetectors = 32
	MaxGrantTaints     = 32
)

// ResultScan is a grant's result-scan rule (conditions_json "result_scan").
// Detectors empty means every detector family.
type ResultScan struct {
	Detectors []string     `json:"detectors,omitempty"`
	Action    ResultAction `json:"action"`
}

// TaintNames returns the closed detector / taint vocabulary: the two
// families, then "pii.<category>" for every scrub PII category and
// "secrets.<type>" for every certain secret type, in library order.
func TaintNames() []string {
	out := []string{DetectorFamilyPII, DetectorFamilySecrets}
	for _, c := range scrub.PIICategories() {
		out = append(out, DetectorFamilyPII+"."+c)
	}
	for _, t := range scrub.SecretTypes() {
		out = append(out, DetectorFamilySecrets+"."+t)
	}
	return out
}

// IsTaintName reports whether name is in TaintNames.
func IsTaintName(name string) bool {
	fam, member, dotted := strings.Cut(name, ".")
	switch fam {
	case DetectorFamilyPII:
		return !dotted || scrub.IsPIICategory(member)
	case DetectorFamilySecrets:
		return !dotted || scrub.IsSecretType(member)
	}
	return false
}

// TaintFamily returns the family of a taint name ("pii.card" -> "pii").
func TaintFamily(name string) string {
	fam, _, _ := strings.Cut(name, ".")
	return fam
}

// ValidResultAction reports whether a is one of ResultActions.
func ValidResultAction(a ResultAction) bool {
	for _, x := range ResultActions {
		if x == a {
			return true
		}
	}
	return false
}
