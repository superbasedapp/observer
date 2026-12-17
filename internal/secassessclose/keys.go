package secassessclose

import (
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// ImportTool is the import tool every assessment's findings are imported under
// (the dashboard seam passes it to the SARIF import): the rule id the import
// records is ImportTool + "/" + the derived rule id.
const ImportTool = "other"

// LocalKeyFor is the local key the import records a derived result under, for
// a project (its root hash, secposture.ProjectRootHash). It is "" for a result
// that carries no fingerprint. The inputs are the import's own: the rule id the
// import writes, and the identity of the result's one partial fingerprint.
func LocalKeyFor(projectRootHash string, r secassess.DerivedResult) string {
	if projectRootHash == "" || r.RuleID == "" || r.Fingerprint == "" || r.FingerprintName == "" {
		return ""
	}
	id := secscan.PartialFingerprintIdentity(map[string]string{r.FingerprintName: r.Fingerprint})
	return secfinding.LocalKey(projectRootHash, ImportTool+"/"+r.RuleID, id)
}

// RuleIDFor is the rule id a derived result is recorded under in findings.
func RuleIDFor(r secassess.DerivedResult) string { return ImportTool + "/" + r.RuleID }

// Place is where an imported result stands in findings: the local key the
// import records it under, its rule id as recorded, and the file and line it
// carries. The key finds the row the import made; the place finds the row when
// the import matched the result to an existing row by its second identity
// (secfinding.ContextKey) and so kept that row's own key.
type Place struct {
	Key    string
	RuleID string
	Path   string
	Line   int
}

// PlacesBySource maps the id of each finding of a derivation
// (DerivedResult.Source) to the place its result is recorded at. A finding that
// shares its result with another (secassess.Excluded.Duplicate) has no entry:
// it is not tracked on a row of its own.
func PlacesBySource(projectRootHash string, results []secassess.DerivedResult) map[string]Place {
	out := make(map[string]Place, len(results))
	for _, r := range results {
		if k := LocalKeyFor(projectRootHash, r); k != "" && r.Source != "" {
			out[r.Source] = Place{Key: k, RuleID: RuleIDFor(r), Path: r.Path, Line: r.Line}
		}
	}
	return out
}
