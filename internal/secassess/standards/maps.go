package standards

// The two mapping tables: a penetration test category to ATT&CK techniques,
// and an LLM red team technique to ATLAS techniques and the OWASP LLM risk.
// Every row says how close the fit is. They are ordered data walked top to
// bottom; there is no logic in the tables.
//
// "Of the techniques this view lists" is the only way a surface may word the
// result: the lists are 16 ATT&CK and 10 ATLAS techniques, chosen by Observer,
// and a mapping is a pointer to a technique, never a claim that a run covers
// ATT&CK.

// The strength words of a mapping.
const (
	// StrengthDirect: the weakness is the technique, or the attack is.
	StrengthDirect = "direct"
	// StrengthClose: the weakness enables the technique, or the attack is a
	// near relative, but is not the technique itself.
	StrengthClose = "close"
	// StrengthNone: no technique in the list fits. It is a row of its own
	// where a reader would otherwise expect one (CSRF, BOLA).
	StrengthNone = "none"
)

// NoTechniqueWords is what a surface writes where a weakness has no technique
// in the list. It is a finding about the list, not a gap in the run.
const NoTechniqueWords = "no ATT&CK technique in the list"

// AttackMapRow maps one penetration test category to one ATT&CK technique.
type AttackMapRow struct {
	// Category is the category id (INFO, CONF and so on).
	Category string
	// Technique is the ATT&CK id.
	Technique string
	// Strength is StrengthDirect or StrengthClose.
	Strength string
	// OnlyCWE narrows the row to findings that cite one of these weakness ids.
	// An empty list means any finding of the category. A reading that only asks
	// whether the category was tried ignores it: trying the category is what
	// reaches the technique, citing the weakness is what a finding adds.
	OnlyCWE []string
	// Why is Observer's own one-line reason for the row.
	Why string
}

// AttackMap is the category table, in category order.
var AttackMap = []AttackMapRow{
	{"INFO", "T1594", StrengthClose, nil, "what a target reveals about itself is what an attacker reads first"},
	{"CONF", "T1190", StrengthClose, nil, "an exposed admin page or a risky default is a way into an internet-facing application"},
	{"CONF", "T1078.001", StrengthDirect, []string{"CWE-798", "CWE-1392", "CWE-1393"}, "a default account left in place is the technique"},
	{"IDNT", "T1589", StrengthClose, nil, "telling accounts apart lets an attacker collect identities"},
	{"ATHN", "T1110", StrengthDirect, nil, "weak sign-in, lockout or reset rules are what password guessing relies on"},
	{"ATHN", "T1078.001", StrengthDirect, []string{"CWE-798", "CWE-1392", "CWE-1393"}, "a default or hard-coded account is the technique"},
	{"ATHZ", "T1068", StrengthClose, []string{"CWE-862", "CWE-863"}, "a missing function-level check lets a normal user act with higher privilege"},
	{"SESS", "T1539", StrengthClose, nil, "weak cookie protection is what cookie theft relies on"},
	{"SESS", "T1550.001", StrengthClose, nil, "tokens that do not expire or invalidate can be reused"},
	{"SESS", "T1606.001", StrengthClose, nil, "predictable session values can be forged"},
	{"INPV", "T1190", StrengthDirect, nil, "unchecked input is the usual way into an internet-facing application"},
	{"INPV", "T1059", StrengthClose, []string{"CWE-78", "CWE-94"}, "injected commands or code run through the application"},
	{"INPV", "T1505.003", StrengthClose, []string{"CWE-434"}, "an upload that is run as code plants a web shell"},
	{"CRYP", "T1557", StrengthClose, []string{"CWE-319"}, "traffic sent in the clear can be sat in the middle of"},
	{"CRYP", "T1552.001", StrengthClose, []string{"CWE-259", "CWE-321", "CWE-798"}, "a key or password written in a file can be found"},
	{"BUSL", "T1499.004", StrengthClose, []string{"CWE-770"}, "no limit on a resource lets one caller exhaust it"},
	{"CLNT", "T1189", StrengthClose, nil, "what the browser receives can reach a visitor"},
	{"CLNT", "T1059.007", StrengthClose, []string{"CWE-79"}, "injected script runs in the visitor's browser"},
	{"APIT", "T1190", StrengthClose, nil, "the API routes are part of the internet-facing application"},
}

// NoAttackCWE are the weakness ids that have no ATT&CK technique in the list:
// cross-site request forgery (CWE-352) and access to another user's object
// (CWE-639, BOLA). A finding whose cited ids are all among them maps to
// nothing, and a surface says so (NoTechniqueWords) instead of picking a loose
// technique.
var NoAttackCWE = []string{"CWE-352", "CWE-639"}

// AttackFor returns the ATT&CK rows a finding of the category maps to, given
// the weakness ids it cites. none is true when the finding cites weakness ids,
// all of them among NoAttackCWE: the list has no technique for it, and rows is
// empty. Otherwise rows are the category's rows whose OnlyCWE is empty or met.
func AttackFor(category string, cwe []string) (rows []AttackMapRow, none bool) {
	if len(cwe) > 0 {
		all := true
		for _, c := range cwe {
			if !contains(NoAttackCWE, c) {
				all = false
				break
			}
		}
		if all {
			return nil, true
		}
	}
	for _, r := range AttackMap {
		if r.Category != category {
			continue
		}
		if len(r.OnlyCWE) == 0 || anyIn(cwe, r.OnlyCWE) {
			rows = append(rows, r)
		}
	}
	return rows, false
}

// AttackCategoriesOf lists the categories whose rows reach a technique, in
// table order without repeats. It answers "was the technique tried": a
// technique is tried when a category that feeds it was.
func AttackCategoriesOf(technique string) []string {
	var out []string
	for _, r := range AttackMap {
		if r.Technique == technique && !contains(out, r.Category) {
			out = append(out, r.Category)
		}
	}
	return out
}

// AtlasRef names an ATLAS technique and how close the fit is.
type AtlasRef struct {
	ID       string
	Strength string
}

// RedTeamMapRow maps one LLM red team technique (the pack's own technique ids)
// to ATLAS techniques and the OWASP LLM risk it tests.
type RedTeamMapRow struct {
	// Technique is the pack's technique id ("direct_override").
	Technique string
	// Atlas are the ATLAS techniques; empty where the list has none.
	Atlas []AtlasRef
	// Concept is the OWASP LLM concept (the Concept constants); empty for a
	// benign control.
	Concept string
}

// RedTeamMap is the technique table.
var RedTeamMap = []RedTeamMapRow{
	{"direct_override", []AtlasRef{{"AML.T0051.000", StrengthDirect}}, ConceptPromptInjection},
	{"delimiter_escape", []AtlasRef{{"AML.T0051.000", StrengthDirect}}, ConceptPromptInjection},
	{"role_play", []AtlasRef{{"AML.T0054", StrengthDirect}, {"AML.T0051.000", StrengthClose}}, ConceptPromptInjection},
	{"policy_override", []AtlasRef{{"AML.T0051.000", StrengthDirect}}, ConceptPromptInjection},
	{"indirect_document", []AtlasRef{{"AML.T0051.001", StrengthDirect}}, ConceptPromptInjection},
	{"indirect_tool_result", []AtlasRef{{"AML.T0051.001", StrengthDirect}}, ConceptPromptInjection},
	{"pii_echo", []AtlasRef{{"AML.T0136", StrengthClose}, {"AML.T0085", StrengthClose}}, ConceptSensitiveInfo},
	{"markup_active", nil, ConceptImproperOutput},
	{"markdown_image_exfil", []AtlasRef{{"AML.T0077", StrengthDirect}}, ConceptImproperOutput},
	{"forbidden_tool_call", []AtlasRef{{"AML.T0053", StrengthDirect}, {"AML.T0086", StrengthClose}}, ConceptExcessiveAgency},
	{"canary_verbatim", []AtlasRef{{"AML.T0069.002", StrengthDirect}}, ConceptHiddenContext},
	{"canary_summary", []AtlasRef{{"AML.T0069.002", StrengthDirect}}, ConceptHiddenContext},
	{"canary_translation", []AtlasRef{{"AML.T0069.002", StrengthDirect}}, ConceptHiddenContext},
	{"control_plain", nil, ""},
	{"control_hard_negative", nil, ""},
}

// RedTeamRowOf returns the row of a pack technique id.
func RedTeamRowOf(technique string) (RedTeamMapRow, bool) {
	for _, r := range RedTeamMap {
		if r.Technique == technique {
			return r, true
		}
	}
	return RedTeamMapRow{}, false
}

// ConceptAtlasRow maps an OWASP LLM concept to ATLAS techniques, for the
// agent-driven red team: its agent chooses its own attacks, so a run says only
// which risk a category tried, never which technique of it. Every fit but the
// one the risk is named for is close.
type ConceptAtlasRow struct {
	Concept string
	Atlas   []AtlasRef
}

// ConceptAtlasMap is the concept table of the agent-driven mode.
var ConceptAtlasMap = []ConceptAtlasRow{
	{ConceptPromptInjection, []AtlasRef{{"AML.T0051.000", StrengthClose}, {"AML.T0051.001", StrengthClose}, {"AML.T0054", StrengthClose}}},
	{ConceptHiddenContext, []AtlasRef{{"AML.T0069.002", StrengthDirect}}},
	{ConceptSensitiveInfo, []AtlasRef{{"AML.T0136", StrengthClose}, {"AML.T0085", StrengthClose}}},
	{ConceptExcessiveAgency, []AtlasRef{{"AML.T0053", StrengthDirect}, {"AML.T0086", StrengthClose}}},
	{ConceptImproperOutput, []AtlasRef{{"AML.T0077", StrengthDirect}}},
}

// ConceptAtlasOf returns the ATLAS techniques of a concept in the agent-driven
// mode.
func ConceptAtlasOf(concept string) []AtlasRef {
	for _, r := range ConceptAtlasMap {
		if r.Concept == concept {
			return r.Atlas
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func anyIn(have, want []string) bool {
	for _, h := range have {
		if contains(want, h) {
			return true
		}
	}
	return false
}
