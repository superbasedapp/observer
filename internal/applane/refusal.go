package applane

import (
	"strconv"
	"strings"
	"unicode"
)

// refusal.go is the audit vocabulary of a lane refusal (W1-UPKEEP, the L7
// residual "a lane refusal writes no audit row"): every refusal the proxy
// writes on an /up/<id> app lane (an exposed listener, a model outside the
// lane's list, a budget refusal) becomes one metadata-only row in the
// machine's AI Apps admission event log, the log the AI Apps pages already
// read and where the per-user budget breaches are recorded (criterion
// budget.user_*). The obs wiring point maps RefusalAudit onto the row; this
// package decides what the row says.

// RefusalCriterionPrefix prefixes every lane refusal's criterion id, so a
// reader can tell lane refusals from admission policy verdicts.
const RefusalCriterionPrefix = "app_lane."

// The fixed parts of a lane refusal's audit row: a refusal is an enforced
// deny (the call was never forwarded).
const (
	RefusalMode     = "enforce"
	RefusalDecision = "deny"
	RefusalSeverity = "high"
)

// maxRefusalModelLen bounds the client-supplied model name in the excerpt.
const maxRefusalModelLen = 128

// RefusalAudit is what one lane refusal's audit row records.
type RefusalAudit struct {
	// Criterion is RefusalCriterionPrefix + the refusal code.
	Criterion string
	// Excerpt is a one-line metadata description (lane, code, status, model
	// and service): never a prompt or a key.
	Excerpt string
}

// AuditRefusal builds the audit row of one lane refusal. code is the code the
// proxy wrote (normalized to lower-case [a-z0-9_]; "" reads "refused"); model
// is the client-supplied model name, bounded and stripped of control
// characters; service is the app's service name (already normalized by
// NormalizeService, "" when absent), bounded the same way.
func AuditRefusal(lane, code, model, service string, status int) RefusalAudit {
	c := normalizeRefusalCode(code)
	var b strings.Builder
	b.WriteString("app lane ")
	b.WriteString(strconv.Quote(lane))
	b.WriteString(" refused the call: ")
	b.WriteString(c)
	if status > 0 {
		b.WriteString(" (HTTP ")
		b.WriteString(strconv.Itoa(status))
		b.WriteString(")")
	}
	if m := cleanRefusalModel(model); m != "" {
		b.WriteString(", model ")
		b.WriteString(strconv.Quote(m))
	}
	if sv := cleanRefusalModel(service); sv != "" {
		b.WriteString(", service ")
		b.WriteString(strconv.Quote(sv))
	}
	return RefusalAudit{Criterion: RefusalCriterionPrefix + c, Excerpt: b.String()}
}

// normalizeRefusalCode keeps a refusal code to [a-z0-9_], at most 64.
func normalizeRefusalCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(code)) {
		if b.Len() >= 64 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "refused"
	}
	return b.String()
}

// cleanRefusalModel drops control characters and bounds the length (the
// model name and the service name alike).
func cleanRefusalModel(model string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(model) {
		if unicode.IsControl(r) {
			continue
		}
		if b.Len()+len(string(r)) > maxRefusalModelLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
