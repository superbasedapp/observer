package credits

import "fmt"

// Refusal is a billing refusal: the HTTP status, the stable code and the
// sentence the client shows (and, for a usage batch, the next batch it
// should send). The API writes it as {"code","error"[,"expect"]}.
type Refusal struct {
	Status int
	Code   string
	Msg    string
	// Expect is the next expected usage batch (usage refusals only).
	Expect int64
}

func (r *Refusal) Error() string { return fmt.Sprintf("%d %s: %s", r.Status, r.Code, r.Msg) }

func refuse(status int, code, format string, args ...any) *Refusal {
	return &Refusal{Status: status, Code: code, Msg: fmt.Sprintf(format, args...)}
}

// The statuses a refusal carries (net/http's numbers; this package does not
// import net/http).
const (
	statusBadRequest = 400
	statusPayment    = 402
	statusConflict   = 409
	statusNotImpl    = 501
)

// ImportNotEnabled is the answer to an account or card import when
// this deployment takes no imports (the operator's
// SBCI_CREDITS_IMPORT, off by default): nothing is recorded.
func ImportNotEnabled() *Refusal {
	return refuse(statusNotImpl, "import_not_enabled", "this billing service takes no imports")
}

// MailNotSupported is the answer to a relayed notice when this deployment
// has no mail path: nothing is queued or kept. How a node treats it is not
// settled (design note section 12, item 4).
func MailNotSupported() *Refusal {
	return refuse(statusNotImpl, "mail_not_supported", "this billing service sends no mail; send the notice another way")
}
