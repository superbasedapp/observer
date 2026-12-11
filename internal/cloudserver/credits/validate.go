package credits

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// periodLayout is a billing month's name: "2026-11".
const periodLayout = "2006-01"

// PeriodOf is the calendar month (UTC) holding t.
func PeriodOf(t time.Time) string { return t.UTC().Format(periodLayout) }

// PeriodBounds parses a period and returns its start and end (UTC).
func PeriodBounds(period string) (start, end time.Time, err error) {
	start, err = time.Parse(periodLayout, period)
	if err != nil || start.Format(periodLayout) != period {
		return time.Time{}, time.Time{}, fmt.Errorf("period %q is not a month (YYYY-MM)", period)
	}
	return start, start.AddDate(0, 1, 0), nil
}

// CheckClosablePeriod refuses a period that is not a month or has not
// ended at now.
func CheckClosablePeriod(period string, now time.Time) *Refusal {
	_, end, err := PeriodBounds(period)
	if err != nil {
		return refuse(statusBadRequest, "bad_period", "%v", err)
	}
	if now.Before(end) {
		return refuse(statusConflict, "month_not_ended", "%s has not ended", period)
	}
	return nil
}

// CheckNetPrefix refuses a sign-up signal that is not a network: an IPv4
// /24 or an IPv6 /48 with no host bits.
// A full address is never kept.
func CheckNetPrefix(s string) *Refusal {
	bad := refuse(statusBadRequest, "bad_signal", "netPrefix is an IPv4 /24 or an IPv6 /48 (a network, never an address): got %s", s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return bad
	}
	want := 48
	if p.Addr().Is4() {
		want = 24
	}
	if p.Bits() != want || p.Masked() != p || p.Addr().Is4In6() {
		return bad
	}
	return nil
}

// uaFamily is a browser family and form: "chrome/desktop".
var uaFamily = regexp.MustCompile(`^[a-z0-9._-]{1,32}/[a-z0-9._-]{1,32}$`)

// CheckUAFamily refuses a browser family that is not "name/form".
func CheckUAFamily(s string) *Refusal {
	if !uaFamily.MatchString(s) {
		return refuse(statusBadRequest, "bad_signal", "uaFamily is a browser family and form such as chrome/desktop: got %q", s)
	}
	return nil
}

// Top-up bounds: whole dollars from $10 to $1,000.
const (
	TopUpMinCents = 1000
	TopUpMaxCents = 100000
)

// CheckTopUp refuses a top-up out of bounds.
func CheckTopUp(cents int64) *Refusal {
	if cents%100 != 0 || cents < TopUpMinCents || cents > TopUpMaxCents {
		return refuse(statusBadRequest, "bad_amount", "a top-up is whole dollars from $10 to $1000")
	}
	return nil
}

// CheckCommandFee refuses a command rate out of bounds.
func CheckCommandFee(usdPer1000 float64) *Refusal {
	if usdPer1000 < 0 || usdPer1000 > 1 || usdPer1000 != usdPer1000 {
		return refuse(statusBadRequest, "bad_command_fee", "commandFeePer1000Usd must be from 0 to 1 (US dollars per 1,000 commands)")
	}
	return nil
}

// NoticeKinds are the transactional notices a node may relay.
var NoticeKinds = []string{
	"signup_confirm", "org_invite", "verified_started", "verified_ending", "starter_ending",
	"spendcap_alert", "balance_alert", "org_deleted", "security_notice",
}

// CheckNotice refuses a notice the mail path does not carry: an unknown kind, no recipient, or an empty
// subject or text.
func CheckNotice(id, kind, to, subject, text string) *Refusal {
	known := false
	for _, k := range NoticeKinds {
		if k == kind {
			known = true
			break
		}
	}
	switch {
	case id == "" || len(id) > 128:
		return refuse(statusBadRequest, "bad_mail", "id is required (at most 128 characters)")
	case !known:
		return refuse(statusBadRequest, "bad_mail", "kind %q is not a transactional notice a node may send", kind)
	case !plausibleAddress(to):
		return refuse(statusBadRequest, "bad_mail", "to is not an email address")
	case strings.TrimSpace(subject) == "" || len(subject) > 200:
		return refuse(statusBadRequest, "bad_mail", "subject is required (at most 200 characters)")
	case strings.TrimSpace(text) == "" || len(text) > 20000:
		return refuse(statusBadRequest, "bad_mail", "text is required (at most 20,000 characters)")
	}
	return nil
}

// plausibleAddress is a cheap shape check of an email address: one @, a
// dot in the domain, no spaces or angle brackets, at most 254 characters.
func plausibleAddress(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, " <>\r\n\t,;") {
		return false
	}
	local, domain, ok := strings.Cut(s, "@")
	return ok && local != "" && strings.Contains(domain, ".") && !strings.Contains(domain, "@")
}

// CheckOrg refuses an org id that is empty or not printable (at most 128
// characters).
func CheckOrg(org string) *Refusal {
	if org == "" {
		return refuse(statusBadRequest, "bad_request", "org is required")
	}
	if len(org) > 128 {
		return refuse(statusBadRequest, "bad_request", "org is at most 128 characters")
	}
	for _, r := range org {
		if r < 0x21 || r > 0x7e {
			return refuse(statusBadRequest, "bad_request", "org is printable ASCII with no spaces")
		}
	}
	return nil
}

// Spend cap bounds (design section 2.2): whole dollars from $0 to $5,000;
// the default is $100.
const (
	DefaultCapCents = 10000
	MaxCapCents     = 500000
)

// CheckCap refuses a spend cap out of bounds.
func CheckCap(cents int64) error {
	if cents%100 != 0 || cents < 0 || cents > MaxCapCents {
		return fmt.Errorf("the spend cap is whole dollars from $0 to %s", USD(MaxCapCents))
	}
	return nil
}
