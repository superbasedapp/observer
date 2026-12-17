package superbased

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// quota.go: the customer governance API's client (AI gateway wave 2, lane
// W2-BUDSCOPE): GetQuota reads one of your app's customers' or end users'
// remaining AI gateway budget, GetUsageLedger pages that subject's usage
// ledger. Both read the org's /v1/sdk API (the online destination, with the
// SDK key) and nothing else: there is no machine-side equivalent.
//
// The API is off until the organization's admin turns it on; until then
// both return an error wrapping ErrCustomerAPIDisabled. An end user's id is
// sent to the org, which keys it the way the gateway does; the answer never
// carries it back.

// Customer governance API errors. Use errors.Is.
var (
	// ErrCustomerAPIDisabled is the org's answer while its customer
	// governance API is off (the default).
	ErrCustomerAPIDisabled = errors.New("superbased: the customer governance API is off for this organization")
	// ErrQuotaUnavailable is any other failure: no online destination or
	// key, a transport failure, or a server error.
	ErrQuotaUnavailable = errors.New("superbased: customer quota unavailable")
)

// QuotaSubject names whose quota is read: exactly one of Customer (the
// verified tenant id the gateway scopes customer budgets by) and EndUser.
type QuotaSubject struct {
	Customer string
	EndUser  string
}

// QuotaLimit is one unit of a window: the cap, what is committed against it
// (settled plus held) and what remains (never below zero). Unit is usd,
// tokens or requests.
type QuotaLimit struct {
	Unit      string  `json:"unit"`
	Cap       float64 `json:"cap"`
	Committed float64 `json:"committed"`
	Remaining float64 `json:"remaining"`
}

// QuotaWindow is one configured cap's current window.
type QuotaWindow struct {
	Window      string       `json:"window"`
	WindowValue string       `json:"window_value"`
	Timezone    string       `json:"timezone,omitempty"`
	Enforcement string       `json:"enforcement,omitempty"`
	ResetAt     string       `json:"reset_at,omitempty"`
	WindowStart string       `json:"window_start,omitempty"`
	WindowEnd   string       `json:"window_end,omitempty"`
	Limits      []QuotaLimit `json:"limits"`
}

// QuotaSubjectInfo is what the answer says it read: the level, and the id
// for a customer (never for an end user).
type QuotaSubjectInfo struct {
	Level string `json:"level"`
	ID    string `json:"id,omitempty"`
}

// Quota is GET /v1/sdk/quota's answer.
type Quota struct {
	APIVersion string           `json:"api_version"`
	Subject    QuotaSubjectInfo `json:"subject"`
	Windows    []QuotaWindow    `json:"windows"`
}

// UsageLedgerBucket is one of the subject's window buckets an entry counted in.
type UsageLedgerBucket struct {
	Window      string `json:"window"`
	WindowValue string `json:"window_value"`
}

// UsageLedgerEntry is one gateway reservation in the export: ids, times,
// amounts and units, no content.
type UsageLedgerEntry struct {
	RequestID       string              `json:"request_id"`
	Model           string              `json:"model,omitempty"`
	CreatedAt       string              `json:"created_at"`
	SettledAt       string              `json:"settled_at,omitempty"`
	Settled         bool                `json:"settled"`
	Status          string              `json:"status,omitempty"`
	WorstCaseUSD    float64             `json:"worst_case_usd"`
	ActualUSD       float64             `json:"actual_usd"`
	WorstCaseTokens int64               `json:"worst_case_tokens"`
	ActualTokens    int64               `json:"actual_tokens"`
	Requests        int64               `json:"requests"`
	Windows         []UsageLedgerBucket `json:"windows"`
}

// UsageLedgerPage is one page of GET /v1/sdk/usage-ledger; NextCursor ""
// means there are no more.
type UsageLedgerPage struct {
	APIVersion string             `json:"api_version"`
	Subject    QuotaSubjectInfo   `json:"subject"`
	Entries    []UsageLedgerEntry `json:"entries"`
	NextCursor string             `json:"next_cursor"`
}

// MaxUsageLedgerPage is the largest page the org serves.
const MaxUsageLedgerPage = 500

func (s QuotaSubject) query() ([]queryParam, error) {
	c, u := strings.TrimSpace(s.Customer), strings.TrimSpace(s.EndUser)
	switch {
	case (c == "") == (u == ""):
		return nil, fmt.Errorf("%w: name exactly one of Customer or EndUser", ErrInvalidArgument)
	case c != "":
		return []queryParam{{"customer", c}}, nil
	default:
		return []queryParam{{"end_user", u}}, nil
	}
}

// governanceGet makes one GET on the org's governance API and decodes a 200
// into out.
func governanceGet(ctx context.Context, path string, query []queryParam, out any) error {
	var online *side
	for _, sd := range sides(nil) {
		if sd.name == DestinationOnline {
			sd := sd
			online = &sd
		}
	}
	if online == nil {
		return fmt.Errorf("%w: %s", ErrQuotaUnavailable, unavailableReason(nil))
	}
	resp := doRequest(ctx, "GET", joinURL(online.base, path, query), nil, online.headers, online.timeout)
	switch {
	case resp.status == 200:
		if err := json.Unmarshal(resp.raw, out); err != nil {
			return fmt.Errorf("%w: the answer is not the expected JSON: %v", ErrQuotaUnavailable, err) //nolint:errorlint // the public chain is ErrQuotaUnavailable only; wrapping the decode error too would widen what errors.Is/As match
		}
		return nil
	case resp.status == 404 && resp.errorCode() == "customer_api_disabled":
		return ErrCustomerAPIDisabled
	case resp.status == 400:
		return fmt.Errorf("%w: %s", ErrInvalidArgument, resp.describe())
	default:
		return fmt.Errorf("%w: %s", ErrQuotaUnavailable, resp.describe())
	}
}

// GetQuota returns the subject's remaining AI gateway budget in every
// configured window and unit.
func GetQuota(ctx context.Context, subject QuotaSubject) (*Quota, error) {
	q, err := subject.query()
	if err != nil {
		return nil, err
	}
	var out Quota
	if err := governanceGet(ctx, "/v1/sdk/quota", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetUsageLedger returns one page of the subject's usage ledger, newest
// first: cursor "" starts at the newest, then pass the page's NextCursor;
// limit 0 is the server's default page, otherwise 1 to MaxUsageLedgerPage.
func GetUsageLedger(ctx context.Context, subject QuotaSubject, cursor string, limit int) (*UsageLedgerPage, error) {
	q, err := subject.query()
	if err != nil {
		return nil, err
	}
	if limit < 0 || limit > MaxUsageLedgerPage {
		return nil, fmt.Errorf("%w: limit must be 0 to %d", ErrInvalidArgument, MaxUsageLedgerPage)
	}
	if limit > 0 {
		q = append(q, queryParam{"limit", strconv.Itoa(limit)})
	}
	if cursor != "" {
		q = append(q, queryParam{"cursor", cursor})
	}
	var out UsageLedgerPage
	if err := governanceGet(ctx, "/v1/sdk/usage-ledger", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
