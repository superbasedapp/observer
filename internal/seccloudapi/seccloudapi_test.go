package seccloudapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/seccloud"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

const secret = "S3CR3T-token-value"

type fakeAPI map[string]string // path (no query) -> body; missing -> 404

func (f fakeAPI) Get(_ context.Context, req Request) (Response, error) {
	if f == nil {
		return Response{}, errors.New("dial tcp: connection refused")
	}
	if req.Header["Authorization"] != "Bearer "+secret {
		return Response{Status: 401}, nil
	}
	p := strings.TrimPrefix(req.URL, "https://api.hetzner.cloud/v1")
	p, _, _ = strings.Cut(p, "?")
	b, ok := f[p]
	if !ok {
		return Response{Status: 404}, nil
	}
	return Response{Status: 200, Body: []byte(b)}, nil
}

func hetznerAccount() seccloud.Account {
	return seccloud.Account{Provider: seccloud.Hetzner, ID: "1234", AcceptedAt: time.Unix(1, 0)}
}

// TestRunHetzner: findings on an open server and firewall, a clean run once
// fixed, a down provider and a refused token read not checked (never
// clean), and a failed read leaves only its own checks not checked.
func TestRunHetzner(t *testing.T) {
	open := fakeAPI{
		"/servers":        `{"servers":[{"id":1,"name":"web","public_net":{"ipv4":{"ip":"203.0.113.1"},"firewalls":[]}}],"meta":{"pagination":{"next_page":null}}}`,
		"/firewalls":      `{"firewalls":[{"id":7,"name":"fw","applied_to":[{"type":"server"}],"rules":[{"direction":"in","protocol":"tcp","port":"20-25","source_ips":["0.0.0.0/0"]}]}]}`,
		"/load_balancers": `{"load_balancers":[]}`,
		"/certificates":   `{"certificates":[]}`,
	}
	fixed := fakeAPI{
		"/servers":        `{"servers":[{"id":1,"name":"web","public_net":{"ipv4":{"ip":"203.0.113.1"},"firewalls":[{"id":7}]}}]}`,
		"/firewalls":      `{"firewalls":[{"id":7,"name":"fw","applied_to":[{"type":"server"}],"rules":[{"direction":"in","protocol":"tcp","port":"22","source_ips":["198.51.100.0/24"]}]}]}`,
		"/load_balancers": `{"load_balancers":[]}`,
		"/certificates":   `{"certificates":[]}`,
	}
	noLB := fakeAPI{"/servers": fixed["/servers"], "/firewalls": fixed["/firewalls"], "/certificates": fixed["/certificates"]}
	cred := Credential{provider: seccloud.Hetzner, token: secret}
	cases := []struct {
		name     string
		api      fakeAPI
		cred     Credential
		outcome  secscan.Outcome
		reason   string
		findings int
		scanned  int
	}{
		{"open", open, cred, secscan.OutcomeFindings, "", 2, 4},
		{"fixed", fixed, cred, secscan.OutcomeClean, "", 0, 4},
		{"down", nil, cred, secscan.OutcomeNotScanned, ReasonUnreachable, 0, 0},
		{"token refused", fixed, Credential{provider: seccloud.Hetzner, token: "other"}, secscan.OutcomeNotScanned, ReasonSignIn, 0, 0},
		{"one read failed", noLB, cred, secscan.OutcomeUnknown, ReasonPartlyChecked, 0, 3},
		{"no key", fixed, Credential{}, secscan.OutcomeNotScanned, ReasonNoKey, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Run(context.Background(), RunInput{Account: hetznerAccount(), Credential: tc.cred, Fetcher: tc.api, RootHash: "h"})
			if err != nil {
				t.Fatal(err)
			}
			if res.Coverage.Outcome != tc.outcome || res.Coverage.Reason != tc.reason || len(res.Findings) != tc.findings || len(res.Coverage.Scanned) != tc.scanned {
				t.Fatalf("outcome %s reason %q findings %d scanned %d", res.Coverage.Outcome, res.Coverage.Reason, len(res.Findings), len(res.Coverage.Scanned))
			}
			b, _ := json.Marshal(res)
			if strings.Contains(string(b), secret) || strings.Contains(fmt.Sprint(res), secret) {
				t.Fatal("the result holds the key")
			}
		})
	}
}

// TestCredentialNeverPrints: no formatting of a credential shows a value.
func TestCredentialNeverPrints(t *testing.T) {
	c := Credential{provider: seccloud.OVH, appKey: secret, appSecret: secret, consumerKey: secret, token: secret}
	b, _ := json.Marshal(struct{ C Credential }{c})
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s %q %x", c, c, c, c, c, c), string(b), fmt.Sprint(&c)} {
		if strings.Contains(s, secret) || strings.Contains(s, fmt.Sprintf("%x", secret)) {
			t.Fatalf("a credential printed its value: %s", s)
		}
	}
}

// TestParseConfig reads each command line's own config layout.
func TestParseConfig(t *testing.T) {
	hc := "active_context = \"prod\"\n[[contexts]]\nname = \"dev\"\ntoken = \"d\"\n[[contexts]]\nname = \"prod\"\ntoken = \"p\"\n"
	scw := "access_key: SCWX\nsecret_key: top\ndefault_organization_id: org\nprofiles:\n  audit:\n    secret_key: aud\n"
	ovh := "[default]\nendpoint=ovh-ca\n[ovh-ca]\napplication_key=a\napplication_secret=b\nconsumer_key=c\n[profile:ro]\nendpoint=ovh-eu\napplication_key=x\napplication_secret=y\nconsumer_key=z\n"
	cases := []struct {
		p       seccloud.Provider
		cfg     string
		profile string
		want    func(Credential) bool
		err     error
	}{
		{seccloud.Hetzner, hc, "", func(c Credential) bool { return c.token == "p" }, nil},
		{seccloud.Hetzner, hc, "dev", func(c Credential) bool { return c.token == "d" }, nil},
		{seccloud.Hetzner, hc, "nope", nil, ErrNoProfile},
		{seccloud.Scaleway, scw, "", func(c Credential) bool { return c.token == "top" && c.orgID == "org" }, nil},
		{seccloud.Scaleway, scw, "audit", func(c Credential) bool { return c.token == "aud" && c.orgID == "org" }, nil},
		{seccloud.OVH, ovh, "", func(c Credential) bool { return c.appKey == "a" && c.endpoint == "ovh-ca" }, nil},
		{seccloud.OVH, ovh, "ro", func(c Credential) bool { return c.appKey == "x" && c.endpoint == "ovh-eu" }, nil},
		{seccloud.OVH, "[default]\nendpoint=ovh-eu\n[ovh-eu]\nclient_id=i\nclient_secret=s\n", "", nil, ErrOVHKind},
	}
	for i, tc := range cases {
		c, err := ParseConfig(tc.p, []byte(tc.cfg), tc.profile)
		if !errors.Is(err, tc.err) || (tc.want != nil && !tc.want(c)) {
			t.Errorf("case %d: err %v", i, err)
		}
	}
}
