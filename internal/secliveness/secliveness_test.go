package secliveness

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secfinding"
)

// Made-up, correctly shaped values: none of them is a real key.
const (
	fakeGitHub = "ghp_" + "ZZ0000fakefakefakefakefake0000ZZ00"
	fakeSlack  = "xoxb-" + "000000000000-0000000000000-fakefakefakefakefake00"
	fakeStripe = "sk_" + "live_" + "00fakefakefakefakefake00"
	fakeKeyID  = "AKIA" + "ZZZZFAKEFAKE0000"
	fakeSecret = "zzzzFAKEfake0000zzzzFAKEfake0000zzzzFAKE"
)

func header(r Request, name string) string {
	for _, h := range r.Header {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// TestIssuerRows is one case per issuer row: the request it builds (fixed
// host, the value only in the Authorization header, never in the path or
// body) and each answer its table names.
func TestIssuerRows(t *testing.T) {
	now := time.Date(2026, 12, 15, 15, 29, 52, 0, time.UTC)
	type ans struct {
		a       Answer
		verdict Verdict
		reason  Reason
	}
	cases := []struct {
		id, typ, value string
		cred           Credential
		host, method   string
		answers        []ans
	}{
		{
			id: "github", typ: TypeGitHubPAT, value: fakeGitHub, cred: Credential{Type: TypeGitHubPAT, Value: fakeGitHub},
			host: "api.github.com", method: "GET",
			answers: []ans{
				{Answer{Status: 200}, VerdictWorks, ReasonAccepted},
				{Answer{Status: 403}, VerdictWorks, ReasonNoPermission},
				{Answer{Status: 401}, VerdictRefused, ReasonRejected},
				{Answer{Status: 403, RateLimited: true}, VerdictUnknown, ReasonRateLimited},
				{Answer{Status: 429}, VerdictUnknown, ReasonRateLimited},
				{Answer{Status: 502}, VerdictUnknown, ReasonUnexpected},
				{Answer{Failed: true}, VerdictUnknown, ReasonNetwork},
			},
		},
		{
			id: "aws", typ: TypeAWSKeyID, value: fakeKeyID, cred: Credential{Type: TypeAWSKeyID, Value: fakeKeyID, Secret: fakeSecret},
			host: "sts.amazonaws.com", method: "POST",
			answers: []ans{
				{Answer{Status: 200}, VerdictWorks, ReasonAccepted},
				{Answer{Status: 403, Code: "AccessDenied"}, VerdictWorks, ReasonNoPermission},
				{Answer{Status: 403, Code: "InvalidClientTokenId"}, VerdictRefused, ReasonRejected},
				{Answer{Status: 403, Code: "SignatureDoesNotMatch"}, VerdictUnknown, ReasonPairMismatch},
				{Answer{Status: 400, Code: "Throttling"}, VerdictUnknown, ReasonRateLimited},
				{Answer{Status: 403}, VerdictUnknown, ReasonUnexpected},
				{Answer{Failed: true}, VerdictUnknown, ReasonNetwork},
			},
		},
		{
			id: "slack", typ: TypeSlackToken, value: fakeSlack, cred: Credential{Type: TypeSlackToken, Value: fakeSlack},
			host: "slack.com", method: "POST",
			answers: []ans{
				{Answer{Status: 200, Code: "ok"}, VerdictWorks, ReasonAccepted},
				{Answer{Status: 200, Code: "missing_scope"}, VerdictWorks, ReasonNoPermission},
				{Answer{Status: 200, Code: "invalid_auth"}, VerdictRefused, ReasonRejected},
				{Answer{Status: 200, Code: "token_revoked"}, VerdictRefused, ReasonRejected},
				{Answer{Status: 429}, VerdictUnknown, ReasonRateLimited},
				{Answer{Status: 200, Code: "not_allowed_token_type"}, VerdictUnknown, ReasonUnexpected},
				{Answer{Status: 200}, VerdictUnknown, ReasonUnexpected},
			},
		},
		{
			id: "stripe", typ: TypePrefixedAPIKey, value: fakeStripe, cred: Credential{Type: TypePrefixedAPIKey, Value: fakeStripe},
			host: "api.stripe.com", method: "GET",
			answers: []ans{
				{Answer{Status: 404, Code: "resource_missing"}, VerdictWorks, ReasonAccepted},
				{Answer{Status: 403}, VerdictWorks, ReasonNoPermission},
				{Answer{Status: 401}, VerdictRefused, ReasonRejected},
				{Answer{Status: 429}, VerdictUnknown, ReasonRateLimited},
				{Answer{Status: 404}, VerdictUnknown, ReasonUnexpected},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			iss, ok := For(c.typ, c.value)
			if !ok || iss.ID != c.id {
				t.Fatalf("For(%s) = %q, %v; want %s", c.typ, iss.ID, ok, c.id)
			}
			r := iss.Build(c.cred, now)
			if r.Host != c.host || r.Method != c.method {
				t.Fatalf("request %s; want %s %s", r, c.method, c.host)
			}
			for _, h := range r.Header {
				if strings.Contains(h.Value, c.cred.Value) && !strings.EqualFold(h.Name, "Authorization") {
					t.Errorf("the value is in header %s", h.Name)
				}
			}
			if !strings.Contains(header(r, "Authorization"), c.cred.Value) {
				t.Errorf("the Authorization header does not carry the key")
			}
			for _, s := range []string{r.Path, r.Body, r.String(), fmt.Sprintf("%v %+v %#v", r, r, r), fmt.Sprintf("%v %#v", c.cred, c.cred)} {
				if strings.Contains(s, c.cred.Value) || (c.cred.Secret != "" && strings.Contains(s, c.cred.Secret)) {
					t.Errorf("a value is in %q", s)
				}
			}
			if c.cred.Secret != "" && strings.Contains(header(r, "Authorization"), c.cred.Secret) {
				t.Errorf("the AWS secret is sent")
			}
			for _, a := range c.answers {
				v, why := Judge(iss, a.a)
				if v != a.verdict || why != a.reason {
					t.Errorf("Judge(%+v) = %s/%s; want %s/%s", a.a, v, why, a.verdict, a.reason)
				}
			}
		})
	}
	// The AWS signature agrees with botocore's SigV4Auth for the same
	// request at the same second (computed independently, AWS's documented
	// example key).
	iss, _ := ByID("aws")
	r := iss.Build(Credential{Value: "AKIAIOSFODNN7EXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, now)
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261215/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff9f90a3221f89556def9847653f3bb54a933ff2c8ed02743375b2164803f549"
	if got := header(r, "Authorization"); got != want {
		t.Errorf("SigV4 Authorization\n got %s\nwant %s", got, want)
	}
	// Values no row checks: a refresh token, a publishable key, a Slack
	// configuration token.
	for _, v := range [][2]string{{TypeGitHubPAT, "ghr_" + strings.Repeat("a", 36)}, {TypePrefixedAPIKey, "pk_live_" + strings.Repeat("a", 24)}, {TypeSlackToken, "xoxe-1-" + strings.Repeat("a", 30)}} {
		if _, ok := For(v[0], v[1]); ok {
			t.Errorf("For(%s, %.8s...) is checkable", v[0], v[1])
		}
	}
}

// TestFind finds a finding's value again by its key, pairs AWS halves from
// the same file, and sends nothing when the value is gone or half a pair is
// missing.
func TestFind(t *testing.T) {
	key := []byte("node-finding-key-for-the-test-00")
	identify := func(typ, v string) string {
		id, err := secfinding.SecretIdentity(key, typ, v)
		if err != nil {
			return ""
		}
		return id.Value
	}
	target := func(typ, v string) Target {
		id, _ := secfinding.SecretIdentity(key, typ, v)
		rule := "secret." + typ
		return Target{RootHash: "root", Rule: rule, LocalKey: secfinding.LocalKey("root", rule, id)}
	}
	text := "GITHUB_TOKEN=" + fakeGitHub + "\nother=1\naws_access_key_id = " + fakeKeyID + "\naws_secret_access_key = " + fakeSecret + "\n"
	got, why := Find(text, "config/app.env", target(TypeGitHubPAT, fakeGitHub), identify)
	if why != "" || got.Issuer.ID != "github" || got.Cred.Value != fakeGitHub {
		t.Fatalf("github: %v %q", got.Issuer.ID, why)
	}
	got, why = Find(text, "config/app.env", target(TypeAWSKeyID, fakeKeyID), identify)
	if why != "" || got.Cred.Value != fakeKeyID || got.Cred.Secret != fakeSecret {
		t.Fatalf("aws key id: %q (secret paired: %v)", why, got.Cred.Secret == fakeSecret)
	}
	got, why = Find(text, "config/app.env", target(TypeAWSSecret, fakeSecret), identify)
	if why != "" || got.Cred.Value != fakeKeyID || got.Cred.Secret != fakeSecret {
		t.Fatalf("aws secret: %q", why)
	}
	if _, why := Find("aws_access_key_id = "+fakeKeyID+"\n", "a.env", target(TypeAWSKeyID, fakeKeyID), identify); why != ReasonPairMissing {
		t.Errorf("half a pair: %q", why)
	}
	if _, why := Find("GITHUB_TOKEN=removed\n", "a.env", target(TypeGitHubPAT, fakeGitHub), identify); why != ReasonGone {
		t.Errorf("value gone: %q", why)
	}
	if _, why := Find(text, "a.env", Target{RootHash: "root", Rule: "secret.jwt", LocalKey: "x"}, identify); why != ReasonNotCheckable {
		t.Errorf("unchecked type: %q", why)
	}
	// A Slack token in an assignment is stored under the generic
	// secret_assignment rule (found live, lane S9 e2e): the value's own
	// shape picks the Slack row; a generic value no row knows is not sent.
	slackText := "SLACK_BOT_TOKEN=" + fakeSlack + "\n"
	got, why = Find(slackText, "slack.env", target(TypeSecretAssignment, fakeSlack), identify)
	if why != "" || got.Issuer.ID != "slack" || got.Cred.Type != TypeSlackToken {
		t.Fatalf("generic slack: %v %q", got.Issuer.ID, why)
	}
	other := "DB_PASSWORD_TOKEN=Zq8wLmT4vR2pX9sK7yN3bH6c\n"
	if _, why := Find(other, "db.env", target(TypeSecretAssignment, "Zq8wLmT4vR2pX9sK7yN3bH6c"), identify); why != ReasonNotCheckable && why != ReasonGone {
		t.Errorf("generic value of no issuer: %q", why)
	}
}
