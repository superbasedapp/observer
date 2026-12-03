package orgcontract_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	famadmission "github.com/marmutapp/superbased-observer/internal/policyfam/admission"
)

// policyVerifyCasesPath is the ONE owner of the SDK policy-pull signature
// vectors (provisional ruling 4, 2026-12-02): lane C generates and commits
// sdk/contract/policy-verify-cases.json; the org side only reads it.
const policyVerifyCasesPath = "sdk/contract/policy-verify-cases.json"

type verifyCasesFile struct {
	PublicKey       string       `json:"public_key"`
	SDKCapabilities []string     `json:"sdk_capabilities"`
	Cases           []verifyCase `json:"cases"`
}

type verifyCase struct {
	ID    string `json:"id"`
	OrgID string `json:"org_id"`
	// Service and EnvironmentID are the binding the SDK holds from setup.
	Service       string `json:"service"`
	EnvironmentID string `json:"environment_id"`
	Pin           string `json:"pin"`
	LastAccepted  *struct {
		Version int64  `json:"version"`
		Digest  string `json:"digest"`
	} `json:"last_accepted"`
	Response orgcontract.SDKPolicyResponse `json:"response"`
	Expect   struct {
		Status     string   `json:"status"`
		RejectCode string   `json:"reject_code"`
		Missing    []string `json:"missing_capabilities"`
		Version    int64    `json:"version"`
		Digest     string   `json:"digest"`
		Judged     bool     `json:"judged"`
	} `json:"expect"`
}

type verifyOutcome struct {
	status, reject string
	missing        []string
	version        int64
	digest         string
	judged         bool
}

// referenceVerify is the Go statement of the SDK verification steps 1-7 of
// contract 2.2, over the org's own signing and capability code. Each step's
// refusal is one return.
func referenceVerify(c verifyCase, sdkCaps []string) verifyOutcome {
	res := c.Response.Resource
	if res == nil {
		return verifyOutcome{status: orgcontract.SDKPolicyStatusNone}
	}
	fail := func(status, code string) verifyOutcome { return verifyOutcome{status: status, reject: code} }
	sum := sha256.Sum256([]byte(res.Body))
	if hex.EncodeToString(sum[:]) != res.BodyHash {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "body_hash")
	}
	pub, err := decodeKey(res.PublicKey)
	if err != nil || orgcontract.PublicKeyPinHash(pub) != c.Pin {
		return fail(orgcontract.SDKPolicyStatusKeyChanged, "key_changed")
	}
	if _, err := orgcontract.VerifyPolicyResource(*res); err != nil {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "signature")
	}
	// Step 4 compares the signed binding with what the SDK holds from setup
	// (c.Service / c.EnvironmentID), and the unsigned answer with the same
	// subject: the answer alone never names the subject.
	b := res.Binding
	held := orgcontract.SDKAppSubject(c.Service, c.EnvironmentID)
	if b == nil || b.OrgID != c.OrgID || b.Subject != held || b.Target != "" ||
		orgcontract.SDKAppSubject(c.Response.Service, c.Response.EnvironmentID) != held {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "binding")
	}
	if res.Family != "admission.input" || c.Response.Family != "admission.input" {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "family")
	}
	digest, err := orgcontract.PolicyResourceMessageDigest(*res)
	if err != nil {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "signature")
	}
	if la := c.LastAccepted; la != nil && (res.Version < la.Version || (res.Version == la.Version && digest != la.Digest)) {
		return fail(orgcontract.SDKPolicyStatusVerifyFailed, "version_replay")
	}
	body, err := famadmission.DecodeBody([]byte(res.Body), 256<<10)
	if err != nil {
		return fail(orgcontract.SDKPolicyStatusCapabilityMismatch, "unknown_field")
	}
	required := famadmission.RequiredSDKCapabilities(body)
	var missing []string
	for _, tok := range required {
		if tok != famadmission.SDKCapJudge && !slices.Contains(sdkCaps, tok) {
			missing = append(missing, tok)
		}
	}
	if len(missing) > 0 {
		out := fail(orgcontract.SDKPolicyStatusCapabilityMismatch, "capability_mismatch")
		out.missing = missing
		return out
	}
	return verifyOutcome{
		status: orgcontract.SDKPolicyStatusAccepted, version: res.Version, digest: digest,
		judged: slices.Contains(required, famadmission.SDKCapJudge),
	}
}

func decodeKey(b64 string) ([]byte, error) {
	out, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil || len(out) != 32 {
		return nil, errors.New("bad key")
	}
	return out, nil
}

// repoRoot walks up from this file to the module root.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// TestSDKPolicyBoundSignatureVectors checks lane C's committed vectors
// against the org's own signing, binding and capability code: a vector the
// org server would not produce, or an expectation the org's rules would not
// reach, fails here. The file is lane C's; on a branch without it the test
// skips and names where it comes from.
func TestSDKPolicyBoundSignatureVectors(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repoRoot(t), policyVerifyCasesPath)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("%s is not on this branch: lane C (feat/apps-seam-lane-c) owns and commits it; the integration branch runs this test", policyVerifyCasesPath)
	}
	if err != nil {
		t.Fatal(err)
	}
	var f verifyCasesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	// Provisional ruling 2: SDKs advertise both v1 tokens.
	for _, tok := range []string{famadmission.SDKCapAdmissionV1, famadmission.SDKCapAllowlistRate} {
		if !slices.Contains(f.SDKCapabilities, tok) {
			t.Errorf("sdk_capabilities %v lacks %s", f.SDKCapabilities, tok)
		}
	}
	for _, c := range f.Cases {
		got := referenceVerify(c, f.SDKCapabilities)
		e := c.Expect
		if got.status != e.Status || got.reject != e.RejectCode || got.version != e.Version || got.digest != e.Digest || got.judged != e.Judged ||
			strings.Join(got.missing, ",") != strings.Join(e.Missing, ",") {
			t.Errorf("%s: org rules give %+v, the vector expects %+v", c.ID, got, e)
		}
		if res := c.Response.Resource; res != nil && e.Status == orgcontract.SDKPolicyStatusAccepted {
			// What the org serves for an accepted vector: the response's
			// capability tokens and judged flag are the org's derivation.
			body, err := famadmission.DecodeBody([]byte(res.Body), 256<<10)
			if err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			if want := famadmission.RequiredSDKCapabilities(body); strings.Join(want, ",") != strings.Join(c.Response.SDKRequired, ",") {
				t.Errorf("%s: sdk_required_capabilities %v, the org derives %v", c.ID, c.Response.SDKRequired, want)
			}
			if c.Response.Judged != e.Judged {
				t.Errorf("%s: response judged %v, expected %v", c.ID, c.Response.Judged, e.Judged)
			}
		}
	}
}
