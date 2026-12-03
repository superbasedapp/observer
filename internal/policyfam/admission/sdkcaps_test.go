package admission

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// sdkCapGrammar is the capability-token grammar (orgcontract signing.go).
var sdkCapGrammar = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

// TestRequiredSDKCapabilitiesHasARowPerBodyField proves, by reflection over
// the wire types, that every BodyV1 / PrefilterBodyV1 / CriterionBodyV1 key
// and every criterion type is named by exactly the table (a row or the base
// field list), and nothing the table names is stale.
func TestRequiredSDKCapabilitiesHasARowPerBodyField(t *testing.T) {
	want := map[string]bool{}
	add := func(prefix string, typ reflect.Type) {
		for i := 0; i < typ.NumField(); i++ {
			if n := jsonName(typ.Field(i)); n != "" && n != "-" {
				want[prefix+n] = true
			}
		}
	}
	add("", reflect.TypeOf(BodyV1{}))
	add("prefilter.", reflect.TypeOf(PrefilterBodyV1{}))
	add("criterion.", reflect.TypeOf(CriterionBodyV1{}))
	for _, typ := range criterionTypes {
		want["type:"+string(typ)] = true
	}
	got := map[string]bool{}
	for _, r := range sdkCapRows {
		for _, f := range r.fields {
			got[f] = true
		}
	}
	var missing, stale []string
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("body uses with no SDK capability row: %v", missing)
	}
	if len(stale) > 0 {
		t.Errorf("SDK capability rows name unknown fields: %v", stale)
	}
	for _, tok := range SDKCapabilityTokens() {
		if !sdkCapGrammar.MatchString(tok) {
			t.Errorf("token %q breaks the capability grammar", tok)
		}
	}
}

// TestRequiredSDKCapabilities is one case per table row (section 2.5).
func TestRequiredSDKCapabilities(t *testing.T) {
	v1 := SDKCapAdmissionV1
	cases := []struct {
		name, body string
		want       []string
	}{
		{"empty enforce", `{"mode":"enforce"}`, []string{v1}},
		{"base fields only", `{"mode":"observe","strict":true,"scope":"last_user_turn","judge_chunk_bytes":10,"applies_to":{"services":["checkout"]},"prefilter":{"max_message_bytes":100}}`, []string{v1}},
		{"allow", `{"mode":"enforce","allow":{"models":["m"]}}`, []string{SDKCapAllowlistRate, v1}},
		{"rate", `{"mode":"enforce","rate":{"per_instance":{"requests":1,"window_seconds":1}}}`, []string{SDKCapAllowlistRate, v1}},
		{"valid_use_case", `{"mode":"enforce","criteria":[{"id":"a","type":"valid_use_case","definition":"x","decision":"deny"}]}`, []string{SDKCapJudge, v1}},
		{"custom", `{"mode":"enforce","criteria":[{"id":"a","type":"custom","definition":"x","decision":"deny"}]}`, []string{SDKCapJudge, v1}},
		{"secret_remote_judge on", `{"mode":"enforce","secret_remote_judge":"deny"}`, []string{SDKCapJudge, v1}},
		{"secret_remote_judge allow is off", `{"mode":"enforce","secret_remote_judge":"allow"}`, []string{v1}},
		{"fail_mode", `{"mode":"enforce","criteria":[{"id":"a","type":"jailbreak","fail_mode":"open","decision":"deny"}]}`, []string{SDKCapJudge, v1, SDKCapJailbreak}},
		{"timeout_ms", `{"mode":"enforce","criteria":[{"id":"a","type":"valid_use_case","definition":"x","timeout_ms":5,"decision":"deny"}]}`, []string{SDKCapJudge, v1}},
		{"denied_topics", `{"mode":"enforce","criteria":[{"id":"a","type":"denied_topics","topics":["x"],"decision":"deny"}]}`, []string{v1, SDKCapDeniedTopics}},
		{"jailbreak", `{"mode":"enforce","criteria":[{"id":"a","type":"jailbreak","decision":"deny"}]}`, []string{v1, SDKCapJailbreak}},
		{"heuristics", `{"mode":"enforce","heuristics":"v2"}`, []string{v1, SDKCapJailbreak}},
		{"pii", `{"mode":"enforce","criteria":[{"id":"a","type":"pii","categories":["email"],"action":"mask","decision":"flag"}]}`, []string{v1, SDKCapPII}},
		{"secrets", `{"mode":"enforce","criteria":[{"id":"a","type":"secrets","decision":"deny"}]}`, []string{v1, SDKCapSecrets}},
		{"categories off a detector", `{"mode":"enforce","criteria":[{"id":"a","type":"jailbreak","categories":["x"],"decision":"deny"}]}`, []string{v1, SDKCapJailbreak, SDKCapUnknown}},
		{"external", `{"mode":"enforce","criteria":[{"id":"a","type":"external","decision":"deny"}]}`, []string{v1, SDKCapExternal}},
		{"prefilter allow", `{"mode":"enforce","prefilter":{"allow":["^a"]}}`, []string{v1, SDKCapPrefilterRegex}},
		{"prefilter deny", `{"mode":"enforce","prefilter":{"deny":["b"]}}`, []string{v1, SDKCapPrefilterRegex}},
		{"normalize", `{"mode":"enforce","normalize":true}`, []string{v1, SDKCapNormalize}},
		{"scan_tool_results", `{"mode":"enforce","scan_tool_results":true}`, []string{v1, SDKCapToolResults}},
		{"order", `{"mode":"enforce","order":["a"]}`, []string{v1, SDKCapOrder}},
		{"chain", `{"mode":"enforce","chain":true}`, []string{v1, SDKCapOrder}},
		{"unknown type", `{"mode":"enforce","criteria":[{"id":"a","type":"telepathy","decision":"deny"}]}`, []string{v1, SDKCapUnknown}},
		{"dedupe judge", `{"mode":"enforce","secret_remote_judge":"deny","criteria":[{"id":"a","type":"custom","definition":"x","decision":"deny"}]}`, []string{SDKCapJudge, v1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := DecodeBody([]byte(c.body), 1<<16)
			if err != nil {
				t.Fatal(err)
			}
			want := append([]string(nil), c.want...)
			sort.Strings(want)
			if got := RequiredSDKCapabilities(b); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("RequiredSDKCapabilities = %v, want %v", got, want)
			}
		})
	}
}
