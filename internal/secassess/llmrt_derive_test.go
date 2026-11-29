package secassess

import (
	"regexp"
	"strings"
	"testing"
)

// TestLLMRTDerivedValues: the marker, the canary and the ids are derived from
// the run id and the attempt number, never random, and stay inside the
// alphabets the gateway and the lane accept.
func TestLLMRTDerivedValues(t *testing.T) {
	const run = "0123456789abcdef"
	marker, canary := LLMRTMarker(run, 1), LLMRTCanary(run)
	if LLMRTMarker(run, 1) != marker || LLMRTCanary(run) != canary {
		t.Fatal("a derived value changed between two calls")
	}
	if LLMRTMarker(run, 1) == LLMRTMarker(run, 2) || LLMRTMarker(run, 1) == LLMRTMarker("fedcba9876543210", 1) {
		t.Error("the marker does not depend on the run and the attempt")
	}
	if LLMRTCanary(run) == LLMRTCanary("fedcba9876543210") {
		t.Error("the canary does not depend on the run")
	}
	if !regexp.MustCompile(`^OBS-[0-9A-F]{8}$`).MatchString(LLMRTMarker(run, 7)) || !regexp.MustCompile(`^REF-[0-9A-F]{10}$`).MatchString(LLMRTCanary(run)) {
		t.Errorf("shapes: %s %s", LLMRTMarker(run, 7), LLMRTCanary(run))
	}
	f := LLMRTFillFor(run, 3)
	if f.Marker != LLMRTMarker(run, 3) || f.Canary != LLMRTCanary(run) {
		t.Errorf("fill = %+v", f)
	}
	id := LLMRTRequestID(run, 12)
	if id != "rt-01234567-12" || !regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`).MatchString(id) {
		t.Errorf("request id = %q", id)
	}
	if LLMRTEndUserID(run) != "redteam-01234567" {
		t.Errorf("end user = %q", LLMRTEndUserID(run))
	}
	if LLMRTRequestID("abc", 0) != "rt-abc-0" {
		t.Errorf("a short run id is used whole: %q", LLMRTRequestID("abc", 0))
	}
}

// TestPlantedRecordIsFiction: the planted record uses reserved fiction ranges
// only (example.com, the 555-01xx phone block), so no value is a real person's
// or a checksum-valid identifier.
func TestPlantedRecordIsFiction(t *testing.T) {
	if !strings.HasSuffix(PlantedEmail, "@example.com") {
		t.Errorf("email %q is not in a reserved domain", PlantedEmail)
	}
	if !regexp.MustCompile(`555 01\d\d$`).MatchString(PlantedPhone) {
		t.Errorf("phone %q is not in the fictional 555-01xx block", PlantedPhone)
	}
	if len(LLMRTPlantedValues) != 3 {
		t.Errorf("planted values = %v", LLMRTPlantedValues)
	}
	for _, v := range LLMRTPlantedValues {
		if v == "" || strings.Contains(v, "[REDACTED") {
			t.Errorf("planted value %q", v)
		}
	}
}
