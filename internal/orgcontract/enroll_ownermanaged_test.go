package orgcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEnrollResponseOwnerManagedCompat pins both directions of the compat
// invariant for EnrollResponse.OwnerManaged, the organization-of-one signal
// the node's policy-family decision reads (docs/policy-families.md): an older
// server omits it (the node decodes false and treats the machine as a team,
// never as an owner), a newer server sends true, and false is omitted on the
// wire so an older agent never sees an unknown key it would have to ignore.
func TestEnrollResponseOwnerManagedCompat(t *testing.T) {
	// An older server's body: no owner_managed key at all.
	var old EnrollResponse
	if err := json.Unmarshal([]byte(`{"bearer":"b","org_id":"o","tenancy":"managed"}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.OwnerManaged {
		t.Fatal("an absent owner_managed decoded as true")
	}
	// A newer server's body for a personal organization.
	var newer EnrollResponse
	if err := json.Unmarshal([]byte(`{"bearer":"b","org_id":"o","tenancy":"managed","owner_managed":true}`), &newer); err != nil {
		t.Fatal(err)
	}
	if !newer.OwnerManaged {
		t.Fatal("owner_managed:true did not decode")
	}
	// False is omitted (an older agent sees exactly the body it always did).
	raw, err := json.Marshal(EnrollResponse{Bearer: "b", OrgID: "o"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "owner_managed") {
		t.Fatalf("false marshalled a key: %s", raw)
	}
	// An older agent decoding a newer body with an unknown key still works.
	var agentView struct {
		Bearer string `json:"bearer"`
		OrgID  string `json:"org_id"`
	}
	if err := json.Unmarshal([]byte(`{"bearer":"b","org_id":"o","owner_managed":true}`), &agentView); err != nil || agentView.OrgID != "o" {
		t.Fatalf("older agent view: %+v %v", agentView, err)
	}
}
