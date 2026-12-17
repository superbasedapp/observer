package secassesssvc

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// TestAPIRecordWordsFollowTheHome: a run's record says where each token was kept
// by the closed home, a value that is not one reads as not known, and the words
// are never written by the caller (an old record, or a hand-edited one, cannot
// say "keychain" about a file).
func TestAPIRecordWordsFollowTheHome(t *testing.T) {
	rows := []struct {
		name, home, wantHome, wantWords string
	}{
		{"keychain", "keychain", "keychain", "token held in the system keychain"},
		{"file", "file", "file", "token held in an owner-only file in Observer's data folder"},
		{"a record from before the home was kept", "", "", "token held outside this record"},
		{"a word that is not a home", "vault", "", "token held outside this record"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got := capAPI(&APIInfo{Accounts: []APIAccountRec{{Slot: "a", Label: "alice", Home: r.home, Token: "token held in the keychain"}}})
			a := got.Accounts[0]
			if a.Home != r.wantHome || a.Token != r.wantWords {
				t.Errorf("home %q, words %q; want %q, %q", a.Home, a.Token, r.wantHome, r.wantWords)
			}
			if a.Token != secassessapi.HomeWords(a.Home) {
				t.Errorf("words %q are not the core's words for %q", a.Token, a.Home)
			}
		})
	}
}

// TestCapAPIRecords: the record ids a run record keeps are bounded, single-line
// and never empty, and a run with none keeps none.
func TestCapAPIRecords(t *testing.T) {
	big := map[string]string{}
	for i := 0; i < secassessapi.MaxOperations+20; i++ {
		big[fmt.Sprintf("GET /r%d/{id}", i)] = "id" + strconv.Itoa(i)
	}
	rows := []struct {
		name string
		in   map[string]string
		want int
	}{
		{"none", nil, 0},
		{"empty", map[string]string{}, 0},
		{"blank value", map[string]string{"GET /a/{id}": ""}, 0},
		{"one", map[string]string{"GET /a/{id}": "42"}, 1},
		{"capped", big, secassessapi.MaxOperations},
	}
	for _, tc := range rows {
		got := capAPIRecords(tc.in)
		if len(got) != tc.want {
			t.Errorf("%s: kept %d, want %d", tc.name, len(got), tc.want)
		}
		if tc.want == 0 && got != nil {
			t.Errorf("%s: kept a non-nil empty map", tc.name)
		}
	}
	got := capAPIRecords(map[string]string{"GET /a/{id}": strings.Repeat("x", 500)})
	if v := got["GET /a/{id}"]; len(v) == 0 || len(v) > 130 {
		t.Errorf("a long id is kept at %d bytes", len(v))
	}
	a := capAPI(&APIInfo{Spec: "openapi.yaml", Records: map[string]string{"GET /a/{id}": "42"}})
	if a.Records["GET /a/{id}"] != "42" {
		t.Errorf("the record ids did not survive capAPI: %+v", a.Records)
	}
}
