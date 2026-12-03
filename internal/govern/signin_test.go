package govern

import (
	"context"
	"errors"
	"testing"
)

// TestSignInState pins the sign-in accessor (apps seam 2.8).
func TestSignInState(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		load EnrolmentLoader
		want SignIn
		err  bool
	}{
		{"nil loader", nil, SignIn{}, false},
		{"not enrolled", func(context.Context) (EnrolmentFacts, bool, error) { return EnrolmentFacts{}, false, nil }, SignIn{}, false},
		{"individual", func(context.Context) (EnrolmentFacts, bool, error) {
			return EnrolmentFacts{OrgName: "Acme", Tenancy: TenancyIndividual}, true, nil
		}, SignIn{SignedIn: true, OrgName: "Acme"}, false},
		{"managed", func(context.Context) (EnrolmentFacts, bool, error) {
			return EnrolmentFacts{OrgName: "Acme", DashboardURL: "https://acme", Tenancy: TenancyManaged}, true, nil
		}, SignIn{SignedIn: true, Managed: true, OrgName: "Acme", DashboardURL: "https://acme"}, false},
		{"error", func(context.Context) (EnrolmentFacts, bool, error) { return EnrolmentFacts{}, false, errors.New("x") }, SignIn{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SignInState(ctx, tc.load)
			if (err != nil) != tc.err || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v (err %v)", got, err, tc.want, tc.err)
			}
		})
	}
}

// TestAppsOnlyAllowedManagedDefaultFalse pins decision D5 (apps seam 2.10).
func TestAppsOnlyAllowedManagedDefaultFalse(t *testing.T) {
	cases := []struct {
		name string
		e    Effective
		want bool
	}{
		{"ungoverned", Effective{}, true},
		{"individual", Effective{Active: true}, true},
		{"managed default", Effective{Active: true, Managed: true}, false},
		{"managed pinned false", Effective{Managed: true, Pinned: map[string]any{AppsOnlyPinKey: false}}, false},
		{"managed pinned true", Effective{Managed: true, Pinned: map[string]any{AppsOnlyPinKey: true}}, true},
	}
	for _, tc := range cases {
		if got := tc.e.AppsOnlyAllowed(); got != tc.want {
			t.Errorf("%s: AppsOnlyAllowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}
