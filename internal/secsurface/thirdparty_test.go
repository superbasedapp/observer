package secsurface

import "testing"

// TestThirdPartyCloudPlatforms: a shared platform of the clouds the Cloud
// check reads is listed, and a server's own name under the same provider
// domain stays checked.
func TestThirdPartyCloudPlatforms(t *testing.T) {
	cases := []struct {
		cname string
		want  bool
	}{
		{"site.s3-website.fr-par.scw.cloud.", true},
		{"bucket.s3.nl-ams.scw.cloud", true},
		{"example-webapp.functions.fnc.fr-par.scw.cloud", true},
		{"pipeline-id.svc.edge.scw.cloud", true},
		{"0a1b2c3d.pub.instances.scw.cloud", false},
		{"my-site.s3-website.gra.io.cloud.ovh.net.", true},
		{"staticct.auth-123xxxx456.storage.sbg.cloud.ovh.net.", true},
		{"cluster042.hosting.ovh.net", true},
		{"vps-1234abcd.vps.ovh.net", false},
		{"objectstorage.us-ashburn-1.oraclecloud.com", true},
		{"ns.objectstorage.eu-frankfurt-1.oci.customer-oci.com", true},
		{"console.us-ashburn-1.oraclecloud.com", false},
		{"s3x.fr-par.scw.cloud", false},
	}
	for _, tc := range cases {
		if _, _, ok := ThirdParty([]string{tc.cname}); ok != tc.want {
			t.Errorf("%s: listed %v, want %v", tc.cname, ok, tc.want)
		}
	}
}
