package sandboxexec

// BackendFacts are one sandbox backend's capability facts, built by the cmd
// layer from internal/sandboxbackend (this package never imports it). Every
// field is a capability, never an identity: the D-14 table reads the flags,
// and ID is only carried so the chosen backend can be named.
type BackendFacts struct {
	// ID is the backend registry id.
	ID string
	// Local is true when the row's box runs on this machine (Iso.Location
	// is local).
	Local bool
	// OrgCompute is true when the row discloses that its box runs on the
	// organization's own machines (the DiscloseOrgCompute disclosure).
	OrgCompute bool
	// VendorHosted is true when the row's box runs on a vendor's machines
	// (a remote row that is not org compute).
	VendorHosted bool
	// Planned is true when the row is only planned (Maturity planned): it
	// is never offered.
	Planned bool
	// Hosts are the sandbox host kinds the row runs on ("linux", "wsl2",
	// "macos", "windows", "remote"); empty means any.
	Hosts []string
}

// The D-14 rule names AllowedByD14 answers.
const (
	D14RulePlanned      = "planned"
	D14RuleVendorHosted = "vendor_hosted"
	D14RuleLocal        = "local"
	D14RuleOrgCompute   = "org_compute"
	D14RuleOther        = "other"
)

// d14Rule is one row of the D-14 allow table: the first row whose when
// returns true decides.
type d14Rule struct {
	name  string
	when  func(BackendFacts) bool
	allow bool
}

// d14Table is plan decision D-14 (code runs only on a local or an
// org-self-hosted sandbox backend), walked top-down. A planned row and a
// vendor-hosted row are refused before the allow rows are read, so a row
// carrying two facts is refused when either refuses it.
var d14Table = []d14Rule{
	{D14RulePlanned, func(b BackendFacts) bool { return b.Planned }, false},
	{D14RuleVendorHosted, func(b BackendFacts) bool { return b.VendorHosted }, false},
	{D14RuleLocal, func(b BackendFacts) bool { return b.Local }, true},
	{D14RuleOrgCompute, func(b BackendFacts) bool { return b.OrgCompute }, true},
	{D14RuleOther, func(BackendFacts) bool { return true }, false},
}

// AllowedByD14 walks the D-14 allow table (plan decision D-14) top-down:
// planned refuses, vendor hosted refuses, local allows, org compute allows,
// anything else refuses. rule names the row that decided.
func AllowedByD14(b BackendFacts) (allowed bool, rule string) {
	for _, r := range d14Table {
		if r.when(b) {
			return r.allow, r.name
		}
	}
	return false, D14RuleOther
}

// runsOn reports whether the backend runs on host: an empty Hosts list or an
// empty host matches.
func (b BackendFacts) runsOn(host string) bool {
	if host == "" || len(b.Hosts) == 0 {
		return true
	}
	return contains(b.Hosts, host)
}
