package secassess

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// box.go is the pure core of the box assessment kind: Observer copies the
// developer's own project into a box on a remote sandbox row, runs its own pinned
// scanner there, and writes the report itself. This file holds the step table, the
// request a person's launch carries, the facts a plan reads and the rules that
// judge them: which sandbox rows may run the kind (by what a row can do, never by
// its name), the network and isolation a box must be read back with, and the
// launch gate. It does no I/O: the machine's facts come in as values (BoxFacts)
// and the dashboard, the job and the cmd wiring act on the verdict.
//
// Trust, in one place. The box returns data and nothing in this package takes its
// word for a verdict: a static scan counts only when its engine self-test and the
// daemon's own per-run canary both came back flagged (BoxJudgeScan), and a missing
// or short output reads unknown and never clean. What the box says about its own
// network and isolation is read back by the driver and judged here
// (BoxJudgePosture) before anything is uploaded.

// BoxStep is one step of a box assessment.
type BoxStep string

// The steps.
const (
	// BoxSAST: code rules (Opengrep with the signed rule pack), in the box.
	BoxSAST BoxStep = "sast"
	// BoxSCA: dependencies (osv-scanner with the vulnerability data this machine
	// holds), in the box. The program and the data of the ecosystems the project's
	// files need are sent to the box, which has no network, so nothing is fetched
	// there.
	BoxSCA BoxStep = "sca"
	// BoxIaC: infrastructure code (Trivy misconfiguration checks), in the box.
	BoxIaC BoxStep = "iac"
	// BoxSecrets: secrets in files, by Observer's own detectors on this machine's
	// copy of the same files (no engine is put in the box for it).
	BoxSecrets BoxStep = "secrets"
	// BoxTests: the project's own test command, in a run box. The project's code runs
	// there, so what it prints is evidence of what it printed (BoxStatusObserved) and
	// never a result.
	BoxTests BoxStep = "tests"
	// BoxDAST: an app scan (pinned nuclei) against the app the run box started; the
	// app never leaves the box. Its answer is evidence from code that could have lied.
	BoxDAST BoxStep = "dast"
)

// BoxWhere says where a step's work happens.
type BoxWhere string

// The places.
const (
	// BoxInScanBox: the scan box (network none; the project's code never runs).
	BoxInScanBox BoxWhere = "scan_box"
	// BoxInRunBox: the run box (the project's code runs in it; its network is the
	// package hosts of its profile and nothing else).
	BoxInRunBox BoxWhere = "run_box"
	// BoxInReviewBox: the review box (it holds one request and nothing of the
	// project's code runs in it).
	BoxInReviewBox BoxWhere = "review_box"
	// BoxOnDaemon: this machine.
	BoxOnDaemon BoxWhere = "daemon"
)

// BoxTrust says what a step's result is worth.
type BoxTrust string

// The trust classes.
const (
	// BoxTrustScan: trusted tools read untrusted data; the project's code did not run.
	BoxTrustScan BoxTrust = "scan"
	// BoxTrustObserved: the project's code ran; whatever it printed is what code that
	// could have lied showed.
	BoxTrustObserved BoxTrust = "observed"
	// BoxTrustModel: a model wrote it. It is an opinion from a program that can be
	// wrong and that read untrusted text; nothing here takes its word for a verdict.
	BoxTrustModel BoxTrust = "model"
)

// BoxStepRow is one row of the step table.
type BoxStepRow struct {
	ID    BoxStep
	Title string
	// Engine is the program that does the work ("" for Observer's own code).
	Engine string
	Where  BoxWhere
	Trust  BoxTrust
	// Default says a launch that names no steps runs it.
	Default bool
	// NeedsBox says the step reads files in the scan box (and so needs the upload).
	NeedsBox bool
	// Words says in one sentence what the step does.
	Words string
}

var boxSteps = []BoxStepRow{
	{
		ID: BoxSAST, Title: "Code rules", Engine: "Opengrep", Where: BoxInScanBox, Trust: BoxTrustScan, Default: true, NeedsBox: true,
		Words: "Opengrep reads the files with Observer's signed rules, in the box.",
	},
	{
		ID: BoxSCA, Title: "Dependencies", Engine: "osv-scanner", Where: BoxInScanBox, Trust: BoxTrustScan, NeedsBox: true,
		Words: "osv-scanner matches the project's lock files against the vulnerability data this machine holds; the program and the data for the ecosystems the files need are sent to the box, which has no network, so nothing is fetched there.",
	},
	{
		ID: BoxIaC, Title: "Infrastructure code", Engine: "Trivy", Where: BoxInScanBox, Trust: BoxTrustScan, NeedsBox: true,
		Words: "Trivy checks Dockerfiles, Kubernetes files and Terraform for weak settings, with the checks built into the program sent to the box, which has no network.",
	},
	{
		ID: BoxSecrets, Title: "Secrets in files", Where: BoxOnDaemon, Trust: BoxTrustScan, Default: true,
		Words: "Observer's own detectors look for keys and tokens in the same files, on this machine.",
	},
	{
		ID: BoxTests, Title: "Tests", Where: BoxInRunBox, Trust: BoxTrustObserved,
		Words: "The project's test command runs in a separate run box; what it prints is kept as evidence of what it printed, not as a result.",
	},
	{
		ID: BoxDAST, Title: "App scan", Engine: "nuclei", Where: BoxInRunBox, Trust: BoxTrustObserved,
		Words: "The app is started in the run box and scanned from inside it with pinned nuclei; the app never leaves the box.",
	},
	{
		ID: BoxReview, Title: "Model review", Where: BoxInReviewBox, Trust: BoxTrustModel,
		Words: "A model you choose reads a bounded selection of the files in a separate box, with its key bound to its host, and writes a review. It is the model's opinion, kept apart from the scanners' findings; the selected files go to the model's provider.",
	},
}

// BoxSteps returns the step table.
func BoxSteps() []BoxStepRow { return append([]BoxStepRow(nil), boxSteps...) }

// BoxStepByID returns a step's row.
func BoxStepByID(id string) (BoxStepRow, bool) {
	for _, r := range boxSteps {
		if string(r.ID) == id {
			return r, true
		}
	}
	return BoxStepRow{}, false
}

// RunsCode says the step runs the project's own code (a run box); the others read
// the files and never run them.
func (r BoxStepRow) RunsCode() bool { return r.Where == BoxInRunBox }

// BoxDefaultSteps are the ids a launch that names no steps runs, in table order.
func BoxDefaultSteps() []string {
	var out []string
	for _, r := range boxSteps {
		if r.Default {
			out = append(out, string(r.ID))
		}
	}
	return out
}

// Limits of a box assessment.
const (
	// BoxMinMemoryMiB is the least memory the box needs: Opengrep's own resource
	// cap is 2 GiB, and a smaller box cannot hold the program's cap.
	BoxMinMemoryMiB = 2048
	// BoxDefaultMinutes is the box lifetime a run asks for when the setting says
	// nothing; BoxMaxMinutes is the most the setting may ask.
	BoxDefaultMinutes = 15
	BoxMaxMinutes     = 60
	// BoxMaxSubdir is the longest folder path a request takes.
	BoxMaxSubdir = 300
	// BoxMaxTestCommand is the longest test or start command a plan takes.
	BoxMaxTestCommand = 300
	// BoxRunMinutes and BoxFetchMinutes are the most a run box and a fetch box live
	// (the sandbox's own timeout ends a box that Observer could not delete); the scan
	// box's lifetime is the setting's (BoxDefaultMinutes), the review box's is
	// BoxReviewMinutes.
	BoxRunMinutes   = 30
	BoxFetchMinutes = 10
)

// The names of the profiles Observer offers to create once. A profile is what a
// sandbox row that makes boxes from a saved setup (packages, hosts, linked secrets)
// holds; the scan box needs none (it has no network and no package).
const (
	BoxProfileRun = "assess-run"
	// BoxProfileFetch is the profile of the box that clones a repository: it reaches
	// the git hosts and nothing else, runs no code of the repository, and is deleted
	// before the scan box is made.
	BoxProfileFetch = "assess-fetch"
)

// BoxGitHosts are the hosts the fetch profile reaches in its strict form (the person
// may edit the profile; a repository on another host is refused with a sentence that
// says so). GitLab and Bitbucket are extra hosts (box_hosts.go).
var BoxGitHosts = []string{"github.com", "gitlab.com", "bitbucket.org"}

// BoxProfileSpec is a profile Observer offers to create on the sandbox: plain values
// (the cmd layer turns it into the row's own shape).
type BoxProfileSpec struct {
	Name  string
	About string
	// Network is "none" or "limited"; Allow are the hosts a limited network reaches.
	Network string
	Allow   []string
	// Packages are Debian packages installed before the box is handed over.
	Packages []string
	// Secrets are the secrets the profile links (only a review profile links one).
	Secrets        []string
	CPU, Memory    string
	TimeoutSeconds int64
}

// BoxProfileOffers are the run and the fetch profile, in the order they are offered.
// Neither carries a secret; the run profile reaches the package hosts and the fetch
// profile the git hosts only. A review profile is offered per provider
// (BoxReviewProfileSpec).
func BoxProfileOffers() []BoxProfileSpec {
	return []BoxProfileSpec{
		{
			Name: BoxProfileRun, About: "Observer box assessment: tests and app scan, package hosts only", Network: "limited",
			Allow:    []string{"deb.debian.org", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org"},
			Packages: []string{"git", "make", "python3", "python3-pip", "python3-venv", "nodejs", "npm", "golang-go", "ca-certificates"},
			CPU:      "1", Memory: "2Gi", TimeoutSeconds: BoxRunMinutes * 60,
		},
		{
			Name: BoxProfileFetch, About: "Observer box assessment: fetch one repository commit, git hosts only", Network: "limited",
			Allow: append([]string(nil), BoxGitHosts...),
			CPU:   "1", Memory: "1Gi", TimeoutSeconds: BoxFetchMinutes * 60,
		},
	}
}

// BoxCleanSubdir cleans a folder inside a project: slashes, no "./" start, no
// "..", no absolute path, no .git folder, no control character. The second result
// is false for a path that is not a folder inside the project; "" and "." read as
// the whole project.
func BoxCleanSubdir(s string) (string, bool) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\\", "/"))
	if s == "" || s == "." || s == "./" {
		return "", true
	}
	if len(s) > BoxMaxSubdir || strings.HasPrefix(s, "/") || strings.ContainsAny(s, "\x00\n\r") {
		return "", false
	}
	var parts []string
	for _, p := range strings.Split(s, "/") {
		switch p {
		case "", ".":
			continue
		case "..", ".git":
			return "", false
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "/"), true
}

// BoxRequest is what a person's plan and launch carry.
type BoxRequest struct {
	// Steps are step ids; empty reads as the default steps.
	Steps []string `json:"steps,omitempty"`
	// Subdir is a folder inside the project, slash-separated and relative to its
	// root, that the run uses as its root instead of the whole project: only that
	// folder's files are scanned and copied, and paths in the report are relative to
	// it. "" is the whole project.
	Subdir string `json:"subdir,omitempty"`
	// TestCommand is the project's test command (the tests step).
	TestCommand string `json:"test_command,omitempty"`
	// AppStart and AppPort start the app inside the run box and name its port (the app
	// scan); AppPath is the path the scan starts from ("" is "/").
	AppStart string `json:"app_start,omitempty"`
	AppPort  int    `json:"app_port,omitempty"`
	AppPath  string `json:"app_path,omitempty"`
	// RunConfirm is the tick that says the project's code will run in a box;
	// DASTAccept is the separate tick for an active scan of the app.
	RunConfirm bool `json:"run_confirm,omitempty"`
	DASTAccept bool `json:"dast_accept,omitempty"`
	// RepoURL and Commit name a repository at a pinned commit instead of the project's
	// folder: a box that reaches the git hosts only fetches it, and the files then go
	// the same way the project's own would.
	RepoURL string `json:"repo_url,omitempty"`
	Commit  string `json:"commit,omitempty"`
	// ReviewModel names the model of the review step as "provider:model"; ReviewConfirm
	// is the tick that the selected files go to that provider.
	ReviewModel   string `json:"review_model,omitempty"`
	ReviewConfirm bool   `json:"review_confirm,omitempty"`
	// NoExtraHosts switches the extra hosts off for this run (box_hosts.go): every box
	// reaches only its strict list. The setting box_extra_hosts switches them off for
	// every run; this choice can only narrow, never widen.
	NoExtraHosts bool `json:"no_extra_hosts,omitempty"`
	// Sandbox is the id of the sandbox row to use ("" lets the rules pick the one
	// eligible row, and refuses when there are several).
	Sandbox string `json:"sandbox,omitempty"`
	// Consent is the person's tick that the files leave this machine for the
	// sandbox provider the plan named. A launch without it is refused; nothing
	// else can stand in for it.
	Consent bool `json:"consent,omitempty"`
	// Confirm is the upload scope key the plan showed (a launch only): a stale plan,
	// or a body an agent assembled, does not match it. A launch must carry it: an
	// empty Confirm is refused, as is any Confirm when the plan has no scope key.
	Confirm string `json:"confirm,omitempty"`
}

// BoxNet is the network a box really has, in closed words.
type BoxNet string

// The network words. They are ordered by how much they reach.
const (
	// BoxNetNone: the box has no network.
	BoxNetNone BoxNet = "none"
	// BoxNetLimited: the box reaches an allow list of hosts.
	BoxNetLimited BoxNet = "limited"
	// BoxNetOpen: the box reaches the internet.
	BoxNetOpen BoxNet = "open"
)

func boxNetRank(n BoxNet) int {
	switch n {
	case BoxNetNone:
		return 0
	case BoxNetLimited:
		return 1
	case BoxNetOpen:
		return 2
	}
	return -1
}

// BoxRowFacts are what the rules read about one sandbox row. Every field is a
// plain value the cmd layer derived from the row's registry columns and from what
// the row's client really implements; no field carries a backend name that a rule
// branches on (ID and Label are shown to the person, never tested).
type BoxRowFacts struct {
	ID    string
	Label string
	// Remote: the row's boxes run on another machine, so the files leave this one.
	Remote bool
	// Exec and Upload: the row's client runs a command in a running box and writes
	// files into it.
	Exec, Upload bool
	// NetNone: a box with no network at all can be made on the row.
	NetNone bool
	// NetReadBack and IsoReadBack: the row's client reads the box's real network
	// and isolation back after the create (an optional interface of the provider
	// seam), so a box that got more than asked can be told from one that did not.
	NetReadBack, IsoReadBack bool
	// Connected: this machine holds the credential the row needs.
	Connected bool
	// Enabled: the row's driver is turned on on this machine (credential or not), so a
	// refusal names it as turned on.
	Enabled bool
	// NotBuilt: the row is turned on but declares no box assessment duty (its client
	// is not known to read a box's network and isolation back).
	NotBuilt bool
	// IsoFixed: the row makes boxes of one isolation class only, IsoName of rank
	// IsoRank; AskIsoName and AskIsoRank are the weakest class the settings accept
	// (box_min_isolation). A fixed class below the ask is refused before any box is
	// made: every box the row made would be deleted at the read-back.
	IsoFixed            bool
	IsoRank, AskIsoRank int
	IsoName, AskIsoName string
	// MemoryMiB is the memory a box on this row will have (0 when the row does not
	// say).
	MemoryMiB int
	// Minutes is the box lifetime the box-minute limits in force
	// ([terminal.sandbox.hosted], the same ledger the terminals use) leave a run on
	// this row, as sandboxremote.PlanTimeout computed it from the lifetime the
	// settings ask for; LimitRefused is its refusal sentence when the daily limit
	// leaves less than a box needs ("" when it does not). The numbers are the
	// limits' own; this package keeps no second copy of them. They belong to the row
	// because the limits and the ceiling of a box are the row's.
	Minutes      int
	LimitRefused string
	// DailyMinutes and UsedMinutes are the row's daily box-minute limit and what today
	// has used (DailyMinutes 0 is no limit): the gate sums the lifetimes of every box
	// a run would make against what is left, since Minutes is the scan box's alone.
	DailyMinutes, UsedMinutes int
	// Setup are the facts about the row's saved profiles, read only when the plan's
	// steps need a box made from one.
	Setup BoxSetupFacts
}

// BoxProfileFact is what the sandbox says about a profile.
type BoxProfileFact struct {
	Exists bool
	// MemoryMiB is the profile's memory (0 when it does not say).
	MemoryMiB int
	// Network is "none", "limited" or "open" as the profile sets it.
	Network string
	// Hosts are the hosts a limited network reaches (the network a box from the
	// profile gets: its own hosts and its bound secrets').
	Hosts []string
	// Secrets counts the secrets the profile links: a run or fetch box carries none.
	Secrets int
}

// BoxSetupFacts are the facts about a row's saved profiles: the run and fetch
// profiles and, per model provider, the key and the review profile. They are read
// from the row only for a plan whose steps need a box made from a profile; a plan
// that needs none leaves them empty and reads nothing.
type BoxSetupFacts struct {
	// Offered: the row makes boxes from a saved profile and its client can list and
	// create them. A step that needs a run, fetch or review box is refused on a row
	// that does not.
	Offered bool
	// ReadErr is why the facts could not be read ("" when they were, or were not
	// needed): a plan that needs them is refused with it, never planned blind.
	ReadErr string
	// ReviewErr is why the sandbox's secret list (the keys the model review needs) could
	// not be read while the profiles could: a plan that holds the review step is
	// refused with it, a plan that does not (tests, the app scan, a repository fetch)
	// needs no key and is planned as usual.
	ReviewErr string
	// Run and Fetch are the two profiles.
	Run, Fetch BoxProfileFact
	// Review are the facts about each provider's key and review profile, by provider
	// id.
	Review map[string]BoxReviewFact
	// PlaceholderPrefix is what the sandbox puts in a box's environment for a secret
	// it keeps bound to a host: a key that does not start with it is a plain secret
	// whose real value the box would hold.
	PlaceholderPrefix string
}

// The refusal codes of a box plan.
const (
	BoxRefusalOff            = "box_off"
	BoxRefusalNoRow          = "box_no_sandbox"
	BoxRefusalSeveralRows    = "box_several_sandboxes"
	BoxRefusalUnknownRow     = "box_unknown_sandbox"
	BoxRefusalRowIneligible  = "box_sandbox_ineligible"
	BoxRefusalIsoBelowMin    = "box_iso_below_min"
	BoxRefusalNoSteps        = "box_no_steps"
	BoxRefusalBadStep        = "box_bad_step"
	BoxRefusalBadSubdir      = "box_bad_subdir"
	BoxRefusalNoProject      = "box_project_not_on_disk"
	BoxRefusalUpload         = "box_upload_refused"
	BoxRefusalRunInProgress  = "box_run_in_progress"
	BoxRefusalNoEngine       = "box_no_engine"
	BoxRefusalMemory         = "box_memory_too_small"
	BoxRefusalDailyCap       = "box_daily_cap"
	BoxRefusalNeedsConsent   = "box_needs_consent"
	BoxRefusalStaleScope     = "box_stale_scope"
	BoxRefusalNotConnected   = "box_not_connected"
	BoxRefusalPostureNetwork = "box_posture_network"
	BoxRefusalPostureHosts   = "box_posture_hosts"
	BoxRefusalPostureIso     = "box_posture_isolation"
	BoxRefusalPostureUnknown = "box_posture_unknown"
	// The codes of the run, fetch and review boxes.
	BoxRefusalNoSetup         = "box_no_setup"
	BoxRefusalSetupUnreadable = "box_setup_unreadable"
	BoxRefusalProfileMissing  = "box_profile_missing"
	BoxRefusalProfileSecrets  = "box_profile_secrets" //nolint:gosec // G101: a refusal code, not a credential
	BoxRefusalNeedsInput      = "box_needs_input"
	BoxRefusalNeedsConfirm    = "box_needs_confirm"
	BoxRefusalRepoNotAllowed  = "box_repo_not_allowed"
	BoxRefusalBadRepo         = "box_bad_repo"
	BoxRefusalRepoHost        = "box_repo_host"
)

// BoxEligibleRow says whether a sandbox row can run the box assessment, by what it
// can do. It is a table walked top-down; the first row that does not hold is the
// refusal, with one sentence a person can act on.
func BoxEligibleRow(f BoxRowFacts) (ok bool, code, reason string) {
	for _, r := range boxRowRules {
		if !r.holds(f) {
			return false, r.code, boxRowSay(r.say, f)
		}
	}
	return true, "", ""
}

// boxRowWhyNot is the reason a row cannot run the box assessment, said of "it" so a
// sentence can name the row first ("Daytona is turned on, but cannot run the box
// assessment: it ..."); "" when it can.
func boxRowWhyNot(f BoxRowFacts) (code, why string) {
	for _, r := range boxRowRules {
		if !r.holds(f) {
			return r.code, boxRowSay(strings.Replace(r.say, "{row}", "it", 1), f)
		}
	}
	return "", ""
}

func boxRowName(f BoxRowFacts) string {
	if f.Label != "" {
		return f.Label
	}
	if f.ID != "" {
		return f.ID
	}
	return "this sandbox"
}

var boxRowRules = []struct {
	code  string
	holds func(BoxRowFacts) bool
	say   string
}{
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return !f.NotBuilt },
		"{row} is not one the box assessment runs on yet: Observer does not read back the network and isolation of its boxes. Use a sandbox the plan lists as able to run it.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.Remote },
		"{row} runs boxes on this machine, and the box assessment is for a remote sandbox whose box the files are copied into; use a hosted row.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.Exec },
		"{row} cannot run a command in a running box, so the scanner cannot be run in it.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.Upload },
		"{row} cannot write files into a running box, so the project cannot be copied into it.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.NetNone },
		"{row} cannot make a box with no network, and the box assessment will not run in one that has any.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.NetReadBack },
		"{row} does not report the network a box really got, so it cannot be told that the box is narrow, and the box assessment will not run without that.",
	},
	{
		BoxRefusalRowIneligible, func(f BoxRowFacts) bool { return f.IsoReadBack },
		"{row} does not report the isolation a box really got, so it cannot be told that the box is as isolated as asked, and the box assessment will not run without that.",
	},
	{
		BoxRefusalIsoBelowMin, func(f BoxRowFacts) bool { return !f.IsoFixed || f.IsoRank >= f.AskIsoRank },
		"{row} makes {iso} boxes, weaker than the {ask} isolation the box assessment's minimum isolation setting asks for, so every box it made would be deleted before a file went in. Set that setting to {iso} in Settings to accept its boxes, or use a sandbox that makes {ask} boxes.",
	},
	{
		BoxRefusalNotConnected, func(f BoxRowFacts) bool { return f.Connected },
		"{row} is not connected on this machine (Terminals > Settings > Hosted sandboxes).",
	},
}

// boxOneOf is "a", "a or b", "one of a, b or c".
func boxOneOf(names []string) string {
	switch len(names) {
	case 0:
		return "a hosted sandbox"
	case 1:
		return names[0]
	case 2:
		return names[0] + " or " + names[1]
	}
	return "one of " + strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// boxRowSay fills a row rule's sentence for one row.
func boxRowSay(say string, f BoxRowFacts) string {
	iso, ask := boxIsoWord(f.IsoName), boxIsoWord(f.AskIsoName)
	return strings.NewReplacer("{row}", boxRowName(f), "{iso}", iso, "{ask}", ask).Replace(say)
}

// boxIsoWord is an isolation class as a sentence says it.
func boxIsoWord(class string) string {
	if c := CleanText(class, 40); c != "" {
		return c
	}
	return "unnamed"
}

// BoxPickRow chooses the row a run uses. want is the row id the person named ("" for
// none). It returns the row, or the refusal; a row that exists but cannot run the
// kind is refused with its own reason, never silently skipped past when the person
// named it.
func BoxPickRow(rows []BoxRowFacts, want string) (BoxRowFacts, BoxGate) {
	if want != "" {
		for _, r := range rows {
			if r.ID != want {
				continue
			}
			if ok, code, why := BoxEligibleRow(r); !ok {
				return BoxRowFacts{}, boxRefuse("B2", code, why)
			}
			return r, BoxGate{OK: true}
		}
		return BoxRowFacts{}, boxRefuse("B2", BoxRefusalUnknownRow, "The sandbox "+CleanText(want, 60)+" is not one this build offers.")
	}
	var fit []BoxRowFacts
	var firstCode string
	var on, offered []string
	for _, r := range rows {
		if ok, _, _ := BoxEligibleRow(r); ok {
			fit = append(fit, r)
			continue
		}
		if !r.NotBuilt {
			offered = append(offered, boxRowName(r))
		}
		if r.Enabled || r.Connected {
			code, why := boxRowWhyNot(r)
			if firstCode == "" {
				firstCode = code
			}
			on = append(on, boxRowName(r)+" is turned on, but cannot run the box assessment: "+why)
		}
	}
	switch len(fit) {
	case 1:
		return fit[0], BoxGate{OK: true}
	case 0:
		if len(on) > 0 {
			// Every turned-on row says its own reason and what to change.
			return BoxRowFacts{}, boxRefuse("B2", firstCode, strings.Join(on, " "))
		}
		if len(offered) > 0 {
			return BoxRowFacts{}, boxRefuse("B2", BoxRefusalNoRow, "No sandbox that can run the box assessment is turned on. Turn on and connect "+boxOneOf(offered)+" in Terminals > Settings > Hosted sandboxes, then plan again.")
		}
		return BoxRowFacts{}, boxRefuse("B2", BoxRefusalNoRow, "No sandbox that can run the box assessment is set up: connect a hosted sandbox row that can make a box with no network and report what it made (Terminals > Settings > Hosted sandboxes).")
	}
	names := make([]string, 0, len(fit))
	for _, r := range fit {
		names = append(names, boxRowName(r))
	}
	sort.Strings(names)
	return BoxRowFacts{}, boxRefuse("B2", BoxRefusalSeveralRows, "More than one sandbox can run it ("+strings.Join(names, ", ")+"): choose one in the Sandbox field of the plan.")
}

// BoxPostureAsk is what the run asked the box for.
type BoxPostureAsk struct {
	// Net is the widest network the run allows; AllowHosts are the hosts a limited
	// network may reach (empty for none).
	Net        BoxNet
	AllowHosts []string
	// MinIsoRank is the lowest isolation rank the run accepts (the ladder of
	// internal/sandboxvocab, as plain ints).
	MinIsoRank int
}

// BoxPostureGot is what the box was read back as, after it was created.
type BoxPostureGot struct {
	// Net is the network the row reported ("" when it said nothing).
	Net BoxNet
	// Hosts are the hosts a limited network reaches, and HostsKnown says the row
	// reported them; a limited network whose hosts are not known is refused.
	Hosts      []string
	HostsKnown bool
	// IsoRank is the isolation rank the row reported; IsoKnown says it reported one.
	IsoRank  int
	IsoKnown bool
}

// BoxPostureVerdict is the answer of BoxJudgePosture.
type BoxPostureVerdict struct {
	OK     bool
	Code   string
	Reason string
}

// BoxJudgePosture is the rule that a box which got more than asked is not used. It
// reads what the box was read back as and refuses, in order: a network the row did
// not report, a network wider than asked, a limited network with hosts the row did
// not report, a host the run did not ask for, an isolation the row did not report,
// and an isolation below the one asked. Anything unreadable is a refusal, never a
// pass. A refused box is deleted before any file is uploaded.
func BoxJudgePosture(ask BoxPostureAsk, got BoxPostureGot) BoxPostureVerdict {
	no := func(code, why string) BoxPostureVerdict { return BoxPostureVerdict{Code: code, Reason: why} }
	gr, ar := boxNetRank(got.Net), boxNetRank(ask.Net)
	switch {
	case gr < 0:
		return no(BoxRefusalPostureUnknown, "The sandbox did not say which network the box got, so it cannot be told to be as narrow as asked.")
	case ar < 0:
		return no(BoxRefusalPostureUnknown, "The run did not ask for a known network, so no box is accepted.")
	case gr > ar:
		return no(BoxRefusalPostureNetwork, "The sandbox gave the box network "+string(got.Net)+", wider than the "+string(ask.Net)+" asked for.")
	case got.Net == BoxNetLimited && !got.HostsKnown:
		return no(BoxRefusalPostureUnknown, "The sandbox did not say which hosts the box may reach, so it cannot be told to be as narrow as asked.")
	}
	if got.Net == BoxNetLimited {
		allowed := map[string]bool{}
		for _, h := range ask.AllowHosts {
			allowed[strings.ToLower(strings.TrimSpace(h))] = true
		}
		var extra []string
		for _, h := range got.Hosts {
			if !allowed[strings.ToLower(strings.TrimSpace(h))] {
				extra = append(extra, CleanText(h, 80))
			}
		}
		if len(extra) > 0 {
			return no(BoxRefusalPostureHosts, "The sandbox gave the box more hosts than asked for: "+strings.Join(extra, ", ")+".")
		}
	}
	switch {
	case !got.IsoKnown || got.IsoRank < 0:
		return no(BoxRefusalPostureUnknown, "The sandbox did not say which isolation the box got, so it cannot be told to be as isolated as asked.")
	case got.IsoRank < ask.MinIsoRank:
		return no(BoxRefusalPostureIso, "The sandbox gave the box weaker isolation than asked for.")
	}
	return BoxPostureVerdict{OK: true}
}

// BoxFacts are the plain facts the launch gate reads.
type BoxFacts struct {
	// Rows are the sandbox rows this build offers, with what each can do.
	Rows []BoxRowFacts
	// ProjectOnDisk: the project's folder exists.
	ProjectOnDisk bool
	// RunInProgress: another Observer-run job is going on.
	RunInProgress bool
	// Engines are the programs of the steps; a step with no entry reads as
	// unavailable.
	Engines map[BoxStep]BoxEngineFact
	// ManifestCount and ManifestBytes are the upload's size; ManifestRefused says the
	// upload rules refused the folder (too large, the home folder, ...).
	ManifestCount   int
	ManifestBytes   int64
	ManifestExcl    int
	ManifestRefused string
	// ScopeKey names the upload scope the plan showed.
	ScopeKey string
	// MinIsoRank is the rank of the weakest isolation the settings accept for the
	// box (box_min_isolation, on the sandbox vocabulary's ladder); the gate hands it
	// to the posture rule as part of what the box is asked for.
	MinIsoRank int
	// RemoteCloneAllowed: this machine's settings allow a box to clone a repository at
	// all; RepoHostListed: the request's repository host is one the person listed as
	// allowed for a clone (an empty list allows none).
	RemoteCloneAllowed bool
	RepoHostListed     bool
	// ExtraHostsOff: the setting box_extra_hosts is off, so no run uses an extra host
	// (box_hosts.go).
	ExtraHostsOff bool
	// GoModules: the project's folder is a Go project whose tests fetch modules
	// (BoxGoNeedsModules).
	GoModules bool
}

// BoxEngineFact says whether a step's program can be used now.
type BoxEngineFact struct {
	Available bool
	// Code and Reason say why not (closed code, one sentence).
	Code   string
	Reason string
}

// BoxSkip is a selected step that will not run, with the reason.
type BoxSkip struct {
	Step   BoxStep
	Code   string
	Reason string
}

// BoxGate is the verdict of the rules.
type BoxGate struct {
	OK     bool
	Rule   string
	Code   string
	Reason string
	// Request is the request as the rules read it (steps in table order, defaults
	// filled, texts trimmed).
	Request BoxRequest
	// Row is the sandbox row the run will use.
	Row BoxRowFacts
	// Run are the steps that will run; Skipped the selected ones that will not (each
	// is reported as not run, never as a finding of nothing).
	Run     []BoxStep
	Skipped []BoxSkip
	// Box says the run creates the scan box; RunBox, FetchBox and ReviewBox say which
	// of the other boxes it creates. Minutes are the box minutes it may use (each
	// box's own timeout, summed).
	Box, RunBox, FetchBox, ReviewBox bool
	Minutes                          int
	// Ask is what the scan box is asked for and read back against; RunAsk, FetchAsk
	// and ReviewAsk are the other boxes' (a limited network and the hosts it may
	// reach).
	Ask                         BoxPostureAsk
	RunAsk, FetchAsk, ReviewAsk BoxPostureAsk
	// Review is the review step's model and profile; Hosts are the extra hosts this
	// run's boxes may reach and why (box_hosts.go).
	Review BoxReviewGate
	Hosts  BoxHostsGate
}

func boxRefuse(rule, code, reason string) BoxGate {
	return BoxGate{Rule: rule, Code: code, Reason: reason}
}

// BoxPlainLine reports whether s is one line of printable text (no control
// character, no newline) of at most max bytes.
func BoxPlainLine(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

var boxSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// BoxRepoURL checks a repository address a box may clone: https, a host with no
// credentials, no query, no fragment. It returns the cleaned address.
func BoxRepoURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if !BoxPlainLine(raw, 300) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if strings.ContainsAny(u.Host, " \\") || strings.HasPrefix(u.Hostname(), ".") {
		return "", false
	}
	if !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "..") || len(u.Path) < 3 {
		return "", false
	}
	return u.String(), true
}

// BoxRepoHost is the lowercase host name of a repository address ("" when it is not
// one BoxRepoURL accepts).
func BoxRepoHost(raw string) string {
	clean, ok := BoxRepoURL(raw)
	if !ok {
		return ""
	}
	u, err := url.Parse(clean)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// BoxRepoScopeKey is the scope key of a repository run. The tree is not on this
// machine before the fetch, so there is no manifest to name; the key names the
// repository and the commit the person was shown, and a launch that carries another
// key is refused (the gate's rule B10). It is "" for an address or a commit that is
// not valid, which can never be confirmed.
func BoxRepoScopeKey(rawURL, commit string) string {
	clean, ok := BoxRepoURL(rawURL)
	commit = strings.ToLower(strings.TrimSpace(commit))
	if !ok || !boxSHA.MatchString(commit) {
		return ""
	}
	sum := sha256.Sum256([]byte(clean + "\x00" + commit))
	return "repo:" + hex.EncodeToString(sum[:8])
}

// BoxIsCommit reports whether s is a full 40-character commit id (lowercase hex).
func BoxIsCommit(s string) bool { return boxSHA.MatchString(s) }

// BoxNormalize reads a request: steps in table order with defaults filled, the
// subfolder cleaned, the texts trimmed. The second result is "" or the id of a step
// that is not in the table (or "subdir" for a folder that is not inside the project).
func BoxNormalize(req BoxRequest) (BoxRequest, string) {
	req.Subdir = strings.TrimSpace(req.Subdir)
	if sub, ok := BoxCleanSubdir(req.Subdir); ok {
		req.Subdir = sub
	} else {
		return req, "subdir"
	}
	req.Sandbox = strings.TrimSpace(req.Sandbox)
	req.TestCommand, req.AppStart = strings.TrimSpace(req.TestCommand), strings.TrimSpace(req.AppStart)
	req.AppPath, req.RepoURL = strings.TrimSpace(req.AppPath), strings.TrimSpace(req.RepoURL)
	req.Commit, req.ReviewModel = strings.ToLower(strings.TrimSpace(req.Commit)), strings.TrimSpace(req.ReviewModel)
	if len(req.Steps) == 0 {
		req.Steps = BoxDefaultSteps()
	}
	want := map[string]bool{}
	for _, s := range req.Steps {
		s = strings.TrimSpace(s)
		if _, ok := BoxStepByID(s); !ok {
			return req, CleanText(s, 40)
		}
		want[s] = true
	}
	req.Steps = req.Steps[:0:0]
	for _, r := range boxSteps {
		if want[string(r.ID)] {
			req.Steps = append(req.Steps, string(r.ID))
		}
	}
	return req, ""
}

// BoxNeedsSetup says a plan reads the row's saved profiles: a step that runs in a box
// made from one (the tests, the app scan, the model review), or a repository source.
// A plan of the other steps reads none, and its profile facts are then unread, not
// missing.
func BoxNeedsSetup(steps []string, repoURL string) bool {
	if repoURL != "" {
		return true
	}
	for _, id := range []BoxStep{BoxTests, BoxDAST, BoxReview} {
		if slices.Contains(steps, string(id)) {
			return true
		}
	}
	return false
}

// boxIsLocal says the files come from the project's folder (no repository named).
func boxIsLocal(req BoxRequest) bool { return req.RepoURL == "" && req.Commit == "" }

// BoxEligible is the launch gate. The rules are named B1 to B16 and the id of a
// rule is its name, not its place in the walk; the walk is:
//
//	B1  the request names known steps and a folder inside the project
//	B2  one sandbox row is eligible by what it can do (BoxPickRow)
//	B11 a repository source is a pinned https commit on a listed host, and cloning is on
//	B3  a project folder source exists on this machine
//	B4  no other Observer-run job is going
//	B5  the upload rules accept the files
//	B6  every selected step has what it needs; a step whose program is missing is
//	    skipped, and a plan with nothing left to run is refused
//	B12 the run and fetch profiles exist, link no secret and reach what the plan needs
//	B14 the review step names a known model
//	B15 the model's key is a secret bound to the model's host, and the provider's
//	    review profile links that secret only and reaches that host only
//	B7  the scan box has the memory its program needs
//	B8  the daily box-minute limit leaves room for every box
//	B13 a step that runs the project's code names its command and port
//
// and, for a launch only:
//
//	B9  the person's consent that the files leave this machine for the sandbox
//	B16 the ticks: the code will run in a box, the app scan is active, the selected
//	    files go to the model's provider
//	B10 the scope key is the one the plan showed
//
// A plan (launch false) reads the same rules without the person's consent, the
// ticks and the scope key.
func BoxEligible(f BoxFacts, req BoxRequest, launch bool) BoxGate {
	req, bad := BoxNormalize(req)
	if bad != "" {
		return boxRefuseRequest(req, bad)
	}
	row, g := BoxPickRow(f.Rows, req.Sandbox)
	g.Request = req
	if !g.OK {
		return g
	}
	g.Row = row
	local := boxIsLocal(req)
	// The walk is four stages, each a function that answers a refusal or nothing: the
	// source (B11, B3, B4, B5), the steps and their boxes (B6, B12, B14, B15), the
	// budget (B7, B8, B13) and, for a launch only, the person's word (B9, B16, B10).
	if refused, ok := boxGateSource(f, req, local, g); ok {
		return refused
	}
	if refused, ok := boxGateSteps(f, &req, local, &g); ok {
		return refused
	}
	if refused, ok := boxGateBudget(f, req, &g); ok {
		return refused
	}
	if launch {
		if refused, ok := boxGateLaunch(f, req, g); ok {
			return refused
		}
	}
	g.OK = true
	g.Request = req
	return g
}

// boxRefuseRequest is the B1 refusal of a request that names an unknown step or a
// folder that is not inside the project.
func boxRefuseRequest(req BoxRequest, bad string) BoxGate {
	g := boxRefuse("B1", BoxRefusalBadStep, "The step "+bad+" is not one the box assessment has.")
	if bad == "subdir" {
		g = boxRefuse("B1", BoxRefusalBadSubdir, "The folder is not a folder inside this project.")
	}
	g.Request = req
	return g
}

// boxGateSource is the first stage: the repository (B11), the project folder (B3),
// the runner slot (B4) and the upload rules (B5). The bool is true when it refused.
func boxGateSource(f BoxFacts, req BoxRequest, local bool, g BoxGate) (BoxGate, bool) {
	if !local {
		if why, code := boxCheckRepo(f, req); code != "" {
			return boxFail(g, "B11", code, why), true
		}
	}
	switch {
	case local && !f.ProjectOnDisk:
		return boxFail(g, "B3", BoxRefusalNoProject, "The project's folder is not on this machine."), true
	case f.RunInProgress:
		return boxFail(g, "B4", BoxRefusalRunInProgress, "Another run started by Observer is still going; wait for it to end."), true
	case local && f.ManifestRefused != "":
		return boxFail(g, "B5", BoxRefusalUpload, f.ManifestRefused), true
	}
	return g, false
}

// boxGateSteps is the second stage: which selected steps can run (B6), the boxes they
// need, the profiles and extra hosts of the run, fetch and review boxes (B12) and the
// review's model and key (B14, B15). It may take a step out of the run and the extra
// hosts out of the request. The bool is true when it refused.
func boxGateSteps(f BoxFacts, req *BoxRequest, local bool, g *BoxGate) (BoxGate, bool) {
	boxPickSteps(f, g)
	if len(g.Run) == 0 {
		return boxFail(*g, "B6", BoxRefusalNoSteps, "None of the selected steps can run: "+boxSkipWords(g.Skipped)), true
	}
	boxSetBoxes(g, local)
	sf := g.Row.Setup
	if g.RunBox || g.FetchBox || g.ReviewBox {
		if why, code := boxCheckProfiles(f, sf, *req, *g); code != "" {
			return boxFail(*g, "B12", code, why), true
		}
		g.Hosts = boxHostsGate(f, sf, *req, *g)
		if f.ExtraHostsOff {
			g.Request.NoExtraHosts, req.NoExtraHosts = true, true
		}
		if code, reason := boxGoTestsBlocked(g.Hosts); code != "" && slices.Contains(g.Run, BoxTests) {
			// A Go project's tests that cannot fetch their modules are not run: they would
			// fail for want of a host, and that is said, never read as a result.
			g.Run = slices.DeleteFunc(g.Run, func(s BoxStep) bool { return s == BoxTests })
			g.Skipped = append(g.Skipped, BoxSkip{Step: BoxTests, Code: code, Reason: reason})
			if len(g.Run) == 0 {
				return boxFail(*g, "B6", code, "None of the selected steps can run: "+boxSkipWords(g.Skipped)), true
			}
			boxSetBoxes(g, local)
		}
	}
	if g.ReviewBox {
		rg, refusal := boxCheckReview(sf, *req)
		if refusal != nil {
			return boxFail(*g, refusal.Rule, refusal.Code, refusal.Reason), true
		}
		g.Review = rg
	}
	return *g, false
}

// boxGateBudget is the third stage: the scan box's memory (B7), the box minutes of
// every box against the day's limit (B8) and the command and port a step that runs the
// project's code needs (B13). It sets what each box is asked for. The bool is true
// when it refused.
func boxGateBudget(f BoxFacts, req BoxRequest, g *BoxGate) (BoxGate, bool) {
	row := g.Row
	if g.Box {
		if row.MemoryMiB > 0 && row.MemoryMiB < BoxMinMemoryMiB {
			return boxFail(*g, "B7", BoxRefusalMemory, "The box would have less memory than the scanner needs (2 GiB)."), true
		}
		if row.LimitRefused != "" {
			return boxFail(*g, "B8", BoxRefusalDailyCap, row.LimitRefused), true
		}
		g.Minutes = row.Minutes
		g.Ask = BoxPostureAsk{Net: BoxNetNone, MinIsoRank: f.MinIsoRank}
	}
	boxSetAsks(f, row.Setup, g)
	if g.RunBox {
		g.Minutes += BoxRunMinutes
	}
	if g.FetchBox {
		g.Minutes += BoxFetchMinutes
	}
	if g.ReviewBox {
		g.Minutes += BoxReviewMinutes
	}
	if row.DailyMinutes > 0 && row.DailyMinutes-row.UsedMinutes < g.Minutes {
		return boxFail(*g, "B8", BoxRefusalDailyCap, "Today's box-minute limit leaves too little room for this assessment: "+strconv.Itoa(row.UsedMinutes)+" of "+strconv.Itoa(row.DailyMinutes)+" minutes are used and it may need "+strconv.Itoa(g.Minutes)+"."), true
	}
	if why, code := boxCheckInput(*g, req); code != "" {
		return boxFail(*g, "B13", code, why), true
	}
	return *g, false
}

// boxGateLaunch is the last stage, read for a launch only: the person's consent that
// the files leave this machine (B9), the ticks the selected steps need (B16) and the
// plan's own scope key (B10). The bool is true when it refused.
func boxGateLaunch(f BoxFacts, req BoxRequest, g BoxGate) (BoxGate, bool) {
	switch {
	case !req.Consent:
		return boxFail(g, "B9", BoxRefusalNeedsConsent, "Tick that the files leave this machine for the sandbox provider the plan names; nothing is copied before you do."), true
	case g.RunBox && !req.RunConfirm:
		return boxFail(g, "B16", BoxRefusalNeedsConfirm, "Tick that you understand the project's code will run in a box."), true
	case slices.Contains(g.Run, BoxDAST) && !req.DASTAccept:
		return boxFail(g, "B16", BoxRefusalNeedsConfirm, "Tick that you accept an active scan of the app inside the box."), true
	case g.ReviewBox && !req.ReviewConfirm:
		return boxFail(g, "B16", BoxRefusalReviewConfirm, "Tick that you accept the selected files being sent to "+g.Review.Choice.Provider.Host+" through a review box, with your key for it."), true
	case req.Confirm == "" || req.Confirm != f.ScopeKey:
		// Unconditional: a launch carries the plan's own scope key. An empty
		// confirmation never matches, and an empty scope key (nothing was planned)
		// matches only the empty confirmation, which is refused above, so a launch
		// with no scope to compare is always refused rather than let through.
		return boxFail(g, "B10", BoxRefusalStaleScope, "The files this run would copy changed since the plan was shown; read the plan again."), true
	}
	return g, false
}

// boxCheckRepo is rule B11: a repository source is an https address with a full
// commit, cloning a repository into a box is on, and its host is listed. It returns
// the refusal sentence and code, or "" when the source is fine.
func boxCheckRepo(f BoxFacts, req BoxRequest) (why, code string) {
	if req.Subdir != "" {
		return "A folder inside the project applies to the project's own folder, not to a repository. Clear the folder, or clear the repository.", BoxRefusalBadRepo
	}
	if _, ok := BoxRepoURL(req.RepoURL); !ok || !boxSHA.MatchString(req.Commit) {
		return "A repository needs an https address and a full 40-character commit; a branch name moves, a commit does not.", BoxRefusalBadRepo
	}
	if !f.RemoteCloneAllowed {
		return "Cloning a repository into a box is off. Turn on \"Allow cloning a remote repository\" in the sandbox settings and list the repository's host there, then plan again.", BoxRefusalRepoNotAllowed
	}
	if !f.RepoHostListed {
		return "The sandbox settings do not list " + BoxRepoHost(req.RepoURL) + " as a host a box may clone from. Add it to the allowed hosts, then plan again.", BoxRefusalRepoHost
	}
	return "", ""
}

// boxPickSteps is the first half of rule B6: every selected step either runs or is
// skipped with its closed reason (a program that is missing, or unusable here).
func boxPickSteps(f BoxFacts, g *BoxGate) {
	for _, id := range g.Request.Steps {
		step := BoxStep(id)
		sr, _ := BoxStepByID(id)
		if eng, ok := f.Engines[step]; sr.Engine != "" && (!ok || !eng.Available) {
			code, why := BoxRefusalNoEngine, "The program of this step is not available on this machine."
			if ok {
				code, why = orBoxCode(eng.Code, code), orBoxCode(eng.Reason, why)
			}
			g.Skipped = append(g.Skipped, BoxSkip{Step: step, Code: code, Reason: why})
			continue
		}
		g.Run = append(g.Run, step)
	}
}

// boxSetBoxes says which boxes the steps that will run need. The scan box is made
// for a step that reads files in it; a repository is fetched in its own box.
func boxSetBoxes(g *BoxGate, local bool) {
	g.Box, g.RunBox, g.FetchBox, g.ReviewBox = false, false, !local, false
	for _, s := range g.Run {
		sr, _ := BoxStepByID(string(s))
		switch sr.Where {
		case BoxInScanBox:
			if sr.NeedsBox {
				g.Box = true
			}
		case BoxInRunBox:
			g.RunBox = true
		case BoxInReviewBox:
			g.ReviewBox = true
		}
	}
}

// boxCheckProfiles is rule B12: a plan whose boxes are made from profiles reads a row
// that makes them, whose profiles exist, carry no secret and reach what the plan
// needs. A run or fetch box carries no secret, so code that runs in the box (and a
// scanner that reads it) never meets a value or a placeholder of the person's.
func boxCheckProfiles(f BoxFacts, sf BoxSetupFacts, req BoxRequest, g BoxGate) (why, code string) {
	if !sf.Offered {
		return boxRowName(g.Row) + " does not make boxes from a saved profile (packages, hosts), which the tests, the app scan, a repository fetch and the model review need. Use a sandbox that does, or leave those steps out.", BoxRefusalNoSetup
	}
	if sf.ReadErr != "" {
		return "The sandbox's profiles could not be read, so the plan cannot tell what its boxes would reach: " + CleanText(sf.ReadErr, 200), BoxRefusalSetupUnreadable
	}
	for _, c := range []struct {
		used bool
		name string
		prof BoxProfileFact
	}{{g.RunBox, BoxProfileRun, sf.Run}, {g.FetchBox, BoxProfileFetch, sf.Fetch}} {
		if c.used && c.prof.Exists && c.prof.Secrets > 0 {
			return "The sandbox profile \"" + c.name + "\" links " + strconv.Itoa(c.prof.Secrets) + " secret(s). An assessment box carries none, so unlink them (Terminals, Sandboxes, Profiles) or use a profile without any, then plan again.", BoxRefusalProfileSecrets
		}
	}
	if g.FetchBox {
		repoHost := BoxRepoHost(req.RepoURL)
		_, extra := BoxExtraHostOf(repoHost)
		switch {
		case extra && (req.NoExtraHosts || f.ExtraHostsOff):
			return "Fetching a repository from " + repoHost + " needs an extra host, and extra hosts are switched off " + BoxHostsOffWhere(f.ExtraHostsOff) + ", so " + repoHost + " is not allowed. Turn the extra hosts on to fetch it.", BoxRefusalHostOff
		case !sf.Fetch.Exists:
			return "The sandbox profile \"" + BoxProfileFetch + "\" does not exist yet. Create it from this plan (it reaches only the git hosts), then plan again.", BoxRefusalProfileMissing
		case extra && !boxHostIn(sf.Fetch.Hosts, repoHost):
			return "The sandbox profile \"" + BoxProfileFetch + "\" does not reach " + repoHost + ". Create profiles in this plan adds it where your organization's network list allows, then plan again.", BoxRefusalHostMissing
		case !boxHostIn(sf.Fetch.Hosts, repoHost):
			return "The sandbox profile \"" + BoxProfileFetch + "\" does not reach " + repoHost + ". Add the host to that profile's network (Terminals, Sandboxes, Profiles), then plan again.", BoxRefusalRepoHost
		}
	}
	if g.RunBox && !sf.Run.Exists {
		return "The sandbox profile \"" + BoxProfileRun + "\" does not exist yet. Create it from this plan (it reaches only the package hosts), then plan again.", BoxRefusalProfileMissing
	}
	return "", ""
}

// boxSetAsks fills what each box other than the scan box is asked for: a limited
// network and the hosts its profile reaches, less the extra hosts that do not apply.
func boxSetAsks(f BoxFacts, sf BoxSetupFacts, g *BoxGate) {
	ask := func(hosts, drop []string) BoxPostureAsk {
		var allow []string
		for _, h := range hosts {
			if !boxHostIn(drop, h) {
				allow = append(allow, h)
			}
		}
		return BoxPostureAsk{Net: BoxNetLimited, AllowHosts: allow, MinIsoRank: f.MinIsoRank}
	}
	if g.RunBox {
		g.RunAsk = ask(sf.Run.Hosts, g.Hosts.RunDrop)
	}
	if g.FetchBox {
		g.FetchAsk = ask(sf.Fetch.Hosts, g.Hosts.FetchDrop)
	}
	if g.ReviewBox {
		g.ReviewAsk = ask([]string{g.Review.Choice.Provider.Host}, nil)
	}
}

// boxCheckInput is rule B13: a step that runs the project's code names its command
// and port in plain, bounded words.
func boxCheckInput(g BoxGate, req BoxRequest) (why, code string) {
	if slices.Contains(g.Run, BoxTests) && !BoxPlainLine(req.TestCommand, BoxMaxTestCommand) {
		return "Type the command that runs the project's tests (one line, up to 300 characters).", BoxRefusalNeedsInput
	}
	if slices.Contains(g.Run, BoxDAST) {
		if !BoxPlainLine(req.AppStart, BoxMaxTestCommand) || req.AppPort < 1024 || req.AppPort > 65535 {
			return "The app scan needs the command that starts the app and the port it listens on (1024 to 65535).", BoxRefusalNeedsInput
		}
		if req.AppPath != "" && (!strings.HasPrefix(req.AppPath, "/") || !BoxPlainLine(req.AppPath, 200) || strings.ContainsAny(req.AppPath, " \"'`$\\")) {
			return "The path the app scan starts from must begin with / and hold no spaces or quotes.", BoxRefusalNeedsInput
		}
	}
	return "", ""
}

func boxHostIn(hosts []string, host string) bool {
	for _, h := range hosts {
		if strings.EqualFold(strings.TrimSpace(h), host) && host != "" {
			return true
		}
	}
	return false
}

func boxFail(g BoxGate, rule, code, reason string) BoxGate {
	g.OK, g.Rule, g.Code, g.Reason = false, rule, code, reason
	return g
}

func boxSkipWords(s []BoxSkip) string {
	parts := make([]string, 0, len(s))
	for _, k := range s {
		parts = append(parts, string(k.Step)+": "+k.Reason)
	}
	return strings.Join(parts, "; ")
}

func orBoxCode(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// BoxRuleIDs are the gate's rule ids in order of their names, for the docs and the
// tests (the walk order is in BoxEligible's comment).
func BoxRuleIDs() []string {
	return []string{"B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B13", "B14", "B15", "B16"}
}

// BoxHasStep reports whether steps holds id.
func BoxHasStep(steps []BoxStep, id BoxStep) bool { return slices.Contains(steps, id) }
