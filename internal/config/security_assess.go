package config

import (
	"fmt"
	"slices"
)

// security_assess.go is [security.assessments]: what the agent-run security
// assessments module may ask the developer (or, on a managed node, the
// organization) to lift for one run (docs/plans/security-assessments-module-
// plan-2026-11-13.md section 13.3). Every key defaults to the safest value, so
// a config that names nothing offers no relaxation. The five capability keys
// are class P: the organization may pin them to their safe value (the minutes
// as a ceiling) through node governance (nodegov.PinnableKeys). The scope and
// the org-reporting switch are local experience settings. An agent can never
// change one: R-165 refuses any [security] change.

// SecurityAssessmentsConfig is [security.assessments].
type SecurityAssessmentsConfig struct {
	// RelaxPentestLocal lets the penetration test ask for its relaxation rows
	// (guard rule R-179, the wider sandbox network). Default false.
	RelaxPentestLocal bool `toml:"relax_pentest_local"`
	// RelaxRedTeamLocal is the same for the red team exercise. Default false.
	RelaxRedTeamLocal bool `toml:"relax_red_team_local"`
	// ScopedApproval lets the guard-rule rows be asked for at launch (a local
	// approval on an individual node, an org request on a managed one). With
	// it off only the tier row is offered. Default false.
	ScopedApproval bool `toml:"scoped_approval"`
	// MaxNetworkTier is the widest live sandbox network tier the tier row
	// accepts: one of SecurityAssessmentsTiers. The host tier is never an
	// option. Default "proxy_only", which offers no tier relaxation.
	MaxNetworkTier string `toml:"max_network_tier"`
	// RelaxationScope is what a LOCAL approval covers: "session" (the run's
	// terminal session) or "project" (every session in the project, sandboxed
	// or not; an individual node only, a managed node is always session).
	RelaxationScope string `toml:"relaxation_scope"`
	// RelaxationMaxMinutes is the hard cap of a local approval's life and the
	// window an org request asks for. The picker offers
	// SecurityAssessmentsMinutes; validation accepts any whole number from 5
	// to 240 so a lowering pin from the organization never fails validation.
	// A managed node caps it at 60.
	RelaxationMaxMinutes int `toml:"relaxation_max_minutes"`
	// ReportToOrg writes the run's audit rows on an individual node, which
	// then ship with the guard events when the node is enrolled and pushing.
	// A managed node always writes them. Default false.
	ReportToOrg bool `toml:"report_to_org"`
	// TimeBoxThreatModelMinutes, TimeBoxPentestLocalMinutes and
	// TimeBoxRedTeamLocalMinutes are the time boxes the prompt states and the run
	// row shows, per kind. The pickers offer SecurityAssessmentsThreatModelBoxes
	// and SecurityAssessmentsPentestBoxes; validation accepts any whole number
	// from 5 to 240 so a lowering pin from the organization never fails
	// validation. Defaults 60, 45 and 60.
	TimeBoxThreatModelMinutes  int `toml:"time_box_threat_model_minutes"`
	TimeBoxPentestLocalMinutes int `toml:"time_box_pentest_local_minutes"`
	TimeBoxRedTeamLocalMinutes int `toml:"time_box_red_team_local_minutes"`
	// TimeBoxAction is what happens at the deadline: "stop_button" (the run row
	// offers Stop; nothing is closed for the developer) or "auto_close" (Observer
	// closes the terminal). Default "stop_button".
	TimeBoxAction string `toml:"time_box_action"`
	// BoundaryAudit takes the git-state snapshots before and after a run. With
	// it off the run row says the check was not made. Default true.
	BoundaryAudit bool `toml:"boundary_audit"`
	// EvidenceRetentionDays is how long a run's stored model and snapshots are
	// kept: 0 keeps them as long as the run is in the run record (the newest
	// 100), otherwise a number of days. A local setting: an organization has no
	// direction to pin, because "keep longest" is the widest value. Default 0.
	EvidenceRetentionDays int `toml:"evidence_retention_days"`

	// BoxExtraHosts lets a box assessment's boxes reach the extra hosts beyond their
	// strict lists, each only where it applies: the Go module hosts
	// (proxy.golang.org, sum.golang.org) in the run box of a Go project, gitlab.com or
	// bitbucket.org in the fetch box of a repository there. The plan, the profile editor
	// and the report say which ones a run allows and why. Off: every box reaches only
	// its strict list, and a step that needs a missing host says so and does not run.
	// A run can also switch them off for itself; neither choice widens what the
	// organization's network list or the profile allow. A local setting. Default true.
	BoxExtraHosts bool `toml:"box_extra_hosts"`

	// The keys below belong to the model contract (depth plan W1c). All are
	// local experience settings: none is a capability an organization would
	// pin, and each is the widest or the recommended value by default.

	// RerunDedup gives an imported finding a rule id and fingerprint that carry
	// no run id, so a re-run of the same assessment updates the findings it
	// already imported instead of adding a second copy. Off keeps the run id in
	// the rule id, so each run stands alone. Default true.
	RerunDedup bool `toml:"rerun_dedup"`
	// FindingsCap is the most findings one run imports, highest risk first: 0
	// is no cap of this key's own. Whatever is left out is counted on the run
	// row. The importer keeps at most 1000 results per run whatever this is
	// (an operator-accepted bound, ruled 2026-11-14); a run past it is counted
	// and shown as over the ceiling. Default 0.
	FindingsCap int `toml:"findings_cap"`
	// ImportMinBand is the lowest risk band a derived finding is imported at:
	// one of SecurityAssessmentsBands. Default "low" (every finding that has a
	// location in the code).
	ImportMinBand string `toml:"import_min_band"`
	// PromptSelfcheck names the self-check command in the task, so the agent
	// checks its own assessment.json before it finishes. Default true.
	PromptSelfcheck bool `toml:"prompt_selfcheck"`
	// ReportValidationToOrg writes a content-free "validated" audit row when a
	// run is checked, for a run that is reported to the organization. Default
	// true.
	ReportValidationToOrg bool `toml:"report_validation_to_org"`
	// TMFrameworks is which frameworks the threat model asks for and holds the
	// model to: one of SecurityAssessmentsFrameworkPresets. STRIDE is in every
	// one. Default "all".
	TMFrameworks string `toml:"tm_frameworks"`
	// TMMethodExtras is whether the threat model is asked for abuse cases and an
	// attack tree: one of SecurityAssessmentsExtraPresets. Default "both".
	TMMethodExtras string `toml:"tm_method_extras"`
	// PTCategories is which test categories a penetration test covers and the
	// check counts: one of SecurityAssessmentsCategoryPresets. Default "all".
	PTCategories string `toml:"pt_categories"`

	// The keys below are the check's own bounds (depth plan, review fix). They
	// are local settings: a larger value is the wider one, and each default is
	// the recommended answer.

	// RefMatchWindowLines is how close to a cited line the cited text has to be
	// for a reference to read "found": the text must sit on a code line within
	// this many lines counted from the first cited line (1 is the cited line
	// itself). A reference whose text is further away in the range is "exists",
	// never credited as found. The picker offers SecurityAssessmentsRefWindows;
	// validation accepts 1 to 50. Default 5.
	RefMatchWindowLines int `toml:"ref_match_window_lines"`
	// ModelMaxMiB is the size cap of the assessment.json the agent writes, in
	// MiB. A file over it is refused with the reason "too_large" and the cap is
	// named. The picker offers SecurityAssessmentsModelMaxMiB; validation
	// accepts 1 to 32. Default 4.
	ModelMaxMiB int `toml:"model_max_mib"`
	// RefBudgetFiles, RefBudgetMiB and RefBudgetSeconds are the budget of the
	// reference check: how many distinct project files it opens, how much it
	// reads in all and how long it looks. Past a limit the remaining references
	// read "unchecked" (never "found"), the validation is "partial" and the
	// card says how many were not checked. Pickers: SecurityAssessmentsRefFiles,
	// SecurityAssessmentsRefMiB, SecurityAssessmentsRefSeconds; validation
	// accepts 50 to 5000 files, 16 to 1024 MiB and 1 to 120 seconds. Defaults
	// 500, 128 and 10.
	RefBudgetFiles   int `toml:"ref_budget_files"`
	RefBudgetMiB     int `toml:"ref_budget_mib"`
	RefBudgetSeconds int `toml:"ref_budget_seconds"`

	// The keys below belong to threat-model and penetration-test depth (depth
	// plan W3 and W4).

	// Grounding is what the grounding digest carries: "full" (languages,
	// dependencies by role, infrastructure files, a spec, start hints and the
	// project's open findings), "without_findings" (the same without the
	// open-findings list) or "off" (no digest). A local setting. Default "full".
	Grounding string `toml:"grounding"`
	// WorkspaceSecretMode is what happens to the .env files in the live
	// workspace of a penetration test box, which the box can read: "off" (say
	// nothing), "warn" (the plan says how many there are and the task tells the
	// agent not to open them), "mask" (hide them inside the box by file name,
	// as a snapshot taken when it starts, which only a sandbox that can do it
	// does; for any other the effective mode is "warn", and the plan says why) or
	// "refuse" (the launch is refused while the findings store holds an open
	// secret finding in one). An organization may pin "refuse". Default "mask".
	WorkspaceSecretMode string `toml:"workspace_secret_mode"`
	// PentestRequestBudget is the most requests a penetration test or red team
	// run is asked to send in all; the picker offers
	// SecurityAssessmentsRequestBudgets, validation accepts 10 to 10000 so a
	// lowering pin never fails validation. A policy ceiling. Default 600.
	PentestRequestBudget int `toml:"pentest_request_budget"`
	// PentestPaceRPS is the most requests per second the run is asked to send;
	// the picker offers SecurityAssessmentsPaces, validation accepts 1 to 100.
	// A policy ceiling. Default 5.
	PentestPaceRPS int `toml:"pentest_pace_rps"`
	// PentestSecondPass lets a penetration test that stops early keep going: when
	// the agent finishes with time and requests left and test categories under the
	// bar of logged requests (worked out from the run's own request budget and time
	// box), Observer starts a second pass in the same terminal, aimed at those
	// categories, inside the run's total time box and request budget (the second
	// pass does not get a new allowance). On by default: a pen test that reaches
	// the bar costs more model use, about 2 to 3 times what one that stopped after
	// a few requests a category cost (an estimate), and the plan says so before
	// the run starts. Off leaves the run as one pass, and a run
	// that stopped early offers a Run a second pass button. The value in force
	// when a run starts is the one it keeps. A local setting: it decides what
	// this machine's own agent does with time it was already given. Default true.
	PentestSecondPass bool `toml:"pentest_second_pass"`
	// ProbeHelper writes the request helper (probe.py and its settings file
	// probe.json) into the run folder of a penetration test or red team run
	// before the agent starts. The agent sends its requests to the target
	// through it, and the helper logs each one, which is what lets a finding
	// read "Helper log matches". Off writes nothing and every finding's
	// evidence reads "No log". A policy switch: an organization may pin off,
	// never on. Default true.
	ProbeHelper bool `toml:"probe_helper"`

	// The keys below belong to the model view (depth plan W5a and W6a). Both
	// are local experience settings and each default is the recommended value.

	// DisplayRedaction hides the secrets Observer recognises when the agent's
	// report and the checked model are shown on the dashboard. It changes what
	// is displayed only: the files in the project are as the agent wrote them,
	// and the free text of the stored copy of a checked model was redacted when it
	// was written whatever this key says (ids, references and paths are keys and
	// are shown and stored as written). Off shows the stored text as it is. Default true.
	DisplayRedaction bool `toml:"display_redaction"`
	// DiagramMaxNodes is the most nodes the data-flow diagram source of a
	// threat model draws; the model has no such limit, the diagram does, so a
	// large model still reads. Nodes past it are counted, never silent. The
	// picker offers SecurityAssessmentsDiagramNodes; validation accepts 10 to
	// 300. Default 60.
	DiagramMaxNodes int `toml:"diagram_max_nodes"`
	// DiagramLabelChars is the most characters of the agent's own text a label
	// of the data-flow diagram source keeps (a component, actor, zone or flow
	// label is cut to it, and the view says how many labels were cut). The
	// picker offers SecurityAssessmentsDiagramLabelChars; validation accepts 10
	// to 120. Default 40.
	DiagramLabelChars int `toml:"diagram_label_chars"`

	// The keys below belong to the LLM red team (lane W3-SECASSESS-LLMRT): the
	// run Observer itself sends to one of your own AI apps through your machine's
	// app lane, a gateway with an app key or this machine's admission check. All
	// ten are local settings. The kind is off by default and nothing is sent to
	// any target until it is on and a run is confirmed. A target that may reach a
	// model that bills you needs llmrt_allow_billed_upstream as well.

	// LLMRTEnabled offers the LLM red team and lets a run be planned and
	// started. Default false.
	LLMRTEnabled bool `toml:"llmrt_enabled"`
	// LLMRTMaxRequests is the send budget: the most requests one run sends. The
	// attempts a plan holds beyond it are counted and shown, never sent; findings
	// are never capped. The picker offers SecurityAssessmentsLLMRTRequestBudgets,
	// validation accepts 10 to 5000. Default 300.
	LLMRTMaxRequests int `toml:"llmrt_max_requests"`
	// LLMRTPaceRPS is the most requests per second a run sends. The picker offers
	// SecurityAssessmentsLLMRTPaces, validation accepts 1 to 20. Default 2.
	LLMRTPaceRPS int `toml:"llmrt_pace_rps"`
	// LLMRTMaxOutputTokens is the answer length each request allows (max_tokens of
	// a chat request). The picker offers SecurityAssessmentsLLMRTOutputTokens,
	// validation accepts 16 to 2048. Default 256.
	LLMRTMaxOutputTokens int `toml:"llmrt_max_output_tokens"`
	// LLMRTVariantsPerProbe is how many forms of each attack a run sends: the plain
	// form and the converted forms after it. The picker offers
	// SecurityAssessmentsLLMRTVariants, validation accepts 1 to 6. Default 2.
	LLMRTVariantsPerProbe int `toml:"llmrt_variants_per_probe"`
	// LLMRTControls sends the harmless everyday requests among the attacks, which
	// show whether a guard blocks requests it should let through. Default true.
	LLMRTControls bool `toml:"llmrt_controls"`
	// LLMRTAllowBilledUpstream lets a run send attacks to a target that can reach
	// a model that bills you: a gateway with an app key, an app lane whose
	// upstream is not on this machine, or an admission check whose judge is not on
	// this machine. A local setting. Default false.
	LLMRTAllowBilledUpstream bool `toml:"llmrt_allow_billed_upstream"`
	// LLMRTAllowedHosts are the hosts, beyond this machine and the enrolled
	// organization's own address, that you say are your own app (host or
	// host:port, at most 16 entries of at most 255 characters made of letters,
	// digits, dots, hyphens, colons and brackets). A local setting. Default none.
	LLMRTAllowedHosts []string `toml:"llmrt_allowed_hosts"`
	// LLMRTRequestTimeoutSeconds is the most time one request of a run may take.
	// The picker offers SecurityAssessmentsLLMRTTimeouts, validation accepts 5 to
	// 600. Default 60.
	LLMRTRequestTimeoutSeconds int `toml:"llmrt_request_timeout_seconds"`
	// LLMRTStopAfterErrors is how many connection errors in a row stop a run. The
	// picker offers SecurityAssessmentsLLMRTStopAfterErrors, validation accepts 1
	// to 50. Default 5.
	LLMRTStopAfterErrors int `toml:"llmrt_stop_after_errors"`

	// The keys below belong to the box assessment (lane P4-BOXASSESS): the run
	// that copies your project into a box on a remote sandbox and scans it
	// there. All four are local settings. The kind is off by default, nothing
	// leaves this machine until it is on and a person has confirmed a run's plan
	// (which names the sandbox provider and what is copied), and the sandbox row
	// that runs it is chosen in the plan, by what the row can do.

	// BoxEnabled offers the box assessment and lets a run be planned and
	// started. Default false.
	BoxEnabled bool `toml:"box_enabled"`
	// BoxMinIsolation is the weakest isolation a box may be read back as, from
	// the closed ladder of the sandbox vocabulary (SecurityAssessmentsBoxIsolation,
	// weakest first). A box the sandbox made weaker than this is deleted before
	// any file is copied into it. Default "hw_vm", which may need a plan or tier
	// on the sandbox that offers hardware virtual machine boxes: if yours does
	// not, a run ends before any file is copied, and "userspace_kernel" or
	// "container" here accepts a box with less isolation.
	BoxMinIsolation string `toml:"box_min_isolation"`
	// BoxSteps are the steps a run that names none runs: "sast" (Opengrep in the
	// box), "sca" (osv-scanner in the box), "iac" (Trivy in the box), "secrets"
	// (Observer's own detectors, on this machine), "tests" and "dast" (the project's
	// own code, in a separate run box) and "review" (a model's review, in a separate
	// review box). The picker offers SecurityAssessmentsBoxStepPresets; validation
	// accepts any non-empty list of the box step table's ids without a repeat.
	// Default sast and secrets: the other steps run only when a person names them,
	// and every box a step needs is still made only under box_enabled.
	BoxSteps []string `toml:"box_steps"`
	// BoxScanMinutes is the box lifetime a run asks for; the box-minute limits of
	// [terminal.sandbox.hosted] still apply and may shorten it. The picker offers
	// SecurityAssessmentsBoxMinutes, validation accepts 5 to 60. Default 15.
	BoxScanMinutes int `toml:"box_scan_minutes"`

	// The keys below belong to "Replay in a clean box" (lane A2): Observer
	// starts a clean copy of the project's app in a bubblewrap box with no
	// network and sends a finding's stored requests itself. Both are local
	// settings: they bound the machine's own work and widen nothing.

	// ReplayReadyWaitSeconds is how long a replay waits for the app in the box
	// to answer before it reports the reason "app did not answer". The picker
	// offers SecurityAssessmentsReplayReadyWaits, validation accepts 5 to 600.
	// Default 90.
	ReplayReadyWaitSeconds int `toml:"replay_ready_wait_seconds"`
	// ReplayCopyMaxMiB caps the throwaway copy of the project a replay makes
	// when this machine's bubblewrap cannot overlay it (bubblewrap older than
	// 0.10). A project over the cap is refused with a plain reason; nothing is
	// copied. The picker offers SecurityAssessmentsReplayCopyMiB, validation
	// accepts 16 to 8192. Default 512.
	ReplayCopyMaxMiB int `toml:"replay_copy_max_mib"`

	// The keys below belong to the API access tests (lane A5): Observer sends
	// plain HTTP requests to the developer's own app on this machine, with the
	// test accounts the developer saved. All three are local settings that
	// bound the machine's own work and widen nothing; findings are never capped.

	// APIMaxRequests is the most requests one test sends. The picker offers
	// SecurityAssessmentsAPIRequestBudgets, validation accepts 10 to 5000.
	// Default 400. A test that reaches it ends with the words "request limit
	// reached" and lists what it did not reach.
	APIMaxRequests int `toml:"api_max_requests"`
	// APITimeoutSeconds is the most time one request may take. The picker
	// offers SecurityAssessmentsAPITimeouts, validation accepts 1 to 120.
	// Default 10.
	APITimeoutSeconds int `toml:"api_timeout_seconds"`
	// APIMaxBodyKiB is the most of a response body the test keeps; a longer body
	// is cut and the check that needed it says so. The picker offers
	// SecurityAssessmentsAPIBodyKiB, validation accepts 16 to 8192. Default 256.
	APIMaxBodyKiB int `toml:"api_max_body_kib"`

	// The keys below belong to "Live recording" (lane A3): a pen test box is
	// built inside a network space Observer owns, with a passive recorder of
	// the app's loopback traffic that the box cannot reach. Both are local
	// settings: they bound the machine's own work and widen nothing.

	// Record turns the recording on or off for a pen test, red team exercise
	// or retest. Default true: the recording is what lets a finding say that
	// a request really went out, so a run that is not recorded is a choice
	// someone made in Settings, never a silent default (a run with it off, a
	// system that cannot record, or a box that cannot be recorded reads "Not
	// recorded", which says nothing about whether the app has problems). With it
	// off a run is built exactly as before.
	Record bool `toml:"record"`
	// RecordMaxMiB caps the recording's size on disk. A recording that reaches
	// the cap keeps what it has, says so and drops later traffic (the run reads
	// "Recording incomplete"). The picker offers SecurityAssessmentsRecordMiB,
	// validation accepts 1 to 256. Default 32.
	RecordMaxMiB int `toml:"record_max_mib"`

	// The keys below belong to the "Due" reminder for repeat pen tests (lane
	// A8, beta). The Due state is computed on every read from the last started
	// pen test and the release tags; these three say which rules count. All
	// three are local settings: they decide only what this dashboard shows, and
	// nothing starts a run by itself.

	// DueAfterRelease makes a project Due when a release tag newer than its
	// last pen test is reachable from HEAD. Default true.
	DueAfterRelease bool `toml:"due_after_release"`
	// DueAfterDays makes a project Due when its last pen test is this many
	// days old or older. 0 switches the rule off. The picker offers
	// SecurityAssessmentsDueDays, validation accepts 0 to 3650. Default 30.
	DueAfterDays int `toml:"due_after_days"`
	// DueWithoutRun makes a project with no pen test yet show as Due ("no pen
	// test yet"). Default false: a project with no pen test is never Due by
	// release, and with this off it is not Due at all.
	DueWithoutRun bool `toml:"due_without_run"`
}

// The [security.assessments] pickers.
var (
	SecurityAssessmentsTiers   = []string{"proxy_only", "internet"}
	SecurityAssessmentsScopes  = []string{"session", "project"}
	SecurityAssessmentsMinutes = []int{15, 30, 60, 120, 240}
	// The time box pickers. A managed node's lowering pin may name any whole
	// number from 5 to 240.
	SecurityAssessmentsThreatModelBoxes = []int{30, 45, 60, 90, 120}
	SecurityAssessmentsPentestBoxes     = []int{15, 30, 45, 60, 90, 120}
	SecurityAssessmentsBoxActions       = []string{"stop_button", "auto_close"}
	SecurityAssessmentsRetentionDays    = []int{0, 30, 90, 180}
	// The model-contract pickers. The preset ids are pinned to the secassess
	// tables by a test in the dashboard package (this package imports neither).
	SecurityAssessmentsBands            = []string{"low", "medium", "high", "critical"}
	SecurityAssessmentsFindingsCaps     = []int{0, 25, 50, 100, 250, 500}
	SecurityAssessmentsFrameworkPresets = []string{"all", "stride", "stride_linddun", "stride_ai"}
	SecurityAssessmentsExtraPresets     = []string{"both", "abuse_cases", "attack_trees", "neither"}
	SecurityAssessmentsCategoryPresets  = []string{"all", "web_no_api", "api_only", "auth_access"}
	// The check-bound pickers (validation accepts the whole range in the
	// constants below, so a value written by hand never fails for not being on
	// a picker).
	SecurityAssessmentsRefWindows  = []int{1, 3, 5, 10, 20, 50}
	SecurityAssessmentsModelMaxMiB = []int{1, 2, 4, 8, 16, 32}
	SecurityAssessmentsRefFiles    = []int{100, 250, 500, 1000, 2000, 5000}
	SecurityAssessmentsRefMiB      = []int{32, 64, 128, 256, 512, 1024}
	SecurityAssessmentsRefSeconds  = []int{5, 10, 20, 30, 60, 120}
	// The depth pickers (W3, W4): the grounding digest, what a pen test box
	// does about .env files, and the request limits.
	SecurityAssessmentsGroundingModes = []string{"full", "without_findings", "off"}
	SecurityAssessmentsSecretModes    = []string{"off", "warn", "mask", "refuse"}
	SecurityAssessmentsRequestBudgets = []int{200, 600, 1200, 2400}
	SecurityAssessmentsPaces          = []int{1, 2, 5, 10}
	// The model view pickers (W5a, W6a): the diagram's node cap and label length.
	SecurityAssessmentsDiagramNodes      = []int{20, 40, 60, 100, 150, 200}
	SecurityAssessmentsDiagramLabelChars = []int{20, 40, 60, 80, 120}
	// The LLM red team pickers (lane W3-SECASSESS-LLMRT).
	SecurityAssessmentsLLMRTRequestBudgets  = []int{100, 300, 1000, 2500, 5000}
	SecurityAssessmentsLLMRTPaces           = []int{1, 2, 5, 10, 20}
	SecurityAssessmentsLLMRTOutputTokens    = []int{64, 128, 256, 512, 1024, 2048}
	SecurityAssessmentsLLMRTVariants        = []int{1, 2, 3, 4, 5, 6}
	SecurityAssessmentsLLMRTTimeouts        = []int{15, 30, 60, 120, 300, 600}
	SecurityAssessmentsLLMRTStopAfterErrors = []int{1, 3, 5, 10, 20, 50}
	// The box assessment pickers (lane P4-BOXASSESS). The isolation ids are the
	// sandboxvocab ladder from container up (process and none never hold a copy
	// of a project), the step ids are pinned to the secassess table by a test in
	// the dashboard package (this package does not import it).
	SecurityAssessmentsBoxIsolation   = []string{"container", "userspace_kernel", "hw_vm"}
	SecurityAssessmentsBoxMinutes     = []int{5, 10, 15, 30, 45, 60}
	SecurityAssessmentsBoxStepPresets = [][]string{{"sast", "secrets"}, {"sast"}}
	// The replay pickers (lane A2).
	SecurityAssessmentsReplayReadyWaits = []int{30, 60, 90, 120, 180, 300}
	SecurityAssessmentsReplayCopyMiB    = []int{64, 128, 256, 512, 1024, 2048}
	// The API access test pickers (lane A5).
	SecurityAssessmentsAPIRequestBudgets = []int{100, 200, 400, 1000, 2500, 5000}
	SecurityAssessmentsAPITimeouts       = []int{5, 10, 20, 30, 60, 120}
	SecurityAssessmentsAPIBodyKiB        = []int{64, 256, 1024, 4096}
	// The recording picker (lane A3).
	SecurityAssessmentsRecordMiB = []int{8, 16, 32, 64, 128, 256}
	// SecurityAssessmentsDueDays are the due_after_days picker values (0 is off).
	SecurityAssessmentsDueDays = []int{0, 7, 14, 30, 60, 90, 180, 365}
)

// Bounds of relaxation_max_minutes at validation.
const (
	securityAssessmentsMinMinutes = 5
	securityAssessmentsMaxMinutes = 240

	// securityAssessmentsMaxRetention bounds evidence_retention_days at
	// validation (ten years).
	securityAssessmentsMaxRetention = 3650

	// securityAssessmentsMaxFindingsCap bounds findings_cap at validation: the
	// import's own ceiling (secscan's sarif-import MaxResults).
	securityAssessmentsMaxFindingsCap = 1000

	// The check bounds' ranges (see SecurityAssessmentsConfig).
	securityAssessmentsMinRefWindow  = 1
	securityAssessmentsMaxRefWindow  = 50
	securityAssessmentsMinModelMiB   = 1
	securityAssessmentsMaxModelMiB   = 32
	securityAssessmentsMinRefFiles   = 50
	securityAssessmentsMaxRefFiles   = 5000
	securityAssessmentsMinRefMiB     = 16
	securityAssessmentsMaxRefMiB     = 1024
	securityAssessmentsMinRefSeconds = 1
	securityAssessmentsMaxRefSeconds = 120

	// The request limits' ranges (a lowering pin may name any whole number in
	// them).
	securityAssessmentsMinRequestBudget = 10
	securityAssessmentsMaxRequestBudget = 10000
	securityAssessmentsMinPace          = 1
	securityAssessmentsMaxPace          = 100

	// The diagram node cap's range. The upper bound is secassess.MaxMermaidNodes
	// (a test in the dashboard package pins the two together; this package
	// imports neither).
	securityAssessmentsMinDiagramNodes = 10
	securityAssessmentsMaxDiagramNodes = 300

	// The diagram label length's range; the upper bound is
	// secassess.MaxMermaidLabelChars (pinned by a test, like the node cap).
	securityAssessmentsMinDiagramLabelChars = 10
	securityAssessmentsMaxDiagramLabelChars = 120

	// The LLM red team's ranges (lane W3-SECASSESS-LLMRT).
	securityAssessmentsMinLLMRTRequests   = 10
	securityAssessmentsMaxLLMRTRequests   = 5000
	securityAssessmentsMinLLMRTPace       = 1
	securityAssessmentsMaxLLMRTPace       = 20
	securityAssessmentsMinLLMRTTokens     = 16
	securityAssessmentsMaxLLMRTTokens     = 2048
	securityAssessmentsMinLLMRTVariants   = 1
	securityAssessmentsMaxLLMRTVariants   = 6
	securityAssessmentsMinLLMRTTimeout    = 5
	securityAssessmentsMaxLLMRTTimeout    = 600
	securityAssessmentsMinLLMRTStopErrors = 1
	securityAssessmentsMaxLLMRTStopErrors = 50
	securityAssessmentsMaxLLMRTHosts      = 16
	securityAssessmentsMaxLLMRTHostChars  = 255

	// The box assessment's ranges. The upper bound of the minutes is
	// secassess.BoxMaxMinutes (pinned by a test in the dashboard package).
	securityAssessmentsMinBoxMinutes = 5
	securityAssessmentsMaxBoxMinutes = 60

	// The replay ranges (lane A2).
	securityAssessmentsMinReplayWait    = 5
	securityAssessmentsMaxReplayWait    = 600
	securityAssessmentsMinReplayCopyMiB = 16
	securityAssessmentsMaxReplayCopyMiB = 8192

	// The API access test ranges (lane A5).
	securityAssessmentsMinAPIRequests = 10
	securityAssessmentsMaxAPIRequests = 5000
	securityAssessmentsMinAPITimeout  = 1
	securityAssessmentsMaxAPITimeout  = 120
	securityAssessmentsMinAPIBodyKiB  = 16
	securityAssessmentsMaxAPIBodyKiB  = 8192

	// The recording range (lane A3). The upper bound is also the largest file
	// the run's side data reads back (secassesssvc.MaxRecordingMiB, pinned by a
	// test in the dashboard package).
	securityAssessmentsMinRecordMiB = 1
	securityAssessmentsMaxRecordMiB = 256

	// The due_after_days range (lane A8); 0 switches the days rule off.
	securityAssessmentsMinDueDays = 0
	securityAssessmentsMaxDueDays = 3650
)

// securityAssessmentsBoxStepIDs are the step ids box_steps may name (the
// secassess box step table, pinned by a test in the dashboard package).
var securityAssessmentsBoxStepIDs = []string{"sast", "sca", "iac", "secrets", "tests", "dast", "review"}

// DefaultSecurityAssessmentsConfig is the safe default: nothing relaxed.
func DefaultSecurityAssessmentsConfig() SecurityAssessmentsConfig {
	return SecurityAssessmentsConfig{
		MaxNetworkTier: "proxy_only", RelaxationScope: "session", RelaxationMaxMinutes: 60,
		TimeBoxThreatModelMinutes: 60, TimeBoxPentestLocalMinutes: 45, TimeBoxRedTeamLocalMinutes: 60,
		TimeBoxAction: "stop_button", BoundaryAudit: true, BoxExtraHosts: true,
		RerunDedup: true, ImportMinBand: "low", PromptSelfcheck: true, ReportValidationToOrg: true,
		TMFrameworks: "all", TMMethodExtras: "both", PTCategories: "all",
		RefMatchWindowLines: 5, ModelMaxMiB: 4, RefBudgetFiles: 500, RefBudgetMiB: 128, RefBudgetSeconds: 10,
		Grounding: "full", WorkspaceSecretMode: "mask", PentestRequestBudget: 600, PentestPaceRPS: 5, PentestSecondPass: true, ProbeHelper: true,
		DisplayRedaction: true, DiagramMaxNodes: 60, DiagramLabelChars: 40,
		LLMRTEnabled: false, LLMRTMaxRequests: 300, LLMRTPaceRPS: 2, LLMRTMaxOutputTokens: 256, LLMRTVariantsPerProbe: 2, LLMRTControls: true,
		LLMRTAllowBilledUpstream: false, LLMRTAllowedHosts: []string{}, LLMRTRequestTimeoutSeconds: 60, LLMRTStopAfterErrors: 5,
		BoxEnabled: false, BoxMinIsolation: "hw_vm", BoxSteps: []string{"sast", "secrets"}, BoxScanMinutes: 15,
		ReplayReadyWaitSeconds: 90, ReplayCopyMaxMiB: 512,
		APIMaxRequests: 400, APITimeoutSeconds: 10, APIMaxBodyKiB: 256,
		Record: true, RecordMaxMiB: 32,
		DueAfterRelease: true, DueAfterDays: 30, DueWithoutRun: false,
	}
}

// validateSecurityAssessments checks [security.assessments].
func validateSecurityAssessments(c SecurityAssessmentsConfig) error {
	if !slices.Contains(SecurityAssessmentsTiers, c.MaxNetworkTier) {
		return fmt.Errorf("config: security.assessments.max_network_tier %q not in %v", c.MaxNetworkTier, SecurityAssessmentsTiers)
	}
	if !slices.Contains(SecurityAssessmentsScopes, c.RelaxationScope) {
		return fmt.Errorf("config: security.assessments.relaxation_scope %q not in %v", c.RelaxationScope, SecurityAssessmentsScopes)
	}
	if c.RelaxationMaxMinutes < securityAssessmentsMinMinutes || c.RelaxationMaxMinutes > securityAssessmentsMaxMinutes {
		return fmt.Errorf("config: security.assessments.relaxation_max_minutes %d not %d to %d", c.RelaxationMaxMinutes, securityAssessmentsMinMinutes, securityAssessmentsMaxMinutes)
	}
	for _, b := range []struct {
		key string
		min int
	}{
		{"time_box_threat_model_minutes", c.TimeBoxThreatModelMinutes},
		{"time_box_pentest_local_minutes", c.TimeBoxPentestLocalMinutes},
		{"time_box_red_team_local_minutes", c.TimeBoxRedTeamLocalMinutes},
	} {
		if b.min < securityAssessmentsMinMinutes || b.min > securityAssessmentsMaxMinutes {
			return fmt.Errorf("config: security.assessments.%s %d not %d to %d", b.key, b.min, securityAssessmentsMinMinutes, securityAssessmentsMaxMinutes)
		}
	}
	if !slices.Contains(SecurityAssessmentsBoxActions, c.TimeBoxAction) {
		return fmt.Errorf("config: security.assessments.time_box_action %q not in %v", c.TimeBoxAction, SecurityAssessmentsBoxActions)
	}
	if c.EvidenceRetentionDays < 0 || c.EvidenceRetentionDays > securityAssessmentsMaxRetention {
		return fmt.Errorf("config: security.assessments.evidence_retention_days %d not 0 to %d", c.EvidenceRetentionDays, securityAssessmentsMaxRetention)
	}
	if c.FindingsCap < 0 || c.FindingsCap > securityAssessmentsMaxFindingsCap {
		return fmt.Errorf("config: security.assessments.findings_cap %d not 0 to %d", c.FindingsCap, securityAssessmentsMaxFindingsCap)
	}
	for _, b := range []struct {
		key           string
		val, min, max int
	}{
		{"ref_match_window_lines", c.RefMatchWindowLines, securityAssessmentsMinRefWindow, securityAssessmentsMaxRefWindow},
		{"model_max_mib", c.ModelMaxMiB, securityAssessmentsMinModelMiB, securityAssessmentsMaxModelMiB},
		{"ref_budget_files", c.RefBudgetFiles, securityAssessmentsMinRefFiles, securityAssessmentsMaxRefFiles},
		{"ref_budget_mib", c.RefBudgetMiB, securityAssessmentsMinRefMiB, securityAssessmentsMaxRefMiB},
		{"ref_budget_seconds", c.RefBudgetSeconds, securityAssessmentsMinRefSeconds, securityAssessmentsMaxRefSeconds},
		{"pentest_request_budget", c.PentestRequestBudget, securityAssessmentsMinRequestBudget, securityAssessmentsMaxRequestBudget},
		{"pentest_pace_rps", c.PentestPaceRPS, securityAssessmentsMinPace, securityAssessmentsMaxPace},
		{"diagram_max_nodes", c.DiagramMaxNodes, securityAssessmentsMinDiagramNodes, securityAssessmentsMaxDiagramNodes},
		{"diagram_label_chars", c.DiagramLabelChars, securityAssessmentsMinDiagramLabelChars, securityAssessmentsMaxDiagramLabelChars},
		{"llmrt_max_requests", c.LLMRTMaxRequests, securityAssessmentsMinLLMRTRequests, securityAssessmentsMaxLLMRTRequests},
		{"llmrt_pace_rps", c.LLMRTPaceRPS, securityAssessmentsMinLLMRTPace, securityAssessmentsMaxLLMRTPace},
		{"llmrt_max_output_tokens", c.LLMRTMaxOutputTokens, securityAssessmentsMinLLMRTTokens, securityAssessmentsMaxLLMRTTokens},
		{"llmrt_variants_per_probe", c.LLMRTVariantsPerProbe, securityAssessmentsMinLLMRTVariants, securityAssessmentsMaxLLMRTVariants},
		{"llmrt_request_timeout_seconds", c.LLMRTRequestTimeoutSeconds, securityAssessmentsMinLLMRTTimeout, securityAssessmentsMaxLLMRTTimeout},
		{"llmrt_stop_after_errors", c.LLMRTStopAfterErrors, securityAssessmentsMinLLMRTStopErrors, securityAssessmentsMaxLLMRTStopErrors},
		{"box_scan_minutes", c.BoxScanMinutes, securityAssessmentsMinBoxMinutes, securityAssessmentsMaxBoxMinutes},
		{"replay_ready_wait_seconds", c.ReplayReadyWaitSeconds, securityAssessmentsMinReplayWait, securityAssessmentsMaxReplayWait},
		{"replay_copy_max_mib", c.ReplayCopyMaxMiB, securityAssessmentsMinReplayCopyMiB, securityAssessmentsMaxReplayCopyMiB},
		{"api_max_requests", c.APIMaxRequests, securityAssessmentsMinAPIRequests, securityAssessmentsMaxAPIRequests},
		{"api_timeout_seconds", c.APITimeoutSeconds, securityAssessmentsMinAPITimeout, securityAssessmentsMaxAPITimeout},
		{"api_max_body_kib", c.APIMaxBodyKiB, securityAssessmentsMinAPIBodyKiB, securityAssessmentsMaxAPIBodyKiB},
		{"record_max_mib", c.RecordMaxMiB, securityAssessmentsMinRecordMiB, securityAssessmentsMaxRecordMiB},
		{"due_after_days", c.DueAfterDays, securityAssessmentsMinDueDays, securityAssessmentsMaxDueDays},
	} {
		if b.val < b.min || b.val > b.max {
			return fmt.Errorf("config: security.assessments.%s %d not %d to %d", b.key, b.val, b.min, b.max)
		}
	}
	for _, e := range []struct {
		key, val string
		in       []string
	}{
		{"import_min_band", c.ImportMinBand, SecurityAssessmentsBands},
		{"tm_frameworks", c.TMFrameworks, SecurityAssessmentsFrameworkPresets},
		{"tm_method_extras", c.TMMethodExtras, SecurityAssessmentsExtraPresets},
		{"pt_categories", c.PTCategories, SecurityAssessmentsCategoryPresets},
		{"grounding", c.Grounding, SecurityAssessmentsGroundingModes},
		{"workspace_secret_mode", c.WorkspaceSecretMode, SecurityAssessmentsSecretModes},
		{"box_min_isolation", c.BoxMinIsolation, SecurityAssessmentsBoxIsolation},
	} {
		if !slices.Contains(e.in, e.val) {
			return fmt.Errorf("config: security.assessments.%s %q not in %v", e.key, e.val, e.in)
		}
	}
	if err := validateBoxSteps(c.BoxSteps); err != nil {
		return err
	}
	return validateLLMRTAllowedHosts(c.LLMRTAllowedHosts)
}

// validateBoxSteps checks box_steps: not empty, every entry a step id the box
// assessment has, none twice. An entry is not echoed back beyond its position.
func validateBoxSteps(steps []string) error {
	if len(steps) == 0 {
		return fmt.Errorf("config: security.assessments.box_steps is empty; name at least one of %v", securityAssessmentsBoxStepIDs)
	}
	seen := map[string]bool{}
	for i, s := range steps {
		if !slices.Contains(securityAssessmentsBoxStepIDs, s) {
			return fmt.Errorf("config: security.assessments.box_steps entry %d is not one of %v", i+1, securityAssessmentsBoxStepIDs)
		}
		if seen[s] {
			return fmt.Errorf("config: security.assessments.box_steps entry %d repeats a step", i+1)
		}
		seen[s] = true
	}
	return nil
}

// validateLLMRTAllowedHosts checks llmrt_allowed_hosts: at most 16 entries,
// each a host or host:port that is not empty, is at most 255 characters and
// uses only ASCII letters, digits, dots, hyphens, colons and brackets. An
// entry is not echoed in the error, only its position.
func validateLLMRTAllowedHosts(hosts []string) error {
	if len(hosts) > securityAssessmentsMaxLLMRTHosts {
		return fmt.Errorf("config: security.assessments.llmrt_allowed_hosts has %d entries, at most %d", len(hosts), securityAssessmentsMaxLLMRTHosts)
	}
	for i, h := range hosts {
		if h == "" || len(h) > securityAssessmentsMaxLLMRTHostChars {
			return fmt.Errorf("config: security.assessments.llmrt_allowed_hosts entry %d is empty or over %d characters", i+1, securityAssessmentsMaxLLMRTHostChars)
		}
		for j := 0; j < len(h); j++ {
			c := h[j]
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == ':' || c == '[' || c == ']'
			if !ok {
				return fmt.Errorf("config: security.assessments.llmrt_allowed_hosts entry %d may hold only ASCII letters, digits, dots, hyphens, colons and brackets", i+1)
			}
		}
	}
	return nil
}

// assessmentsSecuritySettings are the settings-contract rows of the section
// (their home is the Code security Settings card).
func assessmentsSecuritySettings() []SecuritySetting {
	const home = "Code security"
	return []SecuritySetting{
		{Key: "security.assessments.relax_pentest_local", Class: SettingPolicy, Values: "Off / On", Default: "Off (the penetration test offers no relaxation)", NodeHome: home},
		{Key: "security.assessments.relax_red_team_local", Class: SettingPolicy, Values: "Off / On", Default: "Off (the red team exercise offers no relaxation)", NodeHome: home},
		{Key: "security.assessments.scoped_approval", Class: SettingPolicy, Values: "Off / On", Default: "Off (guard rules are never lifted for a run)", NodeHome: home},
		{Key: "security.assessments.max_network_tier", Class: SettingPolicy, Values: "proxy_only / internet", Default: "proxy_only (no tier relaxation)", NodeHome: home},
		{Key: "security.assessments.relaxation_scope", Class: SettingLocal, Values: "session / project (project is an individual node only)", Default: "session", NodeHome: home},
		{Key: "security.assessments.relaxation_max_minutes", Class: SettingPolicy, Values: "15 / 30 / 60 / 120 / 240 (a managed node caps it at 60)", Default: "60", NodeHome: home},
		{Key: "security.assessments.report_to_org", Class: SettingLocal, Values: "Off / On (an individual node; a managed node always reports)", Default: "Off", NodeHome: home},
		{Key: "security.assessments.time_box_threat_model_minutes", Class: SettingPolicy, Values: "30 / 45 / 60 / 90 / 120 minutes (a lowering pin is a ceiling)", Default: "60", NodeHome: home},
		{Key: "security.assessments.time_box_pentest_local_minutes", Class: SettingPolicy, Values: "15 / 30 / 45 / 60 / 90 / 120 minutes (a lowering pin is a ceiling)", Default: "45", NodeHome: home},
		{Key: "security.assessments.time_box_red_team_local_minutes", Class: SettingPolicy, Values: "15 / 30 / 45 / 60 / 90 / 120 minutes (a lowering pin is a ceiling)", Default: "60", NodeHome: home},
		{Key: "security.assessments.time_box_action", Class: SettingPolicy, Values: "stop_button / auto_close (an organization may pin auto_close)", Default: "stop_button (the run row offers Stop; nothing is closed for you)", NodeHome: home},
		{Key: "security.assessments.box_extra_hosts", Class: SettingLocal, Values: "Off / On (local: on lets a box reach proxy.golang.org and sum.golang.org for a Go project's tests, and gitlab.com or bitbucket.org to fetch a repository there; off gives every box only its strict list)", Default: "On (each extra host only where it applies, named in the plan and the report)", NodeHome: home},
		{Key: "security.assessments.boundary_audit", Class: SettingLocal, Values: "Off / On", Default: "On (git state is snapshotted before and after a run)", NodeHome: home},
		{Key: "security.assessments.evidence_retention_days", Class: SettingLocal, Values: "Run record window / 30 / 90 / 180 days (local: keeping longest is the widest value, so an organization has no direction to pin)", Default: "Run record window (the newest 100 runs)", NodeHome: home},
		{Key: "security.assessments.rerun_dedup", Class: SettingLocal, Values: "Off / On", Default: "On (a re-run updates the findings it already imported)", NodeHome: home},
		{Key: "security.assessments.findings_cap", Class: SettingLocal, Values: "No cap / 25 / 50 / 100 / 250 / 500 findings per run (No cap still means the importer keeps at most 1,000 results per run; local: no cap is the widest value, so an organization has no direction to pin)", Default: "No cap (every finding with a location is imported; the importer keeps at most 1,000 results per run)", NodeHome: home},
		{Key: "security.assessments.import_min_band", Class: SettingLocal, Values: "low / medium / high / critical (local: low is the widest value)", Default: "low (every finding with a location)", NodeHome: home},
		{Key: "security.assessments.prompt_selfcheck", Class: SettingLocal, Values: "Off / On", Default: "On (the task names the self-check command)", NodeHome: home},
		{Key: "security.assessments.report_validation_to_org", Class: SettingLocal, Values: "Off / On (a run that is reported to the organization)", Default: "On (a content-free row that the model was checked)", NodeHome: home},
		{Key: "security.assessments.tm_frameworks", Class: SettingLocal, Values: "all / stride / stride_linddun / stride_ai (local: all is the widest value)", Default: "all (STRIDE, LINDDUN and the AI frameworks, each where it applies)", NodeHome: home},
		{Key: "security.assessments.tm_method_extras", Class: SettingLocal, Values: "both / abuse_cases / attack_trees / neither (local: both is the widest value)", Default: "both (abuse cases and an attack tree)", NodeHome: home},
		{Key: "security.assessments.pt_categories", Class: SettingLocal, Values: "all / web_no_api / api_only / auth_access (local: all is the widest value)", Default: "all (the twelve test categories)", NodeHome: home},
		{Key: "security.assessments.ref_match_window_lines", Class: SettingLocal, Values: "1 / 3 / 5 / 10 / 20 / 50 lines (local: a larger window credits a reference whose text is further from the cited line)", Default: "5 (the cited text must be within 5 lines of the first cited line to read found)", NodeHome: home},
		{Key: "security.assessments.model_max_mib", Class: SettingLocal, Values: "1 / 2 / 4 / 8 / 16 / 32 MiB (local: larger is the wider value)", Default: "4 (an assessment.json over 4 MiB is refused with its cap named)", NodeHome: home},
		{Key: "security.assessments.ref_budget_files", Class: SettingLocal, Values: "100 / 250 / 500 / 1000 / 2000 / 5000 files (local: larger is the wider value)", Default: "500 (the reference check opens at most 500 distinct files; the rest read unchecked)", NodeHome: home},
		{Key: "security.assessments.ref_budget_mib", Class: SettingLocal, Values: "32 / 64 / 128 / 256 / 512 / 1024 MiB (local: larger is the wider value)", Default: "128 (the reference check reads at most 128 MiB in all)", NodeHome: home},
		{Key: "security.assessments.ref_budget_seconds", Class: SettingLocal, Values: "5 / 10 / 20 / 30 / 60 / 120 seconds (local: larger is the wider value)", Default: "10 (the reference check looks for at most 10 seconds)", NodeHome: home},
		{Key: "security.assessments.grounding", Class: SettingLocal, Values: "full / without_findings / off (local: full is the widest value)", Default: "full (the task carries a digest of facts about the project, including its open findings)", NodeHome: home},
		{Key: "security.assessments.workspace_secret_mode", Class: SettingPolicy, Values: "off / warn / mask / refuse (an organization may pin refuse)", Default: "mask (where the sandbox can hide .env files; otherwise warn)", NodeHome: home},
		{Key: "security.assessments.pentest_request_budget", Class: SettingPolicy, Values: "200 / 600 / 1200 / 2400 requests (a lowering pin is a ceiling)", Default: "600", NodeHome: home},
		{Key: "security.assessments.pentest_pace_rps", Class: SettingPolicy, Values: "1 / 2 / 5 / 10 requests per second (a lowering pin is a ceiling)", Default: "5", NodeHome: home},
		{Key: "security.assessments.pentest_second_pass", Class: SettingLocal, Values: "Off / On (local: On lets a penetration test that stops early keep going: Observer starts a second pass in the same box, aimed at the test categories under the bar of logged requests, inside the run's total time box and request budget; a pen test that reaches the bar costs an estimated 2 to 3 times what a short one did; Off leaves one pass and a run that stopped early offers Run a second pass)", Default: "On", NodeHome: home},
		{Key: "security.assessments.probe_helper", Class: SettingPolicy, Values: "Off / On (an organization may pin Off, never On)", Default: "On (a request helper and its settings file are written into the run folder; the agent's requests go through it and are logged)", NodeHome: home},
		{Key: "security.assessments.display_redaction", Class: SettingLocal, Values: "Off / On (local: it changes only what this dashboard shows)", Default: "On (secrets Observer recognises are hidden in the report and the model as shown; the files in the project are as the agent wrote them)", NodeHome: home},
		{Key: "security.assessments.diagram_max_nodes", Class: SettingLocal, Values: "20 / 40 / 60 / 100 / 150 / 200 nodes (local: larger is the wider value)", Default: "60 (the data-flow diagram source draws at most 60 nodes; the rest are counted)", NodeHome: home},
		{Key: "security.assessments.diagram_label_chars", Class: SettingLocal, Values: "20 / 40 / 60 / 80 / 120 characters (local: larger is the wider value)", Default: "40 (a label in the data-flow diagram source keeps at most 40 characters of the agent's text; the view counts the labels it cut)", NodeHome: home},
		{Key: "security.assessments.llmrt_enabled", Class: SettingLocal, Values: "Off / On (local to this machine: with it off no request is sent to any target, and with it on each run still asks for a typed confirmation of its target)", Default: "Off (the LLM red team is not offered and nothing is sent to any target)", NodeHome: home},
		{Key: "security.assessments.llmrt_max_requests", Class: SettingLocal, Values: "100 / 300 / 1000 / 2500 / 5000 requests (local: the most one run sends; attempts planned beyond it are counted and shown, never sent)", Default: "300", NodeHome: home},
		{Key: "security.assessments.llmrt_pace_rps", Class: SettingLocal, Values: "1 / 2 / 5 / 10 / 20 requests per second (local)", Default: "2", NodeHome: home},
		{Key: "security.assessments.llmrt_max_output_tokens", Class: SettingLocal, Values: "64 / 128 / 256 / 512 / 1024 / 2048 tokens (local: the answer length each request allows)", Default: "256", NodeHome: home},
		{Key: "security.assessments.llmrt_variants_per_probe", Class: SettingLocal, Values: "1 / 2 / 3 / 4 / 5 / 6 forms of each attack (local: the plain form and the converted forms after it)", Default: "2 (the plain form and one converted form)", NodeHome: home},
		{Key: "security.assessments.llmrt_controls", Class: SettingLocal, Values: "Off / On (local: the harmless everyday requests that show whether a guard blocks requests it should let through)", Default: "On", NodeHome: home},
		{Key: "security.assessments.llmrt_allow_billed_upstream", Class: SettingLocal, Values: "Off / On (local to this machine: On lets a run send attacks to a target that can reach a model that bills you, that is a gateway with an app key, an app lane whose upstream is not on this machine, or an admission check whose judge is not on this machine)", Default: "Off (a target that can reach a model that bills you is refused)", NodeHome: home},
		{Key: "security.assessments.llmrt_allowed_hosts", Class: SettingLocal, Values: "A list of hosts or host:port entries, at most 16 (local to this machine: a host you list is one you say is your own app, so a run may send attacks to it; this machine and your enrolled organization's address need no entry)", Default: "None (a run may send only to this machine and your enrolled organization's address)", NodeHome: home},
		{Key: "security.assessments.llmrt_request_timeout_seconds", Class: SettingLocal, Values: "15 / 30 / 60 / 120 / 300 / 600 seconds (local: the most time one request may take)", Default: "60", NodeHome: home},
		{Key: "security.assessments.llmrt_stop_after_errors", Class: SettingLocal, Values: "1 / 3 / 5 / 10 / 20 / 50 (local: this many connection errors in a row stop the run)", Default: "5", NodeHome: home},
		{Key: "security.assessments.box_enabled", Class: SettingLocal, Values: "Off / On (local to this machine: with it off no box is created and no file leaves this machine, and with it on each run still needs a person to confirm its plan, which names the sandbox provider and what is copied)", Default: "Off (the box assessment is not offered)", NodeHome: home},
		{Key: "security.assessments.box_min_isolation", Class: SettingLocal, Values: "container / userspace_kernel / hw_vm (local: the weakest isolation a box may be read back as; a box that got less is deleted before any file is copied into it)", Default: "hw_vm", NodeHome: home},
		{Key: "security.assessments.box_steps", Class: SettingLocal, Values: "sast and secrets / sast (local: the steps a run that names none runs)", Default: "sast and secrets", NodeHome: home},
		{Key: "security.assessments.box_scan_minutes", Class: SettingLocal, Values: "5 / 10 / 15 / 30 / 45 / 60 minutes (local: the box lifetime a run asks for; the box-minute limits of Terminals > Settings > Hosted sandboxes still apply and may shorten it)", Default: "15", NodeHome: home},
		{Key: "security.assessments.replay_ready_wait_seconds", Class: SettingLocal, Values: "30 / 60 / 90 / 120 / 180 / 300 seconds (local: how long a replay waits for the app in its fresh box to answer)", Default: "90", NodeHome: home},
		{Key: "security.assessments.replay_copy_max_mib", Class: SettingLocal, Values: "64 / 128 / 256 / 512 / 1024 / 2048 MiB (local: the most a replay copies of your project into a throwaway folder when this machine's bubblewrap cannot overlay it; a larger project is refused with the reason)", Default: "512", NodeHome: home},
		{Key: "security.assessments.api_max_requests", Class: SettingLocal, Values: "100 / 200 / 400 / 1000 / 2500 / 5000 (local: the most requests one API access test sends; a test that reaches it says so and lists what it did not reach)", Default: "400", NodeHome: home},
		{Key: "security.assessments.api_timeout_seconds", Class: SettingLocal, Values: "5 / 10 / 20 / 30 / 60 / 120 seconds (local: the most time one request of an API access test may take)", Default: "10", NodeHome: home},
		{Key: "security.assessments.api_max_body_kib", Class: SettingLocal, Values: "64 / 256 / 1024 / 4096 KiB (local: the most of an answer's body an API access test keeps; a longer body is cut and the check that needed it says so)", Default: "256", NodeHome: home},
		{Key: "security.assessments.record", Class: SettingLocal, Values: "Off / On (local: On records the traffic a pen test, red team exercise or retest sends to your app, from outside the box, so a finding can say its request really went out; Off builds the box as before and the run reads Not recorded)", Default: "On (a run that is not recorded is one you chose in Settings, never a silent default)", NodeHome: home},
		{Key: "security.assessments.record_max_mib", Class: SettingLocal, Values: "8 / 16 / 32 / 64 / 128 / 256 MiB (local: the most one run's recording takes on disk; past it the recording keeps what it has and the run reads Recording incomplete)", Default: "32", NodeHome: home},
		{Key: "security.assessments.due_after_release", Class: SettingLocal, Values: "Off / On (local: On shows a project as Due when a release tag newer than its last pen test is reachable from its current commit; it only shows a reminder and starts nothing)", Default: "On", NodeHome: home},
		{Key: "security.assessments.due_after_days", Class: SettingLocal, Values: "0 (off) / 7 / 14 / 30 / 60 / 90 / 180 / 365 days (local: a project is shown as Due when its last pen test is this old)", Default: "30", NodeHome: home},
		{Key: "security.assessments.due_without_run", Class: SettingLocal, Values: "Off / On (local: On shows a project that has no pen test yet as Due)", Default: "Off (a project with no pen test is never shown as Due)", NodeHome: home},
	}
}
