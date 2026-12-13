package dashapi

import "context"

// Box is the seam the agent-run security assessments' box assessment reaches the
// machine through: the facts a plan needs (the sandbox rows that can run it, what
// would be copied, which scanners are installed), the one function that runs a
// planned assessment in a box, and the cleanup of a box a run may have left. cmd
// builds it (cmd/observer/security_assess_box_wire.go); the dashboard package
// keeps no sandbox code of its own and names no sandbox provider. Every type here
// is a plain value, so the dashboard and this package need not import the
// module's packages.
//
// A nil Options.Box (a build without the security module or without the hosted
// sandboxes, or a dashboard that was not wired) reads as "this machine cannot run
// a box assessment": the plan says so and no run starts.
type Box struct {
	// Ctx is the daemon-lifetime context a run's job runs under: a daemon stop ends
	// it, the job deletes its box on a context of its own and writes what it has.
	Ctx context.Context
	// Facts reads the machine's plain facts for one plan, fresh on each call. It
	// reads files only to list them; it sends nothing anywhere and makes no box.
	Facts func(ctx context.Context, q BoxQuery) BoxFacts
	// Run runs one assessment: it makes the box, reads its network and isolation
	// back, copies the project in, runs the steps and deletes the box before it
	// returns, on every path. It is called only after a person's launch.
	Run func(ctx context.Context, in BoxRunIn, h BoxRunHooks) BoxRunOut
	// Cleanup deletes any box of a run that the ledger still holds (the restart
	// pass, and a run whose job failed). It returns nil when none is left and an
	// error when a box could not be confirmed deleted.
	Cleanup func(ctx context.Context, runID string) error
	// OfferProfiles creates the run and fetch profiles that do not exist on the sandbox
	// yet, on the row the person named. It is a person's action only. Nil when the
	// build has no row that makes boxes from a saved profile.
	OfferProfiles func(ctx context.Context, row string) ([]BoxProfileResult, error)
	// OfferReviewProfile creates the review profile of one model provider (the profile
	// that links the provider's key, bound to its host) when it does not exist yet. It
	// links a secret, so it is a person's action only (R-165).
	OfferReviewProfile func(ctx context.Context, row, provider string) (BoxProfileResult, error)
	// StartToken returns a token naming this start of process pid (its start time),
	// as LLMRT.StartToken does.
	StartToken func(pid int) (string, bool)
	// NucleiStatus reads the app scan program's install state. InstallNuclei starts
	// the pinned download, checks it and installs it, in the background; it is a
	// person's action only (R-165) and refuses a pin other than the one the dialog
	// showed (*BoxNucleiPinChanged), a machine that may not download it, and a second
	// start while one runs. Nil in a build without the download.
	NucleiStatus  func(ctx context.Context) BoxNucleiStatus
	InstallNuclei func(ctx context.Context, sha256 string) error
}

// BoxQuery is what a plan asks the machine about.
type BoxQuery struct {
	// Root is the project's folder and Subdir the folder inside it a run would use as
	// its root ("" is the whole project, already cleaned). An empty Root asks for the
	// rows and the engines only: no file is listed (the kind list asks this way).
	Root   string
	Subdir string
	// Steps are the step ids the plan selected. A plan that selected a step that runs
	// in a box made from a saved profile (tests, the app scan, the model review), or
	// that names a repository, asks the machine to read the row's saved profiles and
	// keys (a read of the person's own account, no project file goes with it); a plan
	// of the other steps reads none.
	Steps []string
	// RepoURL and Commit name a repository source ("" for the project's folder); the
	// facts then say whether the settings let a box clone it and carry the scope key
	// of that repository at that commit.
	RepoURL string
	Commit  string
}

// BoxFacts are the machine's plain facts about a box assessment.
type BoxFacts struct {
	// Rows are the sandbox rows this build offers, with what each can do.
	Rows []BoxRowFact
	// Engines says, per step id, whether the step's program can be used now.
	Engines map[string]BoxEngineFact
	// ManifestCount, ManifestBytes and ManifestExcluded are the size of the copy a run
	// would upload; ManifestRefused is why the upload rules refuse the folder ("" when
	// they do not); ScopeKey names the upload scope the plan showed.
	ManifestCount    int
	ManifestBytes    int64
	ManifestExcluded int
	ManifestRefused  string
	ScopeKey         string
	// MinIsoRank is the rank of the weakest isolation the settings accept for the box
	// (the ladder of internal/sandboxvocab, as a plain number), and MinIsoClass its
	// name.
	MinIsoRank  int
	MinIsoClass string
	// RemoteCloneAllowed: the settings let a box clone a repository at all and a row
	// offers it; RepoHostListed: the plan's repository host is one the settings list.
	RemoteCloneAllowed bool
	RepoHostListed     bool
	// GoModules: the project's folder (or the folder inside it) is a Go project whose
	// tests fetch modules (secassess.BoxGoNeedsModules); false for a repository.
	GoModules bool
	// App is the app scan's start command and port guessed from the project's own
	// files (secassess.BoxGuessApp), offered as editable defaults; zero for a
	// repository or when nothing was found.
	App BoxAppSuggestion
}

// BoxAppSuggestion is a guessed start command and port, and where they came from.
type BoxAppSuggestion struct {
	Start string `json:"start,omitempty"`
	Port  int    `json:"port,omitempty"`
	From  string `json:"from,omitempty"`
}

// BoxRowFact is one sandbox row.
type BoxRowFact struct {
	ID    string
	Label string
	// Remote: the row's boxes run on another machine.
	Remote bool
	// Exec, Upload, NetNone, NetReadBack and IsoReadBack are what the row can do.
	Exec, Upload, NetNone, NetReadBack, IsoReadBack bool
	// Connected: this machine holds the credential the row needs and the row is among
	// the enabled sandboxes.
	Connected bool
	// Enabled: the row's driver is turned on on this machine, credential or not.
	Enabled bool
	// NotBuilt: the row is turned on but declares no box assessment duty.
	NotBuilt bool
	// IsoFixed: the row makes boxes of one isolation class only, IsoClass (of rank
	// IsoRank on the sandbox vocabulary's ladder).
	IsoFixed bool
	IsoClass string
	IsoRank  int
	// MemoryMiB is the memory a box on the row will have (0 when the row does not
	// say).
	MemoryMiB int
	// Minutes is the box lifetime the box-minute limits leave a run on this row;
	// LimitRefused is the sentence of the refusal when the daily limit leaves less
	// than a box needs.
	Minutes      int
	LimitRefused string
	// DailyMinutes is the row's daily box-minute limit (0 for none) and UsedMinutes what
	// today has used of it.
	DailyMinutes, UsedMinutes int
	// Setup are the facts about the row's saved profiles, read only for a plan whose
	// steps need a box made from one.
	Setup BoxSetup
}

// BoxProfile is what the sandbox says about one saved profile.
type BoxProfile struct {
	Exists    bool
	MemoryMiB int
	// Network is "none", "limited" or "open"; Hosts are the hosts a limited network
	// reaches.
	Network string
	Hosts   []string
	// Secrets counts the secrets the profile links.
	Secrets int
}

// BoxReviewFact is what the sandbox says about one model provider's key and its
// review profile. The key's value is never read: only its name, the hosts it is bound
// to, and whether a box sees a placeholder for it.
type BoxReviewFact struct {
	SecretExists bool
	SecretBound  bool
	SecretHosts  []string
	Profile      BoxProfile
	// Linked are the names of the secrets the profile links.
	Linked []string
}

// BoxSetup are the facts about a row's saved profiles.
type BoxSetup struct {
	// Offered: the row makes boxes from a saved profile and its client can list and
	// create them.
	Offered bool
	// ReadErr is why the facts could not be read ("" when they were, or were not
	// needed).
	ReadErr string
	// ReviewErr is why the sandbox's secret list (the model review's keys) could not be
	// read when the profiles could: only a plan that holds the review step is refused
	// with it. "" when the list was read, or was not needed.
	ReviewErr string
	// Run and Fetch are the two profiles Observer offers; Review are the review
	// profiles and keys by provider id.
	Run, Fetch BoxProfile
	Review     map[string]BoxReviewFact
	// PlaceholderPrefix is what the sandbox puts in a box's environment for a secret it
	// keeps bound to a host.
	PlaceholderPrefix string
}

// BoxEngineFact says whether one step's program can be used now.
type BoxEngineFact struct {
	Available bool
	Code      string
	Reason    string
	// Install names the guided install that would make the program available on
	// this machine: BoxInstallOpengrep, BoxInstallTrivy, BoxInstallOSV or
	// BoxInstallNuclei ("" when none applies, such as a component that is not
	// selected).
	Install string
}

// The guided installs a step's program can name.
const (
	BoxInstallOpengrep = "opengrep"
	BoxInstallTrivy    = "trivy"
	BoxInstallOSV      = "osv-scanner"
	BoxInstallNuclei   = "nuclei"
)

// BoxNucleiStatus is the app scan program's install state on this machine: the pin a
// download fetches, whether the verified program is there, the dashboard's install
// job, and, when no download may happen here, why in words.
type BoxNucleiStatus struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	// Installed: the verified program is on this machine. Unverified: a program is
	// there that does not match the pin.
	Installed  bool `json:"installed"`
	Unverified bool `json:"unverified,omitempty"`
	// Installing and LastError report the install job.
	Installing bool   `json:"installing"`
	LastError  string `json:"last_error,omitempty"`
	// Blocked says why this machine may not download it (an organization's machine
	// installs scanners from its own mirror); "" when it may.
	Blocked string `json:"blocked,omitempty"`
	// ConsentText is what the dialog shows before the download, the same words the
	// command line shows.
	ConsentText string `json:"consent_text"`
}

// BoxNucleiPinChanged is InstallNuclei's refusal when the pin in force is not the
// one the dialog showed.
type BoxNucleiPinChanged struct {
	SHA256 string
}

// Error implements error.
func (e *BoxNucleiPinChanged) Error() string {
	return "the nuclei pin changed since the dialog was shown (now sha256 " + e.SHA256 + "); nothing was downloaded: review the new pin and accept again"
}

// BoxRunIn is one planned assessment, as the person confirmed it.
type BoxRunIn struct {
	RunID       string
	ProjectRoot string
	Subdir      string
	// Row is the id of the sandbox row the person chose (or the only eligible one).
	Row   string
	Steps []string
	// Minutes is the box lifetime the plan showed, after the box-minute limits.
	Minutes int
	// MinIsoRank is the weakest isolation the run accepts.
	MinIsoRank int
	// ScopeKey is the upload scope the person was shown; the run refuses to copy a
	// scope that differs.
	ScopeKey string
	// Nonce names this run's samples (16 lowercase hex characters).
	Nonce string
	// TestCommand is the project's test command (the tests step); AppStart, AppPort and
	// AppPath start the app inside the run box and name its port and first path (the app
	// scan).
	TestCommand string
	AppStart    string
	AppPort     int
	AppPath     string
	// RepoURL and Commit name a repository source ("" for the project's folder).
	RepoURL string
	Commit  string
	// ReviewModel is the review step's model as "provider:model"; ReviewProfile is the
	// review profile the plan named.
	ReviewModel   string
	ReviewProfile string
	// NoExtraHosts: the extra hosts are off for this run (the person's choice or the
	// setting): every box reaches only its strict list.
	NoExtraHosts bool
	// RunHosts, FetchHosts and ReviewHosts are the hosts the run, fetch and review boxes
	// may reach, as the plan's rules computed them: a box is created asking for exactly
	// these and read back against them.
	RunHosts, FetchHosts, ReviewHosts []string
	// PlaceholderPrefix is the row's prefix for the placeholder of a bound secret.
	PlaceholderPrefix string
}

// BoxFinding is one finding a step reported.
type BoxFinding struct {
	Step    string
	Engine  string
	RuleID  string
	Level   string
	Message string
	Path    string
	Line    int
	EndLine int
	CWE     []string
}

// BoxStepRaw is one step as the box or the engine reported it.
type BoxStepRaw struct {
	Step         string
	Ran          bool
	NotRunReason string
	// EngineOutcome and EngineReason are the existing driver's own coverage outcome and
	// reason; EngineCanary is its own self-test.
	EngineOutcome string
	EngineReason  string
	EngineCanary  bool
	Findings      []BoxFinding
	Engine        string
	Version       string
	Digest        string
	// Files is how many of the files the step was given it read, FilesGiven how many
	// it was given (0 when it does not say) and Skipped how many it did not read, by
	// closed reason (secassess.BoxSkip*).
	Files      int
	FilesGiven int
	Skipped    map[string]int
	// Copied is how many of the project's files the plan copied into the box (0 when the step
	// does not say). The code-rules step sets it, so its status can say how many files the
	// program read beside how many were copied.
	Copied  int
	Seconds int
	Notes   []string
	// Exit, HasExit and Evidence are what a step that ran the project's code reports:
	// its exit status (when it ended on its own) and the tail of what it printed.
	Exit     int
	HasExit  bool
	Evidence []string
	// Review is the model review step's answer (nil for every other step).
	Review *BoxReview
}

// BoxReviewComment is one comment a model made, as it said it.
type BoxReviewComment struct {
	Path     string
	Line     int
	Severity string
	Text     string
}

// BoxReviewSeen is a file the model was shown.
type BoxReviewSeen struct {
	Path  string
	Lines int
}

// BoxReview is what the review step returns: the model's reply read as data, the
// files it was shown and what the call cost in tokens. The price is added by the
// dashboard (the machine's price table); whether the model is paid or free is the
// runner's word, from the provider.
type BoxReview struct {
	Provider, Host, Model, Served string
	Summary                       string
	Unstructured                  bool
	Comments                      []BoxReviewComment
	Seen                          []BoxReviewSeen
	Skipped                       map[string]int
	Bytes                         int64
	Redacted                      int
	Truncated                     bool
	HTTP                          int
	Paid, Free                    bool
	PromptTokens                  int64
	CompletionTokens              int64
	// ReasoningTokens is the part of CompletionTokens the provider says the model spent
	// reasoning (0 when it did not say).
	ReasoningTokens int64
	// KeyIsPlaceholder: the review box held the sandbox's placeholder, not a key;
	// Placeholder is the prefix of that placeholder.
	KeyIsPlaceholder bool
	Placeholder      string
	// HostMessage is a short excerpt of the host's error body when it refused the request
	// (the placeholder and anything key-shaped already replaced); "" when it answered or
	// said nothing.
	HostMessage string
}

// BoxPosture is what a box was read back as, and whether the rules accepted it.
type BoxPosture struct {
	// Box is which box this reads: "scan" (or "" for the scan box), "run", "fetch" or
	// "review".
	Box       string
	Network   string
	Isolation string
	Hosts     []string
	Accepted  bool
	Code      string
	Reason    string
	Described string
}

// BoxRunHooks are what Run calls as it goes.
type BoxRunHooks struct {
	// Start says a step began; Done hands over a finished step.
	Start func(step string)
	Done  func(BoxStepRaw)
	// Upload reports the upload's counts once the files are listed.
	Upload func(files int, bytes int64, excluded int)
	// Posture reports what the box was read back as, before any file goes in.
	Posture func(BoxPosture)
	// Unscanned reports the files of a fetched repository the unpack did not write,
	// once, as soon as the tree is unpacked (never called when there are none).
	Unscanned func(BoxUnscanned)
}

// BoxUnscanned is the files of a fetched repository the unpack did not write because
// of their names: Total is every one, Files the first ones by name (already spelled
// out and cut, never raw).
type BoxUnscanned struct {
	Total int
	Files []BoxUnscannedFile
}

// BoxUnscannedFile is one such file: its spelled-out name and the closed reason.
type BoxUnscannedFile struct {
	Name string
	Why  string
}

// BoxRunOut is what Run returns.
type BoxRunOut struct {
	// Posture is what the box was read back as; nil when no box was made.
	Posture *BoxPosture
	// StopWhy is "" when every step was tried, else "cancelled", "daemon_stopped",
	// "box_failed" or "posture_refused".
	StopWhy string
	// BoxesGone says every box the run made is confirmed deleted; BoxLeftover says a
	// box could not be confirmed deleted (it is in the hosted leftover list).
	BoxesGone   bool
	BoxLeftover bool
	// More are the readings of the run, fetch and review boxes (Posture is the scan
	// box's).
	More []BoxPosture
	// RefRoot is a folder holding this machine's copy of a fetched repository (the
	// reference check reads it); the caller removes it once the check is done. "" for a
	// run on the project's own folder.
	RefRoot string
	// ExtraHosts are the extra hosts the run's boxes were allowed to reach, for the
	// report.
	ExtraHosts []string
}

// BoxProfileResult is the outcome of offering one profile.
type BoxProfileResult struct {
	Name string `json:"name"`
	// Created is true when it was made now; Existed when it was there already; Problem
	// is a sentence when it could not be made (a plan limit, for one).
	Created bool   `json:"created"`
	Existed bool   `json:"existed"`
	Problem string `json:"problem,omitempty"`
	// Left are the hosts the profile does not reach because the organization's network
	// list does not allow them (the profile was made without them).
	Left []string `json:"left,omitempty"`
	// Added are the extra hosts added now to a profile that was already there; Updated
	// says it was saved.
	Added   []string `json:"added,omitempty"`
	Updated bool     `json:"updated,omitempty"`
}
