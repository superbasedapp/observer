package main

import "net/http"

// dashverbs_secguard.go: T10b web/CLI parity for the Security, Guard,
// Process, Routing and sandbox-refusal pages (2026-12-06). Each row calls the
// very route its page calls (dashverbs.go has the machinery and the exit
// codes); webparity.go points the route back at the verb.

// dashSecFindingFilter is the findings filter the Security > Findings page
// sends to its list, facets, groups and fix plan (securityFindingsFilter).
var dashSecFindingFilter = []dashField{
	{Flag: "project", JSON: "project", Usage: "project root hash(es), comma separated"},
	{Flag: "status", JSON: "status", Usage: "finding status (empty: every status)"},
	{Flag: "severity", JSON: "severity", Usage: "severities, comma separated"},
	{Flag: "category", JSON: "category", Usage: "categories, comma separated"},
	{Flag: "driver", JSON: "driver", Usage: "scanner drivers, comma separated"},
	{Flag: "rule", JSON: "rule", Usage: "exact rule id"},
	{Flag: "package", JSON: "package", Usage: "dependency name@version"},
	{Flag: "path", JSON: "path", Usage: "project-relative path"},
	{Flag: "text", JSON: "q", Usage: "free text over rule, message, path and package"},
}

func init() {
	dashVerbs = append(dashVerbs, []dashVerb{
		// Security > Code security: assessments (overview tab).
		{Path: "security assess cancel", Short: "Cancel a held assessment request", Method: http.MethodPost, Route: "/api/security/assessments/cancel", Args: []string{"run"}, Destructive: true},
		{Path: "security assess due", Short: "Show which projects are due for another pen test (beta; read only, starts nothing)", Method: http.MethodGet, Route: "/api/security/assessments/due"},
		{Path: "security assess due-plan", Short: "Show the plan of a project's last pen test, ready for the start form (beta; read only, starts nothing)", Method: http.MethodGet, Route: "/api/security/assessments/due/plan", Args: []string{"project"}},
		{Path: "security assess delete-data", Short: "Delete an assessment run's data", Method: http.MethodPost, Route: "/api/security/assessments/delete-data", Args: []string{"run"}, Destructive: true},
		{
			Path: "security assess export", Short: "Download an assessment run's report", Method: http.MethodGet, Route: "/api/security/assessments/export",
			Args: []string{"run"}, Fields: []dashField{{Flag: "format", JSON: "format", Usage: "json or md, as the page's export menu (the route refuses anything else, and an empty format)"}}, Download: true,
		},
		{
			Path: "security assess fix-plan", Short: "Show the fix prompt for one assessment item", Method: http.MethodGet, Route: "/api/security/assessments/fix",
			Args: []string{"run"}, Fields: []dashField{{Flag: "item", JSON: "item", Usage: "the assessment item to fix"}},
		},
		{
			Path: "security assess fix", Short: "Launch a fix agent for one assessment item", Method: http.MethodPost, Route: "/api/security/assessments/fix",
			Args: []string{"run"},
			Fields: []dashField{
				{Flag: "item", JSON: "item", Usage: "the assessment item to fix"},
				{Flag: "prompt-sha256", JSON: "prompt_sha256", Usage: "digest of the prompt you read (from fix-plan)"},
				{Flag: "tool", JSON: "tool", Usage: "agent to launch"},
				{Flag: "model", JSON: "model", Usage: "model to launch with"},
				{Flag: "sandbox", JSON: "sandbox", Kind: "bool", Usage: "launch in the sandbox (without it the agent edits the project's live folder with your access)"},
			},
			Destructive: true,
		},
		{Path: "security assess import", Short: "Import an assessment run's results into findings", Method: http.MethodPost, Route: "/api/security/assessments/import", Args: []string{"run"}},
		{
			Path: "security assess model", Short: "Show an assessment run's threat model", Method: http.MethodGet, Route: "/api/security/assessments/model",
			Args: []string{"run"}, Fields: []dashField{{Flag: "since", JSON: "since", Usage: "only what changed since this cursor"}},
		},
		{
			Path: "security assess request", Short: "Ask the organization to approve an assessment", Method: http.MethodPost, Route: "/api/security/assessments/request",
			Args: []string{"assessment"},
			Fields: []dashField{
				{Flag: "project", JSON: "project_root_hash", Usage: "project root hash"},
				{Flag: "run-id", JSON: "run_id", Usage: "the run id the plan minted (16 hex digits)"},
				{Flag: "target", JSON: "target", Usage: "what the run may test (a kind that needs a target)"},
				{Flag: "target-name", JSON: "target_name", Usage: "the name of the target (a pen test that tests several addresses names each; the default is address N)"},
				{Flag: "relaxations", JSON: "relaxations", Kind: "strings", Usage: "relaxations to request"},
				{Flag: "start", JSON: "start", Usage: "start command (none declares none); for several addresses (beta, at most three) give --data '{\"targets\":[{\"name\":\"front end\",\"url\":\"http://localhost:3000/\",\"start\":\"npm run dev\"},{...}]}'"},
				{Flag: "prepare", JSON: "prepare", Kind: "bool", Usage: "run the plan's preparation steps"},
				{Flag: "objective", JSON: "objective", Usage: "red team objective"},
				{Flag: "of-run", JSON: "of_run", Usage: "the run a retest repeats"},
				{Flag: "finding-ids", JSON: "finding_ids", Kind: "strings", Usage: "the findings a retest repeats, comma separated"},
			},
		},
		{Path: "security assess stop", Short: "Stop a running assessment", Method: http.MethodPost, Route: "/api/security/assessments/stop", Args: []string{"run"}, Destructive: true},
		{Path: "security assess second-pass", Short: "Start a second pass of a running penetration test that stopped early", Method: http.MethodPost, Route: "/api/security/assessments/second-pass", Args: []string{"run"}, Destructive: true},
		{
			Path: "security assess validate", Short: "Validate an assessment run's output", Method: http.MethodPost, Route: "/api/security/assessments/validate",
			Args: []string{"run"}, Fields: []dashField{{Flag: "anyway", JSON: "anyway", Kind: "bool", Usage: "validate a run whose terminal has not ended"}},
		},
		// Security > Code security: coverage, findings facets/groups, editor card, org notice.
		{Path: "security coverage", Short: "Show scanner coverage across active projects (Coverage tab)", Method: http.MethodGet, Route: "/api/security/coverage"},
		{Path: "security finding-facets", Short: "Count findings by facet (the findings filter sidebar)", Method: http.MethodGet, Route: "/api/security/findings/facets", Fields: dashSecFindingFilter},
		{
			Path: "security finding-groups", Short: "Group findings (the findings table's group-by)", Method: http.MethodGet, Route: "/api/security/findings/groups",
			Fields: append([]dashField{
				{Flag: "by", JSON: "by", Usage: "group by: rule, package, path, ..."},
				{Flag: "limit", JSON: "limit", Kind: "int"},
				{Flag: "page", JSON: "page", Kind: "int"},
				{Flag: "sort", JSON: "sort"},
				{Flag: "dir", JSON: "dir", Usage: "asc or desc"},
			}, dashSecFindingFilter...),
		},
		{Path: "security editor", Short: "Show the editor integration card for a project root", Method: http.MethodGet, Route: "/api/security/editor", Args: []string{"root"}},
		{Path: "security org-notice", Short: "Show what this node shares with its organization", Method: http.MethodGet, Route: "/api/security/org-notice"},
		// Security > Infrastructure security (lanes T0 and C1): the subjects
		// (hosts, images) and the Hosts card's state. Starting a host scan is
		// `observer security scan host`, the direct verb.
		{
			Path: "security subjects", Short: "List scanned subjects that are not repositories (hosts, images) by name", Method: http.MethodGet, Route: "/api/security/subjects",
			Fields: []dashField{
				{Flag: "page", JSON: "page", Usage: "the page whose subjects to list: infrastructure (default) or code"},
				{Flag: "kind", JSON: "kind", Usage: "one kind only: host, image, cloud or domain"},
			},
		},
		{Path: "security hosts", Short: "Show the Hosts card's state (selected, supported releases, the folder command)", Method: http.MethodGet, Route: "/api/security/hosts"},
		{
			Path: "security dast run", Short: "Run a DAST scan against a URL", Method: http.MethodPost, Route: "/api/security/dast/run",
			Args: []string{"project", "url"}, Fields: []dashField{{Flag: "insecure-tls", JSON: "insecure_tls", Kind: "bool"}}, Destructive: true,
		},
		// Security > Findings: sorting with a model (lane S4). status reads
		// the card (with --project, what a run would send and the last run).
		{
			Path: "security triage status", Short: "Show sorting with a model: the model, where code goes, whether it is on, and a project's preview and last run", Method: http.MethodGet, Route: "/api/security/triage",
			Fields: []dashField{{Flag: "project", JSON: "project", Usage: "project root hash: show what a run would send and its last run"}},
		},
		{Path: "security triage accept", Short: "Turn on sorting findings with the configured model (sends code to it on each run)", Method: http.MethodPost, Route: "/api/security/triage/accept", Destructive: true},
		{Path: "security triage revoke", Short: "Turn off sorting findings with a model", Method: http.MethodPost, Route: "/api/security/triage/revoke"},
		{Path: "security triage stop", Short: "Stop the sorting run in progress, keeping the answers it already has", Method: http.MethodPost, Route: "/api/security/triage/stop"},
		{Path: "security triage run", Short: "Sort one project's open findings with the configured model", Method: http.MethodPost, Route: "/api/security/triage/run", Args: []string{"project"}, Destructive: true},
		{Path: "security scan reach run", Short: "Run Go source reachability now (pass -q project=<hash>)", Method: http.MethodPost, Route: "/api/security/reach/go-source/run"},
		{Path: "security scan history", Short: "Scan a project's git history for secrets", Method: http.MethodPost, Route: "/api/security/scan-history", Args: []string{"project"}},
		// Security > Findings: the fix agent.
		{
			Path: "security fix plan", Short: "Show the fix prompt for the selected findings", Method: http.MethodGet, Route: "/api/security/fix/plan",
			Fields: append([]dashField{{Flag: "finding", JSON: "finding", Usage: "one finding id"}}, dashSecFindingFilter...),
		},
		{
			Path: "security fix launch", Short: "Launch a fix agent on the selected findings", Method: http.MethodPost, Route: "/api/security/fix/launch",
			Fields: []dashField{
				{Flag: "finding", JSON: "finding", Usage: "one finding id"},
				{Flag: "filter", JSON: "query", Usage: "the findings filter as a query string"},
				{Flag: "project", JSON: "project_root_hash", Usage: "project root hash"},
				{Flag: "tool", JSON: "tool", Usage: "agent to launch"},
				{Flag: "model", JSON: "model"},
				{Flag: "sandbox", JSON: "sandbox", Kind: "bool"},
				{Flag: "upgrade-trial", JSON: "upgrade_trial", Usage: "a Try this upgrade trial of the finding that broke: hand the agent its failing output"},
			},
			Destructive: true,
		},
		{Path: "security fix attempts", Short: "List recent fix attempts and what they closed", Method: http.MethodGet, Route: "/api/security/fix/attempts"},
		// Security > Findings: Try this upgrade (security gap closure S7).
		{
			Path: "security upgrade plan", Short: "Show Try this upgrade's plan for a dependency finding (the commands, the hosts, the notice; for a package pulled in by others, who brings it in and the choices)", Method: http.MethodGet, Route: "/api/security/upgrade/plan",
			Fields: []dashField{
				{Flag: "finding", JSON: "finding", Usage: "the dependency finding id"},
				{Flag: "choice", JSON: "choice", Usage: "for a package pulled in by others: the choice to plan (default: the first); this_only: the smaller version, when the plan lists one"},
			},
		},
		{
			Path: "security upgrade lookup", Short: "For a package pulled in by others, read the registry in a sandbox for which direct package to upgrade (no agent runs)", Method: http.MethodPost, Route: "/api/security/upgrade/lookup",
			Fields:      []dashField{{Flag: "finding", JSON: "finding", Usage: "the dependency finding id"}},
			Destructive: true,
		},
		{
			Path: "security upgrade try", Short: "Run Try this upgrade on a dependency finding in a sandbox copy (needs --agree)", Method: http.MethodPost, Route: "/api/security/upgrade/run",
			Fields: []dashField{
				{Flag: "finding", JSON: "finding", Usage: "the dependency finding id"},
				{Flag: "install", JSON: "install", Usage: "the install command (default: the plan's)"},
				{Flag: "build", JSON: "build", Usage: "the build command (default: the plan's; an empty value skips it)"},
				{Flag: "test", JSON: "test", Usage: "the test command (default: the plan's; an empty value proves nothing)"},
				{Flag: "choice", JSON: "choice", Usage: "for a package pulled in by others: the offered choice to try; this_only: the smaller version (see security upgrade plan)"},
				{Flag: "agree", JSON: "agree", Kind: "bool", Usage: "agree that the project's own install, build and test commands run in a sandbox copy"},
			},
			Destructive: true,
		},
		{Path: "security upgrade show", Short: "Show one Try this upgrade trial (its steps, result, branch and diff)", Method: http.MethodGet, Route: "/api/security/upgrade/trial", Args: []string{"id"}},
		{
			Path: "security upgrade list", Short: "List recent Try this upgrade trials", Method: http.MethodGet, Route: "/api/security/upgrade/trials",
			Fields: []dashField{{Flag: "finding", JSON: "finding", Usage: "one finding's trials"}},
		},
		// What a person does with a finished trial (result lane): each write
		// is the person's, never an agent's (guard rule R-165).
		{
			Path: "security upgrade result", Short: "Show what can be done with a finished Try this upgrade trial (its ref, the branches made from it, whether the finding cleared)", Method: http.MethodGet, Route: "/api/security/upgrade/result",
			Fields: []dashField{{Flag: "id", JSON: "id", Usage: "the trial id"}},
		},
		{
			Path: "security upgrade branch", Short: "Create a branch from a trial's upgrade, one commit in your git name", Method: http.MethodPost, Route: "/api/security/upgrade/result/branch",
			Fields: []dashField{
				{Flag: "id", JSON: "id", Usage: "the trial id"},
				{Flag: "name", JSON: "name", Usage: "the branch name (see security upgrade result for the default)"},
			},
			Destructive: true,
		},
		{
			Path: "security upgrade apply", Short: "Put a trial's upgrade into your folder as staged changes (only when the folder is clean and at the trial's start commit)", Method: http.MethodPost, Route: "/api/security/upgrade/result/apply",
			Fields:      []dashField{{Flag: "id", JSON: "id", Usage: "the trial id"}},
			Destructive: true,
		},
		{
			Path: "security upgrade forget", Short: "Delete a trial's ref (branches made from it are kept)", Method: http.MethodPost, Route: "/api/security/upgrade/result/forget",
			Fields:      []dashField{{Flag: "id", JSON: "id", Usage: "the trial id"}},
			Destructive: true,
		},
		{
			Path: "security upgrade pull-request", Short: "Push a branch made from a trial and open a pull request with gh, in a dashboard terminal", Method: http.MethodPost, Route: "/api/security/upgrade/result/pull-request",
			Fields: []dashField{
				{Flag: "id", JSON: "id", Usage: "the trial id"},
				{Flag: "branch", JSON: "branch", Usage: "the branch made from the trial (default: the last one)"},
			},
			Destructive: true,
		},

		// Guard (Security > Guard, Policies).
		{Path: "guard cloud show", Short: "Show the cloud guard settings (reputation, LLM judge)", Method: http.MethodGet, Route: "/api/guard/cloud"},
		{
			Path: "guard cloud set", Short: "Save the cloud guard settings (pass -q dry_run=1 to preview)", Method: http.MethodPut, Route: "/api/guard/cloud",
			Fields: []dashField{
				{Flag: "cloud-enabled", JSON: "cloud_enabled", Kind: "bool"},
				{Flag: "reputation-enabled", JSON: "reputation_enabled", Kind: "bool"},
			},
			Destructive: true,
			NeedsBody:   true,
		},
		{
			Path: "guard hook-probe", Short: "Probe one tool's guard hook live", Method: http.MethodPost, Route: "/api/guard/hook-probe",
			Args: []string{"tool"}, Fields: []dashField{{Flag: "gate", JSON: "gate", Usage: "which gate to probe"}},
		},
		{Path: "guard policy show", Short: "Show the guard policy layers (Policies editor)", Method: http.MethodGet, Route: "/api/guard/policy"},
		{
			Path: "guard policy set", Short: "Save the user guard policy (TOML content)", Method: http.MethodPut, Route: "/api/guard/policy",
			Fields: []dashField{{Flag: "content", JSON: "content", Usage: "the policy file content (or --data '{\"content\":...}')"}}, Destructive: true,
			NeedsBody: true,
		},
		{
			Path: "guard policy set-project", Short: "Save a project's trusted guard policy", Method: http.MethodPut, Route: "/api/guard/policy/project",
			Args: []string{"project_root"}, Fields: []dashField{{Flag: "content", JSON: "content", Usage: "the policy file content"}}, Destructive: true,
			NeedsBody: true,
		},
		{
			Path: "guard policy backup show", Short: "Show the guard policy backup", Method: http.MethodGet, Route: "/api/guard/policy/backup",
			Fields: []dashField{{Flag: "layer", JSON: "layer", Usage: "user (default) or trusted_project"}, {Flag: "project-root", JSON: "project_root"}},
		},
		{Path: "guard policy backup restore", Short: "Restore the guard policy backup (-q layer=trusted_project -q project_root=...)", Method: http.MethodPost, Route: "/api/guard/policy/backup", Destructive: true},
		{Path: "guard prompt detectors", Short: "Show the prompt guard detectors", Method: http.MethodGet, Route: "/api/guard/prompt/detectors"},
		{Path: "guard prompt judge", Short: "Show the prompt judge status", Method: http.MethodGet, Route: "/api/guard/prompt/judge"},
		{
			Path: "guard prompt probe", Short: "Probe the prompt guard hook (every tool, or one)", Method: http.MethodPost, Route: "/api/guard/prompt/probe",
			Fields: []dashField{{Flag: "tool", JSON: "tool"}},
		},

		// Settings > Process.
		{Path: "process capture estimate", Short: "Estimate capture cost for proposed settings (-q key=value per setting)", Method: http.MethodGet, Route: "/api/process/capture/estimate"},
		{Path: "process capture enable", Short: "Turn process capture on (-q dry_run=1 to preview)", Method: http.MethodPost, Route: "/api/process/enable-capture", Destructive: true},
		{Path: "process etw status", Short: "Show the Windows ETW provider status", Method: http.MethodGet, Route: "/api/process/etw/status"},
		{Path: "process etw register", Short: "Register the Windows ETW provider (elevation prompt)", Method: http.MethodPost, Route: "/api/process/etw/register", Destructive: true},

		// Routing page.
		{Path: "routing ledger", Short: "Show the routing apply ledger", Method: http.MethodGet, Route: "/api/routing/apply/ledger", Fields: []dashField{{Flag: "limit", JSON: "limit", Kind: "int"}}},
		{
			Path: "routing revert", Short: "Revert a routing apply", Method: http.MethodPost, Route: "/api/routing/apply/revert",
			Fields:      []dashField{{Flag: "path", JSON: "path", Usage: "the applied file to revert"}, {Flag: "all", JSON: "all", Kind: "bool", Usage: "revert every apply"}},
			Destructive: true,
		},
		{Path: "routing health", Short: "Show per-model error rates (Routing overview)", Method: http.MethodGet, Route: "/api/routing/health"},
		{Path: "routing tiers", Short: "Show the routing tier table", Method: http.MethodGet, Route: "/api/routing/tiers"},

		// Terminals > sandbox refusals: allow offers.
		{
			Path: "sandbox refusal-offers", Short: "List the allow offers for sandbox refusals", Method: http.MethodGet, Route: "/api/sandbox/refusals/allow",
			Fields: []dashField{{Flag: "run", JSON: "run_id"}, {Flag: "project", JSON: "project"}, {Flag: "before", JSON: "before", Kind: "int"}, {Flag: "limit", JSON: "limit", Kind: "int"}},
		},
		{
			Path: "sandbox refusal-allow", Short: "Allow what one sandbox refusal blocked", Method: http.MethodPut, Route: "/api/sandbox/refusals/allow",
			Fields: []dashField{{Flag: "id", JSON: "refusal_id", Kind: "int", Usage: "the refusal id"}}, Destructive: true,
		},
	}...)
}
