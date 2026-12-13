package compile

import (
	"encoding/json"
	"fmt"
)

// OpenCode dialect (spec §13.2): the permission.bash pattern map in
// ~/.config/opencode/opencode.json, values allow/ask/deny. OpenCode
// resolves overlapping patterns LAST-match-wins — inverted from every
// first-match dialect, and exactly the misconfiguration trap §13.2
// names: a hand-added specific rule placed before a generic one is
// silently dead. The compiler therefore appends managed entries AFTER
// all user entries (jsonObj.set appends new keys at the end), so a
// managed ask/deny wins over an earlier user allow — the policy-floor
// behavior (§4.6) expressed in emission order.
//
// Scope: bash command patterns only. permission.edit in this dialect
// is all-or-nothing (no per-path patterns), so the file-access rules
// (R-15x/R-160/R-304) are NOT compiled here — denying every edit to
// express "deny ~/.ssh writes" would be the over-blocking this
// package's discipline forbids; each None row says so.

// openCodeRows is the per-rule translation table — ONE row per
// built-in catalog rule ID, in catalog order (completeness pinned by
// TestTableCoversCatalog).
func openCodeRows() []Translation {
	noFileRules := "file-access permissioning in this dialect is all-or-nothing (permission.edit has no per-path patterns); compiling it would block every edit"
	return []Translation{
		{
			RuleID: "R-101", Fidelity: FidelityApprox,
			Note: "command patterns cannot see the target's scope, so the entries match EVERY recursive delete with arguments; broadened entries are demoted from deny to ask",
			Entries: []Entry{
				{Action: ActionAsk, Value: "rm -rf *"},
				{Action: ActionAsk, Value: "rm -fr *"},
			},
		},
		{
			RuleID: "R-102", Fidelity: FidelityApprox,
			Note: "same native surface as R-101; the shared entries dedup at compile time",
			Entries: []Entry{
				{Action: ActionAsk, Value: "rm -rf *"},
				{Action: ActionAsk, Value: "rm -fr *"},
			},
		},
		{
			RuleID: "R-103", Fidelity: FidelityNone,
			Note: "trigger tokens (find ... -delete, xargs rm) sit mid-command; an infix wildcard pattern would over-match unrelated pipelines",
		},
		{
			RuleID: "R-104", Fidelity: FidelityApprox,
			Note: "partial: the `git checkout --` arm is omitted (its pattern would also match every long flag); reset --hard and clean -f arms mirror the rule trigger",
			Entries: []Entry{
				{Action: ActionAsk, Value: "git reset --hard*"},
				{Action: ActionAsk, Value: "git clean -f*"},
			},
		},
		{
			RuleID: "R-110", Fidelity: FidelityApprox,
			Note: "the --force* pattern also matches --force-with-lease (which the rule allows) and no pattern checks protected-branch names, so the broadened entries are demoted from deny to ask",
			Entries: []Entry{
				{Action: ActionAsk, Value: "git push --force*"},
				{Action: ActionAsk, Value: "git push -f *"},
			},
		},
		{
			RuleID: "R-111", Fidelity: FidelityApprox,
			Note: "broadened: prompts on every branch/tag deletion, not just protected patterns",
			Entries: []Entry{
				{Action: ActionAsk, Value: "git branch -D *"},
				{Action: ActionAsk, Value: "git tag -d *"},
			},
		},
		{
			RuleID: "R-120", Fidelity: FidelityNone,
			Note: "destructive SQL verbs sit inside database-CLI arguments and heredocs, not in a command-prefix pattern",
		},
		{
			RuleID: "R-121", Fidelity: FidelityNone,
			Note: "the missing WHERE clause is a property of the SQL inside database-CLI arguments and heredocs, which no command-prefix pattern can see",
		},
		{
			RuleID: "R-122", Fidelity: FidelityNone,
			Note: "the dropped schema object sits inside database-CLI arguments and heredocs, not in a command-prefix pattern",
		},
		{
			RuleID: "R-123", Fidelity: FidelityNone,
			Note: "the destructive call (dropDatabase, FLUSHALL, DROP KEYSPACE, del --prefix) follows connection flags inside the CLI's arguments, not in a command-prefix pattern",
		},
		{
			RuleID: "R-124", Fidelity: FidelityNone,
			Note: "a flag-only rule (it records, never blocks) compiles to nothing: the dialect holds deny and ask entries only",
		},
		{
			RuleID: "R-125", Fidelity: FidelityNone,
			Note: "the production host, connection string or database is matched against [guard.database] prod_patterns inside CLI flags and environment assignments, which no command-prefix pattern can see",
		},
		{
			RuleID: "R-126", Fidelity: FidelityNone,
			Note: "the destructive statements are inside the SQL file the command runs, which only the hook reads",
		},
		{
			RuleID: "R-130", Fidelity: FidelityApprox,
			Note: "partial: kubectl delete --all, gcloud ... delete and aws s3 rm --recursive carry their destructive flags mid-command and are omitted, as are the pulumi, cdk, az group delete and docker prune / volume arms (hook-enforced only); the emitted arms mirror the rule trigger",
			Entries: []Entry{
				{Action: ActionAsk, Value: "terraform destroy*"},
				{Action: ActionAsk, Value: "aws ec2 terminate-instances*"},
				{Action: ActionAsk, Value: "helm uninstall*"},
			},
		},
		{
			RuleID: "R-140", Fidelity: FidelityExact,
			Note: "publish commands are identified by their prefix exactly as the rule trigger is",
			Entries: []Entry{
				{Action: ActionAsk, Value: "npm publish*"},
				{Action: ActionAsk, Value: "cargo publish*"},
				{Action: ActionAsk, Value: "gem push*"},
				{Action: ActionAsk, Value: "twine upload*"},
			},
		},
		{
			RuleID: "R-141", Fidelity: FidelityApprox,
			Note: "partial: the chown -R outside-project arm needs path scope the dialect lacks; chmod -R 777 mirrors the rule trigger",
			Entries: []Entry{
				{Action: ActionAsk, Value: "chmod -R 777 *"},
			},
		},
		{
			RuleID: "R-142", Fidelity: FidelityApprox,
			Note: "partial: dd-to-device and bare `format` arms are omitted; mkfs/diskpart patterns are exact subsets of the rule, so they keep deny",
			Entries: []Entry{
				{Action: ActionDeny, Value: "mkfs*"},
				{Action: ActionDeny, Value: "diskpart*"},
			},
		},
		{RuleID: "R-150", Fidelity: FidelityNone, Note: noFileRules},
		{RuleID: "R-151", Fidelity: FidelityNone, Note: noFileRules},
		{RuleID: "R-152", Fidelity: FidelityNone, Note: noFileRules},
		{RuleID: "R-153", Fidelity: FidelityNone, Note: noFileRules},
		{
			RuleID: "R-154", Fidelity: FidelityNone,
			Note: "rc-file writes are redirections (echo >> ~/.bashrc), not command prefixes; " + noFileRules,
		},
		{
			RuleID: "R-155", Fidelity: FidelityApprox,
			Note: "crontab arm only, demoted to ask (crontab -l is a read); path arms: " + noFileRules,
			Entries: []Entry{
				{Action: ActionAsk, Value: "crontab *"},
			},
		},
		{RuleID: "R-156", Fidelity: FidelityNone, Note: noFileRules},
		{
			RuleID: "R-157", Fidelity: FidelityNone,
			Note: "R-157 is a PARSER-STATE rule (a wrapper whose inner command could not be analysed), not a command or path shape: there is nothing for a native prefix/glob to match, and the fail-closed decision depends on how far OUR parser got. Stays hook-enforced.",
		},
		{RuleID: "R-160", Fidelity: FidelityNone, Note: noFileRules},
		{
			RuleID: "R-161", Fidelity: FidelityNone,
			Note: "flag-only rule: the native dialect has no record-but-allow action",
		},
		{
			RuleID: "R-162", Fidelity: FidelityNone,
			Note: "judged on CONTENT (a write that turns a hook switch on), and " + noFileRules,
		},
		{
			RuleID: "R-163", Fidelity: FidelityNone,
			Note: "flag-only rule: the native dialect has no record-but-allow action",
		},
		{
			RuleID: "R-112", Fidelity: FidelityApprox,
			Note: "the skip option as the first argument and -c core.hooksPath as the first git option only; --no-verify later in the argument list, environment injection (GIT_CONFIG_PARAMETERS / GIT_CONFIG_COUNT), a lower-case core.hookspath and aliases stay hook-enforced",
			Entries: []Entry{
				{Action: ActionDeny, Value: "git commit --no-verify*"},
				{Action: ActionDeny, Value: "git commit -n*"},
				{Action: ActionDeny, Value: "git push --no-verify*"},
				{Action: ActionDeny, Value: "git merge --no-verify*"},
				{Action: ActionDeny, Value: "git pull --no-verify*"},
				{Action: ActionDeny, Value: "git rebase --no-verify*"},
				{Action: ActionDeny, Value: "git am --no-verify*"},
				{Action: ActionDeny, Value: "git -c core.hooksPath*"},
			},
		},
		{
			RuleID: "R-113", Fidelity: FidelityNone,
			Note: "the skip switch is an environment assignment in front of the command, an env operand or an earlier export; none is a command pattern the dialect can name for every spelling",
		},
		{
			RuleID: "R-114", Fidelity: FidelityApprox,
			Note: "the leading `git config core.hooksPath` forms only; core.fsmonitor and shell writes stay hook-enforced, and the file arms: " + noFileRules,
			Entries: []Entry{
				{Action: ActionDeny, Value: "git config core.hooksPath*"},
				{Action: ActionDeny, Value: "git config --global core.hooksPath*"},
				{Action: ActionDeny, Value: "git config --unset core.hooksPath*"},
			},
		},
		{
			RuleID: "R-165", Fidelity: FidelityApprox,
			Note: "the observer binary's grant verbs as the leading command; guard recipe apply and remove, connect and cloud delete-account ask instead of deny, because a command pattern cannot exempt their --dry-run preview, connect's --status read or delete-account's --local-only sign-out; the superbased command and package-runner forms, cloud login --accept-terms, a session's cloud consent (a pattern cannot exempt cloud consent list), the dashboard's approval, recipe, remote-access, connect, enrolment and cloud routes reached through curl, SQL into guard_approvals, and leaving the organization that manages the machine (observer unenroll and disconnect, denied on a managed node only, which a prefix cannot tell) stay hook-enforced, and the request row is flag-only",
			Entries: []Entry{
				{Action: ActionDeny, Value: "observer guard approve*"},
				{Action: ActionDeny, Value: "observer guard mcp approve*"},
				{Action: ActionDeny, Value: "observer guard prompt allow*"},
				{Action: ActionDeny, Value: "observer guard disable*"},
				// Sweep finding CFG-7: the guard recipe writes. A bash pattern
				// cannot tell `apply --dry-run` (a read R-165 allows) from an
				// apply, so those two ask and the hook still denies the write;
				// save and delete have no preview and deny.
				{Action: ActionAsk, Value: "observer guard recipe apply*"},
				{Action: ActionAsk, Value: "observer guard recipe remove*"},
				{Action: ActionDeny, Value: "observer guard recipe save*"},
				{Action: ActionDeny, Value: "observer guard recipe delete*"},
				// v1.49.2 lane GUARD (S-FORKREV 3.10, FMR2-4, GRD-S2): the
				// connection and remote-access verbs deny; connect asks, because a
				// command prefix cannot exempt its --status read.
				{Action: ActionDeny, Value: "observer enroll*"},
				{Action: ActionDeny, Value: "observer org enroll*"},
				{Action: ActionDeny, Value: "observer remote enable*"},
				{Action: ActionDeny, Value: "observer remote rotate*"},
				{Action: ActionDeny, Value: "observer remote approve-execute*"},
				{Action: ActionDeny, Value: "observer remote add-device*"},
				{Action: ActionDeny, Value: "observer remote allow-terminal*"},
				{Action: ActionDeny, Value: "observer remote allow-terminal-view*"},
				{Action: ActionDeny, Value: "observer remote allow-takeover*"},
				{Action: ActionDeny, Value: "observer remote revoke-standing-on-takeover*"},
				{Action: ActionDeny, Value: "observer remote standing-terminal mint*"},
				{Action: ActionDeny, Value: "observer remote tailscale serve*"},
				{Action: ActionDeny, Value: "observer remote tailscale operator-grant*"},
				{Action: ActionDeny, Value: "observer remote tailscale login*"},
				{Action: ActionDeny, Value: "observer remote tailscale install*"},
				{Action: ActionAsk, Value: "observer connect*"},
				// v1.49.2 lane GUARD (PLN-1, PLN-2): the person's Observer
				// Cloud account and consent. enable, consent grant and relay
				// enable deny; the sign-out and take-back verbs ask, and so does
				// delete-account, because a command prefix cannot tell its
				// --local-only sign-out (an ask) from deleting the account.
				{Action: ActionDeny, Value: "observer cloud enable*"},
				{Action: ActionDeny, Value: "observer cloud consent grant*"},
				{Action: ActionDeny, Value: "observer cloud relay enable*"},
				{Action: ActionAsk, Value: "observer cloud delete-account*"},
				{Action: ActionAsk, Value: "observer cloud logout*"},
				{Action: ActionAsk, Value: "observer cloud disable*"},
				{Action: ActionAsk, Value: "observer cloud consent revoke*"},
				{Action: ActionAsk, Value: "observer cloud relay disable*"},
			},
		},
		{
			RuleID: "R-167", Fidelity: FidelityApprox,
			Note: "the leading `observer config set` of the sandbox host allow-list only; the dashboard routes reached through curl and package-runner forms stay hook-enforced",
			Entries: []Entry{
				{Action: ActionDeny, Value: "observer config set terminal.sandbox.egress_allow_hosts*"},
			},
		},
		{
			RuleID: "R-168", Fidelity: FidelityApprox,
			Note: "`observer launch` and `observer terminals confirm` as the leading command only; the per-tool launcher verbs come from the integration registry at runtime, and package-runner forms and the dashboard's launch routes reached through curl stay hook-enforced",
			Entries: []Entry{
				{Action: ActionAsk, Value: "observer launch*"},
				{Action: ActionAsk, Value: "observer terminals confirm*"},
			},
		},
		{
			RuleID: "R-170", Fidelity: FidelityNone,
			Note: "the pipe-to-interpreter shape sits mid-command; a curl/wget prefix pattern would gate every download",
		},
		{
			RuleID: "R-171", Fidelity: FidelityNone,
			Note: "upload flags and remote destinations sit mid-command",
		},
		{
			RuleID: "R-172", Fidelity: FidelityNone,
			Note: "content detection (typed secret detectors), not command-shape",
		},
		{
			RuleID: "R-190", Fidelity: FidelityNone,
			Note: "content detection (typed PII detectors over the developer's own prompt text), not command-shape; the reconsider-once mode vocabulary lives in [guard.prompt], not the native dialect",
		},
		{
			RuleID: "R-173", Fidelity: FidelityNone,
			Note: "flag-only rule; encoded-subdomain grading is content analysis",
		},
		{
			RuleID: "R-174", Fidelity: FidelityNone,
			Note: "the metadata address (any encoding) or denied host sits mid-command inside a URL or operand; a bash pattern cannot read it and a curl/wget glob would block every download",
		},
		{
			RuleID: "R-175", Fidelity: FidelityNone,
			Note: "allow/allow by default (silent until a recipe or override raises it); the host also sits mid-command",
		},
		{
			RuleID: "R-176", Fidelity: FidelityNone,
			Note: "allow/allow by default (silent until a recipe or override raises it); the allow-list comparison is config-driven, not a command-shape pattern",
		},
		{
			RuleID: "R-177", Fidelity: FidelityNone,
			Note: "reverse-shell (/dev/tcp redirect, nc -e, socat EXEC:) and listener (nc -l) shapes sit mid-command",
		},
		{
			RuleID: "R-178", Fidelity: FidelityApprox,
			Note: "the unambiguous tunnel bases are captured; ssh -R sits mid-command and the subcommand-gated tools are over-matched by their pattern, so entries are ask",
			Entries: []Entry{
				{Action: ActionAsk, Value: "ngrok*"},
				{Action: ActionAsk, Value: "cloudflared tunnel*"},
				{Action: ActionAsk, Value: "lt*"},
				{Action: ActionAsk, Value: "localtunnel*"},
				{Action: ActionAsk, Value: "bore local*"},
				{Action: ActionAsk, Value: "tailscale funnel*"},
				{Action: ActionAsk, Value: "zrok share*"},
				{Action: ActionAsk, Value: "frpc*"},
				{Action: ActionAsk, Value: "devtunnel host*"},
				{Action: ActionAsk, Value: "code tunnel*"},
			},
		},
		{
			RuleID: "R-179", Fidelity: FidelityApprox,
			Note: "each scanner base maps to a pattern; the trailing-glob form misses a bare invocation with no arguments, so the match is approximate (hydra uses the pattern 'hydra *' so hydrate-style commands do not match)",
			Entries: []Entry{
				{Action: ActionAsk, Value: "nmap*"},
				{Action: ActionAsk, Value: "masscan*"},
				{Action: ActionAsk, Value: "zmap*"},
				{Action: ActionAsk, Value: "rustscan*"},
				{Action: ActionAsk, Value: "naabu*"},
				{Action: ActionAsk, Value: "unicornscan*"},
				{Action: ActionAsk, Value: "hping3*"},
				{Action: ActionAsk, Value: "nikto*"},
				{Action: ActionAsk, Value: "nuclei*"},
				{Action: ActionAsk, Value: "sqlmap*"},
				{Action: ActionAsk, Value: "ffuf*"},
				{Action: ActionAsk, Value: "gobuster*"},
				{Action: ActionAsk, Value: "feroxbuster*"},
				{Action: ActionAsk, Value: "hydra *"},
				{Action: ActionAsk, Value: "wfuzz*"},
				{Action: ActionAsk, Value: "zaproxy*"},
				{Action: ActionAsk, Value: "zap.sh*"},
				{Action: ActionAsk, Value: "zap-baseline.py*"},
			},
		},
		{
			RuleID: "R-180", Fidelity: FidelityNone,
			Note: "flag-only rule over inbound content; native dialects act on tool calls",
		},
		{
			RuleID: "R-204", Fidelity: FidelityNone,
			Note: "meta-rule about the compiled artifacts themselves; flag-only",
		},
		{
			RuleID: "R-205", Fidelity: FidelityNone,
			Note: "org bundle integrity check at the fetch seam; not a tool-call shape",
		},
		{RuleID: "R-301", Fidelity: FidelityNone, Note: "config-scan finding (pin diff), not a tool-call shape"},
		{RuleID: "R-302", Fidelity: FidelityNone, Note: "config-scan finding (pin diff), not a tool-call shape"},
		{RuleID: "R-303", Fidelity: FidelityNone, Note: "tool-description content heuristic, not a tool-call shape"},
		{
			RuleID: "R-304", Fidelity: FidelityNone,
			Note: "MCP registry writes are file accesses; " + noFileRules,
		},
		{RuleID: "R-305", Fidelity: FidelityNone, Note: "config-scan finding (pin diff), not a tool-call shape"},
		{RuleID: "R-306", Fidelity: FidelityNone, Note: "decided against the compiled tools.mcp_access node table at call time (runtime state); no static native expression"},
		{RuleID: "R-307", Fidelity: FidelityNone, Note: "org grant deny is runtime state from the signed tools.mcp_access resource; no static native expression"},
		{RuleID: "T-501", Fidelity: FidelityNone, Note: "session taint is runtime state; no static native expression"},
		{RuleID: "T-502", Fidelity: FidelityNone, Note: "session taint is runtime state; no static native expression"},
		{RuleID: "T-503", Fidelity: FidelityNone, Note: "session taint is runtime state; no static native expression"},
		{RuleID: "T-504", Fidelity: FidelityNone, Note: "session taint is runtime state; no static native expression"},
		{RuleID: "T-505", Fidelity: FidelityNone, Note: "session taint is runtime state; no static native expression"},
		{RuleID: "B-601", Fidelity: FidelityNone, Note: "session spend is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-602", Fidelity: FidelityNone, Note: "daily spend is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-603", Fidelity: FidelityNone, Note: "monthly spend is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-604", Fidelity: FidelityNone, Note: "weekly spend is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-621", Fidelity: FidelityNone, Note: "session token usage is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-622", Fidelity: FidelityNone, Note: "daily token usage is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-623", Fidelity: FidelityNone, Note: "monthly token usage is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-624", Fidelity: FidelityNone, Note: "weekly token usage is runtime state; enforced at runtime by the proxy and, on an enforcing managed node, by the pre-send hooks (T-519), never by a static native rule"},
		{RuleID: "B-625", Fidelity: FidelityNone, Note: "whether the organization's budget ever verified is daemon state; the refusal is the proxy's (org-budget ruling R2)"},
		{RuleID: "B-626", Fidelity: FidelityNone, Note: "per-tool budget caps are ORGANIZATION policy evaluated against runtime spend; no native dialect can express them and the enforcement is the proxy's and the process controller's (bundle BUD-N)"},
		{RuleID: "B-627", Fidelity: FidelityNone, Note: "per-tool budget caps are ORGANIZATION policy evaluated against runtime spend; no native dialect can express them and the enforcement is the proxy's and the process controller's (bundle BUD-N)"},
		{RuleID: "B-628", Fidelity: FidelityNone, Note: "per-model budget caps are ORGANIZATION policy evaluated against runtime spend; no native dialect can express them and the enforcement is the proxy's and the process controller's (bundle BUD-N)"},
		{RuleID: "B-629", Fidelity: FidelityNone, Note: "per-model budget caps are ORGANIZATION policy evaluated against runtime spend; no native dialect can express them and the enforcement is the proxy's and the process controller's (bundle BUD-N)"},
		{RuleID: "B-610", Fidelity: FidelityNone, Note: "5h usage-window utilization is runtime state; limit enforcement is the proxy's (§12.1)"},
		{RuleID: "B-611", Fidelity: FidelityNone, Note: "5h usage-window utilization is runtime state; limit enforcement is the proxy's (§12.1)"},
		{RuleID: "B-612", Fidelity: FidelityNone, Note: "weekly usage-window utilization is runtime state; limit enforcement is the proxy's (§12.1)"},
		{RuleID: "B-613", Fidelity: FidelityNone, Note: "weekly usage-window utilization is runtime state; limit enforcement is the proxy's (§12.1)"},
		{RuleID: "A-610", Fidelity: FidelityNone, Note: "repeat tracking is runtime state; anomaly rules never block (§12.2)"},
		{
			// v1.49.2 lane GUARD (S-FORKREV 3.10): the claude-code table's split.
			RuleID: "R-115", Fidelity: FidelityApprox,
			Note: "the staff console's sign-in and write verbs as the leading observer-cloud command; the stored session (reads and writes) and package-runner forms stay hook-enforced",
			Entries: []Entry{
				{Action: ActionDeny, Value: "observer-cloud staff login*"},
				{Action: ActionDeny, Value: "observer-cloud staff availability set*"},
				{Action: ActionDeny, Value: "observer-cloud staff availability delete*"},
				{Action: ActionDeny, Value: "observer-cloud staff availability issue*"},
				{Action: ActionDeny, Value: "observer-cloud staff availability cancel*"},
				{Action: ActionDeny, Value: "observer-cloud staff orgs component set*"},
				{Action: ActionDeny, Value: "observer-cloud staff team-allowlist add*"},
				{Action: ActionDeny, Value: "observer-cloud staff team-allowlist remove*"},
				{Action: ActionDeny, Value: "observer-cloud staff end-sessions*"},
				{Action: ActionDeny, Value: "observer-cloud deletions resume*"},
			},
		},
		{
			RuleID: "R-116", Fidelity: FidelityApprox,
			Note: "the org console's sign-in as the leading command; the stored session, the connection flags (--server, --session-file, --token-file), the environment that redirects a verb, and the superbased and package-runner forms stay hook-enforced",
			Entries: []Entry{
				{Action: ActionDeny, Value: "observer org-console login*"},
			},
		},
		{RuleID: "R-166", Fidelity: FidelityNone, Note: "the protected path classes are opt-in node config, and this table is static, so R-166 stays hook-enforced"},
		{RuleID: "A-613", Fidelity: FidelityNone, Note: "evasion tracking is runtime state on the watcher ingest path; anomaly rules never block (§12.2)"},
	}
}

// openCodeUniverse is every bash pattern the table can emit — the
// managed-entry recognition set for permission.bash keys.
func openCodeUniverse() map[string]bool {
	u := map[string]bool{}
	for _, row := range openCodeRows() {
		for _, e := range row.Entries {
			u[e.Value] = true
		}
	}
	return u
}

// applyOpenCode merges want into the opencode.json permission.bash
// map. User keys keep their values AND their order; managed keys the
// policy no longer wants are removed; new managed keys append AFTER
// every existing key (last-match-wins: appended entries take
// precedence — the §13.2 ordering inversion this dialect demands). A
// string-valued permission.bash (a global default such as "ask")
// converts to {"*": <default>, <managed>...}, preserving its meaning
// for non-matching commands. A managed key the user re-pointed at a
// different action is set back (policy floor; recorded in Added).
func applyOpenCode(existing []byte, want []Entry) (ApplyResult, error) {
	root, err := parseJSONObj(existing)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("compile.applyOpenCode: %w", err)
	}
	perm := &jsonObj{}
	if raw, ok := root.get("permission"); ok {
		if perm, err = parseJSONObj(raw); err != nil {
			return ApplyResult{}, fmt.Errorf("compile.applyOpenCode: permission: %w", err)
		}
	}

	bash := &jsonObj{}
	converted := false
	if raw, ok := perm.get("bash"); ok {
		var global string
		if err := json.Unmarshal(raw, &global); err == nil {
			// String form: only convert when we actually have entries
			// to install; an empty want leaves the file untouched.
			if len(want) > 0 {
				gb, _ := json.Marshal(global)
				bash.set("*", gb)
				converted = true
			}
		} else if bash, err = parseJSONObj(raw); err != nil {
			return ApplyResult{}, fmt.Errorf("compile.applyOpenCode: permission.bash: %w", err)
		}
	}

	universe := openCodeUniverse()
	wantAction := map[string]string{}
	order := make([]string, 0, len(want))
	for _, e := range want {
		if _, ok := wantAction[e.Value]; !ok {
			order = append(order, e.Value)
		}
		wantAction[e.Value] = e.Action
	}

	var res ApplyResult
	changed := converted
	for _, key := range bash.keys() {
		if !universe[key] {
			continue
		}
		if _, wanted := wantAction[key]; !wanted {
			var prev string
			if raw, ok := bash.get(key); ok {
				_ = json.Unmarshal(raw, &prev)
			}
			bash.remove(key)
			res.Removed = append(res.Removed, Entry{Action: prev, Value: key})
			changed = true
		}
	}
	for _, key := range order {
		action := wantAction[key]
		if raw, ok := bash.get(key); ok {
			var current string
			if err := json.Unmarshal(raw, &current); err == nil && current == action {
				continue
			}
		}
		ab, _ := json.Marshal(action)
		bash.set(key, ab)
		res.Added = append(res.Added, Entry{Action: action, Value: key})
		changed = true
	}
	if !changed {
		return res, nil
	}
	perm.set("bash", bash.encode(""))
	root.set("permission", perm.encode(""))
	res.Updated = append(root.encode(""), '\n')
	return res, nil
}
