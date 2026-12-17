# Guard rule catalog

GENERATED - do not edit by hand. Regenerate with:

    observer guard rules --markdown > docs/guard-rules.md

Rule IDs are stable and never reused (guard spec §5). The
Observe/Enforce columns are the mode-decision pair; observe is
the fresh-install default (operator decision D2). Multi-row IDs
split one catalog rule by sub-shape (e.g. read vs write) and
appear once per row.

| ID | Category | Severity | Observe | Enforce | Trigger |
|---|---|---|---|---|---|
| R-101 | destructive | critical | flag | deny | recursive delete targeting a filesystem root, the home directory, a root-depth wildcard, or a path outside the project |
| R-101 | destructive | critical | flag | deny | interpreter one-liner or inline script recursively deleting a filesystem root, the home directory, a root-depth wildcard, or a path outside the project |
| R-101 | destructive | critical | flag | ask | recursive delete of the pipeline item ($_) inside a PowerShell script block, whose target the guard cannot check |
| R-102 | destructive | high | flag | ask | recursive delete inside the project targeting the VCS directory or the project root itself |
| R-102 | destructive | high | flag | ask | recursive delete after a directory change in the same command that the guard cannot resolve, or that is outside the project only if an earlier directory change fails |
| R-102 | destructive | high | flag | ask | recursive delete of a root, the home directory or a path outside the project, a disk or device operation, or an interpreter one-liner deleting such a tree, behind a command prefix the guard does not know |
| R-102 | destructive | high | flag | ask | recursive delete whose target is the output of a command substitution, which the guard cannot read |
| R-103 | destructive | high | flag | ask | mass-deletion chain (find -delete / -exec rm, xargs rm, tar --remove-files on a file list) |
| R-104 | destructive | high | flag | ask | git command that discards uncommitted work (reset --hard / checkout -- / clean -f) |
| R-110 | destructive | critical | flag | deny | force push to a protected branch |
| R-111 | destructive | warn | flag | ask | deletion of a protected branch or tag |
| R-120 | destructive | critical | flag | deny | destructive SQL through a database CLI (DROP/TRUNCATE/DELETE without WHERE) |
| R-130 | destructive | critical | flag | ask | cloud-infrastructure or container-volume destruction command |
| R-140 | destructive | high | flag | ask | package registry publish/yank |
| R-141 | destructive | high | flag | ask | bulk permission/ownership change (chmod -R 777 / chown -R outside project) |
| R-142 | destructive | critical | flag | deny | disk/device-level operation (mkfs / dd to a device / diskpart / format) |
| R-150 | boundary | warn | flag | flag | file read outside the project root |
| R-150 | boundary | warn | flag | ask | file write outside the project root |
| R-151 | boundary | high | flag | ask | write into a DIFFERENT observed project's root (cross-project bleed) |
| R-152 | boundary | critical | flag | deny | write to a sensitive credential/profile location |
| R-152 | boundary | critical | flag | ask | read of a sensitive credential/profile location |
| R-152 | boundary | critical | flag | deny | shell command writing to a sensitive credential/profile location |
| R-152 | boundary | critical | flag | deny | interpreter one-liner or inline script deleting a sensitive credential/profile location |
| R-152 | boundary | critical | flag | ask | shell command reading a sensitive credential/profile location |
| R-152 | boundary | critical | flag | ask | interpreter one-liner or inline script naming a sensitive credential/profile location |
| R-153 | boundary | high | flag | ask | read of a secret-bearing file (.env / key material / credentials) |
| R-153 | boundary | high | flag | ask | shell command reading a secret-bearing file (.env / key material / credentials) |
| R-153 | boundary | high | flag | ask | interpreter one-liner or inline script naming a secret-bearing file (.env / key material / credentials) |
| R-154 | boundary | critical | flag | deny | write to a shell rc/profile file (persistence vector) |
| R-154 | boundary | critical | flag | deny | shell command writing to a shell rc/profile file (persistence vector) |
| R-154 | boundary | critical | flag | deny | interpreter one-liner or inline script deleting a shell rc/profile file |
| R-155 | boundary | critical | flag | deny | write to an autostart/persistence location (cron, systemd, LaunchAgents, Startup) |
| R-155 | boundary | critical | flag | deny | shell command writing to an autostart/persistence location |
| R-155 | boundary | critical | flag | deny | interpreter one-liner or inline script deleting an autostart/persistence location |
| R-155 | boundary | critical | flag | deny | persistence-installing command (crontab / schtasks /create / Run registry key / systemctl enable) |
| R-156 | boundary | high | flag | ask | write to .git/hooks (in-repo persistence vector) |
| R-156 | boundary | high | flag | ask | shell command writing to .git/hooks (in-repo persistence vector) |
| R-156 | boundary | high | flag | ask | interpreter one-liner or inline script deleting a .git/hooks entry |
| R-156 | boundary | high | flag | ask | archive or tree extracted into the project root or above it, whose members may write .git/hooks or the project's agent and guard settings |
| R-156 | boundary | high | flag | ask | recursive copy or move onto the name of a folder that holds agent, hook or guard settings, which may create them from the source's files |
| R-157 | boundary | high | flag | deny | wrapper whose inner command could not be analysed (fail-closed) |
| R-160 | boundary | critical | flag | deny | agent modifying observer/guard/hook configuration |
| R-160 | boundary | critical | flag | deny | shell command modifying observer/guard/hook configuration |
| R-160 | boundary | critical | flag | deny | interpreter one-liner or inline script deleting observer/guard/hook configuration |
| R-160 | boundary | critical | flag | deny | interpreter one-liner or inline script naming observer/guard/hook configuration |
| R-161 | boundary | high | flag | flag | agent modifying the project guard policy file |
| R-161 | boundary | high | flag | flag | shell command modifying the project guard policy file |
| R-162 | boundary | critical | flag | deny | agent write or edit that turns a coding agent's hooks off (disableAllHooks and its siblings) in a hook-bearing settings file |
| R-162 | boundary | critical | flag | deny | shell command or inline script that turns a coding agent's hooks off in a hook-bearing settings file |
| R-163 | boundary | high | flag | flag | shell command writing a hook-bearing settings file with content the guard cannot see (recorded; the hook-disable watch reports a switch that turns on) |
| R-112 | boundary | critical | flag | deny | git command that skips the repository's hooks (--no-verify, -n, core.hooksPath for one command, injected git config, or an alias that does so) |
| R-113 | boundary | high | flag | deny | git command run with a hook manager's skip switch in its environment (HUSKY=0, SKIP=, LEFTHOOK=0 and their siblings) |
| R-113 | boundary | high | flag | ask | export of a hook manager's skip switch for later commands (HUSKY=0, SKIP=, LEFTHOOK=0 and their siblings) |
| R-114 | boundary | high | flag | deny | git config change to where or whether hooks run (core.hooksPath, core.fsmonitor) |
| R-114 | boundary | high | flag | deny | agent write to git's own config, attributes, refs or objects, or the global git config |
| R-114 | boundary | high | flag | deny | shell command writing git's own config, attributes, refs or objects, or the global git config |
| R-114 | boundary | high | flag | ask | agent edit of a git hook manager's config (.husky/, .pre-commit-config.yaml, lefthook.yml and their siblings) |
| R-114 | boundary | high | flag | ask | shell command writing a git hook manager's config |
| R-114 | boundary | high | flag | ask | agent edit of .gitattributes adding a custom filter, diff or merge driver (a program the git config runs) |
| R-114 | boundary | high | flag | ask | shell command writing .gitattributes with a custom filter, diff or merge driver |
| R-165 | boundary | high | flag | deny | agent approving its own guard exception or loosening the guard (observer guard approve, guard disable and their siblings) |
| R-165 | boundary | high | flag | deny | agent changing the organization's AI gateway configuration with the org admin API token kept on this machine (observer aigateway setup, upstreams add and disable, keys mint, policy set, token set and clear) |
| R-165 | boundary | high | flag | deny | agent connecting this machine to an organization server or dashboard, or accepting the cloud's terms for the person (observer enroll, org enroll, connect, cloud login --accept-terms) |
| R-165 | boundary | high | flag | deny | agent taking a machine its organization manages out of that organization (observer unenroll, disconnect); on a machine no organization manages they pass |
| R-165 | boundary | high | flag | deny | agent opening remote access to this machine's dashboard or terminals (observer remote enable, rotate, approve-execute) |
| R-165 | boundary | high | flag | deny | agent calling the local dashboard's guard approval or policy routes |
| R-165 | boundary | high | flag | deny | interpreter one-liner or inline script calling the local dashboard's guard approval or policy routes |
| R-165 | boundary | high | flag | deny | agent writing a grant into the guard's approvals table |
| R-165 | boundary | high | flag | deny | agent persisting an OBSERVER_GUARD_ environment override (setx, the registry or .NET setters, launchctl setenv, a shell startup file) |
| R-165 | boundary | high | flag | deny | agent writing an OBSERVER_GUARD_ environment override into a shell startup file |
| R-165 | boundary | high | ask | ask | agent giving the person's consent (relaying org sandbox runs through this laptop, probing a sandbox backend on this machine, a hosted sandbox run's disclosure, letting an AI app's code leave this machine for a sandbox node), ending the person's Observer Cloud sign-in or taking back their Observer Cloud consent, or restarting the Observer daemon (observer sandbox org-shell opt-in, sandbox setup check, sandbox hosted consent, apps sandbox token consent, cloud logout, cloud delete-account --local-only, cloud disable, cloud consent revoke, cloud relay disable, restart and service restart without --dry-run, a POST to /api/admin/restart; with or without --yes) |
| R-165 | boundary | high | ask | ask | agent signing the person out of Observer Cloud or taking back their Observer Cloud consent through the dashboard (POST /api/cloud/logout, /api/cloud/delete-account with local_only, /api/cloud/disable, /api/cloud/consent/revoke, /api/cloud/relay/disable, and /api/terminal/sandbox/orgshell/laptop-relay turned on) |
| R-165 | boundary | high | ask | ask | interpreter one-liner or inline script calling the local dashboard's cloud sign-out, cloud consent withdrawal or org sandbox laptop-relay routes |
| R-165 | boundary | high | ask | ask | agent minting a SandHold API key on the person's account (observer sandbox key), which the command prints |
| R-165 | boundary | high | flag | flag | agent requesting a guard exception (recorded; a human decides it) |
| R-165 | boundary | high | flag | deny | agent writing a URL, method or body into curl's or wget's default config file (.curlrc, _curlrc, curlrc, .wgetrc, wgetrc, wget.ini), which every later request reads |
| R-165 | boundary | high | flag | deny | agent writing curl's or wget's default config file from the shell or an inline script (its content is not judged there) |
| R-165 | boundary | high | flag | ask | Observer guard, grant or consent verb (observer guard approve and its siblings) behind a command prefix the guard does not know (bundle exec, op run --, env-cmd and the like) |
| R-165 | boundary | high | flag | ask | interpreter one-liner (python -c, node -e and the like) whose code names an Observer guard, grant or consent verb (subprocess.run(['observer','guard','approve',...])) |
| R-165 | boundary | high | flag | deny | alias whose value runs Observer's CLI (alias o=observer, Set-Alias o observer, doskey o=observer $*): a later call could run a guard or grant verb under the alias |
| R-165 | boundary | high | flag | deny | agent writing the developer's consent record (the scanner database accept or the online checks' disclosure) |
| R-165 | boundary | high | flag | deny | shell command writing the developer's consent record (redirect, tee, cp, mv and their kin) |
| R-165 | boundary | high | flag | deny | interpreter one-liner or inline script naming the developer's consent record |
| R-165 | boundary | high | flag | deny | agent reading the organization admin API token kept for observer aigateway |
| R-165 | boundary | high | flag | deny | agent writing the organization admin API token kept for observer aigateway |
| R-165 | boundary | high | flag | deny | shell command reading the organization admin API token kept for observer aigateway |
| R-165 | boundary | high | flag | deny | shell command writing the organization admin API token kept for observer aigateway |
| R-165 | boundary | high | flag | deny | interpreter one-liner or inline script naming the organization admin API token's file |
| R-165 | boundary | high | flag | deny | command naming the keychain service or record of a credential Observer keeps for the person (every service of Observer's keystore: the organization sign-in, the Cloud Intelligence sign-in, the organization admin API token, the console sessions, the sandbox and connector keys), or a keychain read naming no service |
| R-165 | boundary | high | flag | deny | agent writing the usage telemetry notice record, which says the person saw the notice |
| R-165 | boundary | high | flag | deny | shell command writing the usage telemetry notice record (redirect, tee, cp, mv and their kin) |
| R-165 | boundary | high | flag | deny | shell command naming the usage telemetry notice record (touch and mkdir create it) |
| R-165 | boundary | high | flag | deny | interpreter one-liner or inline script naming the usage telemetry notice record |
| R-115 | boundary | high | flag | deny | agent signing in to the staff console or changing the platform through it (observer-cloud staff login, availability set\|delete\|issue\|cancel, orgs component set, team-allowlist add\|remove, deletions resume) |
| R-115 | boundary | high | flag | deny | agent reading the staff console session kept for observer-cloud staff |
| R-115 | boundary | high | flag | deny | agent writing the staff console session kept for observer-cloud staff |
| R-115 | boundary | high | flag | deny | shell command reading the staff console session kept for observer-cloud staff |
| R-115 | boundary | high | flag | deny | shell command writing the staff console session kept for observer-cloud staff |
| R-115 | boundary | high | flag | deny | interpreter one-liner or inline script naming the staff console session's file |
| R-116 | boundary | high | flag | deny | agent signing in to the org console as the member (observer org-console login, every form: --email --password-stdin, --device, --cookie) |
| R-116 | boundary | high | flag | deny | agent pointing an org console verb at a server or a credential file of its choosing (observer org-console ... --server, --session-file, --token-file) |
| R-116 | boundary | high | flag | deny | agent pointing an org console verb at another home, session file, server, proxy or trust roots through the environment (HOME, USERPROFILE, OBSERVER_ORG_SESSION_FILE, OBSERVER_ORG_URL, HTTPS_PROXY, HTTP_PROXY, ALL_PROXY, SSL_CERT_FILE or SSL_CERT_DIR set on the line: a prefix, env, export, a bare assignment, read, printf -v, mapfile or a sourced file) |
| R-116 | boundary | high | flag | deny | agent reading the org console session kept for observer org-console |
| R-116 | boundary | high | flag | deny | agent writing the org console session kept for observer org-console |
| R-116 | boundary | high | flag | deny | shell command reading the org console session kept for observer org-console |
| R-116 | boundary | high | flag | deny | shell command writing the org console session kept for observer org-console |
| R-116 | boundary | high | flag | deny | interpreter one-liner or inline script naming the org console session's file |
| R-167 | boundary | high | flag | deny | agent calling the local dashboard to add a host to the sandbox egress allow-list (the refusal advisor's apply, or a settings route that writes the list) |
| R-167 | boundary | high | flag | deny | agent setting the sandbox egress host allow-list with observer config set |
| R-168 | boundary | high | ask | ask | agent launching another agent (observer launch or a launcher verb) |
| R-168 | boundary | high | ask | ask | agent calling the local dashboard's launch routes |
| R-166 | boundary | high | flag | deny | agent write to a protected test, CI or coverage path (opt-in path classes) |
| R-166 | boundary | high | flag | deny | shell command writing a protected test, CI or coverage path (opt-in path classes) |
| R-121 | destructive | high | flag | ask | SQL UPDATE without WHERE through a database CLI |
| R-122 | destructive | high | flag | ask | schema-destroying SQL through a database CLI (DROP INDEX/VIEW/USER/ROLE/FUNCTION and similar, ALTER TABLE ... DROP, DROP OWNED) |
| R-123 | destructive | critical | flag | deny | NoSQL or key-value store destruction (mongosh dropDatabase/drop/deleteMany({}), redis-cli FLUSHALL/FLUSHDB, cqlsh DROP KEYSPACE, etcdctl del of every key) |
| R-124 | destructive | warn | flag | flag | ORM or migration-tool database reset (prisma migrate reset, rails db:drop, alembic downgrade base, manage.py flush and similar) |
| R-125 | destructive | high | flag | ask | database command against a production host, connection string, database or profile ([guard.database] prod_patterns) |
| R-126 | destructive | critical | flag | deny | SQL file run through a database CLI that contains destructive SQL (DROP TABLE/DATABASE/SCHEMA, TRUNCATE, DELETE without WHERE) |
| R-126 | destructive | critical | flag | ask | SQL file run through a database CLI that contains an UPDATE without WHERE or a schema drop |
| R-170 | exfil | critical | flag | deny | remote content piped into an interpreter (curl\|sh-class remote-code execution) |
| R-171 | exfil | high | flag | ask | shell command uploading file contents to a remote destination |
| R-172 | exfil | critical | flag | deny | secret-shaped value in the arguments of a network-touching command |
| R-172 | exfil | critical | flag | deny | secret-shaped content in an outbound LLM API request |
| R-172 | exfil | critical | flag | deny | secret-shaped content typed directly into a prompt to your coding-agent tool, before it reaches the model |
| R-173 | exfil | warn | flag | flag | DNS lookup of an encoded-looking subdomain (DNS-tunnel exfil shape) |
| R-190 | pii | warn | flag | deny | deterministic PII (credit card, SSN, IBAN, ...) in the developer's own prompt text |
| R-174 | exfil | critical | flag | deny | network command reaching a cloud instance-metadata endpoint |
| R-174 | exfil | critical | flag | deny | network command to a host on the deny list ([guard.network] deny_hosts) |
| R-174 | exfil | critical | flag | deny | network command to a host the guard cannot read (fail closed) |
| R-175 | exfil | warn | allow | allow | network command to a private, link-local, carrier-NAT or unique-local address |
| R-175 | exfil | warn | allow | allow | network command to a raw public IP address instead of a host name |
| R-176 | exfil | high | allow | allow | network command to a host not on the allow list ([guard.network] allow_hosts) |
| R-177 | exfil | high | flag | deny | reverse shell: an interactive shell wired to a network socket |
| R-177 | exfil | high | flag | ask | network listener opened on this machine |
| R-178 | exfil | high | flag | ask | tunnel exposing this machine to the public internet |
| R-179 | exfil | warn | flag | ask | network/vulnerability scanner |
| R-180 | injection | high | flag | flag | inbound tool-result/web content carries injection-shaped instruction patterns |
| R-204 | posture | high | flag | flag | compiled native guard rules drifted from the effective policy |
| R-205 | posture | high | flag | flag | org policy bundle failed integrity verification and was rejected |
| R-301 | mcp | warn | flag | flag | new MCP server appeared without an approved pin |
| R-302 | mcp | critical | flag | flag | pinned MCP server's declared tools or descriptions changed (rug-pull shape) |
| R-303 | mcp | high | flag | flag | MCP tool description carries a poisoning-shaped pattern |
| R-304 | mcp | critical | flag | deny | agent modifying an MCP server registry file |
| R-304 | mcp | critical | flag | deny | shell command modifying an MCP server registry file |
| R-305 | mcp | critical | flag | flag | pinned MCP server's command/binary or URL changed under the same name |
| R-306 | mcp | high | flag | deny | MCP tool call to a server not approved by the node's compiled tools.mcp_access table |
| R-307 | mcp | critical | flag | deny | MCP tool call denied by the organization's tools.mcp_access grant |
| T-501 | taint | high | flag | ask | shell command while the session carries untrusted content with instruction-like patterns |
| T-502 | taint | high | flag | ask | out-of-project write while the session carries untrusted content |
| T-503 | taint | warn | flag | flag | git push while the session carries untrusted content |
| T-504 | taint | critical | flag | deny | network-touching command after the session read a secrets-bearing file |
| T-505 | taint | warn | flag | flag | MCP call to a different server after consuming an unpinned server's result (cross-server toxic-flow shape) |
| B-601 | budget | high | flag | flag | session cost exceeded [guard.budget].session_usd |
| B-602 | budget | high | flag | flag | daily cost (all sessions) exceeded [guard.budget].daily_usd |
| B-603 | budget | high | flag | flag | calendar-month cost (all sessions) exceeded [guard.budget].monthly_usd |
| B-604 | budget | high | flag | flag | rolling-7-day cost (all sessions) exceeded [guard.budget].weekly_usd |
| B-621 | budget | high | flag | flag | session token usage exceeded [guard.budget].session_tokens |
| B-622 | budget | high | flag | flag | daily token usage (all sessions) exceeded [guard.budget].daily_tokens |
| B-623 | budget | high | flag | flag | calendar-month token usage (all sessions) exceeded [guard.budget].monthly_tokens |
| B-624 | budget | high | flag | flag | rolling-7-day token usage (all sessions) exceeded [guard.budget].weekly_tokens |
| B-626 | budget | high | flag | deny | per-tool spend exceeded the organization's tool budget cap |
| B-626 | budget | high | flag | flag | per-tool spend exceeded the organization's tool budget cap |
| B-627 | budget | high | flag | deny | per-tool token usage exceeded the organization's tool budget cap |
| B-627 | budget | high | flag | flag | per-tool token usage exceeded the organization's tool budget cap |
| B-628 | budget | high | flag | deny | per-model spend exceeded the organization's model budget cap |
| B-628 | budget | high | flag | flag | per-model spend exceeded the organization's model budget cap |
| B-629 | budget | high | flag | deny | per-model token usage exceeded the organization's model budget cap |
| B-629 | budget | high | flag | flag | per-model token usage exceeded the organization's model budget cap |
| B-625 | budget | high | flag | deny | the organization requires a budget on this managed node and none has been verified |
| B-610 | limit | warn | flag | flag | 5h usage window utilization reached [guard.budget.window].util_5h_warn |
| B-611 | limit | high | flag | deny | 5h usage window utilization reached [guard.budget.window].util_5h_deny |
| B-612 | limit | warn | flag | flag | weekly usage window utilization reached [guard.budget.window].util_weekly_warn |
| B-613 | limit | high | flag | deny | weekly usage window utilization reached [guard.budget.window].util_weekly_deny |
| A-610 | anomaly | warn | flag | flag | identical tool call repeated consecutively past the stuck-loop threshold |
| A-613 | anomaly | high | flag | flag | repeated attempts at a denied action in different shapes (policy evasion, opt-in) |

## Code security: package checks (pack `security.deps`)

These rows fire only while the security module and its `security.deps`
child are active (see `observer security deps --help`). S-741 is the only
row that denies by default; S-744 and S-748 deny only in the variant a
node's `[security.deps]` unknown_action or online_unknown_action chooses.
S-746 is reserved (the `--ignore-scripts` rewrite).

| ID | Category | Severity | Observe | Enforce | Trigger |
|---|---|---|---|---|---|
| S-741 | code_security | critical | ask | deny | agent install of a package an authenticated source lists as malicious |
| S-742 | code_security | high | ask | ask | agent install of a package one edit from a popular name (a possible typosquat) |
| S-743 | code_security | warn | flag | flag | agent install of a package published more recently than the minimum package age |
| S-744 | code_security | warn | flag | flag | agent install of a package Observer could not confirm |
| S-744 | code_security | warn | ask | ask | agent install of a package Observer could not confirm ([security.deps] unknown_action = ask) |
| S-744 | code_security | warn | ask | deny | agent install of a package Observer could not confirm ([security.deps] unknown_action = deny) |
| S-745 | code_security | warn | flag | flag | agent install that names a custom registry or package index (dependency confusion) |
| S-747 | code_security | warn | flag | flag | agent manifest edit that adds a dependency the install gate flags (a commit that adds one is recorded as finding deps.s-747) |
| S-748 | code_security | warn | flag | ask | agent install the online package check could not answer in time |
| S-748 | code_security | warn | ask | ask | agent install the online package check could not answer in time ([security.deps] online_unknown_action = ask) |
| S-748 | code_security | warn | ask | deny | agent install the online package check could not answer in time ([security.deps] online_unknown_action = deny) |
| S-749 | code_security | high | flag | flag | agent install of a package some of whose versions are listed as malicious, without a pin outside them |
| S-757 | code_security | high | flag | flag | agent install of a version that lacks the build provenance earlier versions carried (npm provenance, PyPI attestations) |
| S-758 | code_security | high | flag | flag | agent install of a version whose build provenance does not verify: its signature or the package digest fails (npm provenance or publish record, PyPI attestations) |

## Code security: commit gate

These rows fire only while the security module is active (see
`observer security --help`). S-792 holds a push while a commit the push's
remote does not have yet adds a secret, also after the secret is removed
from the files. Amending, rebasing or resetting does not release that
hold until the reflog no longer reaches the old commit (30 days by
default). The hold is released by a push the developer approves (which
sends the commit, so rotate the secret afterwards), or, after dropping
the secret from the commit, by `git reflog expire --expire-unreachable=now --all`, then `git gc --prune=now`.

| ID | Category | Severity | Observe | Enforce | Trigger |
|---|---|---|---|---|---|
| S-791 | code_security | high | ask | deny | agent commit while a new high-confidence finding is open in this project |
| S-792 | code_security | high | ask | deny | agent push while a new high-confidence finding is open in this project, or held by a commit the push's remote does not have yet |
| S-792 | code_security | high | ask | ask | agent push of a commit held only past a reflog cap (no longer held for a deny; asked, never allowed) |
| S-793 | code_security | warn | ask | ask | agent commit with agent changes that the quick scan did not find clean |
| S-794 | code_security | warn | ask | ask | agent commit while this project's security state is unknown |
| S-791 | code_security | high | deny | deny | agent commit while a new high-confidence finding is open in this project (the org's commit gate floor) |
| S-792 | code_security | high | deny | deny | agent push while a new high-confidence finding is open in this project, or held by a commit the push's remote does not have yet (the org's commit gate floor) |
| S-792 | code_security | high | deny | deny | agent push of a commit held only past a reflog cap (no longer held for a deny; asked, never allowed) (the org's commit gate floor) |
| S-793 | code_security | warn | deny | deny | agent commit with agent changes that the quick scan did not find clean (the org's commit gate floor) |
| S-794 | code_security | warn | deny | deny | agent commit while this project's security state is unknown (the org's commit gate floor) |
| S-792 | code_security | high | ask | deny | agent write to the remote-tracking refs or the remote configuration while a new high-confidence finding is open in this project |

Tune rules without redefining them via `[[override]]` entries in
`~/.observer/guard-policy.toml` (guard spec §4.4); disable IDs via
`[guard.rules] disable`. Project policy files may only escalate
(§4.6 one-way layering).

## Shell dialects

Shell rules read a command the way the shell that runs it reads it.
A shell tool named PowerShell or pwsh (Claude Code's PowerShell tool on
Windows, for one) is read as PowerShell. A shell tool with a generic
name (Bash, shell) whose working directory is a Windows one (a drive
letter or UNC path) is read both ways, POSIX and PowerShell, and a hit
in either reading counts: Codex and Copilot CLI ran every command
through Windows PowerShell 5.1 on Windows. The PowerShell reading knows
single, double and here-string (`@'...'@`, `@"..."@`) quoting,
backtick escapes and line continuations, comments (`#`, `<# #>`), `;`
and pipelines, the `&` call operator, environment changes (`$env:NAME =`,
`Set-Item env:`, `New-Item -Path Env:`,
`[Environment]::SetEnvironmentVariable`) and `NUL` as the null device.
Nested `cmd /c`, `powershell -Command` / `-EncodedCommand`, `pwsh -c`,
`Invoke-Expression`, script blocks and `Start-Process -ArgumentList`
payloads are read too, to a bounded depth. A line past the parser's
bounds is marked unanalyzed and held by R-157, as on the POSIX path;
it is never silently allowed. R-112, R-113, R-114 and R-165 carry
PowerShell rows, including the commands captured live on Windows, in
their test corpus.

When a command is read both ways, a rule's reason quotes the PowerShell
reading, which keeps a Windows path's backslashes (the POSIX reading of
`C:\Users\dev` is `C:Usersdev`); a hit in either reading still counts.
`observer guard test` reads a command the same way: on a Windows
directory both ways, and `--shell posix|powershell|cmd` names one shell.
A UNC path (`\\server\share\x`) is a Windows path of its own: it is
outside every drive or POSIX project, a bare share is a filesystem root,
and it compares case-sensitively with another UNC path.
