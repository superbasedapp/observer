# Privacy

SuperBased Observer is **a local Go binary that stores what it captures
on your machine** until you connect it to a dashboard. It needs no
account. It never sends your session content (prompts, code, responses,
file contents) without your explicit consent. On a machine not signed
in to SuperBased Cloud, usage telemetry is on by default: after a
one-time notice it sends content-free counts, sizes and timings (never
text, code or file paths) to cloud.superbased.app about every 15
minutes. A machine signed in to SuperBased Cloud sends it only after you
consent, through the same consent step as cloud intelligence. `observer
telemetry consent off` (or the switch in Settings, Account, or
`OBSERVER_TELEMETRY=off`) turns it off; where the telemetry server
offers it, you can link your machines and see their usage there. It sends no
crash reports. By default observer also makes a few small requests of
its own that carry none of your data; every default request is listed
under "When observer DOES make a network call" below. If you sign in
and connect a machine, it sends its activity to the personal dashboard
or team you approve, as described below and in the full product privacy
policy at https://superbased.app/privacy (policy version 5). The binary
you install from npm is the same binary published with SLSA provenance
to the public GitHub release: what you install is what runs.

This document spells out exactly what observer touches and what it
never touches.

## TL;DR

- **Local until you connect.** Observer's database, logs, and stash
  live under `~/.observer/` (per-user, per-platform). None of it leaves
  your machine unless **you** connect the machine to a dashboard or
  turn on a feature that sends it; usage telemetry (below) is computed
  from it and carries counts only.
- **Default requests carry none of your data.** Observer downloads the
  public price list (daily) and package-check lists (every 6 hours)
  from superbased.app, checks public package names with OSV and the
  package registries after showing you a notice first, and sends an
  empty `HEAD` request to chatgpt.com and api.openai.com when its proxy
  starts. Each has an off switch (table below).
- **Signing in sends your account details only.** Connecting a machine
  starts sending only after you approve it on a page at
  cloud.superbased.app, and only activity from then on.
- **Personal dashboard = Summary only; team = Full detail.** A personal
  dashboard receives tools, models, times, token counts and cost, with
  paths and project names as unsalted SHA-256 hashes. A team receives
  prompts, responses and file paths too, and the team's admins can
  read them.
- **Usage telemetry is on by default unless you are signed in.**
  Observer sends content-free usage counts: event names, counts, sizes
  and timings, such as sessions and how long they ran, tool-use counts,
  token totals by model, error classes, and the app version and OS. At
  this default level it never sends prompt or output text, code, file
  contents, file paths, project names or commands. It sends a batch
  about every 15 minutes while it runs, to cloud.superbased.app (or to a
  telemetry server your organization runs, once you register with it),
  under an install id derived from a random key made on your machine, which
  needs no account. If you are
  signed in to SuperBased Cloud, it is off until you agree to it in the
  same consent flow as the other Cloud features (`observer telemetry
  consent baseline`, or the switch in Settings, Account); the default
  never sends for a signed-in user. The install id is not stored with
  your name or email address, and it comes from a key this machine makes
  only for usage telemetry, so it shares no identifier with a SuperBased
  Cloud sign-in on the same machine. A machine that sent usage telemetry
  with 1.49.1 moves to the new key in 1.49.2, and deletes the record its
  earlier key made on the server the next time telemetry runs or when
  you run `observer telemetry delete --yes`. Before the first batch, on a new
  install and on an upgraded one, Observer shows a one-time notice (in
  the terminal that starts it, in the dashboard, or in VS Code) and
  records that it was shown; nothing is sent until it has. When the
  notice changes, as it does in 1.49.2, it is shown and recorded again
  before anything more is sent. Where the
  telemetry server offers it, you can see your machines' usage there:
  copy the link code from one machine (`observer telemetry link new`, or
  Settings, Account in the dashboard) and paste it on the others
  (`observer telemetry link join`) to see and compare them from any
  device. The code only shows these counts and lets machines join; it
  cannot change or delete anything. Where the server offers it, you can
  also see everything this machine sent, and only that, on the server's
  own page: `observer
  telemetry view-token create` (or **Open my telemetry** in Settings,
  Account) makes a read-only view token that expires and can be revoked.
  To turn it off, use the switch in Settings, Account, run `observer
  telemetry consent off`, start Observer with `OBSERVER_TELEMETRY=off`,
  or set `enabled = false` under `[telemetry]` in
  `~/.observer/config.toml` and restart. An organization's policy cannot
  turn it on or change it. `observer telemetry data` shows what the
  server holds, and `observer telemetry delete --yes` deletes it. This
  is the `baseline` level, one of four (`off`, `baseline`, `enrichment`,
  `deep`), under a published contract that refuses every other field;
  `enrichment` and `deep` are never on without your own consent.
  Seeing, deleting or turning off your usage telemetry never creates a
  record on the server. The telemetry server can lower the level or
  pause sending: Observer asks it again each time it would send,
  resumes on its own, and Settings, Account and `observer telemetry
  show` say which state it is in. Events that were ready to send when
  the server paused or lowered the level are dropped, never sent, and
  counted there. A telemetry server address you set
  yourself must use https (plain http only on this machine).
  Releases up to and including 1.49.0 sent no usage telemetry. No crash
  reports are sent. The opt-in anonymous monthly totals command
  (`observer aggregate`) was removed in v1.49.1, and the server that
  received the totals was taken down on 10 December 2026.
- **No accounts required.** You can run observer offline, behind an
  air-gap, without ever signing in to anything.

## What observer stores locally

| Data | Where | What's in it |
|---|---|---|
| SQLite database | `~/.observer/observer.db` | Normalized session metadata: tool/model/timestamps, token counts, costs, file-path lists, command excerpts, conversation summaries. No raw prompt bodies, no file contents. |
| Operational logs | `~/.observer/logs/` | Start/stop, watcher errors, retention sweeps. No request bodies, no API keys. |
| Stash blobs | `~/.observer/stash/<sha256>` | Content-addressed blobs ONLY when the proxy's stash compressor is on (off by default for Claude Code). These are tool-result bodies your AI client already has copies of. |
| Compression artifacts | DB only | Per-event compression decisions, savings estimates. No content. |

You can inspect everything with standard SQLite tools:

```bash
sqlite3 ~/.observer/observer.db '.schema'
sqlite3 ~/.observer/observer.db 'SELECT * FROM actions LIMIT 5'
```

Delete it all at any time:

```bash
rm -rf ~/.observer/   # full removal, no traces elsewhere on your system
```

## What observer reads

Observer's watcher and hook handler read session logs your AI clients
already write to disk:

- `~/.claude/projects/**` (Claude Code)
- `~/.codex/sessions/**` (Codex)
- `~/.cursor/chats/**` + Cursor's `state.vscdb` (Cursor)
- `~/.copilot/{session-state,logs}/**` (Copilot CLI)
- VS Code's per-extension state for Copilot / Cline / OpenClaw / Pi / etc.
- Antigravity's per-session protobuf records (Google Antigravity)

These files exist whether observer is installed or not. Observer
parses them and writes normalized records into its own SQLite
database; it does not delete, modify, or upload the originals.

## What observer NEVER stores

Per the project's design spec (`superbased-final-spec-v2.md`):

- **File contents.** Only file paths and modification timestamps.
- **Raw command outputs.** Only the command line, exit code, and a
  short scrubbed excerpt.
- **Raw prompt bodies.** Only token counts and a per-message hash.
  Conversation summaries are stored only when message-summary is
  explicitly enabled.
- **Credentials.** The scrubber (`internal/scrub/`) removes API keys,
  bearer tokens, password forms, and known-secret regexes before
  any persistence.

## When observer DOES make a network call

These are the main code paths in the binary that touch the network.
The first four run by default and carry none of your data; usage
telemetry (the last row) is on by default too on a machine not signed in
to SuperBased Cloud, after a one-time notice, and carries content-free
counters only. The others need an explicit choice. Run `observer
privacy` for a list derived from your loaded config.

| Feature | When it talks to the network | What it sends | How it is enabled |
|---|---|---|---|
| **Pricing feed** | Once every 24 hours on a machine not connected to a dashboard or team server (a connected machine gets prices from it instead) | A plain `GET` of the public, signed model price list from superbased.app; none of your data | On by default; turn off with `[pricing.feed] enabled = false` |
| **Package-check lists** | Every 6 hours | A plain `GET` of the signed malicious-package and popular-name lists from superbased.app; none of your data | On by default; turn off with `[security.deps] index_download = false` |
| **Online package checks** | When an AI agent installs a package, and for the packages your projects use, only after the first-run notice is acknowledged on the dashboard or CLI | The package's ecosystem, public name and version to `api.osv.dev` and its public registry (npm, PyPI, Go proxy, crates.io, RubyGems); never paths, repo names or private package names | On by default after the notice; turn off with `[security.deps] online = false` |
| **TLS warm-up** | When the proxy starts | One empty `HEAD` request each to `[proxy].prewarm_targets` (default chatgpt.com and api.openai.com); no body, no key, none of your data | On by default; turn off with `[proxy] prewarm_targets = []` |
| **OSV databases** | Every 6 hours, only after the one-time accept | Download of the public OSV databases from superbased.app, falling back to Google's OSV bucket | `observer security scan db accept` or the Code security page |
| **Package lookup** | Only after its own consent | Requests for blocks of advisory data by a short hash of each package name, from `shards.superbased.app` | `observer security lookup mode` or the Privacy page |
| **API proxy** | When your AI client points `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` at observer | **Your** API request, forwarded byte-identically to the upstream provider you chose (api.anthropic.com, chatgpt.com, openai.com, …) | `observer init --claude-code/--codex/--cursor` (writes the env-var hint into the AI client's config) |
| **Message summary** | If `[messagesummary] enabled = true` | A subset of your conversation, to the LLM endpoint **you** configure (`base_url`, `model`, `api_key`) | TOML config; you provide the endpoint and key |
| **Sign-in and connect** | When you run `observer connect`, click Sign in, or install with `--connect` | To cloud.superbased.app: your account sign-in, and for the approval page this machine's name, OS, processor type, observer version, a public key it made, and the team name you typed | Your action; nothing about sessions is sent until you approve the machine |
| **Connected machine** | After you approve the machine on the approval page | To your personal dashboard (summary only) or your team (full detail), see "Personal and team dashboards we host" below | `observer connect`; stop with `observer unenroll` |
| **Your own team server** | If this machine was connected to a server your company runs | To that server; see "Servers you host yourself" below | `observer connect <server>` |
| **SandHold sandboxes (beta)** | Only after you connect this machine to a SandHold node (`observer sandbox connect <node-url>` or the Terminals > Sandboxes card; there is no default node), and only for a sandboxed New Terminal launch that chooses the `sandhold` row you listed in `[terminal.sandbox].backends` | To **that node** only: the sign-in code exchange and its key; then, per run, the workspace files you consented to (listed before the first upload), the in-box observer binary and, when the key custody you chose puts it in the box, the model key; transcripts come back to this machine. The key rides in a header, never a URL, and goes only to the node that issued it. With `observer sandbox connect --org` (an enrolled member) no key is kept: your enrolment credential goes only to your organization's Agent Access (the issuer its signed policy names, or your organization's server), which returns a 5-minute token for that node alone, sent only to the node; the node also reports each box's network, which is checked and not stored | Your action; off in every distro; `observer sandbox disconnect` revokes the key and removes it (an org connection has no key: its record is removed) |
| **SandHold profiles and secrets (beta)** | Only when you list, read, save, duplicate or delete a profile, or set or delete a secret, with `observer sandbox profiles` / `observer sandbox secrets` or the SandHold card's Profiles and secrets section, on a machine connected to a SandHold node | To **that node** only, over the connection you already made: the profile you save (its isolation, network, packages, secret names, size, working folder, variables and setup command) and a secret's name, hosts and value. The value is sent once, in that request, and is never shown, logged or kept on this machine; the node never returns it. Nothing about profiles or secrets is stored here or sent to your organization by Observer | Your action; an AI agent is refused; nothing is sent until you run one of these |
| **SandHold advisor and plan (beta)** | Only on a machine connected to a SandHold node: the advisor when you press its buttons on Terminals > Sandboxes; the plan at connect, when you press Refresh or "Read where your account stands", and, once you read it that way on a connection with a key, again while that tab is open (on show, on focus, every 5 minutes, and after a refused launch); never on its own for a connection through your organization (Observer refuses such a read before it asks your organization for a token) | To **that node** only: a request for the node's three questions (`GET /v1/advise`), then your answers (`POST /v1/advise`): what will run, how much you trust the code, and the package sources and hosts you picked; and a read of where your account stands (`GET /v1/offer`). No session data, no files. The key (or, through your organization, the 5-minute token) goes from the daemon in a header only and never reaches the browser; https only (plain http for localhost only), no redirect is followed. Money is shown as your SuperBased usage credits, never as a SandHold price | Your connection; off in every distro; `observer sandbox disconnect` stops it |
| **Open in SandHold (beta)** | Only when you press Open in SandHold on the SandHold card (Terminals > Settings > Sandboxes) or run `observer sandbox open`, and only to the SandHold node you connected (or `SANDHOLD_URL`) | One request for a portal sign-in link (`POST /v1/portal/handoff`) with the connection this machine has (the key it keeps, your organization's short-lived token, or `SANDHOLD_API_KEY`): the portal page to land on and what this machine calls itself ("Observer on <hostname>"). No session data, no files. The node answers with a link that signs you in to its portal once, within 60 seconds; its code is in the URL fragment, never in a query string. Only that link reaches the browser, never the key or a token. https only (plain http for localhost only), no redirect is followed | Your click or command; the daemon refuses an open an AI agent's process sends, and guard rule R-165 denies the route and the verb to an agent |
| **Sandboxes for your AI apps (beta)** | Only after you turn on the `apps.sandbox` component and a backend that can hold app boxes (today a SandHold node you connected), mint an app token for an app (`observer apps sandbox token mint` or the App sandbox tokens card), and agree that its files and code leave this machine for that node; then only when that app asks | To **that node** only: the files and code the app sends and what its commands write; output comes back to the app. This machine's node key never reaches the app. The token is kept only as a hash. On a connection through your organization, as for a SandHold terminal, no key is kept: your enrolment credential goes only to your organization's Agent Access, which returns a 5-minute token for that node alone, sent only to the node. Each app request, and each of this machine's own deletes of an app's boxes, gets its own token, reused for that request's calls to the node. Your organization's SandHold policy applies: its host list is the most a box on the internet can reach | Your action per app; off in every distro; `observer apps sandbox token revoke` stops the app's token at once and deletes its boxes within seconds |
| **Box assessment and model review (beta)** | Only after you turn on `[security.assessments] box_enabled` (off by default) and connect a hosted sandbox, and then only when a person presses Start in Code security's box assessment dialog or runs `observer security assess box ...` and ticks the consent (an AI agent cannot start a run or give the consent: an agent's launch is held until you confirm it). It talks only to the sandbox node you connected (for SandHold, or the address in `SANDHOLD_URL`). Nothing of the project is sent to it until a person presses Start and ticks the consent. While a run is being planned, for a plan with the tests, the app scan, a repository fetch or the model review, the dashboard reads the names, sizes and hosts of that account's profiles and the names and hosts of its secrets from the node (no project file is sent and no secret value is read) | To the **sandbox provider the plan names**, as the plan lists it before anything is sent: a copy of the one project, or the one folder of it, you chose (file count and bytes shown first; no `.git` folder, no credential-shaped file, no links, nothing your ignore rules exclude), or a repository fetched in a box at one commit. The plan says which boxes the steps you picked make, and a box is deleted when the run ends. **The scan box has no network** and holds the files, the pinned scanners and Observer's signed rule pack (for the optional Dependencies step, this machine's own copy of the public vulnerability data of the ecosystems the project's dependency files name goes in; nothing is fetched in the box). **The run box executes the project's own code** (its tests, and for the app scan the app itself, which the scanner is then pointed at): it has a network that reaches only the hosts its profile and the plan list. A box's network and isolation are read back before any file is sent, and a box that reaches more than the plan asked for is deleted first. The findings come back to this machine and are written to the project's run folder; the provider holds the copy until the box is deleted, and a box the sandbox does not report deleted is listed under leftovers. If you add the optional model review and tick that the files go to its provider, a separate review box sends a request to that provider's host (NVIDIA, Mistral, OpenAI, OpenRouter or OpenCode Zen, whichever you chose; sent once more if the host names the request shape it takes) with at most 60 files and 160 KiB of text: files the secrets detectors flag are left out and secret-shaped values are replaced first. The provider's key is a SandHold secret you bound to that host: the box holds a placeholder and the node puts the real key in for that host only; Observer never reads or stores the value. The provider sees those files, and the model's answer comes back as text that is kept in the run's report, labelled as the model's opinion. When the provider's host refuses the request, a short excerpt (about 300 characters) of its error message is kept in the run's record and report so the refusal says why; text that looks like a key is removed from it first. Besides their strict lists, the boxes may reach a few extra hosts where they apply, named in the plan and the report: proxy.golang.org and sum.golang.org when a Go project's tests fetch modules (those hosts learn which modules the project uses), and gitlab.com or bitbucket.org to fetch a repository there. You can leave them out of one run (the plan's tick or `--no-extra-hosts`) or every run (Settings, Code security) | Your action; off by default (`box_enabled = false`). The steps and the model you pick, the tick for running the project's own code, the tick for the model review (off by default, needed every run), and the profile and secret you create yourself (the guard denies an agent making the review profile). The report (`report.md`, and `findings.sarif` when there are findings or the assessment is incomplete) is written to the project's `.observer/assessments/`; for a repository run it lists the same names. Beside Observer's database this machine also keeps, for the last 100 runs, a record of each run (counts, closed reasons, what the sandbox described each box as, the boxes' read-back network and isolation, and the model host's refusal excerpt, the same one, at most 300 characters, and for a fetched repository the names, spelled out, of the files that could not be unpacked, each with its reason, as a list bounded in size) and a checkpoint of what each step returned (findings with their places and messages, the last lines the tests or the app printed, and for the model review its answer and the names of the files it was shown; never the project's files) |
| **AI summaries, daily totals, community benchmarking** | After sign-in and each feature's own consent | See "AI summaries and other uploads" below | `observer cloud enable`, `observer cloud consent grant` |
| **SandHold connect** | When you press Connect or Disconnect on the dashboard's Terminals > Sandboxes tab, or run `observer sandbox connect [<node-url>]` or `observer sandbox disconnect`, and only to the SandHold node you named (with none named, `SANDHOLD_URL` or the saved connection's node; there is no default node); the dashboard's Sandboxes panel calls the connected node again only when you press its Refresh | Before signing in, with no key: the node's sign-up facts and free offer (`/app/api/signup`). The sign-in request (what this machine calls itself, "Observer on <hostname>"), then with the key the node gave: who the key belongs to (`/v1/whoami`), which isolation the node offers (`/v1/targets`), the account's plan (`/v1/offer`), and revoking the key (`DELETE /v1/keys/{id}`). No session data, no files. https only (plain http for localhost only), no redirect is followed, and the key is sent only to the node that issued it | Your click or command (the daemon refuses a Connect an AI agent's process sends); the key goes from the node into this machine's keychain, never to the browser, and is kept until you disconnect |
| **SandHold advisor** | When you press the advisor's button on the dashboard's Terminals > Sandboxes tab, and only to the SandHold node you connected (or `SANDHOLD_URL`) | A request for the node's three questions (`GET /v1/advise`), then your answers (`POST /v1/advise`): what will run, how much you trust the code, and the package sources and hosts you picked. No session data, no files. The key goes from the daemon in a header only and never reaches the browser; https only (plain http for localhost only), no redirect is followed | Your click |
| **Open in SandHold** | When you press Open in SandHold on the dashboard's Terminals > Sandboxes tab, or run `observer sandbox open`, and only to the SandHold node you connected (or `SANDHOLD_URL`) | One request for a portal sign-in link (`POST /v1/portal/handoff`) with the connection this machine has (an org member's short-lived token from the org, or the key Observer keeps, or `SANDHOLD_API_KEY`): the portal page to land on and what this machine calls itself ("Observer on <hostname>"). No session data, no files. The node answers with a link that signs you in to its portal once, within a minute; only that link reaches the browser (the new tab), never the key or a token, and only when it points at that node's own portal. https only (plain http for localhost only), no redirect is followed | Your click or command (the daemon refuses an open an AI agent's process sends, and the guard denies it) |
| **SandHold sandboxed run** | When you launch a sandboxed terminal on the `sandhold` backend (listed in `[terminal.sandbox].backends`, chosen by name, after the one-time consent), and only to the node you connected (or `SANDHOLD_URL`) | Creating, reading and deleting the run's sandbox; the workspace files you consented to, the in-box observer and the agent's launch settings written into it (your model key only when you chose to put it in the box); the agent's commands and terminal; the transcripts and diff read back at checkpoints and at the end. The key goes in a header only, never in an address; https and wss only (plain http for localhost only), and no redirect is followed | The consent you gave once for that node; a leftover sandbox is deleted only when you confirm it |
| **SandHold profiles** | When you open the Profiles section of the dashboard's Terminals > Sandboxes tab or the New Terminal dialog's SandHold profile picker, save, duplicate or delete a profile there, or run `observer sandbox profiles ...`, and only to the SandHold node you connected (or `SANDHOLD_URL`) | Reading the account's profiles (`GET /v1/profiles`) and, on your save, the profile you wrote: its name, description, isolation, network hosts, Debian package names, secret names (never a secret's value; Observer never sees one), size, working folder, plain variables and setup command (`PUT`/`DELETE /v1/profiles/{name}`, with the version you read so a change made elsewhere is never overwritten). No session data, no files. The key or org token goes from the daemon in a header only and never reaches the browser; https only (plain http for localhost only), no redirect is followed | Your click or command (the daemon refuses a profile change an AI agent's process sends, and the guard denies it; an agent may still start a sandbox from an existing profile). Observer keeps only the default profile's name (`[terminal.sandbox.hosted.sandhold].template`) |
| **SandHold org secrets** | When you open the Profiles section's editor (it lists the org's secrets) or run `observer sandbox secrets ...`, and only to the SandHold node you connected | Reading the org's secrets' names, hosts and whether each is bound (`GET /v1/secrets`), never a value. On `observer sandbox secrets set`, the value you type at the hidden prompt or pipe in, with the hosts you name (`PUT /v1/secrets/{name}`): it goes straight to the node over https and Observer does not keep, log or show it. `rm` sends the name (`DELETE`) | Your command (the guard denies `sandbox secrets set` and `rm` to an AI agent). Nothing is kept |
| **Usage telemetry** | On by default at the content-free `baseline` tier (`[telemetry] enabled = true`, `tier = "baseline"`) on a machine not signed in to SuperBased Cloud: a batch about every 15 minutes while Observer runs, once a one-time notice has been shown to you and recorded (in the terminal that starts the daemon, the dashboard or VS Code); nothing is sent before that. A changed notice (version 4 in 1.49.2) is shown again and nothing is sent until it is recorded, even where you consented under an earlier version, signed in or not. A machine signed in to SuperBased Cloud sends only after you consent (`observer telemetry consent baseline` or the switch; consenting records the notice). Off with the dashboard switch (Settings, Account), `observer telemetry consent off`, `OBSERVER_TELEMETRY=off`, or `[telemetry] enabled = false`; an organization's policy cannot turn it on or change it | Content-free usage events under the published telemetry contract (event names, counts, sizes, timings; never prompt or output text, code, file contents, file paths, project names or commands) to the `[telemetry] endpoint` (default `https://cloud.superbased.app`, or a self-hosted reporter after `observer telemetry register`), identified by an install id derived from a key this machine makes only for usage telemetry (from 1.49.2; 1.49.1 used the device key), which needs no account, is not stored with your name or email address, and shares no identifier with a SuperBased Cloud sign-in on the same machine. Each prompt cycle carries a label (your prompt, a system nudge or a tool call) assigned by a local classifier, and a `turn_id`, made on this machine from a random key, which only ties the parts of one prompt together (1.49.1 sent `c` followed by the local database row id of the prompt; `observer telemetry reset-id` starts a new key); the prompt text is never sent for it. Session and token events also say whether the session was started from the app's own terminal (`in_app`) or elsewhere (`external`) | `observer telemetry consent <tier>`; see or delete it with `observer telemetry data` / `observer telemetry delete --yes`; where the telemetry server offers it, link your machines with `observer telemetry link`, which says whether it does |
| **Antigravity gRPC fallback** | When parsing Antigravity sessions on macOS where keychain decrypt fails | Local IPC to a Google-installed gRPC socket, never the internet | Automatic; only fires on Antigravity sessions |

With the four default requests and usage telemetry turned off and none
of the opt-in features configured, observer makes no outbound network
calls of its own. Verify with:

```bash
sudo lsof -p $(pgrep -f 'observer start') -i      # should show ONLY :8820/:8830/:8831 etc. on 127.0.0.1
```

## How to verify this yourself

The codebase is open source. To audit:

```bash
# 1. List the network paths your loaded config enables
observer privacy

# 2. Run observer in a network-namespaced shell and confirm everything (parsing, DB, MCP, dashboard) still works
unshare -rn observer start --no-dashboard
```

## What the proxy can see

When you use the proxy, observer's local process **reads** your AI
API requests and responses; it has to, to normalize them and compute
accurate token counts. That data lands in the same local SQLite
database described above. It is **forwarded** to the upstream provider
unchanged (Anthropic / OpenAI / etc.). Observer never sends a copy
anywhere else.

If you don't want the proxy to see request bodies, you can run
observer **without** the proxy:

- Watcher + dashboard + MCP only: `observer start`; observer parses
  your AI client's own session logs (which already contain the same
  data) and skips the proxy entirely.
- Don't run `observer init --claude-code/--codex/--cursor` (or run
  `observer init --skip-proxy-route`); the AI client won't be
  configured to point at the proxy, so requests go direct to the
  provider.

## Signing in and connecting a machine

Signing in (`observer connect`, the local dashboard's Sign in button,
the VS Code extension, or cloud.superbased.app) sends us your account
identifier, email address and name, from our sign-in provider. It
sends nothing about your coding sessions. Your first sign-in creates
an empty personal dashboard.

Connecting a machine always ends on an approval page at
cloud.superbased.app, where you choose your personal dashboard or one
of your team dashboards and read what will be sent. Until you click **Connect**,
nothing about your sessions is sent; after it, only activity from that
moment on is sent, never what was recorded before. **Not now** leaves
the machine signed in and sending nothing.

## Personal and team dashboards we host

SuperBased hosts every personal dashboard and every hosted team at its
own address under superbased.app, in France.

**Personal dashboard: Summary only.** Per session and action: tool and
version, model, timings, counts, success, token counts, cost, lines
changed and commit counts, stamped with your account email. File
paths, command targets, project folders and git remotes ship only as
SHA-256 hashes. The hashes are **not salted**: anyone who knows or
guesses a path can hash it and match it, so they hide names, they do
not anonymise them. Git branch names, prompts, responses, code and
command text are not sent, unless you yourself set
`[org_client.share].full_content = true` on that machine.

**Team: Full detail.** Everything above plus prompts and responses
where your AI tool records them, commands, raw file paths, project and
git details including branches, and pull request titles. The team's
**admins can read it**; other roles only what an admin grants. The
team is the controller of its data.

**Who else.** SuperBased support sees a dashboard only on a time-limited
(72 hours at most), read-only grant from you or a team admin, never
content, and every page is audited. Engineers who run the service can
technically reach the database, only to run, back up and restore it.

**Retention.** Activity is deleted after 30 days (personal free), 60
days (personal paid, Team), 180 days (Business) or 30 days (lapsed
team). Backups are encrypted and kept at most 30 days. Deleting your
account deletes your personal dashboard straight away; a team is
deleted by its owner after a 30-day wait (14 for an idle free team).

## Servers you host yourself

A company can also run the team server itself. Nothing goes to that
server until a machine is connected to it with `observer connect
<server>`. There is no default destination, the server belongs to the
company, and we receive none of its data. What it receives depends on
the kind of connection.

**Individual connection: you opt in to content.**

- By default the machine pushes metadata: per-session and per-day rows
  such as token counts, costs, models, timings and action counts.
  Content-bearing fields (command targets, file paths, project roots,
  git remotes) ship only as unsalted sha256 hashes, and branch names
  are not sent.
- Raw values for those fields ship only if you set
  `[org_client.share].full_content = true` in your own local
  `~/.observer/config.toml`. The server's admin has no remote switch
  for that file.

**Company-managed connection: full content.**

Connecting a machine to your company's managed server is the explicit
consent for that machine's session content to go there. A managed
machine sends its full session record, content included (raw
commands, assistant responses, file paths, project and git details),
to your company's own server.

- A managed connection writes `full_content = true` into the local
  config (and `false` for an individual one). The value comes from the
  connection itself, and you can read it in the file.
- A machine connected as managed before that default existed is raised
  to full content by the company's signed `extract.managed` grant. It
  is shown to you at consent, in `observer org status` and in
  `observer org grant show`. It never silently rewrites your config, it
  does nothing on an individual connection, and it is refused if its
  signature, pinned key or generation does not verify.
- The company can lower this again through its signed governance
  policy, and that lowering wins.

In every case a single SQL seam in the binary builds every pushed row,
and an invariant test pins the content-bearing columns so a change is
loud. If you don't want to send anything, don't connect;
`observer unenroll` stops it (a future `disconnect` verb may replace that name).

## AI summaries and other uploads

All need sign-in plus their own consent, and none is on by default.

- **AI summaries** of a session: the exact bytes are previewable first
  (`observer cloud preview`) and bound to a two-digest consent receipt;
  the uploaded evidence is deleted within an hour; the model is
  Anthropic's Claude API, under the provider terms the policy states.
- **Daily activity totals** (sent with AI summaries, or on their own
  consent) and **community benchmarking** (one number per measure per
  month): counts only, no paths, commands or excerpts. The rows carry
  random ids but are stored under your account and machine, so they are
  pseudonymous, not anonymous.
- **Anonymous monthly totals** (`observer aggregate`): removed in
  v1.49.1, with its card on the local dashboard. The server that
  received the totals was taken down on 10 December 2026, and its
  database, which held one test submission, was deleted: nothing is
  kept. Earlier versions still contain the command, off by default; if
  someone runs it, the request reaches our main server, which answers
  not found and does not store the totals. The record of what you sent stays in your own database.
  Details: https://superbased.app/docs/reference/aggregate-rail
- Sessions captured while the machine is connected to a dashboard, a
  team or a company's server are never used for these uploads.

## Source-of-truth and verification

- Source code: https://github.com/superbasedapp/observer
- npm package: https://www.npmjs.com/package/@superbased/observer
- SLSA provenance: attached as `multiple.intoto.jsonl` to each
  [public GitHub release](https://github.com/superbasedapp/observer/releases),
  verifiable with [`slsa-verifier`](https://github.com/slsa-framework/slsa-verifier)
  (`v2.7.0+` required for private-builder support).
- SBOM: `observer.cdx.json` attached to each release; lists every
  transitive dependency.

## Reporting

If you find behavior that contradicts anything on this page (a
network call we didn't list, a code path that stores something we
said it doesn't), file an issue at
https://github.com/superbasedapp/observer/issues with the
tag `privacy`, or email `privacy@superbased.app`. Privacy requests
about data we hold for the hosted service go to the same address.

We treat any unintentional collection as a bug, not a feature.
