import { Suspense, lazy, useEffect, useMemo, useRef, useState } from "react";
import { ContractCard } from "./settings/ContractCard";
import { Link, useSearchParams } from "react-router-dom";
import clsx from "clsx";
import {
  Button,
  Card,
  ChartShell,
  ConfirmButton,
  EntityMultiPicker,
  ErrorState,
  Icon,
  InlineLoading,
  Input,
  PageHeader,
  Pill,
  ReadOnlyBanner,
  Select,
  SectionRail,
  SettingRow,
  SinglePicker,
  SlideOver,
  Table,
  Textarea,
  Tooltip,
  SuccessCheck,
  type SectionRailGroup,
} from "@/components/primitives";
import { HelpInd } from "@/components/HelpInd";
import { CommandJobButton } from "@/components/CommandJobButton";
import { Summary } from "@/components/Summary";
import type { Tone } from "@shared/lib/tone";
import { AI_APPS_SUMMARY, BUILTIN_PROFILE_NAMES, COMPRESS_TYPES, SECTION_SPECS, type SectionSpec } from "./settings/sectionSpecs";
import { joinList, keepSelected, splitList } from "@/lib/pickerOptions";
import { usePricedModels } from "@/lib/usePickerSources";
import { StructuredConfigSection } from "./settings/StructuredConfigSection";
import { MessageSurfacesCard } from "./settings/MessageSurfacesCard";
import { LIVE_RIBBON_FIELD, LiveRibbonCard } from "@/components/ribbon/LiveRibbonCard";
import { SURFACE_SETTINGS } from "@/lib/adminMessages";
import { SchemaSection } from "./settings/SchemaSection";
import { AntigravityHelperCard } from "./settings/AntigravityHelperCard";
import { ETWCapturerCard } from "./settings/ETWCapturerCard";
import { ProcessCaptureEstimateCard } from "./settings/ProcessCaptureEstimateCard";
import { ProcessCaptureStatusCard } from "./settings/ProcessCaptureStatusCard";
import { CodeIndexCard } from "./settings/CodeIndexCard";
import { CodeQueryCard } from "./settings/CodeQueryCard";
import { ShellWrapCard } from "./settings/ShellWrapCard";
import { SetUpWithMyAgentCard } from "./settings/SetUpWithMyAgentCard";
import { SDK_DESTINATION_FIELDS, SdkDestinationCard } from "./settings/SdkDestinationCard";
import { FocusSection } from "./settings/FocusSection";
import { AppearanceCard } from "./settings/AppearanceCard";
import { AppsSwitchCard } from "./settings/AppsSwitchCard";
import { ComponentsSetupCard } from "@/components/ComponentsSetupCard";
import { PRODUCT_NAMES } from "@shared/lib/productNames";
import { SettingsProposalsCard } from "./settings/SettingsProposalsCard";
import { LaunchToolPathsCard } from "./settings/LaunchToolPathsCard";
import { DefaultWorkspaceCard } from "./settings/DefaultWorkspaceCard";
import { RoutingShapesCards } from "./settings/RoutingShapesCards";
import { StatuslineCard } from "./settings/StatuslineCard"; // cli-parity L2
import { ReloadConfigButton } from "./settings/ReloadConfigButton"; // T18 web twin of `observer config reload`
import { StartAtLoginCard } from "./settings/StartAtLoginCard"; // cli-parity L2
import { ServiceStatusCard } from "./settings/ServiceStatusCard"; // T18.3: `observer service status|logs`
import { ConfigMigrateCard } from "./settings/ConfigMigrateCard"; // T18.3: `observer config migrate`
import { ManagedSettingsCard } from "./settings/ManagedSettingsCard"; // T18.3: `observer org emit-managed-settings`
import { BrowserCaptureCard } from "./settings/BrowserCaptureCard"; // cli-parity L2
import { CodeIntelCard } from "./settings/CodeIntelCard";
import { ToolProfilesCard } from "./settings/ToolProfilesCard";
import { ProjectProfilesCard } from "./settings/ProjectProfilesCard";
import { RepriceCard } from "./settings/RepriceCard";
import { PricesInUseCard } from "./settings/PricesInUseCard";
import { ConnectedToolsSection } from "./settings/ConnectedToolsSection";
import { OrgIntelSection } from "./settings/OrgIntelSection";
import { OrgDigestsCard } from "@/components/OrgDigestsCard";
import { AccountSection } from "./settings/AccountSection";
import { UsageTelemetryCard } from "./settings/UsageTelemetryCard";
import { TELEMETRY_SWITCH_FIELDS } from "@/lib/telemetryApi";
import { HealthSection } from "./settings/HealthSection";
import { StorageSection } from "./settings/StorageSection";
import { ChartState } from "@/components/ChartState";
import { CommunityLinksMini } from "@/components/CommunityCard";
import { useComponentState } from "@/lib/useComponents";
import { absentSettingsSections } from "@/lib/componentState";
import { codeSecurityCardVisible, codeSecurityFieldPaths } from "@/lib/codeSecuritySettings";
import {
  ArrowRightLeft,
  Boxes,
  BrainCircuit,
  Cable,
  CalendarClock,
  Clock,
  Cloud,
  CloudCog,
  Coins,
  Cpu,
  DatabaseBackup,
  DatabaseZap,
  Eye,
  FolderSearch,
  Gauge,
  Globe,
  HardDrive,
  KeyRound,
  Lightbulb,
  ListTodo,
  Lock,
  Minimize2,
  MonitorCog,
  Orbit,
  Plug,
  Plus,
  ScanEye,
  Compass,
  Share2,
  ShieldCheck,
  SlidersHorizontal,
  Split,
  SquareTerminal,
  Stethoscope,
  Table2,
  Telescope,
  Trash2,
  TriangleAlert,
  Users,
  Webhook,
  Zap,
  type LucideIcon,
} from "lucide-react";

import { fetchJSON, localConfirmHeaders } from "@/lib/api";
import { saveConfigSection } from "@/lib/configSectionSave";
import { markRestartPending } from "@/lib/restartPending";
import { useApi } from "@/lib/useApi";
import { useConfigSchema, type ConfigSchemaDescriptor } from "@/lib/configSchema";
import {
  isSettingsHidden,
  isSettingsReadOnly,
  useGovernance,
  useGovernanceVisibility,
  type Governance,
} from "@/lib/governance";
import { settingsOfferedWhileUnresolved } from "@/lib/visibility";
import { ManagedNotice, ManagedSettingsReadOnly } from "@/components/ManagedNotice";
import { fmtDateTime, fmtInt, fmtUSD } from "@/lib/format";
import type {
  BackfillJob,
  BackfillJobsListResponse,
  BackfillRunResponse,
  BackfillStatusResponse,
  ConfigResponse,
  CostPricing,
  DatedCostPricing,
  MCPValueResponse,
  ModelPricing,
  PeakRates,
  PeakSchedule,
  PricingDefaultsResponse,
  ProfileShowResponse,
  ToolsStatusResponse,
} from "@/lib/types";
import { costPricingToConfig } from "@/lib/types";
import type { VocabTable } from "@shared/lib/vocabEntry";
import { VocabPill } from "@shared/lib/vocabPill";
import { JOB_STATUS } from "@shared/lib/sessionVocab";
import { navIcon } from "@/lib/nav";

type SectionId =
  | "general"
  | "pricing"
  | "backfill"
  | "tools"
  | "health"
  | "storage"
  | "enrolment"
  | "cloud"
  | "intel"
  | "observer"
  | "watcher"
  | "freshness"
  | "retention"
  | "hooks"
  | "proxy"
  | "dashboard"
  | "compression"
  | "profiles"
  | "intelligence"
  | "advisor"
  | "cachetrack"
  | "tasks"
  | "observability"
  | "secrets"
  | "mcp"
  | "org"
  | "otel"
  | "guard"
  | "routing"
  | "process"
  | "antigravity"
  | "browser"
  | "terminal";

type SectionDef = {
  id: SectionId;
  label: string;
  group: "edit" | "config";
  // Plane (docs/deployment-models.md). Omitted (the default) = this node's
  // OWN coding-agent usage, the subject of every other section. "apps" = AI
  // Apps: the AI apps and agents the developer builds, observed through the
  // SDKs / any OTel SDK sending spans to this machine's receiver (renamed
  // from "admin", sweep finding "identifiers that now mislead"). The rail
  // renders these under their own AI Apps group so they are never mistaken
  // for a coding-agent feature.
  plane?: "apps";
  // hot = takes effect immediately on save (cost-engine reload).
  // soft = consumed lazily by the next job, no restart needed.
  // restart = daemon must restart to bind the new value.
  status: "hot" | "soft" | "restart";
  // The section's lucide glyph, rendered through <Icon> in the SettingsRail
  // row. Every section carries its OWN icon (no two share one, pinned by
  // lib/settingsIcons.test.ts) so the nav reads at a glance; where a
  // section configures a page that has a nav entry (Compression, Routing,
  // Cache, Suggestions) it reuses that page's nav glyph.
  icon: LucideIcon;
  about: {
    summary: string;
    whenModified: string;
    behavior: string;
  };
  // mergedInto: the section now renders inside another one and has no rail
  // row of its own (Getting started v2 folded Cloud Intelligence into
  // Account). Its id stays, for governance and old links (SECTION_ALIASES).
  mergedInto?: SectionId;
};

// SECTION_ALIASES maps a requested `?section=` to the section that renders
// it: "account" is the user-facing name of the enrolment section, the old
// Cloud Intelligence links land on Account, where it lives now, and
// "appearance" (theme and Compact, L-266 item 7) is a card of General.
const SECTION_ALIASES: Record<string, SectionId> = { account: "enrolment", cloud: "enrolment", appearance: "general" };

function resolveSectionAlias(requested: string | null): string | null {
  if (requested == null) return null;
  return SECTION_ALIASES[requested] ?? requested;
}

const SECTIONS: SectionDef[] = [
  {
    id: "general",
    label: "General",
    group: "edit",
    status: "hot",
    icon: Compass,
    about: {
      summary:
        "What you use superbased for: AI coding agents, the AI apps and agents you build, or both. It decides what the Overview's getting-started steps and the navigation show first. Nothing is turned off and no page is hidden. Appearance (theme and Compact) is here too.",
      whenModified:
        "You came for coding agents and now build an AI app too (or the other way round), or you want the getting-started steps back after Hide.",
      behavior:
        "Takes effect at once. The choice is kept on this machine, beside its database, so every browser agrees; it is never sent anywhere.",
    },
  },
  {
    id: "pricing",
    label: "Pricing",
    group: "edit",
    status: "hot",
    icon: Coins,
    about: {
      summary:
        "Where this machine's prices come from (the public price list, your organization's list, or the prices built into this version), the price in use for each model, and prices of your own. Your own price for a model always wins over the price list; on a managed machine whose organization enforces its prices, the organization's own price for a model wins over yours.",
      whenModified:
        "Your contract rate differs from the list price, or you use a model the price list does not name yet. Takes effect at once, with no restart.",
      behavior:
        "Save writes ~/.observer/config.toml and a .bak of the prior version, and the new prices apply at once to new activity. Costs already stored keep the price they were counted at until you re-price them (Re-price stored costs, at the end of this section).",
    },
  },
  {
    id: "backfill",
    label: "Backfill",
    group: "edit",
    status: "soft",
    icon: DatabaseBackup,
    about: {
      summary:
        "Run schema-fill jobs against your DB. Useful after a schema upgrade or when a new derived column lands and needs back-population.",
      whenModified:
        "After a schema migration, or when a v1.x.x release adds new derived columns.",
      behavior:
        "Spawns a subprocess that streams output back to the dashboard via 3-second polling. Idempotent; safe to re-run.",
    },
  },
  {
    id: "tools",
    label: "Connected tools",
    group: "edit",
    status: "soft",
    icon: Cable,
    about: {
      summary:
        "Per-tool integration matrix: every AI tool observer supports, with live detected / capturing / hooks / MCP / proxied state. All probes are read-only - nothing on this panel writes AI-client config. Below it: code hosts, and cloud agents (connect a vendor's cloud agent account so its sessions are pulled, sync, disconnect, choose your own user).",
      whenModified:
        "Checking why a tool isn't showing data, after installing a new AI tool, before and after running Set up, or connecting a cloud agent account.",
      behavior:
        "Pure reads, computed per request: directory probes for detection, dry-run registry probes for hooks/MCP, routing-config reads for the proxy column. Refresh re-probes immediately. Cloud agents call a vendor only when you test, connect, sync or list users, and the daemon pulls linked accounts on its own schedule; an API key goes to the system keychain and is never shown back.",
    },
  },
  {
    id: "health",
    label: "Health",
    group: "edit",
    status: "soft",
    icon: Stethoscope,
    about: {
      summary:
        "The `observer doctor` checks in the dashboard - database integrity, hook checksums and binary paths, MCP registrations, pidbridge, concurrent daemons, codex hook trust, observed proxy traffic per surface, org enrolment - plus the recent-failures card (failed commands grouped, recovered vs not, session deep-links).",
      whenModified:
        "Something looks off - missing capture, a tool that stopped reporting, a command that keeps failing, after an upgrade or a machine migration.",
      behavior:
        "Read-only. Checks run when the section opens and on Re-run - not on a poll loop (the DB integrity check is not free on a large database). The failures card reads the local failure_context table.",
    },
  },
  {
    id: "storage",
    label: "Storage",
    group: "edit",
    status: "soft",
    icon: HardDrive,
    about: {
      summary:
        "Where the database's bytes live: per-table size breakdown (indexes and FTS shadow tables folded into their owners), vacuum, and one-click backup with restore instructions. Backups are consistent snapshots written next to the live DB via VACUUM INTO - capture keeps running while one is taken.",
      whenModified:
        "The DB feels large and you want to see why; before an upgrade or machine move (take a backup); after a big retention prune (vacuum returns the freed pages to the OS).",
      behavior:
        "The size report walks every page on demand - opened or refreshed explicitly, never polled. Vacuum and backup run as `observer db vacuum` / `observer db backup` subprocesses through the shared job runner with streamed output; the CLI commands are the identical code path.",
    },
  },
  {
    id: "enrolment",
    label: "Account",
    group: "edit",
    status: "soft",
    icon: Users,
    about: {
      summary:
        "Your superbased account and where this machine is connected. Sign in and connect this machine to see it in your personal dashboard or your team's online dashboard; what is sent is either Summary only (counts, costs and timings) or Full detail (prompts, responses and file paths, which team admins can read). AI summaries, the optional online names, tags and summaries for your sessions, live here too. Everything works on this machine without an account.",
      whenModified:
        "Signing in, connecting this machine or disconnecting it, checking what is sent and when it was last sent, or turning AI summaries on. A self-hosted server is under the Advanced disclosure. The same actions are `observer connect` and `observer status` in a terminal.",
      behavior:
        "Sign in and connect opens an approval page in your browser, where you choose where to connect and see what will be sent before anything is sent. Disconnecting stops sending at once; what was already sent stays with that dashboard. A daemon that started before connecting needs a restart to send on its own schedule; Push now works either way.",
    },
  },
  {
    id: "cloud",
    label: "AI summaries",
    group: "edit",
    status: "soft",
    icon: Cloud,
    mergedInto: "enrolment",
    about: {
      summary:
        "Optional signed-in personal enrichment (Signed-in Free). The Cloud account card at the top is where you sign in and out - the daemon itself never touches the network: Sign in runs the same consent-gated `observer cloud login` you would type, as a subprocess, and the credential stays in the local keychain. The card also carries the two egress preferences (auto-sync, auto-enrich). Below it: consent receipts, the send outbox by state, and any synced enrichment results. Deployment knobs (client id, base URL, callback port) live under an Advanced fold - most people never touch them.",
      whenModified:
        "Signing in for the first time, turning auto-sync or auto-enrich on, checking what's queued for the next `observer cloud sync`, why a job is awaiting reconfirmation, or whether results have been pulled. The Advanced fold is only for staging or self-hosting - pointing the node at a different hosted base URL or WorkOS client.",
      behavior:
        "Every local Observer feature works fully without this. Nothing is wired into the watcher or proxy - only an `observer cloud` command touches the network - typed, launched by a button here (Sign in, Sync now, Grant, Revoke, Delete account) or on a session card (Preview, Confirm and enrich, Sync now), or the scheduled `cloud sync` when you turn auto-sync on. Settings edits take effect on the next cloud command; turning auto-sync on/off needs a daemon restart to change the schedule.",
    },
  },
  {
    id: "intel",
    label: "Team AI summaries",
    group: "edit",
    status: "hot",
    icon: CloudCog,
    about: {
      summary:
        "AI summaries run by the team this machine is connected to, on the team's own server and model: whether they are on, which provider and model, what evidence they see, and your consent. On a team-managed machine this is a notice; on an individual connection nothing is sent until you accept.",
      whenModified:
        "Reviewing what your team runs, accepting its terms (or new terms after it widened them), or withdrawing. The same actions are `observer intel status`, `observer intel accept` and `observer intel disable`.",
      behavior:
        "Accept records exactly the terms shown (their digest is checked, so a text that changed since it was shown is refused), turns `[intelligence].org_enrichment` on and tells the organization's server. Withdraw records the withdrawal, turns the key off and removes results cached under the old consent. When the organization requires this consent, the alternative is leaving the organization (Settings, Enrolment). Takes effect on the next sync, no restart.",
    },
  },
  {
    id: "intelligence",
    label: "Intelligence",
    group: "edit",
    status: "restart",
    icon: BrainCircuit,
    about: {
      summary:
        "Summary model, monthly budget cap, and code intelligence (the in-process code index, [codeintel]), which is off by default and turned on with one click in its card. These power the Analysis tab's headline KPIs and the MCP `get_session_summary` tool; code intelligence powers the MCP symbol tools and code-aware compression.",
      whenModified:
        "Switching to a cheaper Haiku for summaries, raising/lowering the budget cap, or turning code intelligence on or off (codeintel.enabled).",
      behavior:
        "Save writes config.toml; consumers bind the value at daemon startup, so the new value takes effect after a daemon restart (Restart now in the banner that appears after the save, or Restart daemon in Settings > Health).",
    },
  },
  {
    id: "observer",
    label: "Observer",
    group: "config",
    status: "restart",
    icon: Eye,
    about: {
      summary: "Top-level observer settings (db path, log level) plus every [observer] key the sub-sections do not own, rendered from the config schema.",
      whenModified: "Adding/removing a watched root, tweaking retention, etc.",
      behavior: "Restart required - consumers bind at startup.",
    },
  },
  {
    id: "watcher",
    label: "Watcher",
    group: "config",
    status: "restart",
    icon: FolderSearch,
    about: {
      summary: "Filesystem watcher - watch_paths, ignore_globs. Defines what observer scans for new session files.",
      whenModified: "Onboarding a new AI client, or moving session files to a non-default location.",
      behavior: "Restart required.",
    },
  },
  {
    id: "freshness",
    label: "Freshness",
    group: "config",
    status: "restart",
    icon: Clock,
    about: {
      summary: "Freshness classifier - how observer scores whether a file read is stale vs fresh.",
      whenModified: "Tuning the staleness threshold or hashing rules.",
      behavior: "Restart required.",
    },
  },
  {
    id: "retention",
    label: "Retention",
    group: "config",
    status: "restart",
    icon: CalendarClock,
    about: {
      summary: "How long observer keeps each table's data. Trims the DB on schedule.",
      whenModified: "Disk pressure or compliance retention windows.",
      behavior: "Restart required.",
    },
  },
  {
    id: "hooks",
    label: "Hooks",
    group: "config",
    status: "restart",
    icon: Webhook,
    about: {
      summary: "Per-tool hook configuration (Claude Code, Codex, Cursor, etc).",
      whenModified: "Adding a new tool integration or fixing a broken envelope.",
      behavior: "Restart required.",
    },
  },
  {
    id: "proxy",
    label: "Proxy",
    group: "config",
    status: "restart",
    icon: ArrowRightLeft,
    about: {
      summary: "API proxy port + compression knobs.",
      whenModified: "Changing the proxy port or compression toggles.",
      behavior: "Restart required - proxy is bound at startup.",
    },
  },
  {
    id: "dashboard",
    label: "Dashboard",
    group: "config",
    status: "restart",
    icon: MonitorCog,
    about: {
      summary: "Durable dashboard listen address, and the live ribbon.",
      whenModified: "Setting a fixed host:port for the dashboard listener, or turning the live ribbon off.",
      behavior:
        "Restart required for the listen address - the dashboard listener binds at daemon start. Precedence: --dashboard-addr flag > OBSERVER_DASHBOARD_ADDR env > this config value > default 127.0.0.1:8081. The live ribbon switch applies at once.",
    },
  },
  {
    id: "compression",
    label: "Compression",
    group: "config",
    status: "restart",
    icon: Minimize2,
    about: {
      summary: "Per-mechanism compression configuration - drop / dedup / stash thresholds.",
      whenModified: "Tuning the compression pipeline.",
      behavior: "Restart required.",
    },
  },
  {
    id: "profiles",
    label: "Profiles",
    group: "config",
    status: "hot",
    icon: SlidersHorizontal,
    about: {
      summary:
        "Which compression profile each traffic class runs. Profiles are named parameter sets (the embedded recipes + `default` = master config) resolved per request at the proxy, so Claude Code and codex each get their tuned parameters from one daemon. The master compression switch stays the only on/off gate - profiles never enable compression.",
      whenModified:
        "Pointing OpenAI traffic at codex-variant for a *-codex reasoning model, trying a different tuning, or pinning everything to your master parameters.",
      behavior:
        "Hot for new sessions: saving re-points the proxy's profile router immediately - the next session resolves the new assignment. Sessions already in flight keep the parameters they started with (deliberate: mid-session parameter flips would break rolling summaries and cache alignment). No restart, no banner.",
    },
  },
  {
    id: "org",
    label: "Org sharing",
    group: "config",
    status: "restart",
    icon: Share2,
    about: {
      summary:
        "What this node shares with an org server when enrolled: share mode (metadata-only by default - hashes and counts, never raw content), per-action target exceptions, project scope lists, push cadence. On an individual node, raw-content sharing (full_content/admin_managed) is node opt-in only, never server-forced; on an organization-managed node, full content ships by the organization's enrolment grant. The reporting-tier shares (e.g. routing_summary, obs.summary) are node opt-in, or can be raised by the org on a managed node via node governance policy.",
      whenModified:
        "Opting into (or out of) full-content sharing, scoping which projects push, or tuning push cadence. Enrolment itself lives in the Enrolment section.",
      behavior:
        "Saves write this node's config.toml only - the enrolment identity (server URL, keychain) is deliberately untouchable from here. The push loop binds config at daemon start: restart to apply.",
    },
  },
  {
    id: "guard",
    label: "Guard",
    group: "config",
    status: "restart",
    icon: ShieldCheck,
    about: {
      summary:
        "The security guard layer - posture (enabled / observe vs enforce / strict), rule disables, boundary allowlists, taint tracking, proxy egress + response scans, MCP pinning, budget limits, alerts, and native-dialect compilation. Cloud features ([guard.cloud] - LLM judge, reputation, webhooks) are not in this form: they send data off the machine, so they are turned on through their own consent in the Network features card on the Security page's MCP tab, never by a plain save here.",
      whenModified:
        "Silencing a noisy rule (rules.disable), tuning the egress action, moving observe → enforce (the Security page's mode control shows the evidence first), or setting session/daily budget limits.",
      behavior:
        "Restart required - the policy engine and proxy seams bind config at startup. Saves write config.toml + .bak. The allowed paths and protected branches each offer Engine defaults, a Custom list, or None (an explicit empty list).",
    },
  },
  {
    id: "routing",
    label: "Routing",
    group: "config",
    status: "restart",
    icon: Split,
    about: {
      summary:
        "Model routing - the opt-in layer that picks (advise) or rewrites (enforce) the model per turn based on a policy template, with session stickiness, outcome calibration, and subscription-window headroom. Edit custom rules, tier overrides, path classes, budget scopes, privacy rules, local upstreams and model fallbacks in the cards below; each card saves only its own part. Key pools hold API keys, so they stay in the config file and every save here keeps them.",
      whenModified:
        "Enabling routing for the first time (the Routing page's preview shows the value first), switching policy templates, tuning switch stickiness, or moving advise → enforce (the Shadow card's promote control shows the readiness evidence first).",
      behavior:
        "Restart required - the proxy's router binds config at startup. Saves write config.toml + .bak. Mode and policy validate at save against the closed vocabularies, so a bad value can never reach the file.",
    },
  },
  {
    id: "otel",
    label: "OTel export",
    group: "config",
    status: "restart",
    icon: Telescope,
    about: {
      summary:
        "Agent-side OpenTelemetry exporter - one gen_ai.client span per proxied API turn to your own OTLP/HTTP collector. Disabled by default; prompt content and user email are separate, off-by-default opt-ins.",
      whenModified:
        "Wiring observer spans into an existing observability stack (Grafana, Honeycomb, Jaeger…).",
      behavior:
        "The exporter goroutine starts with the daemon: restart to apply. OTEL_* environment variables override file values at construction time.",
    },
  },
  {
    id: "mcp",
    label: "MCP tools",
    group: "config",
    status: "soft",
    icon: Plug,
    about: {
      summary:
        "The on-demand MCP retrieval tools (get_file / get_symbols / get_relations / retrieve_stashed), their shared audit log, and the value meter - what the tools actually got called vs their ~1,900-token-per-turn schema overhead.",
      whenModified:
        "Tightening the file-retrieval allow/deny lists, disabling individual tools, or deciding whether MCP registration is worth the per-turn tax (the meter below answers that with your own numbers).",
      behavior:
        "Soft: each AI session spawns a fresh observer MCP server that reads config at start, so saves bind on the next session - no daemon restart, no banner. Running MCP sessions keep the config they spawned with.",
    },
  },
  {
    id: "advisor",
    label: "Advisor",
    group: "config",
    status: "restart",
    icon: Lightbulb,
    about: {
      summary:
        "The suggestions engine - evidence window, confidence/savings visibility floors, and the opt-in session-start digest that injects top advisories into Claude Code.",
      whenModified:
        "Tuning how chatty the Suggestions tab is, or enabling the session-start digest (default off).",
      behavior:
        "Restart required - the daemon's digest refresher and the /api/suggestions floors bind at startup.",
    },
  },
  {
    id: "cachetrack",
    label: "Cache tracking",
    group: "config",
    status: "restart",
    icon: DatabaseZap,
    about: {
      summary:
        "Anthropic prompt-cache observation + forecasting - the Cache tab's data source. Hash-only and node-local; cache rows never leave this machine.",
      whenModified:
        "Disabling the engine, bounding tracked sessions, tuning cache-row retention, or enabling the calibrate-log diagnostic sidecar.",
      behavior:
        "Restart required - the proxy constructs the engine at startup. Retrofit historical sessions with Backfill → cache-rescan.",
    },
  },
  {
    id: "tasks",
    label: "Task tracking",
    group: "config",
    status: "restart",
    icon: ListTodo,
    about: {
      summary:
        "Session-level todo/plan checklist tracking - decodes TaskCreate/TodoWrite/update_plan/manage_todo_list and similar tool calls already captured into a per-task lifecycle + cost report (the session detail Tasks tab, and Analysis's Tasks section).",
      whenModified:
        "Disabling the engine, switching how whole-list-rewrite tools are matched across snapshots, changing how concurrent in-progress tasks are attributed, folding sub-agent usage into the parent's open task, backfilling on start, or bounding retention.",
      behavior:
        "Restart required - SetTasksEnabled/SetTasksOptions bind once at daemon startup, same as every section except pricing/profiles. Retrofit historical sessions with the tasks backfill in Settings > Backfill (the same as `observer backfill --tasks`).",
    },
  },
  {
    id: "observability",
    // Renamed "Observability" -> AI Apps (first-run plan revision 2,
    // section 6, L-8): the name the person turned on is the name they find.
    label: PRODUCT_NAMES.planea,
    group: "config",
    plane: "apps",
    status: "restart",
    icon: ScanEye,
    about: {
      // One owner of the section's summary (sweep finding F-20): the
      // schema spec's description, read here.
      summary: AI_APPS_SUMMARY,
      whenModified:
        "Turning AI Apps on or off. The judge model and the online-sampling evals are under More settings in this section.",
      behavior:
        "Turn on (the AI Apps on this machine card in this section, the Overview, or observer apps on) takes effect at once, with no restart. Turning off, and saving the fields below, take effect at the next start. The trace receiver is shared with log ingest under OTel export, so it keeps listening while log ingest is on. Saves write the config file and a backup.",
    },
  },
  {
    id: "secrets",
    label: "Secrets scrubbing",
    group: "config",
    status: "restart",
    icon: KeyRound,
    about: {
      summary:
        "Regex scrubbing applied to captured tool output before anything is stored. Built-in patterns cover common API-key and token shapes; extra patterns append your own.",
      whenModified:
        "Adding org-specific credential shapes (internal token prefixes, hostnames) to the redaction set.",
      behavior: "Restart required - the scrubber is built at daemon startup.",
    },
  },
  {
    id: "antigravity",
    label: "Antigravity",
    group: "config",
    status: "restart",
    icon: Orbit,
    about: {
      summary: "Antigravity (Google) adapter config - bridge ports, decrypt keys, etc.",
      whenModified: "Onboarding the Antigravity adapter.",
      behavior: "Restart required.",
    },
  },
  {
    id: "process",
    label: "Process capture",
    group: "config",
    status: "restart",
    icon: Cpu,
    about: {
      summary:
        "OS-level process observability - capture toggle, backend, and the poll rate that controls how often the process table is sampled.",
      whenModified:
        "Turning process capture on/off, or tuning the poll rate (lower = fresher capture + more CPU; higher = cheaper but misses short-lived commands).",
      behavior: "Restart required - the backend binds at daemon startup.",
    },
  },
  {
    id: "browser",
    label: "Browser capture",
    group: "config",
    status: "restart",
    icon: Globe,
    about: {
      summary:
        "Browser-chat capture granularity ceiling - the daemon-side clamp on how much of a captured ChatGPT/Claude.ai/Perplexity/Gemini/Copilot web turn is stored (usage_only / redacted / full).",
      whenModified:
        "Tightening what browser-captured chats store: drop to usage_only to keep prompt/response text out of the DB while still tracking tokens and cost, or raise to full to keep the on-screen text.",
      behavior:
        "Restart required - the granularity ceiling is read when the browser-ingest listener starts. The extension must also be set at or above the level you want (effective = min(extension, ceiling)).",
    },
  },
  {
    id: "terminal",
    label: "Session attach",
    group: "config",
    status: "restart",
    icon: SquareTerminal,
    about: {
      summary:
        "Session attach ([terminal.attach]) - serve the owner-only attach socket so `observer <tool> --attach` sessions become joinable from the dashboard, route attach sessions through the observer proxy, and control whether the launchers attach by default.",
      whenModified:
        "Turning the attach socket on/off, changing whether attach sessions route through the proxy by default, or toggling whether `observer claude`/`observer codex` attach by default (opt out per-launch with --no-attach).",
      behavior:
        "Serving the socket is start-time (restart required to bind/unbind). Route-through-proxy and attach-by-default are read per-launch by the CLI, so they take effect on the next launch with no restart.",
    },
  },
];

/**
 * sectionIcon returns a Settings section's glyph from the SECTIONS table, so
 * a section's card title and its rail row show the same icon and
 * cannot drift.
 */
function sectionIcon(id: SectionId): LucideIcon | undefined {
  return SECTIONS.find((s) => s.id === id)?.icon;
}

const STATUS_LABEL: Record<SectionDef["status"], string> = {
  hot: "hot",
  soft: "soft",
  restart: "restart",
};

// STATUS_TONE: each section's reload behaviour as a Pill tone.
const STATUS_TONE: Readonly<Record<SectionDef["status"], Tone>> = {
  hot: "success",
  soft: "neutral",
  restart: "danger",
};

function sectionAt(id: SectionId): SectionDef {
  return SECTIONS.find((s) => s.id === id)!;
}

export function SettingsPage() {
  // The active section lives in the URL (`/settings?section=<id>`) so
  // other surfaces can deep-link straight to a section — the advisor's
  // compression_off remediation, the Cache empty-state, the Proxy
  // banner. Mirrors the sessions?session=<id> convention: URL is the
  // source of truth, local state derives from it.
  const [searchParams, setSearchParams] = useSearchParams();
  const requested = resolveSectionAlias(searchParams.get("section"));
  // Governed nodes may have Settings sub-sections hidden or locked
  // read-only by their organization. gov.data is {active: false, ...} on an
  // ordinary solo node, and every isSettingsHidden/isSettingsReadOnly call
  // below is a no-op in that case. Until the posture is KNOWN the rail fails
  // closed (Sol A4-05): only the floor sections (Enrolment, Organization) are
  // offered and the broad config read waits, so a slow or failing
  // /api/governance never shows a section the organization hid.
  const gov = useGovernance();
  const { posture } = useGovernanceVisibility();
  // A section whose component is not in this build (L1, T-681) edits config
  // that is only ever reported, never obeyed, so the rail leaves it out.
  const absent = new Set(absentSettingsSections(useComponentState().data?.view));
  const visibleSections = SECTIONS.filter(
    (s) =>
      !s.mergedInto &&
      !absent.has(s.id) &&
      (posture === "ready" ? !isSettingsHidden(gov.data, s.id) : settingsOfferedWhileUnresolved(s.id)),
  );
  const fallback = visibleSections[0]?.id ?? "pricing";
  const active: SectionId = visibleSections.some((s) => s.id === requested)
    ? (requested as SectionId)
    : fallback;
  // A link to a section the organization hid on this machine says so with
  // the notice a hidden page gets, instead of silently opening the first
  // shown section (CG-20). Only a KNOWN posture can say "hidden"; until then
  // the rail fails closed as above.
  const hiddenRequest: SectionId | null =
    posture === "ready" &&
    requested != null &&
    !absent.has(requested) &&
    SECTIONS.some((s) => s.id === requested) &&
    isSettingsHidden(gov.data, requested)
      ? (requested as SectionId)
      : null;
  const setActive = (id: SectionId) => {
    setSearchParams(id === "pricing" ? {} : { section: id }, { replace: true });
  };
  const [helpOpen, setHelpOpen] = useState(true);
  const config = useApi<ConfigResponse>(posture === "ready" ? "/api/config" : null);
  // The daemon's config schema drives every schema-rendered section
  // (owner-local route; null on a remote view, which the renderer says).
  const schema = useConfigSchema();
  const def = sectionAt(active);
  const readOnly = isSettingsReadOnly(gov.data, active);

  return (
    // Below lg the page is one column that scrolls as a whole; at lg each
    // column scrolls on its own. (A fixed-height single-column grid squeezed
    // the overflow-auto section and help rows to a sliver under the rail.)
    <div className="flex h-full min-h-0 flex-col overflow-y-auto lg:overflow-y-visible">
      <SettingsHeader
        configPath={config.data?.config_path ?? ""}
        helpOpen={helpOpen}
        onToggleHelp={() => setHelpOpen((o) => !o)}
      />
      <div
        className={clsx(
          "grid flex-none gap-0 lg:min-h-0 lg:flex-1",
          helpOpen
            ? "grid-cols-1 lg:grid-cols-[220px_minmax(0,1fr)_300px]"
            : "grid-cols-1 lg:grid-cols-[220px_minmax(0,1fr)]",
        )}
      >
        <aside className="border-r border-line-1 bg-bg-1 p-4">
          {/* Settings > Components (modular packaging plan 7.2) is its own
              route, never a SECTIONS row: it is not a governed config
              section, and every NotInstalled page links to it. */}
          <Link
            to="/settings/components"
            data-testid="settings-components-link"
            className="mb-4 flex items-center gap-2 rounded-2 border border-line-2 bg-bg-2 px-3 py-2 text-small text-fg-1 hover:bg-bg-3"
          >
            <Icon icon={Boxes} size={14} />
            <span className="min-w-0 flex-1">
              Components
              <span className="block text-caption text-fg-3">What runs on this machine</span>
            </span>
          </Link>
          <SettingsRail
            active={hiddenRequest ?? active}
            onChange={setActive}
            sections={visibleSections}
            gov={gov.data}
          />
          {config.data && (
            <div className="mt-6 rounded-2 border border-line-1 bg-bg-2 px-3 py-2 text-[10.5px] text-fg-3">
              <div className="mb-0.5 font-semibold uppercase tracking-[0.06em] text-fg-3">
                Config file
              </div>
              <Tooltip
                content={<span className="break-all font-mono">{config.data.config_path}</span>}
                maxWidth={420}
                disabled={!config.data.config_path}
              >
                <div
                  tabIndex={config.data.config_path ? 0 : undefined}
                  className="cursor-help break-all font-mono text-fg-2 focus:outline-none"
                >
                  {config.data.config_path || "(no file - ephemeral)"}
                </div>
              </Tooltip>
              <RestoreBackupControl onRestored={config.reload} />
            </div>
          )}
          <CommunityLinksMini />
        </aside>

        <main className="min-w-0 p-4 sm:p-6 lg:overflow-y-auto">
          {hiddenRequest ? (
            <ManagedNotice gov={gov.data} settingsId={hiddenRequest} />
          ) : (
            <>
              {posture === "unavailable" && (
                <ReadOnlyBanner className="mb-4">
                  The dashboard could not read which settings are available on this machine, so only
                  Enrolment and Organization are shown.
                </ReadOnlyBanner>
              )}
              {readOnly && <ManagedSettingsReadOnly gov={gov.data} settingsId={active} className="mb-4" />}
              <SettingsProposalsCard readOnly={readOnly} onSaved={config.reload} />
              {active === "general" && (
                <div className="space-y-4">
                  <FocusSection readOnly={readOnly} />
                  {/* Theme and Compact, per browser (L-266 item 7). */}
                  <AppearanceCard />
                  {/* The components pointer that was on the Overview (plan
                      section 6): first-run screens are for results. */}
                  <ComponentsSetupCard />
                </div>
              )}
              {active === "pricing" && <PricesInUseCard refreshKey={config.data?.config_etag} />}
              {active === "pricing" && (
                <PricingSection
                  config={config.data}
                  loading={config.loading}
                  error={config.error}
                  denied={config.denied}
                  deniedPermission={config.deniedPermission}
                  onReload={config.reload}
                  readOnly={readOnly}
                />
              )}
              {active === "pricing" && <RepriceCard />}
              {active === "backfill" && <BackfillSection />}
              {active === "tools" && <ConnectedToolsSection icon={sectionIcon("tools")} />}
              {active === "tools" && <StatuslineCard readOnly={readOnly} />}
              {active === "health" && <HealthSection icon={sectionIcon("health")} />}
              {active === "health" && <StartAtLoginCard readOnly={readOnly} />}
              {active === "health" && <ServiceStatusCard />}
              {active === "health" && <ConfigMigrateCard />}
              {active === "storage" && <StorageSection icon={sectionIcon("storage")} />}
              {active === "enrolment" && (
                <AccountSection
                  icon={sectionIcon("enrolment")}
                  aiSummaries={
                    !absent.has("cloud") && (posture === "ready" ? !isSettingsHidden(gov.data, "cloud") : false)
                  }
                  aiSummariesReadOnly={isSettingsReadOnly(gov.data, "cloud")}
                />
              )}
              {/* Usage telemetry: the person's own switch and linked machines.
                  Not governed: an organization's policy cannot change it. */}
              {active === "enrolment" && <UsageTelemetryCard />}
              {active === "enrolment" && <ManagedSettingsCard />}
              {active === "intel" && <OrgIntelSection icon={sectionIcon("intel")} readOnly={readOnly} />}
              {active === "intel" && <OrgDigestsCard icon={sectionIcon("intel")} />}
              {active === "intelligence" && (
                <IntelligenceSection
                  config={config.data}
                  schema={schema.data}
                  loading={config.loading}
                  error={config.error}
                  denied={config.denied}
                  deniedPermission={config.deniedPermission}
                  onReload={config.reload}
                  readOnly={readOnly}
                />
              )}
              {active !== "general" &&
                active !== "pricing" &&
                active !== "backfill" &&
                active !== "tools" &&
                active !== "health" &&
                active !== "storage" &&
                active !== "enrolment" &&
                active !== "cloud" &&
                active !== "intel" &&
                active !== "intelligence" && (
                  <SectionView
                    section={active}
                    config={config.data}
                    schema={schema.data}
                    onReload={config.reload}
                    readOnly={readOnly}
                  />
                )}
            </>
          )}
        </main>

        {helpOpen && !hiddenRequest && <AboutSectionRail def={def} />}
      </div>
    </div>
  );
}

function SettingsHeader({
  configPath,
  helpOpen,
  onToggleHelp,
}: {
  configPath: string;
  helpOpen: boolean;
  onToggleHelp: () => void;
}) {
  return (
    <div className="border-b border-line-1 bg-bg-1 px-6 py-4">
      <PageHeader
        icon={navIcon("settings")}
        title="Settings"
        helpId="tab.settings"
        // Below sm the buttons stack under the subtitle instead of
        // squeezing it into a narrow column (v1.49.2 N8, the AI apps
        // pages' U-32 fix).
        className="flex-col sm:flex-row"
        sub={
          <>
            View and edit the live <code className="font-mono text-fg-2">config.toml</code>.
            Every key is editable here (except credentials, which stay
            file-only). Each key says whether it applies now, to new
            sessions, or on the next daemon restart; scalar edits keep your
            comments, and the prior file is preserved
            at <code className="font-mono text-fg-2">.bak</code>.
            {configPath && (
              <>
                {" · "}
                <Tooltip content={<span className="break-all font-mono">{configPath}</span>} maxWidth={420}>
                  <span tabIndex={0} className="cursor-help font-mono text-fg-2 focus:outline-none">
                    {configPath}
                  </span>
                </Tooltip>
              </>
            )}
          </>
        }
        right={
          <span className="inline-flex flex-wrap items-center gap-2">
            <ReloadConfigButton />
            <Button size="sm" onClick={onToggleHelp}>
              {helpOpen ? "Hide help" : "Show help"}
            </Button>
          </span>
        }
      />
    </div>
  );
}

function AboutSectionRail({ def }: { def: SectionDef }) {
  return (
    <aside className="border-l border-line-1 bg-bg-1 px-4 py-5 lg:overflow-y-auto">
      <div className="mb-3 flex items-center gap-2">
        <h2 className="text-[12.5px] font-semibold text-fg-1">
          About this section
        </h2>
        <Pill variant={STATUS_TONE[def.status]}>{STATUS_LABEL[def.status]}</Pill>
        {def.plane === "apps" && (
          <Pill
            variant="accent"
            case="none"
            title={`${PRODUCT_NAMES.planea}: the apps and agents you build, not this machine's own coding agents.`}
          >
            {PRODUCT_NAMES.planea}
          </Pill>
        )}
      </div>
      <AboutBlock label={def.label.toUpperCase()} body={def.about.summary} />
      <AboutBlock label="WHEN MODIFIED" body={def.about.whenModified} />
      <AboutBlock label="HOT-RELOAD BEHAVIOR" body={def.about.behavior} />
      {def.status === "restart" && (
        <p className="text-[11px] leading-snug text-fg-3" data-testid="settings-restart-hint">
          To restart: Restart now in the banner that appears after a save, or{" "}
          <Link to="/settings?section=health#daemon" className="text-accent hover:underline">
            Restart daemon in Settings &gt; Health
          </Link>
          .
        </p>
      )}
    </aside>
  );
}

function AboutBlock({ label, body }: { label: string; body: string }) {
  return (
    <div className="mb-4">
      <div className="mb-1 text-[9.5px] font-semibold uppercase tracking-[0.08em] text-fg-3">
        {label}
      </div>
      <p className="text-[11.5px] leading-snug text-fg-2">{body}</p>
    </div>
  );
}

function SettingsRail({
  active,
  onChange,
  sections,
  gov,
}: {
  active: SectionId;
  onChange: (s: SectionId) => void;
  // Pre-filtered by the caller (governance hidden_settings already
  // removed) — defaults to the full list so any other caller keeps
  // today's behavior.
  sections?: SectionDef[];
  gov?: Governance | null;
}) {
  const list = sections ?? SECTIONS;
  // Plane A (AI Apps, plane "admin") sections split out of the flat config
  // list into their own labeled subgroup so the operator sees at a glance
  // that they govern the apps the developer builds, not this node's own
  // coding agents (docs/deployment-models.md; audit finding M2).
  const groups: { id: string; label: string; items: SectionDef[] }[] = [
    {
      id: "edit",
      label: "Edit",
      items: list.filter((s) => s.group === "edit"),
    },
    {
      id: "config",
      label: "Config",
      items: list.filter(
        (s) => s.group === "config" && s.plane !== "apps",
      ),
    },
    {
      id: "ai-apps",
      label: PRODUCT_NAMES.planea,
      items: list.filter((s) => s.plane === "apps"),
    },
  ].filter((g) => g.items.length > 0);
  // Rendered through the shared SectionRail (promoted from this function,
  // platform tabs F2): the vertical rail at lg+, a scrolling chip row below lg
  // (where this page's grid stacks), the active section kept in view.
  const railGroups: SectionRailGroup<SectionId>[] = groups.map((g) => ({
    id: g.id,
    label: g.label,
    items: g.items.map((s) => ({
      id: s.id,
      label: s.label,
      icon: s.icon,
      trailing: (
        <>
          {isSettingsReadOnly(gov, s.id) && (
            <Tooltip content="Managed by your organization">
              <span className="shrink-0 text-fg-3" aria-label="Managed by your organization">
                <Icon icon={Lock} size={11} />
              </span>
            </Tooltip>
          )}
          <Pill variant={STATUS_TONE[s.status]} className="shrink-0">
            {STATUS_LABEL[s.status]}
          </Pill>
        </>
      ),
    })),
  }));
  return (
    <SectionRail
      groups={railGroups}
      value={active}
      onChange={onChange}
      ariaLabel="Settings sections"
      collapseBelow="lg"
    />
  );
}

// ============================================================ Pricing

function PricingSection({
  config,
  loading,
  error,
  denied,
  deniedPermission,
  onReload,
  readOnly,
}: {
  config: ConfigResponse | null;
  loading: boolean;
  error: Error | null;
  denied?: boolean;
  deniedPermission?: string | null;
  onReload: () => void;
  readOnly?: boolean;
}) {
  const defaults = useApi<PricingDefaultsResponse>(
    "/api/config/pricing/defaults",
  );
  const [overrides, setOverrides] = useState<
    Record<string, ModelPricing>
  >({});
  const [showDefaults, setShowDefaults] = useState(false);
  const [save, setSave] = useState<{
    state: "idle" | "saving" | "ok" | "err";
    message?: string;
    // Advisory problems the cost engine found while rebuilding the
    // dated-pricing table on this save — a malformed
    // [intelligence.pricing.dated] row that was skipped, or a dated
    // timeline whose newest entry disagrees with the flat rate just
    // saved. The save still succeeded (pricing never fails closed on
    // these); this is how the operator finds out an override was
    // silently ignored. See cost.Engine.PricingWarnings.
    warnings?: string[];
  }>({ state: "idle" });

  // Seed local edits from server config when it loads.
  useEffect(() => {
    if (config?.config?.Intelligence?.Pricing?.Models) {
      setOverrides(config.config.Intelligence.Pricing.Models);
    } else {
      setOverrides({});
    }
  }, [config]);

  const modelKeys = useMemo(
    () => Object.keys(overrides).sort(),
    [overrides],
  );
  const defaultKeys = useMemo(
    () => Object.keys(defaults.data?.defaults ?? {}).sort(),
    [defaults.data],
  );

  async function saveAll() {
    if (!config) return;
    setSave({ state: "saving" });
    try {
      // base_etag (T-639): the etag of the config this table was seeded
      // from, so a config.toml changed since is refused with 409 rather
      // than overwritten.
      const res = await fetchJSON<{ saved: boolean; warnings?: string[] }>(
        "/api/config/pricing",
        { base_etag: config.config_etag ?? "" },
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ models: overrides }),
        },
      );
      if (!res.saved) throw new Error("server did not confirm save");
      setSave({
        state: "ok",
        message: "Saved · cost engine reloaded",
        warnings: res.warnings,
      });
      onReload();
    } catch (e) {
      setSave({
        state: "err",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }

  function addOverride(modelKey: string) {
    setOverrides((prev) => {
      if (prev[modelKey]) return prev;
      const def = defaults.data?.defaults[modelKey];
      return {
        ...prev,
        [modelKey]: def ? costPricingToConfig(def) : blankPricing(),
      };
    });
  }

  function removeOverride(modelKey: string) {
    setOverrides((prev) => {
      const next = { ...prev };
      delete next[modelKey];
      return next;
    });
  }

  function updateRate(modelKey: string, field: keyof ModelPricing, val: string) {
    const n = Number(val);
    if (!Number.isFinite(n) || n < 0) return;
    setOverrides((prev) => ({
      ...prev,
      [modelKey]: { ...prev[modelKey], [field]: n },
    }));
  }

  return (
    <ChartShell
      title="Your own prices"
      icon={sectionIcon("pricing")}
      sub="Your own per-million-token rates. Your own price for a model always wins over the price list and the built-in prices; on a managed machine whose organization enforces its prices, the organization's own price for a model wins over yours. Save applies them at once to new activity, with no restart."
      right={
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          {save.state === "ok" && (
            <SuccessCheck label={save.message} className="!text-[11px]" />
          )}
          {save.state === "err" && (
            <Tooltip content={save.message} maxWidth={360}>
              <span tabIndex={0} className="cursor-help text-danger focus:outline-none">
                Save failed
              </span>
            </Tooltip>
          )}
          <Tooltip content="Show the prices built into this version">
            <Button
              size="sm"
              onClick={() => setShowDefaults((v) => !v)}
              className="!rounded-pill"
            >
              Built-in prices · {defaultKeys.length}
            </Button>
          </Tooltip>
          <Tooltip content="Pick a model and set your own price for it">
            <Button size="sm" iconLeft={Plus} onClick={() => setShowDefaults(true)}>
              Add override
            </Button>
          </Tooltip>
          <Button
            variant="soft"
            size="sm"
            onClick={saveAll}
            disabled={save.state === "saving" || loading || !config || readOnly}
            title={readOnly ? "Managed by your organization" : undefined}
          >
            {save.state === "saving" ? "Saving…" : "Save pricing"}
          </Button>
        </div>
      }
    >
      <ChartState
        loading={loading && !config}
        error={error}
        denied={denied}
        deniedPermission={deniedPermission}
        empty={false}
        height={120}
      >
        {save.warnings && save.warnings.length > 0 && (
          <PricingWarningsBanner warnings={save.warnings} />
        )}
        {modelKeys.length === 0 ? (
          <div className="rounded-2 border border-dashed border-line-2 bg-bg-3/40 px-4 py-3 text-[12px] text-fg-3">
            You have not set any prices of your own. Prices in use above
            shows what each model costs now and where that price comes from (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setShowDefaults((v) => !v)}
              className="!inline-flex !gap-0 !border-0 !bg-transparent !p-0 !text-accent hover:!bg-transparent hover:!text-accent-strong"
            >
              {showDefaults ? "hide" : "show"} the {defaultKeys.length} built-in prices
            </Button>
            ). Add one to set your own rate for a model.
          </div>
        ) : (
          <PricingTable
            models={overrides}
            modelKeys={modelKeys}
            defaults={defaults.data?.defaults}
            onChange={updateRate}
            onRemove={removeOverride}
          />
        )}

        <details
          className="mt-4 rounded-2 border border-line-2 bg-bg-2"
          open={showDefaults}
          onToggle={(e) =>
            setShowDefaults((e.target as HTMLDetailsElement).open)
          }
        >
          <Summary className="px-3 py-2 text-[11.5px] text-fg-2">
            Built-in prices ·{" "}
            <span className="font-mono">{defaultKeys.length}</span> models
          </Summary>
          <div className="border-t border-line-1 p-3">
            {defaults.loading && (
              <InlineLoading label="Loading defaults" />
            )}
            {defaults.data && (
              <DefaultsTable
                defaults={defaults.data.defaults}
                dated={defaults.data.dated_defaults}
                onAdd={addOverride}
                existing={new Set(modelKeys)}
              />
            )}
          </div>
        </details>
      </ChartState>
    </ChartShell>
  );
}

// PricingWarningsBanner surfaces advisory problems the cost engine found
// while rebuilding the dated-pricing table on the last save — pricing
// never fails closed on these, so the save above still succeeded; this
// is the only way the operator learns an override was silently ignored
// (a malformed [intelligence.pricing.dated] row, or a dated timeline
// whose newest entry no longer matches the flat rate they just saved).
function PricingWarningsBanner({ warnings }: { warnings: string[] }) {
  return (
    <div className="mb-4 flex items-start gap-3 rounded-3 border border-warn/30 bg-warn-soft/60 px-4 py-2.5 text-[11.5px]">
      <Icon icon={TriangleAlert} size={14} className="mt-0.5 shrink-0 text-warn" />
      <div className="min-w-0 flex-1 text-fg-2">
        <b className="text-fg-1">
          Saved, but the dated-rate table has {warnings.length === 1 ? "a problem" : `${warnings.length} problems`}.
        </b>{" "}
        Historical costs may be right while today&apos;s are wrong - check{" "}
        <code className="rounded-1 border border-line-3 bg-bg-3 px-1.5 py-0.5 font-mono text-[11px] text-fg-1">
          [intelligence.pricing.dated]
        </code>{" "}
        in config.toml.
        <ul className="mt-1.5 list-disc space-y-0.5 pl-4">
          {warnings.map((w, i) => (
            <li key={i} className="text-fg-3">
              {w}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function blankPricing(): ModelPricing {
  return {
    Input: 0,
    Output: 0,
    CacheRead: 0,
    CacheCreation: 0,
    CacheCreation1h: 0,
    LongContextThreshold: 0,
    LongContextInput: 0,
    LongContextOutput: 0,
    LongContextCacheRead: 0,
    LongContextCacheCreation: 0,
    LongContextCacheCreation1h: 0,
  };
}

const PRICING_FIELDS: { key: keyof ModelPricing; label: string }[] = [
  { key: "Input", label: "Input" },
  { key: "Output", label: "Output" },
  { key: "CacheRead", label: "Cache R" },
  { key: "CacheCreation", label: "Cache W (5m)" },
  { key: "CacheCreation1h", label: "Cache W (1h)" },
];

function PricingTable({
  models,
  modelKeys,
  defaults,
  onChange,
  onRemove,
}: {
  models: Record<string, ModelPricing>;
  modelKeys: string[];
  // Built-in reference rates, keyed like `models` — consulted ONLY to
  // read a model's `peak` variant (peak scheduling isn't overridable in
  // this phase; the rates a developer edits below are always the
  // OFF-PEAK base). Absent while /api/config/pricing/defaults is still
  // loading, in which case no peak badge renders yet.
  defaults?: Record<string, CostPricing>;
  onChange: (key: string, field: keyof ModelPricing, val: string) => void;
  onRemove: (key: string) => void;
}) {
  return (
    <Table
      minWidth={820}
      head={
        <tr className="border-b border-line-2">
          <th className="py-1.5 pl-2 font-medium">Model</th>
          {PRICING_FIELDS.map((f) => (
            <Tooltip key={f.key} content="$ per million tokens">
              <th tabIndex={0} className="cursor-help py-1.5 text-right font-medium focus:outline-none">
                {f.label}
              </th>
            </Tooltip>
          ))}
          <th className="py-1.5 pl-3 font-medium" />
        </tr>
      }
    >
      {modelKeys.map((k) => {
        const def = defaults?.[k];
        return (
            <tr
              key={k}
              className="border-b border-line-1 last:border-b-0 hover:bg-bg-3/40"
            >
              <td className="py-1.5 pl-2 font-mono text-fg-1">
                <span className="inline-flex items-center gap-1.5">
                  {k}
                  {def?.peak && <PeakBadge base={def} peak={def.peak} />}
                </span>
              </td>
              {PRICING_FIELDS.map((f) => (
                <td key={f.key} className="py-1.5">
                  <Input
                    mono
                    type="number"
                    step="0.01"
                    min="0"
                    value={models[k][f.key]}
                    onChange={(e) => onChange(k, f.key, e.target.value)}
                    className="ml-auto h-7 w-[88px] !rounded-1 !px-2 !text-[11px] text-right"
                  />
                </td>
              ))}
              <td className="py-1.5 pl-3">
                <Tooltip content="Remove override (revert to default)">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onRemove(k)}
                    className="!p-0 !border-0 !bg-transparent !text-[10.5px] !text-fg-3 hover:!bg-transparent hover:!text-danger"
                  >
                    Reset
                  </Button>
                </Tooltip>
              </td>
            </tr>
        );
      })}
    </Table>
  );
}

function DefaultsTable({
  defaults,
  dated,
  existing,
  onAdd,
}: {
  defaults: Record<string, CostPricing>;
  // Built-in historical rate timelines, keyed like `defaults`. Only
  // models whose price actually changed appear here — most models
  // have no entry, meaning "this rate has been flat since forever."
  dated?: Record<string, DatedCostPricing[]>;
  existing: Set<string>;
  onAdd: (key: string) => void;
}) {
  const [query, setQuery] = useState("");
  const keys = useMemo(() => {
    const q = query.trim().toLowerCase();
    const all = Object.keys(defaults).sort();
    return q ? all.filter((k) => k.toLowerCase().includes(q)) : all;
  }, [defaults, query]);
  return (
    <>
      <Input
        type="search"
        placeholder={`Filter ${Object.keys(defaults).length} models…`}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        className="mb-2"
      />
      <Table
        maxHeight={300}
        stickyHead
        size="sm"
        head={
          <tr className="border-b border-line-2">
            <th className="py-1 pl-2 font-medium">Model</th>
            <th className="py-1 text-right font-medium">Input</th>
            <th className="py-1 text-right font-medium">Output</th>
            <th className="py-1 text-right font-medium">Cache R</th>
            <th className="py-1 text-right font-medium">Cache W</th>
            <th className="py-1 pl-3 font-medium" />
          </tr>
        }
      >
        {keys.map((k) => {
              const p = defaults[k];
              const exists = existing.has(k);
              return (
                <tr
                  key={k}
                  className="border-b border-line-1 last:border-b-0"
                >
                  <td className="py-1 pl-2 font-mono text-fg-1">
                    <span className="inline-flex items-center gap-1.5">
                      {k}
                      {dated?.[k] && dated[k].length > 0 && (
                        <RateHistoryBadge periods={dated[k]} />
                      )}
                      {p.peak && <PeakBadge base={p} peak={p.peak} />}
                    </span>
                  </td>
                  <td className="py-1 text-right font-mono text-fg-2 tabular-nums">
                    {fmtUSD(p.input, true)}
                  </td>
                  <td className="py-1 text-right font-mono text-fg-2 tabular-nums">
                    {fmtUSD(p.output, true)}
                  </td>
                  <td className="py-1 text-right font-mono text-fg-2 tabular-nums">
                    {fmtUSD(p.cache_read, true)}
                  </td>
                  <td className="py-1 text-right font-mono text-fg-2 tabular-nums">
                    {fmtUSD(p.cache_creation, true)}
                  </td>
                  <td className="py-1 pl-3">
                    <Button
                      size="sm"
                      onClick={() => onAdd(k)}
                      disabled={exists}
                    >
                      {exists ? "Already overridden" : "Override"}
                    </Button>
                  </td>
                </tr>
              );
            })}
      </Table>
    </>
  );
}

// RateHistoryBadge marks a built-in price that actually changed
// over time (a `dated_defaults` entry) so the defaults table never
// implies a flat single rate for a model the cost engine is in fact
// pricing on a timeline. Hover/focus shows every period, oldest first.
function RateHistoryBadge({ periods }: { periods: DatedCostPricing[] }) {
  const sorted = useMemo(
    () =>
      [...periods].sort((a, b) =>
        a.effective_from.localeCompare(b.effective_from),
      ),
    [periods],
  );
  const content = (
    <div className="max-w-[280px] text-left">
      <div className="mb-1 font-medium text-fg-1">
        Rate changed over time
      </div>
      <div className="space-y-1">
        {sorted.map((p, i) => (
          <div
            key={i}
            className="flex items-baseline justify-between gap-3 font-mono text-[10.5px]"
          >
            <span className="text-fg-3">{fmtEffectiveFrom(p.effective_from)}</span>
            <span className="text-fg-1 tabular-nums">
              {fmtUSD(p.input, true)} in / {fmtUSD(p.output, true)} out
            </span>
          </div>
        ))}
      </div>
    </div>
  );
  return (
    <Tooltip content={content} maxWidth={320}>
      <span
        tabIndex={0}
        aria-label={`Rate history - ${sorted.length} period${sorted.length === 1 ? "" : "s"}`}
        className="inline-grid h-4 w-4 shrink-0 cursor-help place-items-center rounded-pill border border-line-3 text-fg-3 hover:border-accent/50 hover:text-accent focus:outline-none"
      >
        <Icon icon={Clock} size={9} />
      </span>
    </Tooltip>
  );
}

// fmtEffectiveFrom renders a DatedCostPricing.effective_from instant as
// a short date, or "since forever" for Go's time.Time zero value
// ("0001-01-01T00:00:00Z") — the idiomatic way the cost engine spells
// the oldest, open-ended period of a rate timeline.
function fmtEffectiveFrom(iso: string): string {
  if (!iso || iso.startsWith("0001-01-01")) return "since forever";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
}

// WEEKDAY_ABBR indexes like Go's time.Weekday (0=Sun..6=Sat) — the same
// numbering PeakWindow.days uses on the wire.
const WEEKDAY_ABBR = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

// formatWeekdays collapses a set of weekday numbers into contiguous
// range labels, e.g. [1,2,3,4,5] -> "Mon-Fri", [0,6] -> "Sun, Sat",
// and all seven -> "every day". Does not handle a range that wraps
// past Saturday into Sunday (v1 schedules don't author one).
function formatWeekdays(days: number[]): string {
  const sorted = [...new Set(days)].sort((a, b) => a - b);
  if (sorted.length === 0) return "";
  if (sorted.length === 7) return "every day";
  const labels: string[] = [];
  let start = sorted[0];
  let prev = sorted[0];
  for (let i = 1; i <= sorted.length; i++) {
    const d = sorted[i];
    if (d === prev + 1) {
      prev = d;
      continue;
    }
    labels.push(
      start === prev
        ? WEEKDAY_ABBR[start]
        : `${WEEKDAY_ABBR[start]}-${WEEKDAY_ABBR[prev]}`,
    );
    start = d;
    prev = d;
  }
  return labels.join(", ");
}

// formatPeakSchedule renders a PeakSchedule as one compact human-
// readable clause, e.g. "Mon-Fri 01:00-04:00, 06:00-10:00 UTC" for
// deepseek-v4-pro's two same-weekday windows. Windows that share an
// identical weekday set are grouped onto one line so the schedule
// doesn't repeat the day range per window; windows on different
// weekday sets are joined with "; ".
function formatPeakSchedule(schedule: PeakSchedule): string {
  const windows = schedule?.windows ?? [];
  if (windows.length === 0) return "no active window";
  const order: string[] = [];
  const groups = new Map<string, { days: number[]; times: string[] }>();
  for (const w of windows) {
    const key = [...new Set(w.days)].sort((a, b) => a - b).join(",");
    let g = groups.get(key);
    if (!g) {
      g = { days: w.days, times: [] };
      groups.set(key, g);
      order.push(key);
    }
    g.times.push(`${w.start_utc}-${w.end_utc}`);
  }
  return order
    .map((key) => {
      const g = groups.get(key)!;
      return `${formatWeekdays(g.days)} ${g.times.join(", ")} UTC`;
    })
    .join("; ");
}

// PeakBadge marks a model that bills at a higher rate during recurring
// UTC windows (`cost.Pricing.Peak`) — today only deepseek-v4-pro. `base`
// is the OFF-PEAK rate the surrounding row already shows; the badge's
// tooltip is the only place the peak rates and the window are spelled
// out, mirroring RateHistoryBadge's hover-for-detail idiom so the table
// itself stays exactly as compact as it is for every non-peak model.
function PeakBadge({
  base,
  peak,
}: {
  base: Pick<CostPricing, "input" | "output" | "cache_read">;
  peak: PeakRates;
}) {
  const windowLabel = useMemo(() => formatPeakSchedule(peak.schedule), [peak.schedule]);
  const content = (
    <div className="max-w-[280px] text-left">
      <div className="mb-1 font-medium text-fg-1">Peak-hours pricing</div>
      <div className="space-y-1">
        <div className="flex items-baseline justify-between gap-3 font-mono text-[10.5px]">
          <span className="text-fg-3">Off-peak</span>
          <span className="text-fg-1 tabular-nums">
            {fmtUSD(base.input, true)} in / {fmtUSD(base.output, true)} out
          </span>
        </div>
        <div className="flex items-baseline justify-between gap-3 font-mono text-[10.5px]">
          <span className="text-fg-3">Peak</span>
          <span className="text-fg-1 tabular-nums">
            {fmtUSD(peak.input, true)} in / {fmtUSD(peak.output, true)} out
          </span>
        </div>
      </div>
      <div className="mt-1.5 border-t border-line-2 pt-1 text-[10.5px] text-fg-3">
        {windowLabel}
      </div>
    </div>
  );
  return (
    <Pill variant="accent" title={content}>
      <Icon icon={Zap} size={9} />
      peak
    </Pill>
  );
}

// ============================================================ Backfill

function BackfillSection() {
  const status = useApi<BackfillStatusResponse>("/api/backfill/status");
  const [jobs, setJobs] = useState<Record<string, BackfillJob>>({});
  // trackerOpen drives the progress dialog. Auto-opens on Run / Run All so
  // the operator sees live output instead of guessing from per-row pills;
  // closing it doesn't cancel the jobs (they run in the observer process
  // and continue accumulating output for the next reopen).
  const [trackerOpen, setTrackerOpen] = useState(false);

  // Restore jobs on mount: the registry is process-local in the
  // observer, so navigating away from Settings then back lost the
  // running indicator pre-fix even though the subprocess was still
  // alive. /api/backfill/jobs returns every job newest-first; collapse
  // to one per mode (the freshest) to match the UI's single-job-per-mode
  // model. The poll useEffect below picks up any restored status="running"
  // entries automatically.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const list = await fetchJSON<BackfillJobsListResponse>(
          "/api/backfill/jobs",
        );
        if (cancelled || !list?.jobs?.length) return;
        const byMode: Record<string, BackfillJob> = {};
        for (const j of list.jobs) {
          if (!byMode[j.mode]) byMode[j.mode] = j;
        }
        setJobs((prev) => ({ ...byMode, ...prev }));
      } catch {
        // soft-fail — list is best-effort UX restoration
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function run(mode: string) {
    setTrackerOpen(true);
    try {
      const res = await fetchJSON<BackfillRunResponse>(
        "/api/backfill/run",
        undefined,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode }),
        },
      );
      setJobs((prev) => ({
        ...prev,
        [mode]: {
          id: res.job_id,
          mode: res.mode,
          status: res.status,
          started_at: res.started_at,
          output: "",
        },
      }));
    } catch (e) {
      setJobs((prev) => ({
        ...prev,
        [mode]: {
          id: "",
          mode,
          status: "failed",
          started_at: new Date().toISOString(),
          output: "",
          error: e instanceof Error ? e.message : String(e),
        },
      }));
    }
  }

  // Poll every running job every 3s.
  useEffect(() => {
    const running = Object.values(jobs).filter(
      (j) => j.status === "running" && j.id,
    );
    if (running.length === 0) return;
    const id = setInterval(async () => {
      for (const j of running) {
        try {
          const fresh = await fetchJSON<BackfillJob>(
            `/api/backfill/jobs/${j.id}`,
          );
          setJobs((prev) => ({ ...prev, [j.mode]: fresh }));
        } catch {
          // ignore — next tick retries
        }
      }
    }, 3000);
    return () => clearInterval(id);
  }, [jobs]);

  const anyRunning = Object.values(jobs).some((j) => j.status === "running");

  async function runAll() {
    if (!status.data) return;
    setTrackerOpen(true);
    for (const m of status.data.modes) {
      const j = jobs[m.mode];
      if (j?.status === "running") continue;
      await run(m.mode);
    }
  }

  const jobList = Object.values(jobs);
  const runningCount = jobList.filter((j) => j.status === "running").length;
  const doneCount = jobList.filter((j) => j.status === "done").length;
  const failedCount = jobList.filter((j) => j.status === "failed").length;

  // Full rescan (P4.13/E2): `observer scan --force [--adapter]`
  // through the same job registry. The adapter list comes from the
  // tools-status catalog; the server re-validates against its own
  // injected catalog regardless.
  const toolsStatus = useApi<ToolsStatusResponse>("/api/tools/status");
  const [scanAdapter, setScanAdapter] = useState("");
  async function runScan() {
    setTrackerOpen(true);
    const mode = scanAdapter ? `scan:${scanAdapter}` : "scan";
    try {
      const res = await fetchJSON<BackfillRunResponse>("/api/scan/run", undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ adapter: scanAdapter }),
      });
      setJobs((prev) => ({
        ...prev,
        [mode]: {
          id: res.job_id,
          mode: res.mode,
          status: res.status,
          started_at: res.started_at,
          output: "",
        },
      }));
    } catch (e) {
      setJobs((prev) => ({
        ...prev,
        [mode]: {
          id: "",
          mode,
          status: "failed",
          started_at: new Date().toISOString(),
          output: "",
          error: e instanceof Error ? e.message : String(e),
        },
      }));
    }
  }

  return (
    <ChartShell
      title="Backfill jobs"
      icon={sectionIcon("backfill")}
      sub="Each mode re-fills a column or row class added in a later migration. SQL-checkable modes show a candidate count; file-walking modes mark `-1` (only the run itself can count). Jobs spawn the observer CLI subprocess with the current config path."
      right={
        status.data && status.data.modes.length > 0 ? (
          <Tooltip content="Fire every mode in sequence">
            <Button variant="soft" size="sm" onClick={runAll} disabled={anyRunning}>
              {anyRunning ? "Running…" : "Run all"}
            </Button>
          </Tooltip>
        ) : null
      }
    >
      {jobList.length > 0 && !trackerOpen && (
        <div className="mb-3 flex items-center gap-2 rounded-2 border border-line-2 bg-bg-2 px-3 py-2 text-[11.5px]">
          <span className="text-fg-2">
            {runningCount > 0 && (
              <>
                <b className="text-accent">{runningCount} running</b>
                {(doneCount > 0 || failedCount > 0) && " · "}
              </>
            )}
            {doneCount > 0 && (
              <>
                <span className="text-success">{doneCount} done</span>
                {failedCount > 0 && " · "}
              </>
            )}
            {failedCount > 0 && (
              <span className="text-danger">{failedCount} failed</span>
            )}
          </span>
          <Button size="sm" onClick={() => setTrackerOpen(true)} className="ml-auto">
            View progress
          </Button>
        </div>
      )}

      <div className="mb-3 rounded-2 border border-line-2 bg-bg-2 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
          <span className="font-semibold text-fg-1">Full rescan</span>
          <span className="text-fg-3">
            re-walks session files from offset 0 (idempotent; the recovery
            path for watcher gaps) -
          </span>
          <Select
            value={scanAdapter}
            onChange={(e) => setScanAdapter(e.target.value)}
            className="!w-auto"
            options={[
              { value: "", label: "all adapters" },
              ...(toolsStatus.data?.tools ?? []).map((t) => ({
                value: t.tool,
                label: t.tool,
              })),
            ]}
          />
          <Button
            variant="soft"
            size="sm"
            onClick={runScan}
            disabled={
              jobs[scanAdapter ? `scan:${scanAdapter}` : "scan"]?.status ===
              "running"
            }
          >
            {jobs[scanAdapter ? `scan:${scanAdapter}` : "scan"]?.status ===
            "running"
              ? "Rescanning…"
              : "Rescan"}
          </Button>
        </div>
      </div>

      <ChartState
        loading={status.loading && !status.data}
        error={status.error}
        denied={status.denied}
        deniedPermission={status.deniedPermission}
        empty={!status.data?.modes.length}
        emptyHint="No backfill modes registered."
        height={160}
      >
        {status.data && (
          <ul className="space-y-2">
            {status.data.modes.map((m) => {
              const job = jobs[m.mode];
              return (
                <li
                  key={m.mode}
                  className="rounded-2 border border-line-1 bg-bg-2 px-3 py-2"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[12px] text-fg-1">
                          {m.mode}
                        </span>
                        <span className="font-mono text-[10.5px] text-fg-3">
                          {m.flag}
                        </span>
                        <CandidatesPill
                          count={m.candidates}
                          note={m.candidates_note}
                        />
                        {job && <JobStatusPill status={job.status} />}
                      </div>
                      <p className="mt-0.5 text-[11px] text-fg-2">
                        {m.description}
                      </p>
                    </div>
                    <Button
                      variant="soft"
                      size="sm"
                      onClick={() => run(m.mode)}
                      disabled={job?.status === "running"}
                    >
                      {job?.status === "running" ? "Running…" : "Run"}
                    </Button>
                  </div>

                  {job && (job.status === "done" || job.status === "failed") && (
                    <details className="mt-2 rounded-1 border border-line-2 bg-bg-3">
                      <Summary className="px-2 py-1 text-caption text-fg-3">
                        Output · exit {job.exit_code ?? "?"} ·{" "}
                        {job.output.length.toLocaleString()}B
                        {job.error && (
                          <span className="ml-2 text-danger">{job.error}</span>
                        )}
                      </Summary>
                      <pre className="m-0 max-h-[200px] overflow-auto whitespace-pre-wrap break-all px-2 py-1.5 font-mono text-[11px] text-fg-2">
                        {job.output || "(no output captured)"}
                      </pre>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </ChartState>
      <BackfillTrackerDialog
        open={trackerOpen}
        onClose={() => setTrackerOpen(false)}
        jobs={jobList}
        runningCount={runningCount}
        doneCount={doneCount}
        failedCount={failedCount}
      />
    </ChartShell>
  );
}

// BackfillTrackerDialog — progress surface that auto-opens on Run / Run
// All. Lists every job (running + done + failed) with streaming output
// for running jobs (polled by the parent every 3s; the job's Output
// field accumulates chunks as the subprocess writes them). Closing the
// dialog does NOT cancel jobs — they continue in the observer process
// and the banner reopens it on demand.
function BackfillTrackerDialog({
  open,
  onClose,
  jobs,
  runningCount,
  doneCount,
  failedCount,
}: {
  open: boolean;
  onClose: () => void;
  jobs: BackfillJob[];
  runningCount: number;
  doneCount: number;
  failedCount: number;
}) {
  return (
    <SlideOver
      open={open}
      onClose={onClose}
      title="Backfill progress"
      subtitle={
        <span>
          {runningCount > 0 && (
            <>
              <b className="text-accent">{runningCount} running</b>
              {(doneCount > 0 || failedCount > 0) && " · "}
            </>
          )}
          {doneCount > 0 && (
            <>
              <span className="text-success">{doneCount} done</span>
              {failedCount > 0 && " · "}
            </>
          )}
          {failedCount > 0 && (
            <span className="text-danger">{failedCount} failed</span>
          )}
          {jobs.length === 0 && "no jobs yet - click Run to kick one off"}
        </span>
      }
      width={720}
    >
      <div className="p-4">
        {jobs.length === 0 ? (
          <div className="rounded-2 border border-dashed border-line-2 px-4 py-6 text-center text-[12px] text-fg-3">
            No backfill jobs have been started in this session.
          </div>
        ) : (
          <ul className="space-y-3">
            {jobs.map((j) => (
              <BackfillTrackerRow key={j.mode + ":" + j.id} job={j} />
            ))}
          </ul>
        )}
      </div>
    </SlideOver>
  );
}

function BackfillTrackerRow({ job }: { job: BackfillJob }) {
  // Pin the scrollable output to the bottom on each render while the
  // job is running so the operator sees the latest chunks land
  // without manually scrolling. Stops once the job finishes so they
  // can scroll up to inspect.
  const preRef = useRef<HTMLPreElement>(null);
  useEffect(() => {
    if (job.status !== "running") return;
    const el = preRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [job.output, job.status]);

  return (
    <li className="rounded-2 border border-line-1 bg-bg-2">
      <div className="flex items-center justify-between gap-3 border-b border-line-1 px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-[12px] text-fg-1">{job.mode}</span>
          <JobStatusPill status={job.status} />
          {job.exit_code != null && job.status !== "running" && (
            <span className="font-mono text-[10.5px] text-fg-3">
              exit {job.exit_code}
            </span>
          )}
        </div>
        <span className="font-mono text-[10.5px] text-fg-3">
          {job.output.length.toLocaleString()}B
        </span>
      </div>
      {job.error && (
        <div className="border-b border-line-1 px-3 py-1.5 text-[11px] text-danger">
          {job.error}
        </div>
      )}
      <pre
        ref={preRef}
        className="m-0 max-h-[280px] overflow-auto whitespace-pre-wrap break-all px-3 py-2 font-mono text-[11px] text-fg-2"
      >
        {job.output || (job.status === "running" ? "(starting…)" : "(no output)")}
      </pre>
    </li>
  );
}

function CandidatesPill({
  count,
  note,
}: {
  count: number;
  note?: string;
}) {
  if (count < 0) {
    return (
      <Pill title={note}>
        scan needed
      </Pill>
    );
  }
  if (count === 0) {
    return <Pill variant="success">all filled</Pill>;
  }
  return (
    <Pill variant={count > 1000 ? "warn" : "info"}>
      {fmtInt(count)} candidates
    </Pill>
  );
}

// JobStatusPill renders a background job's status from the ONE JOB_STATUS
// table (@shared/lib/sessionVocab); running spins.
function JobStatusPill({ status }: { status: string }) {
  return <VocabPill vocab="jobStatus" table={JOB_STATUS} value={status} />;
}

// ============================================================ Intelligence

// The keys the hand-written Intelligence form (and the Code intelligence
// card) already edit, so the schema-driven "More settings" card below them
// never renders the same key twice.
const INTELLIGENCE_FORM_FIELDS = new Set([
  "Intelligence.SummaryModel",
  "Intelligence.APIKeyEnv",
  "Intelligence.MonthlyBudgetUSD",
  "CodeIntel.Enabled",
]);

function IntelligenceSection({
  config,
  schema,
  loading,
  error,
  denied,
  deniedPermission,
  onReload,
  readOnly,
}: {
  config: ConfigResponse | null;
  schema: ConfigSchemaDescriptor | null;
  loading: boolean;
  error: Error | null;
  denied?: boolean;
  deniedPermission?: string | null;
  onReload: () => void;
  readOnly?: boolean;
}) {
  const intel = config?.config?.Intelligence;
  const [summaryModel, setSummaryModel] = useState("");
  const pricedModels = usePricedModels();
  const [apiKeyEnv, setApiKeyEnv] = useState("");
  const [monthlyBudget, setMonthlyBudget] = useState(0);
  const [save, setSave] = useState<{
    state: "idle" | "saving" | "ok" | "err";
    message?: string;
  }>({ state: "idle" });

  useEffect(() => {
    if (!intel) return;
    setSummaryModel(intel.SummaryModel ?? "");
    setApiKeyEnv(intel.APIKeyEnv ?? "");
    setMonthlyBudget(intel.MonthlyBudgetUSD ?? 0);
  }, [intel]);

  async function saveSection() {
    setSave({ state: "saving" });
    try {
      const res = await saveConfigSection("intelligence", {
        SummaryModel: summaryModel,
        APIKeyEnv: apiKeyEnv,
        MonthlyBudgetUSD: monthlyBudget,
      });
      if (!res.saved) throw new Error("server did not confirm save");
      if (res.restart_required) markRestartPending("intelligence");
      setSave({
        state: "ok",
        message: res.restart_required
          ? "Saved · applies after a restart (Restart now in the banner)"
          : "Saved",
      });
      onReload();
    } catch (e) {
      setSave({
        state: "err",
        message: e instanceof Error ? e.message : String(e),
      });
    }
  }

  return (
    <ChartShell
      title="Intelligence"
      icon={sectionIcon("intelligence")}
      sub="Summary model + monthly budget. Saving writes config.toml and surfaces a Restart-required banner - these consumers bind config at startup, unlike pricing."
      right={
        <div className="flex items-center gap-2 text-[11px]">
          {save.state === "ok" && (
            <SuccessCheck label={save.message} className="!text-[11px]" />
          )}
          {save.state === "err" && (
            <Tooltip content={save.message} maxWidth={360}>
              <span tabIndex={0} className="cursor-help text-danger focus:outline-none">
                Save failed
              </span>
            </Tooltip>
          )}
          <Button
            variant="soft"
            size="sm"
            onClick={saveSection}
            disabled={save.state === "saving" || loading || !intel || readOnly}
            title={readOnly ? "Managed by your organization" : undefined}
          >
            {save.state === "saving" ? "Saving…" : "Save section"}
          </Button>
        </div>
      }
    >
      <ChartState
        loading={loading && !config}
        error={error}
        denied={denied}
        deniedPermission={deniedPermission}
        empty={!intel}
        emptyHint="Intelligence section unavailable."
        height={200}
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Field label="Summary model" hint="Used for session summaries (Summarize now, below). Pick a priced model, or type another id.">
            <SinglePicker
              options={keepSelected(pricedModels.options, summaryModel ? [summaryModel] : [])}
              value={summaryModel}
              onChange={setSummaryModel}
              allowFree
              loading={pricedModels.loading}
              placeholder="Pick a model…"
              ariaLabel="Summary model"
            />
          </Field>
          <Field label="API key env" hint="Env var name to read the summary API key from.">
            <Input
              mono
              type="text"
              value={apiKeyEnv}
              onChange={(e) => setApiKeyEnv(e.target.value)}
              placeholder="ANTHROPIC_API_KEY"
              className="h-8"
            />
          </Field>
          <Field label="Monthly budget (USD)" hint="Drives the MTD budget bar on the Analysis tab.">
            <Input
              mono
              type="number"
              min="0"
              step="10"
              value={monthlyBudget}
              onChange={(e) => setMonthlyBudget(Number(e.target.value) || 0)}
              className="h-8"
            />
            <div className="mt-1 text-[11px] text-fg-3">
              Current: <strong>{fmtUSD(monthlyBudget)}</strong>
            </div>
          </Field>
        </div>
        {/* `observer summarize` as a dashboard job (backlog item 6): the
            same command, run with this section's saved model and key
            variable. It is an outbound call with the operator's own key, so
            the confirm step says exactly that. */}
        <div className="mt-4 rounded-3 border border-line-2 bg-bg-2 p-4 text-[11.5px]">
          <div className="text-[12px] font-semibold text-fg-1">Summarize sessions now</div>
          <p className="m-0 mt-0.5 text-fg-3">
            Writes a short summary for every session that has none, using the saved summary
            model. Save this section first if you just changed it.
          </p>
          <CommandJobButton
            job="summarize"
            className="mt-2"
            disabled={readOnly}
            confirmLabel="Send sessions to the model?"
            // no-bare-usd:allow (not money: an environment variable name)
            armedNote={`Sends a digest of each unsummarized session (action types, file paths and commands as stored) to ${intel?.SummaryModel || "the summary model"}, using the key in $${intel?.APIKeyEnv || "ANTHROPIC_API_KEY"}.`}
            runningLabel="Summarizing…"
            doneText="Summaries written."
          >
            Summarize now
          </CommandJobButton>
        </div>
        {/* Code intelligence is opt-in (D-307): one click turns it on,
            no command to run. */}
        <CodeIntelCard config={config} readOnly={readOnly} onSaved={onReload} />
        <CodeIndexCard />
        <CodeQueryCard />
        {/* Every other key the schema places in this section ([codeintel]
            tuning, [predict], [guidance], [projects], scoring) - this
            bespoke section rendered none of them before. */}
        <div className="mt-4">
          <SchemaSection
            section="intelligence"
            config={config}
            schema={schema}
            readOnly={readOnly}
            excludeFieldPaths={INTELLIGENCE_FORM_FIELDS}
            onSaved={onReload}
            compact
          />
        </div>
      </ChartState>
    </ChartShell>
  );
}

// Field is this page's local name for the shared SettingRow in its
// stacked layout (label above the control, hint below). Kept as a shim so
// the existing call sites are untouched.
function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <SettingRow layout="stack" label={label} help={hint}>
      {children}
    </SettingRow>
  );
}

// ============================================================ SectionView
//
// Per-section router. Sections with a registered structured spec
// (`./settings/sectionSpecs`) render that hand-written form first, then a
// schema-driven "More settings" card for every key of the section the spec
// does not cover; every other section renders entirely from the schema
// (dashboard-config-management plan P1-7). Nothing is read-only any more
// except what the schema says is: secrets, owner-elsewhere keys and
// deprecated aliases.

// CodeSecurityCardLazy is the Code security card (security pillar plan
// section 6.5) as its own chunk: it loads only on a node where the
// `security` component is active.
const CodeSecurityCardLazy = lazy(() =>
  import("./settings/CodeSecurityCard").then((m) => ({ default: m.CodeSecurityCard })),
);

function SectionView({
  section,
  config,
  schema,
  onReload,
  readOnly,
}: {
  section: SectionId;
  config: ConfigResponse | null;
  schema: ConfigSchemaDescriptor | null;
  onReload: () => void;
  readOnly?: boolean;
}) {
  const spec = SECTION_SPECS[section];
  // The process section's unsaved edit, for the data-volume card beside the
  // capture limits.
  const [processDraft, setProcessDraft] = useState<Record<string, unknown> | null>(null);
  const componentState = useComponentState().data;
  const componentView = componentState?.view;
  const showCodeSecurity = section === "guard" && codeSecurityCardVisible(componentView);
  if (spec) {
    return (
      <StructuredConfigSection
        spec={spec}
        icon={sectionIcon(section)}
        config={config}
        readOnly={readOnly}
        onDraftChange={section === "process" ? setProcessDraft : undefined}
        footer={
          <>
            {section === "antigravity" ? (
              <AntigravityHelperCard />
            ) : section === "process" ? (
              <>
                <ProcessCaptureEstimateCard draft={processDraft} />
                <ProcessCaptureStatusCard />
                <ETWCapturerCard />
              </>
            ) : section === "retention" ? (
              <PruneNowCard />
            ) : section === "profiles" ? (
              <>
                <ToolProfilesCard readOnly={readOnly} onChanged={onReload} />
                <ProjectProfilesCard readOnly={readOnly} />
                <CustomProfilesCard config={config} onChanged={onReload} readOnly={readOnly} />
                <ProfilesReferenceCard />
              </>
            ) : section === "mcp" ? (
              <>
                <SetUpWithMyAgentCard />
                <MCPValueMeterCard />
                <ContractCard />
              </>
            ) : section === "routing" ? (
              <>
                <RoutingRulesEditorCard readOnly={readOnly} />
                <RoutingShapesCards readOnly={readOnly} />
              </>
            ) : section === "terminal" ? (
              <>
                <ShellWrapCard readOnly={readOnly} />
                <LaunchToolPathsCard readOnly={readOnly} />
                <DefaultWorkspaceCard readOnly={readOnly} />
              </>
            ) : section === "browser" ? (
              <BrowserCaptureCard readOnly={readOnly} />
            ) : section === "observability" ? (
              <>
                <AppsSwitchCard readOnly={readOnly} />
                <SdkDestinationCard config={config} readOnly={readOnly} onSaved={onReload} />
              </>
            ) : section === "org" ? (
              <MessageSurfacesCard config={config} readOnly={readOnly} onSaved={onReload} />
            ) : section === "dashboard" ? (
              <LiveRibbonCard config={config} readOnly={readOnly} onSaved={onReload} />
            ) : showCodeSecurity ? (
              <Suspense fallback={null}>
                <CodeSecurityCardLazy
                  config={config}
                  components={componentView}
                  securitySelected={componentState?.security_selected}
                  readOnly={readOnly} onSaved={onReload} />
              </Suspense>
            ) : null}
            <div className="mt-4">
              <SchemaSection
                section={section}
                config={config}
                schema={schema}
                readOnly={readOnly}
                excludeFieldPaths={
                  section === "org"
                    ? withMessageSurfaces(specFieldPaths(spec))
                    : section === "dashboard"
                      ? withFields(specFieldPaths(spec), [LIVE_RIBBON_FIELD])
                      : section === "observability"
                      ? withFields(specFieldPaths(spec), [...SDK_DESTINATION_FIELDS, ...TELEMETRY_SWITCH_FIELDS])
                      : showCodeSecurity
                      ? withFields(specFieldPaths(spec), codeSecurityFieldPaths())
                      : specFieldPaths(spec)
                }
                onSaved={onReload}
                compact
              />
            </div>
          </>
        }
      />
    );
  }
  return (
    <SchemaSection
      section={section}
      title={SECTIONS.find((s) => s.id === section)?.label ?? section}
      icon={sectionIcon(section)}
      config={config}
      schema={schema}
      readOnly={readOnly}
      onSaved={onReload}
    />
  );
}

// specFieldPaths lists the JSON field paths a hand-written spec already
// edits, so the schema card below it never renders the same key twice.
// withMessageSurfaces adds the [messages] keys to an exclusion set: the
// Organization section renders them on MessageSurfacesCard (T-854), so the
// schema-driven "More settings" card must not offer them a second time.
// withFields adds a card's own field paths to an exclusion set (the Code
// security card renders the [security.*] keys it offers).
function withFields(paths: Set<string>, fields: readonly string[]): Set<string> {
  for (const f of fields) paths.add(f);
  return paths;
}

function withMessageSurfaces(paths: Set<string>): Set<string> {
  for (const s of SURFACE_SETTINGS) paths.add(`Messages.${s.key}`);
  return paths;
}

function specFieldPaths(spec: SectionSpec): Set<string> {
  const out = new Set<string>();
  for (const f of spec.fields ?? []) out.add([...spec.path, f.id].join("."));
  for (const g of spec.groups ?? []) {
    for (const f of g.fields) out.add([...g.path, f.id].join("."));
  }
  return out;
}

// RoutingRulesEditorCard — the R2.2 [[routing.rules]] fragment editor
// under Settings → Routing (operator checkpoint Q3 FULL). Reads the
// current rules as TOML from /api/routing/policy (the encoder dialect
// — exactly what config.toml holds), validates via
// /api/routing/policy/lint, and saves through the ONE config seam:
// PUT /api/config/section/routing with RulesTOML. The server re-runs
// the same gate (parse + config.Load shape checks + error-severity
// compiler lint), so a malformed fragment is refused with the file
// untouched. Restart-honest like every routing config write.

type RoutingLintFinding = {
  check: string;
  rule?: string;
  severity: string;
  message: string;
};
type RoutingPolicyView = {
  rules_toml: string;
  rules: number;
  policy: string;
  policy_hash: string;
  lint: RoutingLintFinding[] | null;
  config_path: string;
  note: string;
};
type RoutingRulesLintResult = {
  ok: boolean;
  problems: string[];
  lint: RoutingLintFinding[] | null;
  rules: number;
};

const ROUTING_RULES_PLACEHOLDER = `# No custom rules yet. Example - route read-only turns to haiku-class:
#
# [[routing.rules]]
# name = "cheap-reads"
# when.turn_kind = "read_only"
# action.route_to_tier = "haiku-class"
# action.reason = "overpowered_read"`;

function RoutingRulesEditorCard({ readOnly }: { readOnly?: boolean }) {
  const policy = useApi<RoutingPolicyView>("/api/routing/policy");
  const [draft, setDraft] = useState<string | null>(null);
  const [lint, setLint] = useState<RoutingRulesLintResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");

  const text = draft ?? policy.data?.rules_toml ?? "";

  const validate = async (): Promise<RoutingRulesLintResult | null> => {
    setBusy(true);
    setError("");
    try {
      const res = await fetchJSON<RoutingRulesLintResult>("/api/routing/policy/lint", undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rules_toml: text }),
      });
      setLint(res);
      return res;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return null;
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    // Lint-first save: the Validate check runs before the write, and
    // the server runs the same gate again at the PUT.
    const res = await validate();
    if (!res || !res.ok) return;
    setBusy(true);
    setError("");
    try {
      const cfg = await fetchJSON<{ config: { Routing: Record<string, unknown> } }>("/api/config");
      const sec = { ...cfg.config.Routing, RulesTOML: text };
      await saveConfigSection("routing", sec);
      markRestartPending("routing");
      setSaved(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const findings = lint?.lint ?? [];
  return (
    <Card className="mt-4 text-[11.5px]">
      <div className="text-[12px] font-semibold text-fg-1">
        Custom rules - [[routing.rules]]
        <HelpInd id="card.settings_routing_rules" />
      </div>
      <p className="m-0 mt-0.5 text-fg-3">
        Custom rows append AFTER the template's rules and are walked top-down, first match wins. Saving replaces ALL
        custom rules (an empty editor clears them); the save is lint-gated - a fragment that would fail the next
        daemon start is refused with the file untouched. Tier overrides, path classes, budgets, privacy rules, local upstreams and fallbacks have their own cards on this page; key pools hold API keys and stay in config.toml.
      </p>
      {policy.error && <p className="m-0 mt-2 text-danger">{String(policy.error)}</p>}
      <Textarea
        mono
        className="mt-3 h-56 leading-relaxed"
        value={text}
        onChange={(e) => {
          setDraft(e.target.value);
          setLint(null);
          setSaved(false);
        }}
        placeholder={ROUTING_RULES_PLACEHOLDER}
        spellCheck={false}
        disabled={policy.loading}
      />

      {lint && lint.ok && (
        <div className="mt-2 text-success">
          Lints clean - {lint.rules} rule(s).
          {findings.length > 0 && " Warnings below (non-blocking):"}
        </div>
      )}
      {lint && !lint.ok && (
        <div className="mt-2 space-y-0.5 text-danger">
          {lint.problems.map((p, i) => (
            <div key={i}>{p}</div>
          ))}
        </div>
      )}
      {findings.length > 0 && (
        <div className="mt-1 space-y-0.5 text-fg-3">
          {findings.map((f, i) => (
            <div key={i}>
              [{f.severity}] {f.check}
              {f.rule ? ` rule=${f.rule}` : ""}: {f.message}
            </div>
          ))}
        </div>
      )}
      {error && <p className="m-0 mt-2 text-danger">{error}</p>}
      <div className="mt-3 flex items-center gap-2">
        <Button
          onClick={validate}
          disabled={busy || policy.loading}
          loading={busy}
        >
          {busy ? "Working…" : "Validate"}
        </Button>
        <Button
          variant="primary"
          onClick={save}
          disabled={busy || policy.loading || readOnly}
          title={readOnly ? "Managed by your organization" : undefined}
        >
          Save rules
        </Button>
        {saved && <Pill variant="warn">saved - applies after a restart (Restart now in the banner)</Pill>}
        {policy.data && !saved && (
          <span className="text-fg-3">
            {policy.data.rules} rule(s) on disk · policy {policy.data.policy} @{" "}
            <code className="font-mono text-[10.5px]">{policy.data.policy_hash}</code>
          </span>
        )}
      </div>
    </Card>
  );
}

// MCP_TOOL_VERDICT - the MCP value meter's verdict (tone + wording); glyph
// from VOCAB_ICONS.mcpToolVerdict. An unrecognized verdict reads as no data.
const MCP_TOOL_VERDICT: VocabTable = {
  active: { tone: "success", label: "earning its overhead" },
  low_use: { tone: "warn", label: "low use for the tax" },
  unused: { tone: "warn", label: "paying tax, zero calls" },
  no_data: { tone: "neutral", label: "no usage data" },
};

// MCPValueMeterCard - the P4.10 value meter under the MCP section:
// what the retrieval tools actually got called vs the per-turn schema
// overhead MCP registration costs. Same numbers as the advisor's
// mcp_overhead detector, standing instead of one-off. Honesty rules:
// audit-off renders as "no usage data", never "unused".
function MCPValueMeterCard() {
  const meter = useApi<MCPValueResponse>("/api/mcp/value");
  const m = meter.data;
  const verdictPill = (v: MCPValueResponse["verdict"]) => (
    <VocabPill vocab="mcpToolVerdict" table={MCP_TOOL_VERDICT} value={v in MCP_TOOL_VERDICT ? v : "no_data"} />
  );
  return (
    <ChartShell
      title="Value meter"
      icon={Gauge}
      sub="Are the MCP tools worth their per-turn schema overhead? Computed from your own last 30 days."
    >
      <ChartState
        loading={meter.loading}
        error={meter.error}
        denied={meter.denied}
        deniedPermission={meter.deniedPermission}
        empty={!meter.loading && !m}
        emptyHint="No data."
      >
        {m && (
          <div className="space-y-3 text-[11.5px]">
            <div className="flex flex-wrap items-center gap-2">
              {verdictPill(m.verdict)}
              <span className="text-fg-3">
                {m.calls > 0 ? (
                  <>
                    {fmtInt(m.calls)} retrieval-tool calls across ~
                    {fmtInt(m.turns_estimate)} turns (
                    {m.calls_per_100_turns.toFixed(1)} per 100; the worth-it
                    line is {m.threshold_calls_per_100}).
                  </>
                ) : m.verdict === "no_data" && !m.audit_enabled ? (
                  <>
                    The MCP audit log is disabled - usage is invisible, so
                    this meter can't judge. Re-enable it above to measure.
                  </>
                ) : m.verdict === "no_data" ? (
                  <>No turns captured in the window yet.</>
                ) : (
                  <>
                    Zero retrieval-tool calls across ~
                    {fmtInt(m.turns_estimate)} turns.
                  </>
                )}
              </span>
            </div>
            {m.turns_estimate > 0 && (
              <p className="text-fg-3">
                Registration overhead: every turn of an MCP-registered tool
                carries ~{fmtInt(m.schema_tokens_per_turn)} tokens of tool
                schemas - roughly{" "}
                <strong className="font-semibold text-fg-2">
                  {fmtInt(m.overhead_tokens_estimate)} tokens
                </strong>{" "}
                across this window's turns. If you rarely query observer
                mid-session, removing observer&apos;s MCP entry from your AI
                clients drops the tax; capture is unaffected. Remove it under{" "}
                <Link
                  to="/settings?section=tools"
                  className="text-accent underline decoration-dotted decoration-accent/50 underline-offset-[3px] hover:decoration-accent"
                >
                  Connected tools
                </Link>
                : Set up, then &quot;Remove Observer&apos;s wiring
                from &lt;tool&gt;&quot;, then MCP server, then Remove. That takes
                out only the MCP entry (CLI twin:{" "}
                <code className="font-mono">observer uninstall --&lt;tool&gt;
                --skip-hooks</code>).
              </p>
            )}
            {m.by_tool.length > 0 && (
              <Table
                fit
                head={
                  <tr>
                    <th className="pb-1 pr-4 font-semibold">Tool</th>
                    <th className="pb-1 pr-4 font-semibold">Calls</th>
                    <th className="pb-1 font-semibold">Bytes returned</th>
                  </tr>
                }
              >
                {m.by_tool.map((t) => (
                  <tr key={t.tool} className="border-t border-line-1">
                    <td className="py-1 pr-4 font-mono text-fg-2">{t.tool}</td>
                    <td className="py-1 pr-4 text-fg-2">{fmtInt(t.calls)}</td>
                    <td className="py-1 text-fg-2">{fmtInt(t.bytes)}</td>
                  </tr>
                ))}
              </Table>
            )}
            {m.denied_calls > 0 && (
              <p className="text-fg-3">
                {fmtInt(m.denied_calls)} call(s) were denied by the
                allow/deny rules above - denials are audit rows too.
              </p>
            )}
          </div>
        )}
      </ChartState>
    </ChartShell>
  );
}

// CustomProfilesCard — the editable half of the Profiles panel
// (P3.4/D11): create, edit, and delete USER profiles. Backed by the
// /api/config/profiles CRUD endpoints, which drive the same
// config.ProfileStore as `observer profile create|set|delete`. Edits
// apply to NEW sessions automatically (profile-content stamps ride
// the proxy router's instance key) — no restart, no reload.
function CustomProfilesCard({
  config,
  onChanged,
  readOnly = false,
}: {
  config: ConfigResponse | null;
  onChanged: () => void;
  readOnly?: boolean;
}) {
  const names = config?.profile_names ?? [];
  const userProfiles = names.filter(
    (n) => !BUILTIN_PROFILE_NAMES.includes(n),
  );
  const [newName, setNewName] = useState("");
  const [newFrom, setNewFrom] = useState("claude-code");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const validName = /^[a-z0-9][a-z0-9-]{0,63}$/.test(newName);

  async function create() {
    setBusy(true);
    setErr(null);
    try {
      await fetchJSON("/api/config/profiles", undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ name: newName, from: newFrom }),
      });
      setNewName("");
      onChanged();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function remove(name: string) {
    if (confirmDelete !== name) {
      setConfirmDelete(name);
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await fetchJSON(`/api/config/profiles/${name}`, undefined, {
        method: "DELETE",
        headers: await localConfirmHeaders(),
      });
      setConfirmDelete(null);
      if (open === name) setOpen(null);
      onChanged();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-4 rounded-3 border border-line-2 bg-bg-2 p-4">
      <h4 className="mb-1 text-[12px] font-semibold uppercase tracking-[0.06em] text-fg-1">
        Custom profiles
      </h4>
      <p className="mb-3 text-[11px] leading-snug text-fg-3">
        Your own named parameter sets, stored as TOML files next to the
        config (one per profile). Start from a built-in, adjust the keys
        that matter, then assign it above, per provider or per tool (a
        repository can also pin its own in its .observer/config.toml).
        Edits apply to new sessions automatically. Deleting a
        profile that is still assigned falls back to your master
        parameters with a daemon warning.
      </p>

      {userProfiles.length > 0 && (
        <div className="mb-3 space-y-2">
          {userProfiles.map((name) => (
            <div
              key={name}
              className="rounded-2 border border-line-1 bg-bg-3 px-3 py-2"
            >
              <div className="flex items-center gap-3">
                <span className="flex-1 font-mono text-[12px] text-fg-1">
                  {name}
                </span>
                <Button
                  size="sm"
                  onClick={() => {
                    setOpen(open === name ? null : name);
                    setConfirmDelete(null);
                  }}
                >
                  {open === name ? "Close" : "Edit"}
                </Button>
                <Button
                  size="sm"
                  variant={confirmDelete === name ? "danger" : "secondary"}
                  iconLeft={Trash2}
                  onClick={() => remove(name)}
                  disabled={busy || readOnly}
                >
                  {confirmDelete === name ? "Confirm delete" : "Delete"}
                </Button>
              </div>
              {open === name && <ProfileEditor name={name} readOnly={readOnly} />}
            </div>
          ))}
        </div>
      )}
      {userProfiles.length === 0 && (
        <p className="mb-3 rounded-2 border border-dashed border-line-2 bg-bg-3/40 px-3 py-2 text-[11.5px] text-fg-3">
          No custom profiles yet.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2 border-t border-line-1 pt-3">
        <Input
          mono
          type="text"
          value={newName}
          onChange={(e) => {
            setNewName(e.target.value);
            setErr(null);
          }}
          placeholder="profile-name"
          className="w-44"
        />
        <span className="text-[11px] text-fg-3">from</span>
        <Select
          mono
          value={newFrom}
          onChange={(e) => setNewFrom(e.target.value)}
          className="!w-auto"
          options={names}
        />
        <Button variant="primary" iconLeft={Plus} onClick={create} disabled={!validName || busy || readOnly}>
          Create
        </Button>
        {newName && !validName && (
          <span className="text-[11px] text-fg-3">
            lowercase letters, digits, dashes; max 64
          </span>
        )}
        {err && <span className="text-[11.5px] text-danger">{err}</span>}
      </div>
    </div>
  );
}

// The dotted compression keys the profile editor exposes — the
// headline conversation parameters. Anything else stays reachable via
// `observer profile set <name> <key> <value>` (same backend seam).
const PROFILE_EDIT_KEYS: {
  key: string;
  label: string;
  kind: "select" | "number" | "text" | "list";
  options?: string[];
  pick: (r: ProfileShowResponse) => string;
}[] = [
  {
    key: "compression.conversation.mode",
    label: "Mode",
    kind: "select",
    options: ["token", "cache", "cache_aware"],
    pick: (r) => r.resolved.Conversation?.Mode ?? "",
  },
  {
    key: "compression.conversation.target_ratio",
    label: "Target ratio",
    kind: "number",
    pick: (r) => String(r.resolved.Conversation?.TargetRatio ?? ""),
  },
  {
    key: "compression.conversation.preserve_last_n",
    label: "Preserve last N",
    kind: "number",
    pick: (r) => String(r.resolved.Conversation?.PreserveLastN ?? ""),
  },
  {
    key: "compression.conversation.compress_types",
    label: "Compress types",
    kind: "list",
    options: COMPRESS_TYPES,
    pick: (r) => (r.resolved.Conversation?.CompressTypes ?? []).join(", "),
  },
  {
    key: "compression.conversation.logs.max_lines",
    label: "Logs max lines",
    kind: "number",
    pick: (r) => String(r.resolved.Conversation?.Logs?.MaxLines ?? ""),
  },
];

// ProfileEditor — per-profile parameter editor. Loads the profile
// resolved against the master config, lets the user adjust the
// headline keys, and applies changed keys one PATCH each (the
// `observer profile set` seam — same validation, same allow-list).
function ProfileEditor({ name, readOnly = false }: { name: string; readOnly?: boolean }) {
  const [data, setData] = useState<ProfileShowResponse | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  async function load() {
    try {
      const r = await fetchJSON<ProfileShowResponse>(
        `/api/config/profiles/${name}`,
      );
      setData(r);
      const d: Record<string, string> = {};
      for (const k of PROFILE_EDIT_KEYS) d[k.key] = k.pick(r);
      setDraft(d);
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name]);

  const baseline = useMemo(() => {
    if (!data) return {} as Record<string, string>;
    const d: Record<string, string> = {};
    for (const k of PROFILE_EDIT_KEYS) d[k.key] = k.pick(data);
    return d;
  }, [data]);

  const changedKeys = PROFILE_EDIT_KEYS.map((k) => k.key).filter(
    (k) => draft[k] !== baseline[k],
  );

  async function apply() {
    setBusy(true);
    setErr(null);
    setSavedMsg(null);
    try {
      for (const key of changedKeys) {
        await fetchJSON(`/api/config/profiles/${name}`, undefined, {
          method: "PATCH",
          headers: await localConfirmHeaders(),
          body: JSON.stringify({ key, value: draft[key] }),
        });
      }
      setSavedMsg("Applied - new sessions pick this up automatically.");
      await load();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (!data) {
    return err ? (
      <ErrorState
        className="mt-2"
        title="Couldn't load this profile"
        error={err}
        onRetry={() => void load()}
      />
    ) : (
      <InlineLoading label="Loading profile" className="mt-2" />
    );
  }
  return (
    <div className="mt-2 border-t border-line-1 pt-2">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {PROFILE_EDIT_KEYS.map((k) => (
          <div key={k.key}>
            <div className="mb-0.5 text-[10px] font-semibold uppercase tracking-[0.06em] text-fg-3">
              {k.label}
            </div>
            {k.kind === "select" ? (
              <Select
                mono
                value={draft[k.key] ?? ""}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, [k.key]: e.target.value }))
                }
                options={k.options ?? []}
              />
            ) : k.kind === "list" ? (
              <EntityMultiPicker
                options={keepSelected(
                  (k.options ?? []).map((o) => ({ id: o, label: o })),
                  splitList(draft[k.key] ?? ""),
                )}
                value={splitList(draft[k.key] ?? "")}
                onChange={(next) => setDraft((d) => ({ ...d, [k.key]: joinList(next) }))}
                placeholder="Pick…"
                ariaLabel={k.label}
              />
            ) : (
              <Input
                mono
                type="text"
                value={draft[k.key] ?? ""}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, [k.key]: e.target.value }))
                }
              />
            )}
          </div>
        ))}
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          size="sm"
          onClick={apply}
          disabled={changedKeys.length === 0 || busy || readOnly}
        >
          {busy ? "Applying…" : "Apply changes"}
        </Button>
        <span className="text-[10.5px] text-fg-4">
          Values shown resolved against your master config.
        </span>
        {savedMsg && (
          <SuccessCheck label={savedMsg} className="!text-[11px]" />
        )}
        {err && <span className="text-[11px] text-danger">{err}</span>}
      </div>
      <ProfileOtherKey name={name} onSet={() => void load()} />
      <ResolvedProfileParams toml={data.resolved_toml} />
    </div>
  );
}

// ProfileOtherKey sets any compression.* key on a custom profile: the
// `observer profile set <name> <key> <value>` path (the same PATCH, so the
// same allow-list and value validation refuse an unknown key or a bad
// value before anything is written).
function ProfileOtherKey({ name, onSet }: { name: string; onSet: () => void }) {
  const schema = useConfigSchema();
  // The settable keys: every compression.* scalar leaf the daemon's schema
  // lists (the same allow-list the PATCH validates against).
  const keyOptions = useMemo(
    () =>
      (schema.data?.leaves ?? [])
        .filter((l) => l.path.startsWith("compression.") && !l.secret && !l.deprecated)
        .map((l) => ({ id: l.path, label: l.path.slice("compression.".length), sublabel: l.kind })),
    [schema.data],
  );
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  async function set() {
    setBusy(true);
    setMsg(null);
    try {
      await fetchJSON(`/api/config/profiles/${name}`, undefined, {
        method: "PATCH",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ key: key.trim(), value }),
      });
      setMsg({ ok: true, text: `Set ${key.trim()}.` });
      setKey("");
      setValue("");
      onSet();
    } catch (e: unknown) {
      setMsg({ ok: false, text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="mt-3 border-t border-line-1 pt-2">
      <div className="mb-1 text-[10px] font-semibold uppercase tracking-[0.06em] text-fg-3">Other key</div>
      <div className="flex flex-wrap items-center gap-2">
        <SinglePicker
          options={keyOptions}
          value={key}
          onChange={setKey}
          loading={schema.loading}
          placeholder="Pick a compression key…"
          ariaLabel="Compression key"
          className="w-full sm:w-72"
        />
        <Input
          mono
          type="text"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="value"
          aria-label="Value"
          className="w-full sm:w-40"
        />
        <Button variant="secondary" size="sm" onClick={() => void set()} disabled={busy || !key.trim().startsWith("compression.")}>
          {busy ? "Setting…" : "Set key"}
        </Button>
        {msg && <span className={clsx("text-[11px]", msg.ok ? "text-success" : "text-danger")}>{msg.text}</span>}
      </div>
      <p className="m-0 mt-1 text-[10.5px] text-fg-4">
        Any compression.* key. Unknown keys and invalid values are refused before anything is written.
      </p>
    </div>
  );
}

// ResolvedProfileParams is `observer profile show <name>`: every parameter
// the profile resolves to against the master config, not just the headline
// keys the editor exposes. The server renders it with the CLI's own encoder,
// so the keys are the config keys "Other key" accepts.
function ResolvedProfileParams({ toml }: { toml: string | undefined }) {
  if (!toml) return null;
  return (
    <details className="mt-3 border-t border-line-1 pt-2 text-[11px]">
      <Summary className="w-fit text-fg-3 hover:text-fg-2">All resolved parameters</Summary>
      <ResolvedToml text={toml} />
    </details>
  );
}

function ResolvedToml({ text }: { text: string }) {
  return (
    <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-2 border border-line-1 bg-bg-3 p-2 font-mono text-[10.5px] text-fg-2">
      {text}
    </pre>
  );
}

// BuiltinProfileParams loads a built-in profile's resolved parameters on
// demand for the reference card.
function BuiltinProfileParams({ name }: { name: string }) {
  const [open, setOpen] = useState(false);
  const r = useApi<ProfileShowResponse>(open ? `/api/config/profiles/${name}` : null);
  return (
    <details onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <Summary className="w-fit text-[11px] text-accent hover:underline">All parameters</Summary>
      {r.data?.resolved_toml && <ResolvedToml text={r.data.resolved_toml} />}
      {r.error && <p className="m-0 mt-1 text-[11px] text-danger">{r.error.message}</p>}
    </details>
  );
}

// ProfilesReferenceCard — the read-only half of the Profiles panel
// (P2.7): what each built-in profile is tuned for and its headline
// parameters, so picking from the selects above doesn't require
// leaving the page. Values mirror the embedded recipes (byte-pinned
// by recipes_test.go); `observer profile show <name>` prints the full
// resolved parameter set.
function ProfilesReferenceCard() {
  const rows = [
    {
      name: "claude-code",
      tunedFor: "Anthropic models (Claude Code)",
      headline: "cache_aware · ratio 0.85 · keep last 5 · types json+logs+code+tools",
    },
    {
      name: "codex-safe",
      tunedFor: "plain OpenAI GPT under codex",
      headline: "token · ratio 0.95 · keep last 15 · logs + tools trim",
    },
    {
      name: "codex-variant",
      tunedFor: "*-codex reasoning models",
      headline: "token · ratio 0.99 · keep last 50 · no per-type compression",
    },
    {
      name: "default",
      tunedFor: "your master config",
      headline: "exactly the Compression section's parameters",
    },
  ];
  return (
    <Card title="Built-in profiles" icon={Table2} className="mt-4">
      <Table
        minWidth={520}
        head={
          <tr>
            <th className="pb-1.5 pr-3 font-semibold">Profile</th>
            <th className="pb-1.5 pr-3 font-semibold">Tuned for</th>
            <th className="pb-1.5 font-semibold">Headline parameters</th>
          </tr>
        }
      >
        {rows.map((r) => (
          <tr key={r.name} className="border-t border-line-1">
            <td className="py-1.5 pr-3 font-mono text-fg-1">{r.name}</td>
            <td className="py-1.5 pr-3 text-fg-2">{r.tunedFor}</td>
            <td className="py-1.5 font-mono text-[11px] text-fg-3">
              {r.headline}
              <BuiltinProfileParams name={r.name} />
            </td>
          </tr>
        ))}
      </Table>
      <p className="mt-2 text-[11px] leading-snug text-fg-3">
        All parameters opens every value the profile resolves to against your
        master config. Assignments apply to new sessions immediately; the
        wrong pairing can break provider caching, and the per-provider
        defaults are the measured safe choices.
      </p>
    </Card>
  );
}

// RestoreBackupControl — the config-undo safety net (usability arc
// P1.15). Every dashboard save copies the prior config.toml to
// config.toml.bak; this control restores it (a SWAP, so restoring
// twice round-trips). Lives under the config-file card in the
// Settings left rail.
function RestoreBackupControl({ onRestored }: { onRestored: () => void }) {
  const backup = useApi<{ exists: boolean; backup_path: string; modified_at?: string }>(
    "/api/config/backup",
  );
  const [phase, setPhase] = useState<"idle" | "confirm" | "working">("idle");
  const [msg, setMsg] = useState<string | null>(null);
  if (!backup.data?.exists) return null;

  async function restore() {
    setPhase("working");
    setMsg(null);
    try {
      await fetchJSON("/api/config/backup", undefined, { method: "POST" });
      markRestartPending("restored-backup");
      setMsg("Restored. The previous save is now the backup.");
      onRestored();
      backup.reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setPhase("idle");
    }
  }

  return (
    <div className="mt-2 border-t border-line-1 pt-2">
      {phase !== "confirm" ? (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => setPhase("confirm")}
          disabled={phase === "working"}
          className="!p-0 !border-0 !bg-transparent !text-[10.5px] !text-accent hover:!bg-transparent hover:underline"
        >
          {phase === "working" ? "Restoring…" : "Restore previous version…"}
        </Button>
      ) : (
        <div className="space-y-1.5">
          <p className="m-0 text-fg-3">
            Swap config.toml with the backup
            {backup.data.modified_at
              ? ` from ${fmtDateTime(backup.data.modified_at)}`
              : ""}
            ? Restoring again undoes this.
          </p>
          <div className="flex gap-2">
            <Button variant="primary" size="sm" onClick={restore}>
              Restore
            </Button>
            <Button size="sm" onClick={() => setPhase("idle")}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {msg && <p className="m-0 mt-1 text-[10.5px] text-fg-3">{msg}</p>}
    </div>
  );
}

// PruneNowCard — on-demand retention sweep from the Retention section
// (usability arc P1.10). POSTs /api/prune/run (the `observer prune`
// equivalent), then polls the shared jobs endpoint for streamed
// output. The sweep uses the [observer.retention] thresholds saved
// above — save first if you just changed them (and note those need a
// daemon restart to affect the BACKGROUND prune cycle; the on-demand
// run reads the file fresh).
function PruneNowCard() {
  const [job, setJob] = useState<Pick<BackfillJob, "id" | "status" | "output" | "error"> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!job || job.status !== "running") return;
    const t = window.setInterval(() => {
      fetchJSON<BackfillJob>(`/api/backfill/jobs/${job.id}`)
        .then((j) => setJob({ id: j.id, status: j.status, output: j.output, error: j.error }))
        .catch(() => {
          // transient poll failure — keep trying until the interval is
          // torn down by a terminal status.
        });
    }, 2000);
    return () => window.clearInterval(t);
  }, [job?.id, job?.status]);

  async function run() {
    setBusy(true);
    setErr(null);
    try {
      const res = await fetchJSON<BackfillRunResponse>("/api/prune/run", undefined, {
        method: "POST",
      });
      setJob({ id: res.job_id, status: "running", output: "", error: undefined });
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const outputTail = job?.output ? job.output.split("\n").slice(-8).join("\n").trim() : "";
  return (
    <div className="mt-4 rounded-3 border border-line-2 bg-bg-2 p-4 text-[11.5px]">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="text-[12px] font-semibold text-fg-1">Run retention now</div>
          <p className="m-0 mt-0.5 text-fg-3">
            Sweep old rows immediately using the thresholds above - the
            same pass the daemon runs on its schedule. Deletion is
            permanent; the thresholds decide what counts as old.
          </p>
        </div>
        {/* Permanent deletion: the in-place two-step confirm (first click
            arms, the second runs the prune), never a first-click delete. */}
        <ConfirmButton
          variant="primary"
          className="shrink-0"
          onConfirm={run}
          disabled={busy || job?.status === "running"}
          confirmLabel="Prune now?"
          armedNote="Deletes every row older than the thresholds above. This cannot be undone."
        >
          {job?.status === "running" ? "Pruning…" : "Run retention now"}
        </ConfirmButton>
      </div>
      {err && <p className="m-0 mt-2 text-danger">{err}</p>}
      {job && job.status !== "running" && (
        <p className={clsx("m-0 mt-2", job.status === "done" ? "text-success" : "text-danger")}>
          {job.status === "done" ? "Done." : `Failed${job.error ? `: ${job.error}` : "."}`}
        </p>
      )}
      {outputTail && (
        <pre className="m-0 mt-2 max-h-40 overflow-auto whitespace-pre-wrap rounded-2 border border-line-2 bg-bg-3 px-3 py-2 font-mono text-caption text-fg-3">
          {outputTail}
        </pre>
      )}
    </div>
  );
}

