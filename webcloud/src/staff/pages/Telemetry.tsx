// Telemetry: the anonymous usage-telemetry lane (private fork; GET
// /staff/api/telemetry/*, action telemetry.read). Installs, events by day,
// the event mix, models, tools and errors, and one install's posture, link
// group, batches and events. Content-free: the lane holds no prompt, path or
// account, and this screen never sees a device key, token or link code.
// Shown only while the cloud's telemetry lane is on (feature "telemetry").

import { useState } from "react";
import { Activity } from "lucide-react";
import { Button } from "@shared/primitives/Button";
import { EmptyState } from "@shared/primitives/EmptyState";
import { ErrorState } from "@shared/primitives/ErrorState";
import { Input } from "@shared/primitives/Input";
import { PageHeader } from "@shared/primitives/PageHeader";
import { Pill } from "@shared/primitives/Pill";
import { Select } from "@shared/primitives/Select";
import { TableSkeleton } from "@shared/primitives/Skeleton";
import { Table } from "@shared/primitives/Table";
import {
  getTelemetryErrors,
  getTelemetryInstall,
  getTelemetryModels,
  getTelemetryOverview,
  type TelemetryFilter,
  type TelemetryInstall,
} from "../api";
import { formatTime } from "../lib/model";
import { useStaffQuery } from "../session";

type View = "overview" | "models" | "errors" | "install";

const VIEWS: { value: View; label: string }[] = [
  { value: "overview", label: "Overview" },
  { value: "models", label: "Models and tools" },
  { value: "errors", label: "Errors" },
  { value: "install", label: "One install" },
];

export function Telemetry() {
  const [view, setView] = useState<View>("overview");
  const [form, setForm] = useState<TelemetryFilter>({ from: "", to: "", install: "" });
  const [filter, setFilter] = useState<TelemetryFilter>({});
  const openInstall = (id: string) => {
    setForm((f) => ({ ...f, install: id }));
    setFilter((f) => ({ ...f, install: id }));
    setView("install");
  };
  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Telemetry"
        icon={Activity}
        sub="Usage reports from Observer installs that turned telemetry on, keyed by a random install id. Counts and categories, as the telemetry contract lists them."
      />
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          setFilter({ from: form.from?.trim(), to: form.to?.trim(), install: form.install?.trim() });
        }}
      >
        <Select label="View" value={view} onChange={(e) => setView(e.target.value as View)} options={VIEWS} />
        <Input label="From" type="date" value={form.from} onChange={(e) => setForm({ ...form, from: e.target.value })} />
        <Input label="To" type="date" value={form.to} onChange={(e) => setForm({ ...form, to: e.target.value })} />
        <Input label="Install" value={form.install} onChange={(e) => setForm({ ...form, install: e.target.value })} mono className="w-56" placeholder="inst-..." />
        <Button type="submit" size="sm" variant="secondary">
          Apply
        </Button>
      </form>
      <p className="text-[11.5px] text-fg-3">Dates are UTC days, both included. With no dates the last 30 days are shown.</p>
      {view === "overview" && <OverviewView filter={filter} onInstall={openInstall} />}
      {view === "models" && <ModelsView filter={filter} />}
      {view === "errors" && <ErrorsView filter={filter} />}
      {view === "install" && <InstallView filter={filter} />}
    </div>
  );
}

const key = (name: string, f: TelemetryFilter, extra = "") => `staff:telemetry:${name}:${f.from ?? ""}:${f.to ?? ""}:${f.install ?? ""}:${extra}`;

function Stat({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="rounded-md border border-border-1 px-3 py-2">
      <div className="text-[11px] text-fg-3">{label}</div>
      <div className="text-[18px] font-medium tabular-nums text-fg-1">{value}</div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-[13px] font-medium text-fg-1">{title}</h2>
      {children}
    </section>
  );
}

function statusTone(s: string): "success" | "neutral" | "danger" {
  return s === "active" ? "success" : s === "revoked" ? "danger" : "neutral";
}

function OverviewView({ filter, onInstall }: { filter: TelemetryFilter; onInstall: (id: string) => void }) {
  const q = useStaffQuery(key("overview", filter), () => getTelemetryOverview(filter), [filter]);
  if (q.error && !q.data) return <ErrorState variant="inline" title="Could not load the telemetry" error={q.error} onRetry={q.reload} />;
  if (!q.data) return <TableSkeleton />;
  const d = q.data;
  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Installs" value={d.totals.installs} />
        <Stat label="Active / silent / revoked" value={`${d.totals.active} / ${d.totals.silent} / ${d.totals.revoked}`} />
        <Stat label="Events" value={d.totals.events} />
        <Stat label="Batches" value={d.totals.batches} />
        <Stat label="Quarantined" value={d.totals.quarantined} />
        <Stat label="Dropped by clients" value={d.totals.dropped_in_range} />
        <Stat label="Linked groups" value={d.totals.link_groups} />
        <Stat label="Linked installs" value={d.totals.linked_installs} />
      </div>
      <Section title="Installs">
        <InstallTable installs={d.installs ?? []} onInstall={onInstall} />
      </Section>
      <div className="grid gap-5 md:grid-cols-3">
        <Section title="By day">
          <SimpleTable head={["Day", "Events", "Batches"]} rows={(d.daily ?? []).map((r) => [r.day, r.events, r.batches])} />
        </Section>
        <Section title="Event mix">
          <SimpleTable head={["Event", "Count"]} rows={(d.event_mix ?? []).map((r) => [r.key, r.count])} />
        </Section>
        <Section title="Quarantine">
          <SimpleTable head={["Reason", "Count"]} rows={(d.quarantine ?? []).map((r) => [r.key, r.count])} />
        </Section>
      </div>
    </div>
  );
}

function InstallTable({ installs, onInstall }: { installs: TelemetryInstall[]; onInstall?: (id: string) => void }) {
  if (installs.length === 0) return <EmptyState variant="inline" title="No install in this range" />;
  return (
    <Table
      padded
      minWidth={900}
      head={
        <tr>
          <th>Install</th>
          <th>Status</th>
          <th>Tier</th>
          <th>Client</th>
          <th className="text-right">Events</th>
          <th className="text-right">Batches</th>
          <th className="text-right">Dropped</th>
          <th>Linked</th>
          <th>Last seen</th>
        </tr>
      }
    >
      {installs.map((i) => (
        <tr key={i.install_id} className={onInstall ? "cursor-pointer hover:bg-bg-2" : undefined} onClick={() => onInstall?.(i.install_id)}>
          <td className="font-mono text-[11.5px]">{i.install_id}</td>
          <td>
            <Pill variant={statusTone(i.status)}>{i.status}</Pill>
          </td>
          <td>{i.tier}</td>
          <td className="text-fg-2">{[i.client_version, i.os, i.arch].filter(Boolean).join(" ") || "-"}</td>
          <td className="text-right tabular-nums">{i.events}</td>
          <td className="text-right tabular-nums">{i.batches}</td>
          <td className="text-right tabular-nums">{i.dropped_in_range}</td>
          <td className="font-mono text-[11px]">{i.link_group || "-"}</td>
          <td className="whitespace-nowrap text-fg-3">{formatTime(i.last_seen_at)}</td>
        </tr>
      ))}
    </Table>
  );
}

function SimpleTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  if (rows.length === 0) return <EmptyState variant="inline" title="Nothing in this range" />;
  return (
    <Table
      padded
      head={
        <tr>
          {head.map((h, i) => (
            <th key={h} className={i > 0 ? "text-right" : undefined}>
              {h}
            </th>
          ))}
        </tr>
      }
    >
      {rows.map((r, n) => (
        <tr key={n}>
          {r.map((c, i) => (
            <td key={i} className={i > 0 ? "text-right tabular-nums" : undefined}>
              {typeof c === "number" ? Math.round(c * 10) / 10 : c}
            </td>
          ))}
        </tr>
      ))}
    </Table>
  );
}

function ModelsView({ filter }: { filter: TelemetryFilter }) {
  const q = useStaffQuery(key("models", filter), () => getTelemetryModels(filter), [filter]);
  if (q.error && !q.data) return <ErrorState variant="inline" title="Could not load the models" error={q.error} onRetry={q.reload} />;
  if (!q.data) return <TableSkeleton />;
  const d = q.data;
  return (
    <div className="flex flex-col gap-5">
      <Section title="Models (prompt cycles)">
        <SimpleTable
          head={["Model", "Cycles", "p50 ms", "p95 ms", "Avg input", "Avg output", "Avg cache %"]}
          rows={(d.models ?? []).map((r) => [`${r.provider}/${r.model}`, r.cycles, r.p50_ms, r.p95_ms, r.avg_input_size, r.avg_output_size, r.avg_cache_pct])}
        />
      </Section>
      <Section title="Tokens">
        <SimpleTable
          head={["Model tier / role", "Events", "In", "Out", "Cache read"]}
          rows={(d.tokens ?? []).map((r) => [`${r.model_tier} / ${r.role}`, r.events, r.tokens_in, r.tokens_out, r.cache_read])}
        />
      </Section>
      <div className="grid gap-5 md:grid-cols-2">
        <Section title="Top tools">
          <SimpleTable head={["Tool", "Calls", "Events"]} rows={(d.tools ?? []).map((r) => [r.tool, r.calls, r.events])} />
        </Section>
        <Section title="Adapters">
          <SimpleTable head={["Adapter / launch", "Sessions"]} rows={(d.adapters ?? []).map((r) => [`${r.adapter} / ${r.launch || "-"}`, r.sessions])} />
        </Section>
      </div>
    </div>
  );
}

function ErrorsView({ filter }: { filter: TelemetryFilter }) {
  const q = useStaffQuery(key("errors", filter), () => getTelemetryErrors(filter), [filter]);
  if (q.error && !q.data) return <ErrorState variant="inline" title="Could not load the errors" error={q.error} onRetry={q.reload} />;
  if (!q.data) return <TableSkeleton />;
  return (
    <Section title={`Errors (${q.data.total})`}>
      <SimpleTable
        head={["Class / surface", "Count", "First seen", "Last seen"]}
        rows={(q.data.rows ?? []).map((r) => [`${r.error_class} / ${r.surface}`, r.count, formatTime(r.first_seen), formatTime(r.last_seen)])}
      />
    </Section>
  );
}

function InstallView({ filter }: { filter: TelemetryFilter }) {
  const [eventPage, setEventPage] = useState(1);
  const [event, setEvent] = useState("");
  const id = filter.install ?? "";
  const q = useStaffQuery(id ? key("install", filter, `${eventPage}:${event}`) : null, () => getTelemetryInstall({ ...filter, event_page: eventPage, event }), [filter, eventPage, event]);
  if (!id) return <EmptyState variant="inline" title="Enter an install id (inst-...) and apply, or pick one on the overview" />;
  if (q.error && !q.data) return <ErrorState variant="inline" title="Could not load the install" error={q.error} onRetry={q.reload} />;
  if (!q.data) return <TableSkeleton />;
  const d = q.data;
  const pages = Math.max(1, Math.ceil(d.events_page.total / Math.max(1, d.events_page.per_page)));
  return (
    <div className="flex flex-col gap-5">
      <InstallTable installs={[d.install]} />
      <Section title="Link group">
        {d.link_group ? (
          <SimpleTable head={["Member", "Joined", "Last seen"]} rows={d.link_group.members.map((m) => [m.install_id, formatTime(m.joined_at), formatTime(m.last_seen_at)])} />
        ) : (
          <p className="text-[12px] text-fg-3">Not linked with another machine.</p>
        )}
      </Section>
      <Section title={`Batches (${d.batches_page.total})`}>
        <SimpleTable
          head={["Received", "Contract", "Client", "Events"]}
          rows={(d.batches ?? []).map((b) => [formatTime(b.received_at), b.contract_version, `${b.client_version} ${b.os} ${b.arch}`, b.event_count])}
        />
      </Section>
      <Section title={`Events (${d.events_page.total})`}>
        <div className="flex flex-wrap items-end gap-3">
          <Input label="Event name" value={event} onChange={(e) => { setEvent(e.target.value.trim()); setEventPage(1); }} className="w-48" placeholder="all" />
          <Button size="sm" variant="secondary" disabled={eventPage <= 1} onClick={() => setEventPage(eventPage - 1)}>
            Newer
          </Button>
          <span className="pb-2 text-[11.5px] text-fg-3">
            Page {eventPage} of {pages}
          </span>
          <Button size="sm" variant="secondary" disabled={eventPage >= pages} onClick={() => setEventPage(eventPage + 1)}>
            Older
          </Button>
        </div>
        <SimpleTable
          head={["Seq", "Event", "When", "Fields"]}
          rows={(d.events ?? []).map((e) => [String(e.seq), e.event, formatTime(e.event_ts), JSON.stringify(e.fields)])}
        />
      </Section>
    </div>
  );
}
