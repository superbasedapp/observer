// AssistantHosts: the setup assistant's per-host table on the Availability
// page (staff model and harness control). Each pooled host's newest signed
// report, read by the worker once per reconciliation pass: the choice the
// host runs now, whether it can, the report's age, its price-list version,
// and its check that the staged provider serves the staged model. Then the
// staged choice's problems in plain words: the issue refuses while any is
// listed. The page reads; it never reaches a host.

import { Callout } from "@shared/primitives/Callout";
import { EmptyState } from "@shared/primitives/EmptyState";
import { ErrorState } from "@shared/primitives/ErrorState";
import { Pill } from "@shared/primitives/Pill";
import { TableSkeleton } from "@shared/primitives/Skeleton";
import { Table } from "@shared/primitives/Table";
import { getAssistantCatalog } from "../api";
import { formatTime } from "../lib/model";
import { staffKeys, useStaffQuery } from "../session";

export function AssistantHosts() {
  const q = useStaffQuery(staffKeys.assistant, getAssistantCatalog);
  if (q.error && !q.data) return <ErrorState variant="inline" title="Could not load the hosts' assistant reports" error={q.error} onRetry={q.reload} />;
  if (!q.data) return <TableSkeleton />;
  const c = q.data;
  const hours = Math.round(c.fresh_window_seconds / 3600);
  return (
    <div className="flex flex-col gap-3">
      <h3 className="text-[13px] font-semibold text-fg-1">Hosts</h3>
      {c.hosts.length === 0 ? (
        <EmptyState
          variant="inline"
          title="No host has reported"
          body="The worker asks every pooled host once per reconciliation pass. A host on an older build sends no report and keeps running its configured model."
        />
      ) : (
        <Table
          padded
          minWidth={820}
          head={
            <tr>
              <th>Host</th>
              <th>Runs now</th>
              <th>Reported</th>
              <th>Price list</th>
              <th>Staged pair</th>
            </tr>
          }
        >
          {c.hosts.map((h) => {
            const f = h.report.in_force;
            return (
              <tr key={h.host_id}>
                <td className="font-mono text-[11.5px]">{h.host_id}</td>
                <td>
                  {!h.report.config_enabled ? (
                    <Pill variant="neutral" case="none">
                      off in this host&apos;s config
                    </Pill>
                  ) : (
                    <div className="flex flex-col gap-1">
                      <span className="text-fg-1">
                        {f.provider} / {f.model} / {f.harness} / {f.effort}
                      </span>
                      {h.report.in_force_usable ? (
                        <Pill variant="success" case="none">
                          serving
                        </Pill>
                      ) : (
                        <Pill variant="danger" case="none">
                          {h.in_force_words ?? "cannot serve"}
                        </Pill>
                      )}
                    </div>
                  )}
                </td>
                <td className="whitespace-nowrap">
                  {formatTime(h.reported_at)}
                  {!h.fresh && (
                    <div>
                      <Pill variant="warn" case="none">
                        older than {hours} hours: not counted
                      </Pill>
                    </div>
                  )}
                </td>
                <td className="whitespace-nowrap text-fg-2">
                  feed v{h.report.pricing_feed_version}
                  {h.report.pricing_feed_version !== c.pricing_feed_version && (
                    <div>
                      <Pill variant="warn" case="none">
                        the console prices from v{c.pricing_feed_version}
                      </Pill>
                    </div>
                  )}
                </td>
                <td>
                  {!h.probe ? (
                    <span className="text-fg-3">not checked</span>
                  ) : h.probe.Served ? (
                    <Pill variant="success" case="none">
                      {h.probe.Provider} serves {h.probe.Model}
                    </Pill>
                  ) : (
                    <Pill variant="danger" case="none">
                      {h.probe.Provider} / {h.probe.Model}: {h.probe_words ?? h.probe.Reason}
                    </Pill>
                  )}
                </td>
              </tr>
            );
          })}
        </Table>
      )}
      {c.staged_problems.length > 0 && (
        <Callout tone="warn" title="The staged choice cannot be issued yet">
          <ul className="flex flex-col gap-1">
            {c.staged_problems.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </Callout>
      )}
    </div>
  );
}
