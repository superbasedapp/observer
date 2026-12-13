// PrivacyNetworkCalls - the Privacy page's "Network calls" card (F7, v1.49.2).
import { ChartShell, Pill, Table } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { PRIVACY_LANES_PATH, defaultOnCount, laneDefaultLabel, laneDefaultTone, lanesFrom } from "@/lib/privacyLanes";

// NetworkCallsCard (F7): every network call this daemon can make, the same
// rows `observer privacy` prints under "Every network lane", in its order
// (calls on by default first). An older daemon has no lane route: the card
// then says so and points to the terminal, and never shows an empty table
// as if there were no calls.
export function NetworkCallsCard() {
  const res = useApi<unknown>(PRIVACY_LANES_PATH);
  return <NetworkCallsView lanesBody={res.data} loading={res.loading && res.data == null} />;
}

/** NetworkCallsView renders the lane answer (the component test renders it
 *  with any answer). */
export function NetworkCallsView({ lanesBody, loading }: { lanesBody: unknown; loading: boolean }) {
  const lanes = lanesBody == null ? null : lanesFrom(lanesBody);
  const onByDefault = lanes ? defaultOnCount(lanes) : 0;
  return (
    <ChartShell
      title="Network calls"
      sub={
        lanes
          ? `Every call Observer on this machine can make, the same list as observer privacy. ${onByDefault} ${onByDefault === 1 ? "runs" : "run"} by default and ${onByDefault === 1 ? "comes" : "come"} first.`
          : "Every call Observer on this machine can make."
      }
    >
      <div data-testid="privacy-network-calls">
        {loading ? (
          <p className="text-[12px] text-fg-3">Reading the list…</p>
        ) : lanes && lanes.length > 0 ? (
          <Table
            minWidth={820}
            head={
              <tr className="text-left">
                <th className="py-1.5 pr-3 font-medium">Call</th>
                <th className="py-1.5 pr-3 font-medium">What it sends</th>
                <th className="py-1.5 pr-3 font-medium">To</th>
                <th className="py-1.5 pr-3 font-medium">When</th>
                <th className="py-1.5 pr-3 font-medium">Default</th>
                <th className="py-1.5 font-medium">How to turn it off</th>
              </tr>
            }
          >
            {lanes.map((l) => (
              <tr key={l.id} className="border-t border-line-1 align-top first:border-t-0" data-lane={l.id}>
                <td className="py-1.5 pr-3 text-fg-1">{l.name}</td>
                <td className="py-1.5 pr-3 text-fg-2">{l.sends}</td>
                <td className="py-1.5 pr-3 text-fg-2">{l.to}</td>
                <td className="py-1.5 pr-3 text-fg-2">{l.when}</td>
                <td className="py-1.5 pr-3">
                  <Pill variant={laneDefaultTone(l.default)} case="none">
                    {laneDefaultLabel(l.default)}
                  </Pill>
                </td>
                <td className="py-1.5 text-fg-2">{l.turn_off}</td>
              </tr>
            ))}
          </Table>
        ) : (
          <p className="text-[12px] text-fg-2">
            This version of Observer does not list its network calls here. In a terminal,{" "}
            <span className="font-mono">observer privacy</span> lists every call, what it sends, and which run by default.
          </p>
        )}
      </div>
    </ChartShell>
  );
}
