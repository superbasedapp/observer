// AppsSeamViews - the node dashboard's AI Apps governance seam views (apps
// seam build contract 2.8 and 2.12): the apps this machine served with the
// admission route each one reported, and the Policies page's sign-in line.
// The words come from lib/appsSeam.ts (pure, tested there); these only lay
// them out.

import { fmtRelative } from "@/lib/format";
import type { AdmissionCopy, AppsSignIn, ServedApp } from "@/lib/firstRun";
import { policiesSignInLine, servedAppPolicy, servedAppRoute, servedAppSdk } from "@/lib/appsSeam";

/** ServedAppsList lists the AI apps this machine served (GET
 *  /api/apps/status served_apps, the same rows `observer apps status`
 *  prints). Nothing renders when no app has reported a route yet. */
export function ServedAppsList({ apps }: { apps: ServedApp[] | null | undefined }) {
  if (!apps || apps.length === 0) return null;
  return (
    <section aria-label="Apps served here" data-testid="served-apps" className="space-y-1.5">
      <div className="text-[10px] font-semibold uppercase tracking-[0.06em] text-fg-3">Apps served here</div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[11.5px]">
          <thead className="text-fg-3">
            <tr>
              <th className="py-1 pr-3 font-medium">App</th>
              <th className="py-1 pr-3 font-medium">Admission route</th>
              <th className="py-1 pr-3 font-medium">Policy</th>
              <th className="py-1 pr-3 font-medium">SDK</th>
              <th className="py-1 font-medium">Last seen</th>
            </tr>
          </thead>
          <tbody className="text-fg-1">
            {apps.map((a) => (
              <tr key={`${a.service}|${a.environment}`} className="border-t border-line-2" data-stale={a.stale ? "true" : undefined}>
                <td className="py-1 pr-3">
                  <span className="font-mono">{a.service}</span>
                  {a.environment && <span className="text-fg-3"> ({a.environment})</span>}
                </td>
                <td className="py-1 pr-3 font-mono">{servedAppRoute(a)}</td>
                <td className={a.stale ? "py-1 pr-3 text-warn" : "py-1 pr-3"}>{servedAppPolicy(a)}</td>
                <td className="py-1 pr-3">{servedAppSdk(a)}</td>
                <td className="py-1 text-fg-3">{a.last_seen_at ? fmtRelative(a.last_seen_at) : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** PolicySignInLine is the Policies page's sign-in sentence (contract 2.8,
 *  exact text): who sets the AI app policy here and where to change it. */
export function PolicySignInLine({
  signIn,
  copy,
}: {
  signIn: AppsSignIn | null | undefined;
  copy: AdmissionCopy | null | undefined;
}) {
  const line = policiesSignInLine(signIn, copy);
  if (!line) return null;
  return (
    <p data-testid="policies-signin" className="text-[12.5px] text-fg-2">
      {line.before}
      {line.link &&
        (line.href ? (
          <a href={line.href} target="_blank" rel="noreferrer" className="text-accent underline underline-offset-2">
            {line.link}
          </a>
        ) : (
          line.link
        ))}
      {line.after}
    </p>
  );
}
