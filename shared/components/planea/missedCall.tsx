// A model call the app's instrumentation missed (decision L-455): the
// server saw an HTTP client span to a model provider's host (the Next.js
// `fetch POST https://api.openai.com/v1/responses` span) with no model span
// covering it, and sets `uninstrumented_model_call` to the provider. The
// trace view shows that instead of a plain chain span. It never invents a
// model, tokens or a cost: the span stays unpriced.

import type { ReactNode } from "react";
import { Pill } from "../../primitives/Pill";

/** One provider the server recognises by host (internal/genaiattr
 *  providerHosts): its name and the host the call went to. */
interface MissedCallProvider {
  label: string;
  host: string;
}

/** The provider table, keyed by the server's gen_ai.provider.name value. An
 *  unknown value still renders, under its own name. */
export const MISSED_CALL_PROVIDERS: Readonly<Record<string, MissedCallProvider>> = {
  openai: { label: "OpenAI", host: "api.openai.com" },
  anthropic: { label: "Anthropic", host: "api.anthropic.com" },
  "gcp.gemini": { label: "Gemini", host: "generativelanguage.googleapis.com" },
  "aws.bedrock": { label: "Bedrock", host: "bedrock-runtime.<region>.amazonaws.com" },
};

/** The docs section that says how to fix it. */
export const MISSED_CALL_DOCS =
  "https://github.com/superbasedapp/observer/blob/main/sdk/typescript/README.md#nextjs-troubleshooting";

/** The provider of a span's uninstrumented model call, "" when none. */
export function missedCallProvider(span: { uninstrumented_model_call?: string | null }): string {
  return span.uninstrumented_model_call ?? "";
}

function providerOf(provider: string): MissedCallProvider {
  return MISSED_CALL_PROVIDERS[provider] ?? { label: provider, host: provider };
}

/** The one-line explanation (chip title, banner). */
export function missedCallSentence(provider: string): string {
  const p = providerOf(provider);
  return `A call to ${p.host} was seen, but no instrumentation recorded it as a model call, so its model, tokens and cost are unknown (not estimated).`;
}

/** The chip on a span row. */
export function MissedCallChip({ provider }: { provider: string }) {
  return (
    <Pill variant="warn" title={missedCallSentence(provider)}>
      {providerOf(provider).label} call · not instrumented
    </Pill>
  );
}

/** The fix, for the span overview and the trace banner. */
function MissedCallFix(): ReactNode {
  return (
    <>
      Usual causes: the provider's instrumentation package is not installed (for the TypeScript SDK,{" "}
      <code>@arizeai/openinference-instrumentation-openai</code> or{" "}
      <code>@arizeai/openinference-instrumentation-anthropic</code>; for Python, the matching{" "}
      <code>superbased-sdk</code> extra), Next.js bundled the provider client (add it to{" "}
      <code>serverExternalPackages</code>), or the app registered its own OpenTelemetry provider such as{" "}
      <code>@vercel/otel</code> (call <code>instrument([&quot;openai&quot;])</code> after it). The SDK also warns
      about this at startup.{" "}
      <a href={MISSED_CALL_DOCS} target="_blank" rel="noreferrer" className="text-accent hover:underline">
        Troubleshooting
      </a>
    </>
  );
}

/** The note in a span's overview. */
export function MissedCallNote({ provider }: { provider: string }) {
  return (
    <div className="rounded-2 border border-warn/30 bg-warn-soft/40 p-2.5 text-[12px] text-fg-2">
      <div className="mb-1 font-semibold text-warn">Model call seen, not instrumented</div>
      <p className="mb-1">{missedCallSentence(provider)}</p>
      <p>
        <MissedCallFix />
      </p>
    </div>
  );
}

/** The trace-level banner: how many model calls the trace made that no
 *  instrumentation recorded. Nothing when none. */
export function MissedCallBanner({ spans }: { spans: ReadonlyArray<{ uninstrumented_model_call?: string | null }> }) {
  const providers = spans.map(missedCallProvider).filter(Boolean);
  if (providers.length === 0) return null;
  const names = [...new Set(providers.map((p) => providerOf(p).label))].join(", ");
  const n = providers.length;
  return (
    <div role="note" className="rounded-2 border border-warn/30 bg-warn-soft/40 p-2.5 text-[12px] text-fg-2">
      <div className="mb-1 font-semibold text-warn">
        {n} model call{n === 1 ? "" : "s"} seen but not instrumented ({names})
      </div>
      <p>
        This trace's token and cost totals leave {n === 1 ? "it" : "them"} out: the calls show only as HTTP spans.{" "}
        <MissedCallFix />
      </p>
    </div>
  );
}
