// A model call the app's instrumentation missed (decision L-455): the
// server saw an HTTP client span to a model provider's host (the Next.js
// `fetch POST https://api.openai.com/v1/responses` span) with no model span
// covering it, and sets `uninstrumented_model_call` to the provider. The
// trace view shows that instead of a plain chain span. It never invents a
// model, tokens or a cost: the span stays unpriced.
//
// Which fix to show comes from the server too: `uninstrumented_hint`
// (internal/genaiattr MissedCallHint, from the spans' instrumentation
// scopes) says whether the app calls the model through the Vercel AI SDK,
// from Node.js or from Python. A row from an older server has none and gets
// the generic advice. `ai_sdk_no_model` marks a Vercel AI SDK call recorded
// with no model under it (genaiattr.UnrecordedAISDKCalls).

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

/** The docs section that says how to fix it (TypeScript / Next.js). */
export const MISSED_CALL_DOCS =
  "https://github.com/superbasedapp/observer/blob/main/sdk/typescript/README.md#nextjs-troubleshooting";

/** The Python SDK's section on the same. */
export const MISSED_CALL_DOCS_PYTHON =
  "https://github.com/superbasedapp/observer/blob/main/sdk/python/README.md#when-a-model-call-is-not-recorded";

/** The server's uninstrumented_hint vocabulary (internal/genaiattr). */
export type MissedCallHint = "vercel_ai_sdk" | "nodejs" | "python" | "generic";

const HINTS: ReadonlySet<string> = new Set<MissedCallHint>(["vercel_ai_sdk", "nodejs", "python", "generic"]);

interface MissedCallSpan {
  uninstrumented_model_call?: string | null;
  uninstrumented_hint?: string | null;
  ai_sdk_no_model?: boolean | null;
}

/** The provider of a span's uninstrumented model call, "" when none. */
export function missedCallProvider(span: { uninstrumented_model_call?: string | null }): string {
  return span.uninstrumented_model_call ?? "";
}

/** The span's hint; an absent or unknown value is "generic". */
export function missedCallHint(span: { uninstrumented_hint?: string | null }): MissedCallHint {
  const h = span.uninstrumented_hint ?? "";
  return HINTS.has(h) ? (h as MissedCallHint) : "generic";
}

/** Whether the span is a Vercel AI SDK call recorded with no model. */
export function aiSDKNoModel(span: { ai_sdk_no_model?: boolean | null }): boolean {
  return span.ai_sdk_no_model === true;
}

function providerOf(provider: string): MissedCallProvider {
  return MISSED_CALL_PROVIDERS[provider] ?? { label: provider, host: provider };
}

/** The one-line explanation (chip title, banner). */
export function missedCallSentence(provider: string): string {
  const p = providerOf(provider);
  return `A call to ${p.host} was seen, but no instrumentation recorded it as a model call, so its model, tokens and cost are unknown (not estimated).`;
}

/** The one-line explanation of an AI SDK call recorded with no model. */
export const AI_SDK_NO_MODEL_SENTENCE =
  "The Vercel AI SDK recorded this call, but no model span under it, so its model, tokens and cost are unknown (not estimated).";

/** The chip on a span row. */
export function MissedCallChip({ provider }: { provider: string }) {
  return (
    <Pill variant="warn" title={missedCallSentence(provider)}>
      {providerOf(provider).label} call · not instrumented
    </Pill>
  );
}

/** The chip on an AI SDK span recorded with no model. */
export function AISDKNoModelChip() {
  return (
    <Pill variant="warn" title={AI_SDK_NO_MODEL_SENTENCE}>
      AI SDK call · no model
    </Pill>
  );
}

function Docs({ href }: { href: string }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className="text-accent hover:underline">
      Troubleshooting
    </a>
  );
}

/** The Vercel AI SDK fix: the SDK's own target, or the AI SDK's telemetry. */
function VercelFix(): ReactNode {
  return (
    <>
      call <code>instrument([&quot;vercel-ai&quot;])</code> from the TypeScript SDK (AI SDK v7, through{" "}
      <code>@ai-sdk/otel</code>), or turn on the AI SDK&apos;s telemetry for the call with{" "}
      <code>experimental_telemetry: {"{ isEnabled: true }"}</code>
    </>
  );
}

/** The `openai` / `anthropic` package fix and the Next.js causes. */
function NodePackageFix(): ReactNode {
  return (
    <>
      install <code>@arizeai/openinference-instrumentation-openai</code> (or{" "}
      <code>@arizeai/openinference-instrumentation-anthropic</code>) and call{" "}
      <code>instrument([&quot;openai&quot;])</code>. Under Next.js, keep the client out of the bundle (
      <code>serverExternalPackages</code>), and with <code>@vercel/otel</code> call <code>instrument</code> after{" "}
      <code>registerOTel</code>.
    </>
  );
}

/** The fix rows, keyed by hint: the advice for how this app calls the model
 *  comes first. */
const FIXES: Readonly<Record<MissedCallHint, () => ReactNode>> = {
  vercel_ai_sdk: () => (
    <>
      This app calls the model through the Vercel AI SDK: <VercelFix />. If it also calls the{" "}
      <code>openai</code> package directly, <NodePackageFix /> <Docs href={MISSED_CALL_DOCS} />
    </>
  ),
  nodejs: () => (
    <>
      If the call goes through the Vercel AI SDK, <VercelFix />. If it uses the <code>openai</code> package,{" "}
      <NodePackageFix /> <Docs href={MISSED_CALL_DOCS} />
    </>
  ),
  python: () => (
    <>
      Install the instrumentor for the client the app uses (
      <code>pip install &quot;superbased-sdk[openai]&quot;</code>, or <code>[anthropic]</code>,{" "}
      <code>[gemini]</code>, <code>[bedrock]</code>) and call <code>sb.instrument([&quot;openai&quot;])</code> after{" "}
      <code>sb.init()</code>; if the app registered its own <code>TracerProvider</code>, call it after that. The SDK
      also warns about this at startup. <Docs href={MISSED_CALL_DOCS_PYTHON} />
    </>
  ),
  generic: () => (
    <>
      Usual causes: the provider&apos;s instrumentation package is not installed (for the TypeScript SDK,{" "}
      <code>@arizeai/openinference-instrumentation-openai</code> or{" "}
      <code>@arizeai/openinference-instrumentation-anthropic</code>; for Python, the matching{" "}
      <code>superbased-sdk</code> extra), Next.js bundled the provider client (add it to{" "}
      <code>serverExternalPackages</code>), or the app registered its own OpenTelemetry provider such as{" "}
      <code>@vercel/otel</code> (call <code>instrument([&quot;openai&quot;])</code> after it). An app on the Vercel AI
      SDK: <code>instrument([&quot;vercel-ai&quot;])</code>. The SDK also warns about this at startup.{" "}
      <Docs href={MISSED_CALL_DOCS} />
    </>
  ),
};

/** The fix, for the span overview and the trace banner. */
export function MissedCallFix({ hint }: { hint?: string | null }): ReactNode {
  return FIXES[missedCallHint({ uninstrumented_hint: hint })]();
}

/** The note in a span's overview. */
export function MissedCallNote({ provider, hint }: { provider: string; hint?: string | null }) {
  return (
    <div className="rounded-2 border border-warn/30 bg-warn-soft/40 p-2.5 text-[12px] text-fg-2">
      <div className="mb-1 font-semibold text-warn">Model call seen, not instrumented</div>
      <p className="mb-1">{missedCallSentence(provider)}</p>
      <p>
        <MissedCallFix hint={hint} />
      </p>
    </div>
  );
}

/** The note in an AI SDK span's overview when it recorded no model. */
export function AISDKNoModelNote() {
  return (
    <div className="rounded-2 border border-warn/30 bg-warn-soft/40 p-2.5 text-[12px] text-fg-2">
      <div className="mb-1 font-semibold text-warn">AI SDK call recorded without a model</div>
      <p className="mb-1">{AI_SDK_NO_MODEL_SENTENCE}</p>
      <p>
        <MissedCallFix hint="vercel_ai_sdk" />
      </p>
    </div>
  );
}

/** The trace-level banner: how many model calls the trace made that no
 *  instrumentation recorded, and how many AI SDK calls carry no model.
 *  Nothing when none. */
export function MissedCallBanner({ spans }: { spans: ReadonlyArray<MissedCallSpan> }) {
  const missed = spans.filter((s) => missedCallProvider(s) !== "");
  const aiSDK = spans.filter(aiSDKNoModel).length;
  if (missed.length === 0 && aiSDK === 0) return null;
  const names = [...new Set(missed.map((s) => providerOf(missedCallProvider(s)).label))].join(", ");
  const n = missed.length;
  // The first specific hint wins (a trace is one app's, as a rule); an AI SDK
  // span with no model says the app is on the AI SDK.
  const hint =
    missed.map(missedCallHint).find((h) => h !== "generic") ?? (aiSDK > 0 ? "vercel_ai_sdk" : "generic");
  return (
    <div role="note" className="rounded-2 border border-warn/30 bg-warn-soft/40 p-2.5 text-[12px] text-fg-2">
      {n > 0 && (
        <div className="mb-1 font-semibold text-warn">
          {n} model call{n === 1 ? "" : "s"} seen but not instrumented ({names})
        </div>
      )}
      {aiSDK > 0 && (
        <div className="mb-1 font-semibold text-warn">
          {aiSDK} AI SDK call{aiSDK === 1 ? "" : "s"} recorded without a model
        </div>
      )}
      <p>
        This trace&apos;s token and cost totals leave {n + aiSDK === 1 ? "it" : "them"} out
        {n > 0 ? ": the calls show only as HTTP spans" : ""}. <MissedCallFix hint={hint} />
      </p>
    </div>
  );
}
