// gatewayRefusal.tsx - a span of a call the AI gateway refused (v1.49.0 lane
// turn, tracker CV3-11). The app's own span says the model call ran (its
// status reads ok, its model is set), but the gateway refused it before any
// provider answered (admission, budget, rate limit, quota). The org server
// marks such spans with `gateway_refusal` (the refusal code, rollup
// markGatewayRefusedSpans over turnjoin.RefusedSpans); the tree shows them
// refused, never served. The machine dashboard has no gateway, so the field
// is absent there and nothing renders.

import { Pill } from "../../primitives/Pill";

/** gatewayRefusalOf is the refusal code of a span the AI gateway refused,
 *  "" when it was not refused. */
export function gatewayRefusalOf(span: { gateway_refusal?: string | null }): string {
  return span.gateway_refusal ?? "";
}

/** refusalWords says a refusal code in words. */
export function refusalWords(code: string): string {
  const base = code.split(":")[0];
  const words: Record<string, string> = {
    admission_denied: "admission refused it",
    budget_exceeded: "a budget refused it",
    rate_limited: "a rate limit refused it",
    quota_exceeded: "a quota refused it",
    forbidden: "it was not allowed",
  };
  return words[base] ?? base.replace(/_/g, " ");
}

/** gatewayRefusalSentence is the span overview's line. */
export function gatewayRefusalSentence(code: string): string {
  return `The AI gateway refused this call before the model answered: ${refusalWords(code)} (${code}). No provider was charged.`;
}

/** The chip on a refused span in the trace tree. */
export function GatewayRefusedChip({ code }: { code: string }) {
  return (
    <Pill variant="warn" title={gatewayRefusalSentence(code)}>
      Refused by the gateway
    </Pill>
  );
}
