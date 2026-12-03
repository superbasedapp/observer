// The driver (chatbot.ts) calls this after its turns: flush the spans and
// report what the SDK saw, including any model call it could not record
// (diagnostics().uninstrumentedModelCalls; decision L-455).
import { diagnostics, flush } from "@superbased/sdk";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(): Promise<Response> {
  const ok = await flush();
  const d = diagnostics();
  return Response.json({
    ok,
    diagnostics: {
      destination: d.destination, destinations: d.destinations, failedExports: d.failedExports,
      droppedSpans: d.droppedSpans, instrumented: d.instrumented, uninstrumentedModelCalls: d.uninstrumentedModelCalls,
      notes: d.notes,
    },
  });
}
