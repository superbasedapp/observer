// One chat turn on the OpenAI Responses API, as a Next.js route handler.
// The turn is one trace with the end user, session and tenant set with
// propagateAttributes. The OpenAI module is handed to instrument() as well:
// a no-op when init()'s auto mode already patched it ("already"), and the
// fix when the app bundles it anyway.
import * as openaiModule from "openai";
import { getCurrentTraceId, instrument, Kind, propagateAttributes, withSpan } from "@superbased/sdk";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

instrument(["openai"], { modules: { openai: openaiModule } });
const client = new openaiModule.default(); // OPENAI_API_KEY (and OPENAI_BASE_URL) from the environment

export async function POST(req: Request): Promise<Response> {
  const { input, user, session } = (await req.json()) as { input: string; user: string; session: string };
  return propagateAttributes({ user, sessionId: session, tenant: "acme", tags: ["example", "nextjs"] }, () =>
    withSpan("chat-turn", Kind.AGENT, async () => {
      const traceId = getCurrentTraceId();
      const r = await client.responses.create({
        model: "gpt-5-nano", input, max_output_tokens: 300, reasoning: { effort: "minimal" },
      });
      return Response.json({ trace_id: traceId, id: r.id, usage: r.usage, text: r.output_text });
    }),
  );
}
