// A Next.js app calling the OpenAI Responses API, traced with superbased:
// the shape of the decision L-455 incident (a Next app whose model calls
// showed only as `fetch POST https://api.openai.com/v1/responses`).
//
// This driver builds the app, starts `next start` on a free port, sends two
// chat turns to its route handler (app/api/chat/route.ts), asks the app to
// flush (app/api/flush/route.ts) and writes run.json for verify.py like
// every other example. It exits non-zero when the SDK saw a model call it
// could not record (diagnostics().uninstrumentedModelCalls), so a regression
// to the silent miss fails here before verify.py runs. Runs on Node 22 as
// plain .ts (type stripping).
import { spawn, spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";

const SERVICE = process.env.SUPERBASED_SERVICE_NAME ?? "openai-nextjs";
const RUN_ID = process.env.RUN_ID ?? String(Date.now());
const user = "user-ada", session = `chat-next-${RUN_ID}`, tenant = "acme";
const next = join(import.meta.dirname, "node_modules", ".bin", "next");
const env = { ...process.env, SUPERBASED_SERVICE_NAME: SERVICE, NEXT_TELEMETRY_DISABLED: "1" };

const built = spawnSync(next, ["build"], { cwd: import.meta.dirname, env, stdio: ["ignore", "inherit", "inherit"] });
if (built.status !== 0) throw new Error(`next build exited ${built.status}`);

const port = await new Promise<number>((resolve, reject) => {
  const s = createServer();
  s.once("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = (s.address() as { port: number }).port;
    s.close(() => resolve(p));
  });
});
const base = `http://127.0.0.1:${port}`;
const server = spawn(next, ["start", "-H", "127.0.0.1", "-p", String(port)], {
  cwd: import.meta.dirname, env, stdio: ["ignore", "inherit", "inherit"],
});

async function post(path: string, body: unknown): Promise<any> {
  const res = await fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}: ${await res.text()}`);
  return res.json();
}

type Call = { kind: string; id: string; input?: number; output?: number; cached?: number; reasoning?: number };
const calls: Call[] = [];
const traceIds: string[] = [];
let out: Record<string, unknown> = {};
try {
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      if ((await fetch(base + "/")).ok) break;
    } catch {
      // not listening yet
    }
    if (Date.now() > deadline) throw new Error("next start did not answer in 60s");
    await new Promise((r) => setTimeout(r, 500));
  }
  for (const input of ["Hi! What can you help me with? One sentence.", "Name one primary colour. One word."]) {
    const r = await post("/api/chat", { input, user, session });
    traceIds.push(r.trace_id);
    const u = r.usage ?? {};
    calls.push({ kind: "responses", id: r.id, input: u.input_tokens, output: u.output_tokens,
      cached: u.input_tokens_details?.cached_tokens ?? 0, reasoning: u.output_tokens_details?.reasoning_tokens ?? 0 });
    console.log(`${JSON.stringify(input)} -> ${JSON.stringify(r.text)}`);
  }
  const f = await post("/api/flush", {});
  out = { service: SERVICE, run_id: RUN_ID, user, session, tenant, trace_ids: traceIds, calls, diagnostics: f.diagnostics };
  writeFileSync(process.env.RUN_OUT ?? "run.json", JSON.stringify(out, null, 2));
  console.error(JSON.stringify(f.diagnostics));
  const missed = f.diagnostics?.uninstrumentedModelCalls ?? {};
  if (!f.ok) process.exitCode = 1;
  if (Object.keys(missed).length) {
    console.error(`model calls the SDK could not record: ${JSON.stringify(missed)}; see the notes above`);
    process.exitCode = 1;
  }
} finally {
  server.kill("SIGTERM");
}
