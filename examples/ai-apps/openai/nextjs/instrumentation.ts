// Next.js calls register() once when the server starts. init() owns the
// tracer provider here (no @vercel/otel), so its "auto" setting instruments
// every installed model library; with @vercel/otel's registerOTel() the app
// owns the provider instead and must name the targets: call
// instrument(["openai"]) after registerOTel() (see the SDK README's Next.js
// troubleshooting section).
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { init } = await import("@superbased/sdk");
  init({ serviceName: process.env.SUPERBASED_SERVICE_NAME ?? "openai-nextjs", release: "examples-1" });
}
