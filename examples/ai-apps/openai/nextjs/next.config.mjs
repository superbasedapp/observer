// The one line that makes the OpenAI calls show as model calls (decision
// L-455). Without serverExternalPackages, Next bundles `openai` into the
// server chunk: the copy the app calls is not the module the OpenInference
// instrumentation patches, so each call shows only as Next's
// `fetch POST https://api.openai.com/v1/responses` span (no model, no
// tokens), and the SDK warns about it. Keeping the provider client, its
// instrumentation and the SDK external makes them real Node modules the SDK
// can patch.
/** @type {import("next").NextConfig} */
const nextConfig = {
  serverExternalPackages: ["openai", "@arizeai/openinference-instrumentation-openai", "@superbased/sdk"],
};

export default nextConfig;
