// Package modelsampling answers one question about a model id that every LLM
// request builder in the tree needs and none should answer for itself, so the
// answer lives in one table: does the model refuse sampling parameters
// (temperature, top_p, top_k)?
//
// Anthropic's current models do, with a 400 ("`temperature` is deprecated for
// this model"), and on API version 2026-10-21 every Anthropic model does. The
// native Messages wires never send a sampling parameter, so they do not ask.
// The OpenAI-shaped wires can reach a Claude model too, through Anthropic's
// OpenAI-compatible endpoint (api.anthropic.com/v1, chat/completions),
// through OpenRouter, Bedrock, Vertex or an Azure deployment, and each of them
// asks Refused before it writes a temperature.
//
// The package is a pure leaf: standard library only, no I/O, no state. It
// keys on the model id (a capability of the model), never on a provider name
// or a base URL. It is distinct from internal/modelfamily, the closed
// model_family vocabulary (structural insights, routing tiers).
package modelsampling
