package cost

import (
	"regexp"
	"strings"
)

// A model id's FORM decides which rows the lookup ladder's guessing rungs may
// price it from (lane L-495 part 7).
//
// The ladder's last rungs guess: a family prefix ("qwen" for
// "qwen2.5-coder-32b") or the same id with its provider path stripped. That
// guess is fair for a provider's own SKU, and wrong for a model a local runtime
// serves: Ollama's "qwen2.5:1.5b-instruct" runs on the developer's own
// hardware, and pricing it at a hosted Qwen family's rate turned free local
// inference into dollars of spend that never happened. So an id in a local
// runtime's tag form never takes a guessed price from a row nobody set for it:
// it is priced only by an exact row, or by a row the organization or the
// developer set themselves.
//
// The colon is the tell, and it is not unique to Ollama, so the table checks
// every priced form that legitimately carries a colon FIRST and keeps it
// exactly as it was. Walked top-down; the first row that matches decides. An
// id with a colon that no row recognises keeps today's behaviour too: the rule
// changes only the form it can name.
type modelForm string

// The model id forms, one per row of modelFormRules.
const (
	formPlain           modelForm = "plain"
	formFreeVariant     modelForm = "free_variant"
	formRouterPrefix    modelForm = "router_prefix"
	formFineTune        modelForm = "fine_tune"
	formAWSARN          modelForm = "aws_arn"
	formBedrockVersion  modelForm = "bedrock_version"
	formProviderVariant modelForm = "provider_variant"
	formRuntimeNamed    modelForm = "runtime_named"
	formLocalTag        modelForm = "local_tag"
	formOtherColon      modelForm = "other_colon"
)

// guessPolicy says which rows the guessing rungs (family prefix, provider-path
// strip) may price an id from.
type guessPolicy int

const (
	// guessAny: any row, today's ladder.
	guessAny guessPolicy = iota
	// guessRuntimeRow: only the runtime's own row (its id is the runtime's
	// name, such as the built-in "ollama" row that prices local inference at a
	// known $0) or a row the organization or the developer set.
	guessRuntimeRow
	// guessCustomOnly: only a row the organization or the developer set.
	guessCustomOnly
)

// formRule is one row of modelFormRules. match sees the id lowercased and
// trimmed.
type formRule struct {
	form   modelForm
	match  func(id string) bool
	policy guessPolicy
}

// localRuntimes are the runtimes whose model ids arrive namespaced by the
// runtime's own name ("ollama/gemma3:1b", from hermes, pi and openclaw). Each
// has a row of its own in the built-in table.
var localRuntimes = []string{"ollama"}

// providerVariants are OpenRouter's model variant suffixes other than ":free"
// (freemodel's): the same provider SKU served a particular way, priced as that
// SKU.
var providerVariants = map[string]bool{
	"thinking": true, "beta": true, "extended": true, "online": true,
	"nitro": true, "floor": true, "exacto": true,
}

// bedrockID matches an Amazon Bedrock model or inference-profile id: an
// optional region scope, then a vendor, then a dot ("anthropic.claude-...",
// "us.anthropic.claude-...", "amazon.nova-pro-v1:0").
var bedrockID = regexp.MustCompile(`^((us|eu|apac|au|jp|ca|us-gov|global)\.)?(anthropic|amazon|meta|cohere|ai21|mistral|deepseek|openai|qwen|writer|twelvelabs|stability|luma|minimax|moonshot|moonshotai|google|nvidia)\.`)

// digitsOnly matches a version tag that is nothing but digits (Bedrock's
// ":0").
var digitsOnly = regexp.MustCompile(`^[0-9]+$`)

// localTag matches the tag of a local runtime's model id, the part after the
// last colon: "latest", a parameter size ("7b", "1.5b", "135m", "e4b",
// "8x7b", "1t"), a quantisation ("q4_k_m", "iq3_xs", "fp16"), a variant word
// ("instruct", "mini") or a version ("v0.3"), each optionally followed by
// "-<more>" ("1.5b-instruct", "7b-instruct-q4_k_m", "120b-cloud").
var localTag = regexp.MustCompile(`^(latest|e?[0-9]+(\.[0-9]+)?[bmkt]|[0-9]+x[0-9]+(\.[0-9]+)?[bm]|i?q[0-9][a-z0-9_]*|fp(8|16|32)|f(16|32)|bf16|int[48]|mini|small|medium|large|tiny|instruct|chat|code|text|vision|base|v[0-9]+(\.[0-9]+)*)(-.*)?$`)

// modelFormRules is the ordered rule table. An id a runtime names itself comes
// first; every form that legitimately carries a colon comes before
// formLocalTag.
var modelFormRules = []formRule{
	// An id the runtime names itself ("ollama/qwen3-coder:30b", with a tag
	// or without): the runtime's own row prices it, whatever its tag.
	{formRuntimeNamed, func(id string) bool {
		for _, r := range localRuntimes {
			if strings.HasPrefix(id, r+"/") {
				return true
			}
		}
		return false
	}, guessRuntimeRow},
	{formPlain, func(id string) bool { return !strings.Contains(id, ":") }, guessAny},
	// OpenRouter and Kilo Gateway free variants: freemodel prices them $0
	// before the ladder guesses at all.
	{formFreeVariant, func(id string) bool { return strings.HasSuffix(id, ":free") }, guessAny},
	// GitHub Copilot's router prefixes ("capi:claude-sonnet-4"): the ladder
	// strips them and prices the model behind them.
	{formRouterPrefix, func(id string) bool {
		return strings.HasPrefix(id, "capi:") || strings.HasPrefix(id, "sweagent-capi:")
	}, guessAny},
	// OpenAI fine-tunes ("ft:gpt-4o-mini-2024-07-18:org::id").
	{formFineTune, func(id string) bool { return strings.HasPrefix(id, "ft:") }, guessAny},
	// AWS ARNs ("arn:aws:bedrock:us-east-1::foundation-model/...").
	{formAWSARN, func(id string) bool { return strings.HasPrefix(id, "arn:") }, guessAny},
	// Bedrock ids and their version tags ("anthropic.claude-3-5-sonnet-
	// 20240620-v1:0", "us.anthropic.claude-opus-5:v1", "anthropic.claude-v2:1").
	{formBedrockVersion, func(id string) bool {
		name, tag := splitTag(id)
		return bedrockID.MatchString(name) || digitsOnly.MatchString(tag)
	}, guessAny},
	// OpenRouter variants ("anthropic/claude-3.7-sonnet:thinking").
	{formProviderVariant, func(id string) bool {
		_, tag := splitTag(id)
		return providerVariants[tag]
	}, guessAny},
	// A local runtime's tag, with or without a namespace ("qwen2.5:1.5b-
	// instruct", "llama3:latest", "library/llama3:8b", "hf.co/user/model:
	// q4_k_m").
	{formLocalTag, func(id string) bool {
		name, tag := splitTag(id)
		return name != "" && localTag.MatchString(tag)
	}, guessCustomOnly},
	// Any other colon: today's ladder, unchanged.
	{formOtherColon, func(string) bool { return true }, guessAny},
}

// splitTag splits id at its last colon into the name and the tag.
func splitTag(id string) (name, tag string) {
	i := strings.LastIndex(id, ":")
	if i < 0 {
		return id, ""
	}
	return id[:i], id[i+1:]
}

// formOf returns the first rule of modelFormRules that matches model.
func formOf(model string) formRule {
	id := strings.ToLower(strings.TrimSpace(model))
	for _, r := range modelFormRules {
		if r.match(id) {
			return r
		}
	}
	return modelFormRules[len(modelFormRules)-1]
}

// guessAllowed reports whether the guessing rungs may price an id under
// policy from the row keyed key.
func (t *Table) guessAllowed(policy guessPolicy, key string) bool {
	switch policy {
	case guessAny:
		return true
	case guessRuntimeRow:
		for _, r := range localRuntimes {
			if key == r {
				return true
			}
		}
		return t.customRow(key)
	default:
		return t.customRow(key)
	}
}

// customRow reports whether key's rate is one someone set for this
// organization or machine: the developer's own row, or the organization's
// own (an organization row that carries the public price list is a provider
// price, not the organization's).
func (t *Table) customRow(key string) bool {
	return t.local[key] || (t.org[key] && !t.list[key])
}
