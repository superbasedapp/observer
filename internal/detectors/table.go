package detectors

// adapterTable is the adapter table, one row per Kind, in display order. A
// new detector type is one row here plus its row file (adapter_*.go) and one
// TestAdapterTable case with recorded fixtures.
var adapterTable = []Adapter{
	rowBedrockGuardrail,
	rowAzureContentSafety,
	rowAzureLanguagePHI,
	rowOpenAIModeration,
	rowLlamaGuard,
	rowPromptGuard,
	rowUpstreamPHI,
	rowWebhook,
	rowCustomHook,
	rowSemantic,
}

// Adapters returns the adapter table, in display order.
func Adapters() []Adapter {
	out := make([]Adapter, len(adapterTable))
	copy(out, adapterTable)
	return out
}

// Lookup returns the row of kind k; false for a kind outside the table.
func Lookup(k Kind) (Adapter, bool) {
	for _, a := range adapterTable {
		if a.Kind == k {
			return a, true
		}
	}
	return Adapter{}, false
}

// Kinds returns every kind, in table order.
func Kinds() []Kind {
	out := make([]Kind, 0, len(adapterTable))
	for _, a := range adapterTable {
		out = append(out, a.Kind)
	}
	return out
}
