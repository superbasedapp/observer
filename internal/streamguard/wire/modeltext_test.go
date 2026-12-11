package wire

import "testing"

// TestHasModelText pins structuralLeaves: ids, types, statuses, a message's
// phase and a hosted tool call's arguments are not model text; any other
// string is, an unknown field included (C7).
func TestHasModelText(t *testing.T) {
	cases := []struct {
		name string
		data string
		want bool
	}{
		{"type only", `{"type":"keepalive","sequence_number":3}`, false},
		{"hosted web search item added", `{"type":"response.output_item.added","sequence_number":2,"output_index":0,"item":{"id":"ws_68a1","type":"web_search_call","status":"in_progress"}}`, false},
		{"hosted web search progress", `{"type":"response.web_search_call.searching","sequence_number":4,"output_index":0,"item_id":"ws_68a1"}`, false},
		{"hosted web search item done", `{"type":"response.output_item.done","sequence_number":6,"output_index":0,"item":{"id":"ws_68a1","type":"web_search_call","status":"completed","action":{"type":"search","query":"weather in Paris today","sources":[{"type":"url","url":"https://example.com/paris"}]}}}`, false},
		{"file search call", `{"type":"response.output_item.done","output_index":0,"item":{"id":"fs_1","type":"file_search_call","status":"completed","queries":["refund policy"]}}`, false},
		{"message with phase", `{"type":"response.output_item.added","output_index":1,"item":{"id":"msg_1","type":"message","status":"in_progress","role":"assistant","phase":"final_answer","content":[]}}`, false},
		{"unknown text field", `{"type":"response.audio.transcript.delta","item_id":"i","delta":"hello"}`, true},
		{"unknown field on a known item", `{"type":"response.output_item.added","item":{"id":"x","type":"image_generation_call","status":"generating","revised_prompt":"a cat"}}`, true},
		{"id-like key not at a known path", `{"type":"x","note":"id"}`, true},
		{"not JSON", `hello`, true},
		{"empty", ``, false},
	}
	for _, c := range cases {
		if got := HasModelText([]byte(c.data)); got != c.want {
			t.Errorf("%s: HasModelText = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestResponsesMessagePhaseDecodes: a message item carrying phase is decoded
// (phase is a label, not text), never undecoded.
func TestResponsesMessagePhaseDecodes(t *testing.T) {
	body := "event: response.created\n" + `data: {"type":"response.created","sequence_number":0,"response":{"id":"r","object":"response","status":"in_progress","output":[]}}` + "\n\n" +
		"event: response.output_item.added\n" + `data: {"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_1","type":"message","status":"in_progress","role":"assistant","phase":"final_answer","content":[]}}` + "\n\n"
	_, evs := decodeAll(FormatSSE, []byte(body), func() int { return 1 << 20 })
	if last := evs[len(evs)-1]; last.Class == ClassUndecoded {
		t.Fatalf("class = %s, want decoded (%s)", last.Class, render(evs))
	}
}
