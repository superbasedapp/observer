package freebuff

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/models"
)

// TestCLITranscriptReader pins the TranscriptReader capability on the CLI
// (manicode chats) layout against the needlehaystack fixture: user messages
// carry their prompts, reasoning blocks are dropped (plan §8), tool blocks
// pair input+output on one resolved call, the agent spawn becomes a
// resolved id-less call, and mode-divider / suggest_followups noise does not
// fabricate conversation.
func TestCLITranscriptReader(t *testing.T) {
	root := fixtureRoot(t)
	a := NewWithOptions(nil, root)
	sessID := "2026-08-11T07-07-38.552Z"
	hints := []string{filepath.Join(root, "needlehaystack", "chats", sessID, messagesName)}

	msgs, err := a.ReadTranscript(context.Background(), models.Session{ID: sessID, Tool: models.ToolFreebuff}, hints)
	if err != nil {
		t.Fatalf("ReadTranscript: %v", err)
	}
	if len(msgs) != 4 {
		t.Fatalf("len(msgs) = %d, want 4 (user / assistant / user / assistant); got %+v", len(msgs), msgs)
	}
	for i, m := range msgs {
		if m.Index != i {
			t.Errorf("msgs[%d].Index = %d", i, m.Index)
		}
	}
	if msgs[0].Role != models.TranscriptUser || msgs[1].Role != models.TranscriptAssistant ||
		msgs[2].Role != models.TranscriptUser || msgs[3].Role != models.TranscriptAssistant {
		t.Fatalf("roles = %v,%v,%v,%v, want u,a,u,a", msgs[0].Role, msgs[1].Role, msgs[2].Role, msgs[3].Role)
	}
	if want := "Add a needle finder"; !contains(msgs[0].Text, want) {
		t.Errorf("user text = %q, want it to contain %q", msgs[0].Text, want)
	}
	if msgs[0].ID == "" {
		t.Errorf("user message ID is empty — chat-messages.json records per-message ids")
	}
	// Reasoning dropped, narration kept.
	if want := "I'll start by reviewing the package"; !contains(msgs[1].Text, want) {
		t.Errorf("assistant text = %q, want it to contain %q", msgs[1].Text, want)
	}
	if contains(msgs[1].Text, "finder function") {
		t.Errorf("assistant text leaked the reasoning block: %q", msgs[1].Text)
	}
	// Exchange 1: 6 id'd tool calls (read_files, write_file,
	// run_terminal_command, glob, write_todos, ask_user) + 1 agent spawn.
	if got := len(msgs[1].ToolCalls); got != 7 {
		t.Fatalf("exchange-1 tool calls = %d, want 7", got)
	}
	resolved := 0
	for _, c := range msgs[1].ToolCalls {
		if c.Resolved {
			resolved++
		}
	}
	if resolved != 7 {
		t.Errorf("resolved calls = %d, want 7 (tool blocks pair input+output; spawn settles on turn end)", resolved)
	}
	var readFile *models.ToolCallRef
	for i := range msgs[1].ToolCalls {
		if msgs[1].ToolCalls[i].Name == "read_files" {
			readFile = &msgs[1].ToolCalls[i]
		}
	}
	if readFile == nil {
		t.Fatalf("no read_files call in exchange 1")
	}
	if readFile.ID == "" {
		t.Errorf("read_files call lost its toolCallId")
	}
	if !contains(readFile.ResultExcerpt, "package haystack") {
		t.Errorf("read_files result = %q, want the output excerpt", readFile.ResultExcerpt)
	}
	if want := "You're welcome"; !contains(msgs[3].Text, want) {
		t.Errorf("closing assistant text = %q, want %q", msgs[3].Text, want)
	}

	// Full read: same stream, caps lifted.
	full, err := a.ReadTranscriptFull(context.Background(), models.Session{ID: sessID, Tool: models.ToolFreebuff}, hints)
	if err != nil {
		t.Fatalf("ReadTranscriptFull: %v", err)
	}
	if len(full) != len(msgs) {
		t.Fatalf("full stream length = %d, want %d", len(full), len(msgs))
	}
}

// TestDesktopTranscriptReader pins the capability on the desktop layout via
// the materialized fixture store: the user prompt comes through as a user
// message, assistant exchanges carry the thread's model, and tool parts
// resolve.
func TestDesktopTranscriptReader(t *testing.T) {
	root, dbPath := desktopFixture(t)
	a := NewWithOptions(nil, root)

	// Point the capability at the store by hint (what the store observed).
	msgs, err := a.ReadTranscript(context.Background(),
		models.Session{ID: fixtureThreadID, Tool: models.ToolFreebuff},
		[]string{dbPath})
	if err != nil {
		t.Fatalf("ReadTranscript: %v", err)
	}
	if len(msgs) == 0 {
		t.Fatalf("desktop transcript empty for thread %s", fixtureThreadID)
	}
	var sawUser, sawAssistant bool
	for _, m := range msgs {
		switch m.Role {
		case models.TranscriptUser:
			sawUser = true
		case models.TranscriptAssistant:
			sawAssistant = true
			if m.Model != fixtureModel {
				t.Errorf("assistant exchange model = %q, want %q", m.Model, fixtureModel)
			}
		}
		if len(m.ToolCalls) > 0 {
			for _, c := range m.ToolCalls {
				if c.Name == "" {
					t.Errorf("tool call with empty name: %+v", c)
				}
			}
		}
	}
	if !sawUser || !sawAssistant {
		t.Errorf("stream missing roles (user=%v assistant=%v)", sawUser, sawAssistant)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestReadChatMessagesCapped: a chat-messages.json over the cap is refused
// rather than read whole; one at the cap is read (fork review 3.12 NIT).
func TestReadChatMessagesCapped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "chat-messages.json")
	for _, tc := range []struct {
		name    string
		size    int
		limit   int64
		wantErr bool
	}{
		{"under the cap", 10, 16, false},
		{"at the cap", 16, 16, false},
		{"over the cap", 17, 16, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(p, []byte(strings.Repeat("x", tc.size)), 0o600); err != nil {
				t.Fatal(err)
			}
			b, err := readChatMessagesCapped(p, tc.limit)
			if tc.wantErr {
				if !errors.Is(err, errChatMessagesTooLarge) {
					t.Fatalf("err = %v, want errChatMessagesTooLarge", err)
				}
				return
			}
			if err != nil || len(b) != tc.size {
				t.Fatalf("read %d bytes, err %v; want %d", len(b), err, tc.size)
			}
		})
	}
	if maxChatMessagesBytes != 50<<20 {
		t.Fatalf("maxChatMessagesBytes = %d, want the watcher's 50 MB default", maxChatMessagesBytes)
	}
}
