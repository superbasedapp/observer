package freebuff

// transcript.go — the handoffsvc transcript capability for BOTH freebuff
// layouts. The registry row claims Handoff.Transcript = TranscriptFull
// (integration.go), and this file is what makes that claim true: the same
// normalized TranscriptMessage stream the other readers emit, folded through
// the shared transcriptutil.Builder.
//
// CLI layout: chat-messages.json is read whole (the same file the parser
// reads) and walked message by message. Reasoning blocks are dropped at
// read time (plan §8 — thinking is not conversation text); tool blocks pair
// input+output on one block, so each call is resolved immediately; nested
// agent-block transcripts are deliberately NOT walked (they are the
// subagent's private tool-call transcript — the spawn block's target
// captures the intent a handoff or an enrichment envelope needs).
//
// Desktop layout: desktop-v2.db is opened read-only through the same
// openDesktopDB seam the parser uses (foreign-mount mirror included), and
// one thread's messages are walked in seq order. Reasoning and ad parts are
// skipped; changes parts are skipped (a point-in-time diff panel, not
// conversation — see emitDesktopChanges).
//
// Read on demand from the source tool's own files; nothing is persisted.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/adapter/transcriptutil"
	"github.com/marmutapp/superbased-observer/internal/models"
)

// ReadTranscript implements the handoffsvc TranscriptReader capability.
func (a *Adapter) ReadTranscript(ctx context.Context, sess models.Session, sourceHints []string) ([]models.TranscriptMessage, error) {
	return a.readTranscript(ctx, sess, sourceHints, transcriptutil.New())
}

// ReadTranscriptFull implements the handoffsvc FullTranscriptReader
// capability: the same normalization with the excerpt caps lifted, so
// message text and tool outputs come through whole (the full_cache carry).
func (a *Adapter) ReadTranscriptFull(ctx context.Context, sess models.Session, sourceHints []string) ([]models.TranscriptMessage, error) {
	return a.readTranscript(ctx, sess, sourceHints, transcriptutil.NewWithCaps(0, 0, 0))
}

func (a *Adapter) readTranscript(ctx context.Context, sess models.Session, sourceHints []string, builder *transcriptutil.Builder) ([]models.TranscriptMessage, error) {
	if p := a.cliMessagesPath(sess.ID, sourceHints); p != "" {
		return a.readCLIChatsTranscript(p, builder)
	}
	if p := a.desktopDBForThread(ctx, sess.ID, sourceHints); p != "" {
		return a.readDesktopTranscript(ctx, p, sess.ID, builder)
	}
	return nil, fmt.Errorf("freebuff.ReadTranscript: no store on disk for session %s", sess.ID)
}

// cliMessagesPath resolves the chat-messages.json for one session: hints
// first (a real path the store observed), then a glob across the watch
// roots — the chat dir name IS the session id, so the glob is exact.
func (a *Adapter) cliMessagesPath(sessID string, hints []string) string {
	for _, h := range hints {
		if layoutFor(h) == layoutCLIChats && sessionIDFromPath(h) == sessID {
			if _, err := os.Stat(h); err == nil {
				return h
			}
		}
	}
	for _, root := range a.roots {
		if !strings.Contains(filepath.ToSlash(root), "/manicode/projects") {
			continue // the desktop roots hold no chat dirs
		}
		m, _ := filepath.Glob(filepath.Join(root, "*", chatsSegment[1:], sessID, messagesName))
		sort.Strings(m) // deterministic when a slug repeats across homes
		if len(m) > 0 {
			return m[0]
		}
	}
	return ""
}

// desktopDBForThread resolves a desktop-v2.db whose threads table actually
// holds sess.ID — the thread id is a DB row, not a path component, so every
// candidate store is probed until one claims the session.
func (a *Adapter) desktopDBForThread(ctx context.Context, sessID string, hints []string) string {
	try := func(p string) string {
		db, err := openDesktopDB(p)
		if err != nil {
			return ""
		}
		defer db.Close()
		var one string
		err = db.QueryRowContext(ctx,
			`SELECT id FROM threads WHERE id = ? LIMIT 1`, sessID).Scan(&one)
		if err == nil && one == sessID {
			return p
		}
		return ""
	}
	for _, h := range hints {
		if layoutFor(h) != layoutDesktop {
			continue
		}
		if p := try(desktopMainDBPath(h)); p != "" {
			return p
		}
	}
	for _, root := range a.roots {
		if !strings.Contains(filepath.ToSlash(root), "/freebuff-desktop/projects") {
			continue
		}
		m, _ := filepath.Glob(filepath.Join(root, "*", desktopDBName))
		sort.Strings(m)
		for _, p := range m {
			if got := try(p); got != "" {
				return got
			}
		}
	}
	return ""
}

// readCLIChatsTranscript folds one chat-messages.json into the normalized
// stream. Timestamps reuse the parser's convention: the chat dir name is
// the only real anchor and messages are one second apart.
func (a *Adapter) readCLIChatsTranscript(path string, builder *transcriptutil.Builder) ([]models.TranscriptMessage, error) {
	data, err := readChatMessagesCapped(path, maxChatMessagesBytes)
	if err != nil {
		return nil, fmt.Errorf("freebuff.ReadTranscript: %w", err)
	}
	var msgs []freebuffMessage
	if err := json.Unmarshal(data, &msgs); err != nil {
		return nil, fmt.Errorf("freebuff.ReadTranscript: chat-messages.json: %w", err)
	}
	sessID := sessionIDFromPath(path)
	base := parseChatDirTime(sessID)
	for i, m := range msgs {
		ts := base.Add(time.Duration(i) * time.Second)
		switch m.Variant {
		case "user":
			builder.SetNextID(m.ID)
			builder.User(a.scrubber.String(firstNonEmpty(m.Content, userTextFromBlocks(m.Blocks))), ts)
		case "ai":
			a.emitCLITranscriptBlocks(builder, m.Blocks, ts)
		}
	}
	return builder.Finish(), nil
}

// emitCLITranscriptBlocks walks one CLI blocks array into the builder.
// Reasoning text is dropped (plan §8); tool blocks resolve immediately
// (input and output ride the same block); agent blocks become spawn calls
// whose nested transcripts are NOT walked (see the file comment).
func (a *Adapter) emitCLITranscriptBlocks(builder *transcriptutil.Builder, blocks []freebuffBlock, ts time.Time) {
	for _, b := range blocks {
		switch b.Type {
		case "text":
			if b.TextType == "reasoning" {
				continue
			}
			builder.AssistantText(a.scrubber.String(b.Content), "", ts)
		case "tool":
			builder.AssistantCall(b.ToolCallID, b.ToolName,
				a.scrubber.String(targetFromInput(b.Input)), "", ts)
			builder.Resolve(b.ToolCallID, a.scrubber.String(rawToText(b.Output)), time.Time{})
		case "agent":
			target := firstNonEmpty(b.InitialPrompt, targetFromInput(b.Params), b.AgentName)
			builder.AssistantCall("", firstNonEmpty(b.AgentType, b.AgentName, "agent"),
				a.scrubber.String(target), "", ts)
		}
	}
	builder.ResolveAll()
}

// readDesktopTranscript folds one thread's messages into the normalized
// stream. Row timestamps are epoch millis; the model on threads.model
// stamps the assistant exchanges. Per-row ids are not recorded by this
// schema, so TranscriptMessage.ID stays honest-zero for the layout.
func (a *Adapter) readDesktopTranscript(ctx context.Context, dbPath, threadID string, builder *transcriptutil.Builder) ([]models.TranscriptMessage, error) {
	db, err := openDesktopDB(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var model string
	_ = db.QueryRowContext(ctx,
		`SELECT COALESCE(model,'') FROM threads WHERE id = ?`, threadID).Scan(&model)
	msgs, err := loadDesktopMessages(ctx, db, threadID)
	if err != nil {
		return nil, fmt.Errorf("freebuff.ReadTranscript: %w", err)
	}
	for _, m := range msgs {
		ts := millisToTime(m.TS)
		var parts []desktopPart
		if err := json.Unmarshal([]byte(m.PartsJSON), &parts); err != nil {
			continue // a malformed turn is skipped, not fatal
		}
		switch m.Role {
		case "user":
			builder.User(a.scrubber.String(userTextFromParts(parts)), ts)
		case "assistant":
			a.emitDesktopTranscriptParts(builder, parts, model, ts)
		}
	}
	return builder.Finish(), nil
}

// emitDesktopTranscriptParts walks one assistant turn's ordered parts.
// reasoning/ad/changes parts are skipped; tool parts resolve immediately.
func (a *Adapter) emitDesktopTranscriptParts(builder *transcriptutil.Builder, parts []desktopPart, model string, ts time.Time) {
	for _, p := range parts {
		switch p.Kind {
		case "text":
			builder.AssistantText(a.scrubber.String(p.Text), model, ts)
		case "tool":
			builder.AssistantCall(p.ID, p.ToolName,
				a.scrubber.String(targetFromInput(p.Input)), model, ts)
			builder.Resolve(p.ID, a.scrubber.String(rawToText(p.Output)), time.Time{})
		}
	}
	builder.ResolveAll()
}

// userTextFromParts joins a desktop user message's text parts.
func userTextFromParts(parts []desktopPart) string {
	var texts []string
	for _, p := range parts {
		if p.Kind == "text" && strings.TrimSpace(p.Text) != "" {
			texts = append(texts, p.Text)
		}
	}
	return strings.Join(texts, "\n")
}

// maxChatMessagesBytes caps one chat-messages.json read for a transcript.
// It is the watcher's default [observer.watch].max_file_size_mb (50 MB): a
// file the watcher would not parse is not read whole on demand either (a
// 174 MB chat file is on record, fork review section 3.12).
const maxChatMessagesBytes int64 = 50 << 20

// errChatMessagesTooLarge refuses a chat-messages.json over the cap.
var errChatMessagesTooLarge = errors.New("chat-messages.json is larger than the 50 MB transcript read cap")

// readChatMessagesCapped reads path whole, refusing a file over limit bytes
// (checked on the open file and on the bytes read, so a file that grows
// between the two is refused too).
func readChatMessagesCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // watched session file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.Size() > limit {
		return nil, errChatMessagesTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errChatMessagesTooLarge
	}
	return data, nil
}
