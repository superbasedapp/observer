package codex

import "github.com/marmutapp/superbased-observer/internal/adapter"

// CursorSemanticsFor implements adapter.CursorSemantics.
//
// A Codex rollout is an append-only JSONL file tailed by byte offset
// (the default Kind), and ParseSessionFile SEEKS to the persisted offset
// (parseSessionFile) before reading records through a bounded
// bufio.Reader — it never slurps the file.
//
// The incremental-resume path additionally re-reads the PREFIX from byte
// 0 (prefetchSessionContext) to rebuild dedup state, but that scan is
// also a 64 KiB streaming reader with a per-record cap
// (maxRecordBytes), so it costs CPU, not heap. The MaxFileBytes guard is
// a heap guard, so gating on the unread tail is correct here.
//
// Without this declaration six rollout transcripts on the 2026-09-16
// audit host sat frozen at ~52 MB while the files grew to 85 MB.
func (a *Adapter) CursorSemanticsFor(path string) adapter.FileCursorSemantics {
	return cursorSemantics(a.IsSessionFile, path)
}

// CursorSemanticsMatcher implements adapter.CursorSemanticsMatcher:
// CursorSemanticsFor with the session-file test of SessionFileMatcher, so a
// pass over many files resolves the watch roots once.
func (a *Adapter) CursorSemanticsMatcher() func(path string) adapter.FileCursorSemantics {
	isSession := a.SessionFileMatcher()
	return func(path string) adapter.FileCursorSemantics { return cursorSemantics(isSession, path) }
}

// cursorSemantics is the declaration for path, given the session-file test.
func cursorSemantics(isSession func(string) bool, path string) adapter.FileCursorSemantics {
	if !isSession(path) {
		return adapter.FileCursorSemantics{}
	}
	return adapter.FileCursorSemantics{
		StreamsFromCursor: true,
		Detail:            "append-only JSONL rollout, seek-and-stream from the persisted offset",
		// The main read loop honours adapter.LimitTail, so the watcher
		// reads an over-cap tail in bounded windows (T-413).
		ChunkedTail: true,
		// A parse from a cursor past 0 that equals the size does nothing:
		// parseSessionFile returns right after the open (adapter.go, "A rollout read up to its end"), before any other read.
		IdleAtCursor: true,
	}
}
