package secrecordhold

import (
	"io"
	"sync"
)

// redactedLog is a log writer that hides secrets in each message before it is
// stored. The recorder's messages are its own (a path, an operating system
// error), but an error can quote a value it was handed, so the file the log
// lands in is kept redacted like the recording, not only when it is shown.
type redactedLog struct {
	mu   sync.Mutex
	w    io.Writer
	text func(string) string
}

// RedactedLog returns w wrapped so every message is redacted with text before it
// is written. A nil w gives nil (no log); a nil text gives w unchanged. A writer
// already wrapped is returned as it is, so the two places that wrap it (the
// holder's entry point and the session) do not scrub twice.
//
// One Write is one message: the holder writes a line per call, and a line is
// never split across two redactions.
func RedactedLog(w io.Writer, text func(string) string) io.Writer {
	if w == nil {
		return nil
	}
	if _, ok := w.(*redactedLog); ok || text == nil {
		return w
	}
	return &redactedLog{w: w, text: text}
}

// Write redacts p and writes it, reporting len(p) on success so a caller that
// counts bytes is not told a shorter write happened.
func (l *redactedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := io.WriteString(l.w, l.text(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
