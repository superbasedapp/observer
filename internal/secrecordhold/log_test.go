package secrecordhold

import (
	"bytes"
	"strings"
	"testing"
)

// TestRedactedLog: a message is redacted before it reaches the file, a nil
// writer stays nil, and a writer already wrapped is not wrapped again.
func TestRedactedLog(t *testing.T) {
	hide := func(s string) string { return strings.ReplaceAll(s, "hunter2", "[REDACTED]") }
	var buf bytes.Buffer
	w := RedactedLog(&buf, hide)
	msg := "recording: write failed for postgres://u:hunter2@db/app\n"
	n, err := w.Write([]byte(msg))
	if err != nil || n != len(msg) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(msg))
	}
	if got := buf.String(); strings.Contains(got, "hunter2") || !strings.Contains(got, "[REDACTED]") {
		t.Errorf("the log kept the secret: %q", got)
	}
	if RedactedLog(nil, hide) != nil {
		t.Error("a nil writer should give no log")
	}
	if again := RedactedLog(w, hide); again != w {
		t.Error("a wrapped writer was wrapped again")
	}
	if same := RedactedLog(&buf, nil); same != &buf {
		t.Error("with no redactor the writer should come back unchanged")
	}
}
