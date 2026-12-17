package apm

import (
	"context"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/superbasedapp/observer/sdk/go/internal/collect"
)

// RecordPanic sends a panic the app recovered as an ERROR log record, with
// its stack (argument values left out), so the server groups it by type and
// the frame that panicked.
// Call it with the value recover returned, inside the deferred function:
//
//	defer func() {
//		if v := recover(); v != nil {
//			apm.RecordPanic(ctx, v)
//			// handle it
//		}
//	}()
//
// The record is subject to the log mode, like any ERROR record. Go has no
// hook for a panic nobody recovers: the process ends before one could run.
// Nothing is sent before superbased.Init starts the log collector.
func RecordPanic(ctx context.Context, v any) {
	p := current.Load()
	if p == nil || v == nil {
		return
	}
	defer func() { _ = recover() }()
	exc := collect.Exception{Type: fmt.Sprintf("%T", v), Message: fmt.Sprint(v)}
	if err, ok := v.(error); ok {
		exc.Message = err.Error()
	}
	exc.Stacktrace = panicStack(string(debug.Stack()))
	p.offer(ctx, collect.Record{
		Scope: p.cfg.ServiceName, Severity: collect.SeverityError, SeverityText: "ERROR",
		Template: "panic: " + exc.Type, Body: "panic: " + exc.Message, HasBody: true,
		Time: time.Now(), Span: spanOf(ctx), Exception: &exc,
	})
}

// apmPackage prefixes this package's frames.
const apmPackage = "github.com/superbasedapp/observer/sdk/go/apm."

// panicStack trims debug.Stack's output to the frames below the panic: the
// header, then the frame that panicked first, each argument list elided. Without a panic frame (the
// value was recovered elsewhere) it drops the stack's own frames and this
// package's.
func panicStack(stack string) string {
	lines := strings.Split(strings.TrimRight(stack, "\n"), "\n")
	if len(lines) < 2 {
		return stack
	}
	header, rest := lines[0], lines[1:]
	cut := -1
	for i := 0; i < len(rest); i += 2 {
		if strings.HasPrefix(rest[i], "panic(") {
			cut = i + 2
			break
		}
	}
	if cut < 0 {
		cut = 0
		for cut+1 < len(rest) && (strings.HasPrefix(rest[cut], "runtime/debug.") || strings.HasPrefix(rest[cut], apmPackage)) {
			cut += 2
		}
	}
	if cut >= len(rest) {
		return header + "\n"
	}
	kept := rest[cut:]
	for i, l := range kept {
		kept[i] = elideArgs(l)
	}
	return header + "\n" + strings.Join(kept, "\n") + "\n"
}

// elideArgs replaces a function line's argument words with "(...)": Go
// prints them in hex, and they can carry the values passed (an id, a
// length). The server groups on the name without its arguments, so this
// does not change the grouping. File lines (they start with a tab) and
// "created by" lines have no argument list and are kept.
func elideArgs(line string) string {
	if strings.HasPrefix(line, "\t") || !strings.HasSuffix(line, ")") {
		return line
	}
	depth := 0
	for i := len(line) - 1; i >= 0; i-- {
		switch line[i] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				if line[i:] == "()" {
					return line
				}
				return line[:i] + "(...)"
			}
		}
	}
	return line
}
