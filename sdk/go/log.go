package superbased

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

var (
	loggerMu sync.RWMutex
	logger   *slog.Logger
)

// SetLogger sets where the SDK writes its few log lines (warnings: a degraded
// destination, an admit() that got no decision, export failures once a
// minute; info: discovery notes). nil restores slog.Default().
func SetLogger(l *slog.Logger) {
	loggerMu.Lock()
	logger = l
	loggerMu.Unlock()
}

func logf(level slog.Level, format string, args ...any) {
	loggerMu.RLock()
	l := logger
	loggerMu.RUnlock()
	if l == nil {
		l = slog.Default()
	}
	msg := fmt.Sprintf(format, args...)
	// A line that already names the SDK (the admission route announcement,
	// whose text is fixed by the seam contract) is not prefixed twice.
	if !strings.HasPrefix(msg, "superbased: ") {
		msg = "superbased: " + msg
	}
	l.Log(context.Background(), level, msg)
}
