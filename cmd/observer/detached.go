package main

import "os"

// detachedStart is one detached daemon start (startDaemonDetachedWith, per
// OS in setup_windows.go and setup_other.go).
type detachedStart struct {
	// argv is the `observer start` invocation, argv[0] the executable.
	argv []string
	// env is the child's environment; nil inherits this process's.
	env []string
	// out receives the child's output when set; otherwise logPath is
	// opened for appending.
	out     *os.File
	logPath string
	// dir is the working directory ("" = this one).
	dir string
	// startedBy names the starter in the log's header line.
	startedBy string
}
