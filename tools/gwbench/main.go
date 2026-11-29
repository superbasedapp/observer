package main

import (
	"fmt"
	"io"
	"os"
	"sort"
)

// command is one subcommand: its one-line help and its entry point.
type command struct {
	help string
	run  func(args []string, stdout, stderr io.Writer) error
}

// commands is the subcommand table.
var commands = map[string]command{
	"mock":    {"run the deterministic mock upstream", runMock},
	"load":    {"run open-loop (or closed-loop) load against one or more targets", runLoad},
	"budget":  {"measure budget overshoot under concurrency", runBudget},
	"chaos":   {"run load through a fault (TCP fault proxy or a command) and classify fail-open/closed", runChaos},
	"guard":   {"streaming hold-back leak test, guard latency, and guardrail efficacy on labeled corpora", runGuard},
	"report":  {"join repeats into results.json and summary.md", runReport},
	"fixture": {"print, dump or verify the prompt fixture", runFixture},

	"autoroute": {"auto virtual model: overhead (D4), TTFT (D5), cost per successful task (T16/D2), plumbing stand-in", runAutoroute},
	// lane W3-CODEMODE
	"toolsearch": {"T17/D3: MCP schema tokens per turn in full, search and code catalogue modes (offline or live)", runToolSearch},
	// W3-REALTIME: cell E1, against its own WebSocket mock only.
	"realtime": {"realtime WebSocket cell E1: the mock, and TTFA, added jitter and barge-in release per path", runRealtime},
}

func main() {
	if err := dispatch(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "gwbench:", err)
		os.Exit(1)
	}
}

func dispatch(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stderr)
		return nil
	}
	c, ok := commands[args[0]]
	if !ok {
		usage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
	return c.run(args[1:], stdout, stderr)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: gwbench <subcommand> [flags]")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(w, "  %-10s %s\n", n, commands[n].help)
	}
}
