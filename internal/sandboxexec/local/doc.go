// Package local is the Linux one-shot code executor of MCP code mode (lane
// W3-CODEMODE scope 5): the sandboxexec.Executor behind the bwrap backend
// row. Each execution runs the configured interpreter once, through the
// hardened runner (internal/extrun) wrapped by the isolation one-shot
// profile the cmd layer injects as an extrun.IsolationFactory: no network
// namespace, a read-only root, the project directory read-only and the
// working directory, one writable output directory and one cache directory.
// This package never imports internal/isolation or internal/sandbox.
//
// Per execution it creates a fresh private directory (0700) holding
// project/ (the code as main.py and the tool shim sbo_tools.py, read-only
// inside the run), output/ (read-write inside; it holds the tool socket) and
// cache/, and removes it afterwards.
//
// The one channel back is a unix socket in the output directory, mode 0600,
// listened on by the executor before the program starts and closed after
// it. Frames are a 4-byte big-endian length and a JSON body, capped at
// 1 MiB (an oversize length prefix closes the connection). Every request
// frame carries the per-execution random key (32 bytes, hex); a wrong key
// closes the connection without an answer. Calls are sequential (one
// connection at a time, one request at a time) and max_tool_calls is
// enforced here as well as by the Service. A filesystem unix socket crosses
// no network namespace, so the run stays egress none. Every call over it is
// handed to the sandboxexec.Tools callback, which the MCP policy front
// implements as a governed nested call.
//
// The runtime table has one row, python: the absolute interpreter started
// as `-I -B -u sbo_tools.py main.py`. The shim (stdlib only, embedded) gives
// the code call(name, args) and search(query, k=5), as globals and as the
// module sbo_tools, raising sbo_tools.ToolError on a tool error, and then
// runs main.py as __main__ (with -I the script's directory is not on
// sys.path, so the shim is the entry program, not an import).
//
// On every OS but Linux the constructor answers an executor whose Run
// returns ErrLinuxOnly, and the cmd layer passes no executor, so code mode
// answers unavailable.
package local
