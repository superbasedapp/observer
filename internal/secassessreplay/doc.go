// Package secassessreplay is the machine side of "Replay in a clean box" (lane
// A2 of the security gap closure plan): it starts a clean copy of a project's
// app in a bubblewrap box with a private network, waits until the app
// answers, sends the requests the service hands it and tears everything down.
//
// It is the one package of the security assessments module that starts the
// box and reaches into it. The service (internal/secassesssvc) decides what to
// replay and keeps the record; this package only builds the box, so it is also
// the package that carries the module's one local egress lane
// (security.assess.replay in tests/invariant/egress_lanes_test.go): a unix
// socket in a folder it made itself, never a network address.
//
// The box. bwrap with --unshare-net (so the live app on the same port never
// clashes: the box has its own loopback), --unshare-pid, --die-with-parent, a
// root made of read-only /usr, the library folders and a few /etc files, an
// environment of PATH and HOME only, and the workspace laid over its own path:
// a temporary overlay where bubblewrap has --tmp-overlay (0.10 and later), a
// throwaway copy under a size cap otherwise. The host user's home, the node's
// data folder and the run folder's .observer are never mounted.
//
// The relay. The box's first process is this program's own binary run as
// "__secassess-replay-box" (BoxMain): it starts the app, writes a state file,
// and relays a unix socket in a folder bound read-write from the host to the
// app's loopback port. The host talks HTTP to the app through that socket.
// Nothing is dialled over a network.
package secassessreplay
