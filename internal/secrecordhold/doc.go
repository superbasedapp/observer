// Package secrecordhold is the machine side of "Live recording" (lane A3 of the
// security gap closure plan): the packet tap and the recording session that
// run inside the holder process of a pen test box.
//
// The shape. The host helper starts the holder as a re-exec of the observer
// binary in a user namespace and a network namespace the holder owns (Attr).
// Inside it the holder brings the namespace's loopback up, opens a packet
// socket on it with a kernel filter that lets through only TCP to or from the
// app's ports (Open), starts the recording session (Start), gives up every
// capability and then runs the box inside that network namespace. The box's
// processes share the namespace for traffic, so a callback to a listener the
// agent runs on its own loopback, or a headless browser, still works. They
// cannot reach the recorder: they are not in the holder's user namespace (a
// packet socket, a down loopback and a setns into it are refused), not in its
// process tree (the box has its own pid namespace) and not able to see its
// file (the recording lives outside every mount of the box).
//
// This package opens sockets and files but starts no process: the one place
// that execs the holder and the box is cmd/observer. The decoding, the label
// rules and the hash chain are in internal/secrecord (pure). On a system that
// is not Linux the package has no recorder; Available says so with a plain
// reason.
package secrecordhold
