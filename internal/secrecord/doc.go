// Package secrecord is the pure core of "Live recording" (lane A3 of the
// security gap closure plan): it turns the frames a passive recorder saw on
// the loopback of a pen test box into HTTP requests and answers, writes them
// as a hash-chained file, and says how far that file can be trusted.
//
// The recorder itself (a raw socket inside a network space Observer owns, and
// the process that holds it) lives in internal/secrecordhold and
// cmd/observer. This package never touches a socket, a file or a clock of its
// own: frames, times and the redaction rules are handed in, and the lines to
// write are handed back (imports_test.go).
//
// What the recording can and cannot show. It sees the bytes of TCP flows to the
// target port(s) of the app, after the agent's tools produced them and before
// the app answers; it never sees the app's code. It reads plain HTTP/1.x only:
// a TLS flow, an HTTP/2 flow, a flow that is not HTTP and traffic over a unix
// socket are not readable in the recording (a TLS or HTTP/2 flow is still
// listed, as one the recording cannot read). When the kernel dropped packets
// or the byte stream has a gap, the recording says "incomplete" and shows the
// counters rather than a clean bill. The recording shows that a request went
// out and what came back; it does not show that the app's real code answered
// it, and the chain is not a signature (a person who can write the node's data
// folder can rewrite a whole chain, the same limit the run record has).
package secrecord
