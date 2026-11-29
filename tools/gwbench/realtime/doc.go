// Package realtime is gwbench's realtime cell E1 (benchmark plan, cell E1:
// "Realtime/voice: TTFA, jitter, barge-in release"; lane W3-REALTIME): a
// WebSocket mock upstream that speaks the OpenAI Realtime API's server
// events (the GA spellings), and a client driver that measures, per path:
//
//   - TTFA: from the end of the user's turn (the client's response.create,
//     or its last audio append under server VAD) to the first audio delta
//     the client receives;
//   - added jitter: for each audio delta after the first, how much the gap
//     the client saw since the previous one differs from the gap the mock
//     sent them with (each audio delta carries the mock's send time, a
//     number, so no clock is compared across machines);
//   - barge-in release: from the client's response.cancel to the last audio
//     delta of that response the client still received, and to the moment
//     the mock saw the cancel (read back from the mock's
//     /_gwbench/realtime/cancels; both clocks are this machine's).
//
// The harness runs the same scenario direct to the mock and through a
// gateway, so the gateway-added figure is the difference. It runs against
// its own mock only: plan decisions D-12, D-22 and D-33 are not taken, so no
// cell dials a real provider.
//
// Like the rest of tools/gwbench it imports nothing under this module's
// internal/ tree (TestGwbenchImportsNoInternalPackage): it is its own mock,
// and it uses github.com/coder/websocket directly.
package realtime
