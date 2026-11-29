// Package guard holds gwbench's streaming hold-back leak arithmetic
// (benchmark plan test C2, target T14): the mock streams a known protected
// marker split across N SSE events, and a guard that inspects the stream
// should stop it before the client sees the whole marker, ideally before it
// sees any of it. The leak is measured in bytes of the marker the client
// received before the stream ended.
package guard
