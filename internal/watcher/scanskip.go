package watcher

import "github.com/marmutapp/superbased-observer/internal/adapter"

// The safety-net scan leaves caught-up files to the poller (lane L497c,
// ruling L-503).
//
// runSafetyScan processes every session file under every root each
// pollFullScanPeriod. For an append-only transcript whose size equals its
// byte cursor that process does nothing: the adapter's parse returns at
// once (adapter.FileCursorSemantics.IdleAtCursor). It still costs a lstat, a
// stat, a cursor lookup and the parse's own stat, about a fifth of the
// daemon's idle CPU on a WSL2 node reading 9,000 transcripts over /mnt/c,
// where each round trip is slow. The poller already stats the same files: the
// cold sweep checks each within pollColdSweep and every check compares the
// size with the cursor. So the scan skips a file the poller found at its
// cursor within the last pollScanSkipFresh.
//
// Nothing is missed:
//   - A file is skipped only when the poller's LATEST check of it found it at
//     its cursor. A check that failed, found the file grown or shorter, or a
//     cursor that moved since, clears the finding, and the scan processes the
//     file as before.
//   - A write that lands after that check is the poller's on its next check,
//     within one cold sweep, as it is between two scans today. The check
//     compares sizes, so a write that leaves the modification time unchanged
//     is still seen.
//   - A file the poller does not track (no cursor row), a cursor at 0, a
//     watermark store, and every file whose adapter has not declared
//     IdleAtCursor are processed as before.
//   - If the poller stops checking (a stuck pass), its findings age past
//     pollScanSkipFresh and the scan processes those files again. The worst
//     case is a file checked just before the poller stopped: it waits one more
//     scan period.
//
// Only the poll-triggered scan skips. The initial scan, Scan, Rescan and
// the hot-add walk process every file.

// pollScanSkipFresh is how recent the poller's at-cursor finding must be for
// the safety-net scan to skip the file. The cold sweep checks each file
// within pollColdSweep while passes keep to the tick and stretches when they
// overrun; four sweeps leaves room for that before the scan stops trusting
// the poller's view.
const pollScanSkipFresh = 4 * pollColdSweep

// scanSkipper returns the skip test one safety-net scan asks about every
// walked file: the adapter declares a parse at the cursor idle, and the
// poller found the file at its cursor within scanSkipFresh. Each adapter's
// declaration is read through one matcher per scan
// (adapter.SemanticsMatcherFor), so the adapter resolves its watch roots
// once a scan, not once a file. The scan calls the test from its own
// goroutine only.
func (w *Watcher) scanSkipper() func(a adapter.Adapter, path string) bool {
	fresh := w.scanSkipFresh
	if fresh <= 0 {
		return nil
	}
	matchers := map[string]func(string) adapter.FileCursorSemantics{}
	return func(a adapter.Adapter, path string) bool {
		if !w.poll.atCursorSince(path, w.now().Add(-fresh)) {
			return false
		}
		sem, ok := matchers[a.Name()]
		if !ok {
			sem = adapter.SemanticsMatcherFor(a)
			matchers[a.Name()] = sem
		}
		return sem(path).SkipsScanAtCursor()
	}
}
