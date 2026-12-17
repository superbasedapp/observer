package watcher

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/marmutapp/superbased-observer/internal/adapter"
	"github.com/marmutapp/superbased-observer/internal/cachetrack"
	"github.com/marmutapp/superbased-observer/internal/captureprogress"
	"github.com/marmutapp/superbased-observer/internal/compression/indexing"
	"github.com/marmutapp/superbased-observer/internal/freshness"
	"github.com/marmutapp/superbased-observer/internal/models"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// Logger is the subset of slog.Logger used by the watcher. Satisfied by
// *slog.Logger.
type Logger interface {
	Debug(msg string, args ...any)
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
	Error(msg string, args ...any)
}

// Watcher drives session-file ingestion for every registered adapter, both
// one-shot (Scan) and continuous (Watch).
type Watcher struct {
	// ingestNotify, when set, is told after every successful ingest that
	// inserted rows (SetIngestNotifier). Atomic so the daemon may install it
	// while the watcher runs.
	ingestNotify atomic.Pointer[func(tokens, actions int)]
	// progress, when set, is told what the initial scan and every
	// hot-added root walk find and read (SetCaptureProgress, T-922). Atomic
	// for the same reason as ingestNotify. nil records nothing.
	progress atomic.Pointer[captureprogress.Tracker]
	store    *store.Store
	registry *adapter.Registry
	logger   Logger
	// nativePredicate maps an adapter name to its native-tool predicate
	// used for setting actions.is_native_tool.
	nativePredicate map[string]func(rawToolName string) bool
	// allow restricts which adapter names are active; empty means all.
	allow []string
	// debounce delays re-parsing of a file after a fsnotify event to coalesce
	// bursts of writes.
	debounce time.Duration
	// newDirSettle is how long readNewDir waits before its second pass over
	// the files it listed (settleDelay; tests shorten it).
	newDirSettle time.Duration
	// pollInterval, when > 0, drives the polling fallback that recovers
	// from fsnotify Write/Create events dropped on busy filesystems
	// (notably WSL2/NTFS). Zero disables polling — fsnotify is the only
	// trigger.
	pollInterval time.Duration
	// classifier, when non-nil, is passed to store.Ingest so file-typed
	// actions get content_hash + freshness computed.
	classifier *freshness.Classifier
	// indexer, when non-nil, stores tool output excerpts in FTS5.
	indexer *indexing.Indexer
	// fileLocks serializes concurrent processFile invocations per
	// source_file. fsnotify-debounced fires and poller-tick fires CAN
	// race on the same file (documented "race is safe via UNIQUE
	// constraints"), but the loser of that race wastes a full
	// BEGIN IMMEDIATE acquisition cycle and — when the holder is slow
	// on lossy filesystems (WSL2 /mnt/c, OneDrive-synced dirs) —
	// can trip SQLITE_BUSY. Per-file locking eliminates the intra-file
	// race; inter-file contention is still handled by SQLite's
	// busy_timeout backoff.
	fileLocks sync.Map // map[string]*sync.Mutex
	// chunkStalls remembers, per path, the cursor at which a bounded
	// window of an over-cap tail made no progress (one record longer than
	// the window); the oversize gate skips the file at that offset
	// (oversizechunk.go, T-413).
	chunkStalls sync.Map // map[string]int64
	// scanGate admits ONE background full scan at a time (Watch's
	// initial, refresh and poll scans, via gatedScan). A trigger that
	// finds a scan already running is dropped: the running walk covers
	// the same roots, and the next poll scan picks up anything it passed
	// before the file appeared. The explicit Scan / Rescan / RefreshRoots
	// entry points do not take it.
	scanGate sync.Mutex
	// warningDedup suppresses repeated adapter warnings with the same
	// (adapter, path, message) tuple within a TTL window. The
	// antigravity adapter, on Windows, emits the same OSCrypt /
	// unrecoverable warning every ~30 s poll for the lifetime of an
	// untouched .pb file — at ~96% of stderr volume it drowns real
	// diagnostics (V3 batch finding). With a 5-minute window the same
	// signal still surfaces, just not every poll. nil disables dedup
	// (every warning fires).
	warningDedup *warningDeduper
	// maxFileBytes skips parsing files larger than this (DoS guard). Zero
	// disables the cap. See Options.MaxFileBytes.
	maxFileBytes int64
	// skipModifiedBefore gates the historic scan's WalkDir callback.
	// See Options.SkipModifiedBefore.
	skipModifiedBefore time.Time
	// rootDetectInterval is the cadence of the standalone re-detect loop
	// Watch runs (runRootDetector). See Options.RootDetectInterval.
	rootDetectInterval time.Duration

	// Live fsnotify state, owned by Watch and mutated by RefreshRoots /
	// applyDetectedRoots under liveMu. fsw is non-nil only while Watch is
	// inside its event loop; RefreshRoots is a no-op hot-add when Watch
	// has not started yet (Scan still runs).
	liveMu    sync.Mutex
	fsw       *fsnotify.Watcher
	byRoot    map[string]adapter.Adapter
	refreshCh chan struct{} // buffered 1; nudges Watch to re-apply + Scan
	// pendingRoots holds the roots an applyDetectedRoots call has claimed
	// and is registering without liveMu (T-413), so a concurrent call
	// does not walk them twice. Guarded by liveMu.
	pendingRoots map[string]struct{}
	// addRoot registers one root recursively; nil means addRecursive.
	// A test substitutes a slow one to prove startup does not wait on it.
	addRoot func(watchAdder, string) addRecursiveResult

	// rootCache memoizes each adapter's identity-deduped watch roots
	// against a fingerprint of the RAW WatchPaths slice they were
	// computed from. See watchRoots — the dedup does filesystem work
	// (Stat + EvalSymlinks + SameFile per root) and the cursor poller
	// re-derives the root→adapter map on EVERY grown file, so without
	// this the steady-state poll cost is O(adapters × roots) syscalls
	// per row. Guarded by its own mutex: watchRoots is called from
	// applyDetectedRoots (which already holds liveMu), so the lock
	// order is always liveMu → rootMu, never the reverse.
	rootMu    sync.Mutex
	rootCache map[string]rootCacheEntry
	// detected is the last detection pass's root -> adapter map, which
	// the cursor poller routes grown files through (detectsnap.go).
	detected detectedRoots
	// dedupRoots is the identity-fold seam watchRoots calls on a cache
	// miss. Set to adapter.DedupRootsByIdentity by New; a test may
	// substitute a counting wrapper to observe memoization. Per-Watcher
	// (not a package var) so substituting it can never race a parallel
	// test. nil falls back to the real fold.
	dedupRoots func([]string) []string
	// budgetCaptureMu/budgetCaptureSeen memoize the last strict budget pass
	// per (adapter, source file). An unchanged file costs one stat instead of
	// a parse; see internal/watcher/budgetcapture.go for the entry shape and
	// the invalidation rules.
	budgetCaptureMu   sync.Mutex
	budgetCaptureSeen map[string]budgetCaptureSeenEntry
	// unchangedMu/unchangedSeen memoize, per self-contained watermark store
	// (adapter.FileCursorSemantics.SelfContained), the file snapshot taken
	// before the last successful normal parse; see skipUnchangedStore.
	unchangedMu   sync.Mutex
	unchangedSeen map[string]budgetFileSnapshot
	// steady remembers, per watermark store, the snapshot of its own files
	// at its last clean poll re-parse, so an idle unchanged store is not
	// re-parsed on every tick (steadyidle.go).
	steady steadyIdle

	// poll is the cursor poller's planner: which known files to stat on a
	// tick (pollplan.go).
	poll *pollPlanner
	// pollStat stats one file for the poller. osStat unless a test counts
	// or fakes the calls.
	pollStat func(string) (fs.FileInfo, error)
	// clock is the poller's and discovery's time source; nil is time.Now.
	clock func() time.Time
	// discoverEvery is the pause between discovery walks and fullScanEvery
	// the pause between safety-net full scans, both wall-clock
	// (pollDiscoverEvery, pollFullScanPeriod; tests shorten them).
	discoverEvery time.Duration
	fullScanEvery time.Duration
	// scanSkipFresh is how recent the poller's at-cursor finding must be
	// for the safety-net scan to leave a file to it (pollScanSkipFresh;
	// tests shorten it).
	scanSkipFresh time.Duration
	// discoverMu serializes discovery passes and guards discoverSeen: per
	// (adapter, root), the session files the last discovery walk found.
	discoverMu   sync.Mutex
	discoverSeen map[string]map[string]struct{}
	// fullScanDone is set when a full scan Watch started has returned (the
	// initial one, finished or failed, or whichever ran instead of it).
	// Until then discovery leaves the files it walked to that scan
	// (polldiscover.go).
	fullScanDone atomic.Bool
	// slowPollLoggedAt is when the last slow-pass line was logged (unix
	// nanoseconds; zero: never).
	slowPollLoggedAt atomic.Int64
}

// rootCacheEntry is one memoized (adapter → deduped roots) mapping,
// keyed in Watcher.rootCache by adapter name and validated against a
// fingerprint of the raw WatchPaths slice, so an adapter installed
// mid-daemon (whose WatchPaths starts returning a new root) invalidates
// itself on the next call rather than serving a stale root set.
type rootCacheEntry struct {
	fingerprint string
	deduped     []string
}

// Options configures New.
type Options struct {
	Logger          Logger
	NativePredicate map[string]func(string) bool
	Allow           []string
	Debounce        time.Duration
	// PollInterval, when > 0, runs a polling fallback alongside fsnotify
	// in Watch. Every tick the poll planner (pollplan.go) picks which
	// known session files to stat: the active ones and the SQLite
	// watermark stores every tick, every other one within a one-minute
	// sweep; a file whose size moved past its cursor is reprocessed.
	// Separately, on wall-clock timers, a discovery walk finds new
	// session files every 10 s and a full Scan runs 5 minutes after the
	// previous one ended, as a safety net.
	// Recovers from fsnotify event drops on WSL2/NTFS and other lossy
	// filesystems, where the poller is the only live path. Zero (or
	// negative) disables polling, discovery and the safety-net scan; a
	// folder created under a root is then read when fsnotify reports it
	// (readNewDir), which is how a file written before its folder's watch
	// existed is still picked up.
	PollInterval time.Duration
	// Classifier is optional; when set, file-typed actions gain freshness
	// classification and the file_state table is updated.
	Classifier *freshness.Classifier
	// Indexer is optional; when set, tool output excerpts go into FTS5
	// action_excerpts.
	Indexer *indexing.Indexer
	// AdapterWarningTTL is the dedup window for adapter warnings logged
	// from processFile. Identical (adapter, path, message) tuples are
	// suppressed until the TTL expires. Zero uses
	// defaultAdapterWarningTTL (5 min); a negative value disables dedup.
	// See V3-3 in docs/observer-platform-issues-v3.md.
	AdapterWarningTTL time.Duration
	// MaxFileBytes skips parsing any session file larger than this many
	// bytes — a DoS guard against a malformed or hostile multi-GB file in
	// a watch root driving the daemon into unbounded allocation. Zero (or
	// negative) disables the cap. Wired from [watcher].max_file_bytes.
	MaxFileBytes int64
	// SkipModifiedBefore, when non-zero, makes the historic scan (Scan /
	// Rescan) skip any session file whose mtime is strictly before this
	// instant — a file whose last write predates the window cannot
	// contain any in-window rows, so parsing it is pure waste. This is
	// honored ONLY in scan()'s WalkDir callback, using the fs.DirEntry
	// the walk already handed us (no extra os.Stat on the hit path) for
	// a regular file; a symlink entry costs one extra os.Stat to reach
	// the TARGET's mtime, since processFile follows safe symlinks and
	// parses the target, not the link. The continuous Watch()/fsnotify/
	// poller path is untouched — a live
	// write always bumps mtime to "now", so the filter would never fire
	// there anyway, and Watch's own initial Scan call still benefits.
	// The zero value (time.Time{}) changes nothing: every file is
	// processed exactly as before this field existed.
	SkipModifiedBefore time.Time
	// RootDetectInterval is the cadence of Watch's standalone
	// re-detection loop: every tick, adapter detection re-runs and any
	// watch root that appeared since the last pass is registered with
	// fsnotify AND walked once (see hotAddRoots). Zero uses
	// defaultRootDetectInterval (30s); a negative value disables the
	// loop entirely.
	//
	// Deliberately INDEPENDENT of PollInterval. Before this field the
	// only automatic re-detection lived inside the poller's every-15th-
	// tick branch, so `[observer.watch] poll_interval_seconds = 0`
	// silently disabled hot-add altogether — a tool installed after the
	// daemon started was never watched and never walked until a
	// dashboard RefreshRoots or a restart.
	RootDetectInterval time.Duration
}

// New returns a watcher. Reasonable zero defaults apply.
func New(s *store.Store, r *adapter.Registry, opts Options) *Watcher {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Debounce <= 0 {
		opts.Debounce = 300 * time.Millisecond
	}
	if opts.NativePredicate == nil {
		opts.NativePredicate = map[string]func(string) bool{}
	}
	pollInterval := opts.PollInterval
	if pollInterval < 0 {
		pollInterval = 0
	}
	warningTTL := opts.AdapterWarningTTL
	if warningTTL == 0 {
		warningTTL = defaultAdapterWarningTTL
	}
	rootDetect := opts.RootDetectInterval
	if rootDetect == 0 {
		rootDetect = defaultRootDetectInterval
	}
	// A negative TTL disables dedup. newWarningDeduper handles
	// non-positive values as "always allow", so a single deduper
	// instance covers both branches.
	return &Watcher{
		store:              s,
		registry:           r,
		logger:             opts.Logger,
		nativePredicate:    opts.NativePredicate,
		allow:              opts.Allow,
		debounce:           opts.Debounce,
		newDirSettle:       settleDelay,
		pollInterval:       pollInterval,
		classifier:         opts.Classifier,
		indexer:            opts.Indexer,
		warningDedup:       newWarningDeduper(warningTTL),
		maxFileBytes:       opts.MaxFileBytes,
		skipModifiedBefore: opts.SkipModifiedBefore,
		rootDetectInterval: rootDetect,
		refreshCh:          make(chan struct{}, 1),
		dedupRoots:         adapter.DedupRootsByIdentity,
		poll:               newPollPlanner(defaultPollTuning()),
		pollStat:           osStat,
		discoverEvery:      pollDiscoverEvery,
		fullScanEvery:      pollFullScanPeriod,
		scanSkipFresh:      pollScanSkipFresh,
	}
}

// RefreshRoots re-runs adapter detection, hot-adds any newly-existing
// watch roots into the live fsnotify set, and performs an immediate Scan.
//
// This is the seam behind the New Terminal install→launch capture gap:
// tools installed while the daemon is already running (Muse, Prime Agent,
// and any other adapter whose sessions directory appears only after first
// use) were invisible to Watch because detection + addRecursive ran once
// at start. Callers (dashboard launch/install) invoke this fail-open;
// repeated calls are cheap and idempotent.
//
// When Watch is not yet running, hot-add is skipped and only Scan runs
// (Detected roots that exist are still walked). A pending refresh signal
// is still queued so the next Watch loop iteration applies roots as soon
// as fsnotify is live.
func (w *Watcher) RefreshRoots(ctx context.Context) (ScanResult, error) {
	if added := w.hotAddRoots(ctx); added > 0 {
		w.logger.Info("watcher.RefreshRoots: hot-added watch roots", "count", added)
	}
	select {
	case w.refreshCh <- struct{}{}:
	default:
	}
	return w.Scan(ctx)
}

// rootBinding is one (adapter, watch root) pair the live fsnotify set
// just gained. applyDetectedRoots returns them so the caller can walk
// EXACTLY the roots that appeared, instead of re-walking every root of
// every detected adapter.
type rootBinding struct {
	adapter adapter.Adapter
	root    string
}

// applyDetectedRoots adds every currently-Detected adapter root that is
// not already in byRoot to the live fsnotify watcher. Returns the
// bindings that were newly added. No-op when Watch is not running
// (fsw == nil).
//
// Registration ONLY — it never walks. Callers that want the new root's
// pre-existing backlog captured go through hotAddRoots.
//
// THE RECURSIVE REGISTRATION RUNS WITHOUT liveMu (T-413). addRecursive
// walks every directory under a root, and on a WSL node half the roots are
// on the Windows DrvFs mount where that walk is slow: the 2026-10-05 node
// spent about two minutes registering roots at startup. Holding liveMu for
// that long stalled everything else that takes it (event dispatch through
// snapshotByRoot, the poller's periodic re-detect). Candidates are claimed
// under the lock (pendingRoots keeps two concurrent callers from walking
// the same root), walked unlocked, and recorded under the lock again.
//
// THE WALK STOPS ON ctx (T-553). A stop that lands while a slow root is
// still being walked used to wait for the whole tree: Watch reaches its
// ctx.Done case only after this returns, so a daemon could release its ports
// on SIGTERM and keep walking DrvFs for minutes with the DB open. The adder
// handed to the walk refuses every Add once ctx is done, addRecursive stops
// on that refusal, and no further root is started. Roots a cancelled pass did
// not finish are released from pendingRoots and left out of byRoot, so the
// next live pass (there is none after a stop) would retry them.
func (w *Watcher) applyDetectedRoots(ctx context.Context) []rootBinding {
	w.liveMu.Lock()
	fsw := w.fsw
	if fsw == nil || w.byRoot == nil {
		w.liveMu.Unlock()
		return nil
	}
	if w.pendingRoots == nil {
		w.pendingRoots = map[string]struct{}{}
	}
	var todo []rootBinding
	for _, a := range w.detect() {
		for _, root := range w.watchRoots(a) {
			if root == "" {
				continue
			}
			if _, ok := w.byRoot[root]; ok {
				continue
			}
			if _, ok := w.pendingRoots[root]; ok {
				continue
			}
			w.pendingRoots[root] = struct{}{}
			todo = append(todo, rootBinding{adapter: a, root: root})
		}
	}
	w.liveMu.Unlock()

	addRoot := w.addRoot
	if addRoot == nil {
		addRoot = addRecursive
	}
	adder := cancelAwareAdder{ctx: ctx, next: fsw}
	var added []rootBinding
	for i, rb := range todo {
		a, root := rb.adapter, rb.root
		if ctx.Err() != nil {
			// Stopped: release the claims this pass will not walk.
			w.liveMu.Lock()
			for _, rest := range todo[i:] {
				delete(w.pendingRoots, rest.root)
			}
			w.liveMu.Unlock()
			break
		}
		addRes := addRoot(adder, root)
		w.liveMu.Lock()
		delete(w.pendingRoots, root)
		live := w.fsw == fsw && w.byRoot != nil && ctx.Err() == nil
		if live && addRes.RootErr == nil {
			w.byRoot[root] = a
		}
		w.liveMu.Unlock()
		if !live {
			continue // Watch returned while this root was being walked
		}
		if addRes.RootErr != nil {
			w.logger.Warn("watcher.applyDetectedRoots: add path",
				"adapter", a.Name(), "root", root, "err", addRes.RootErr)
			continue
		}
		// One WARN per root per pass for partial failures: the root
		// IS registered and its watched subtree keeps delivering, so
		// this is a gap to report, not a reason to drop the root.
		if addRes.Failed > 0 {
			w.logger.Warn("watcher.applyDetectedRoots: some subdirectories could not be watched",
				"adapter", a.Name(), "root", root,
				"watched", addRes.Added, "failed", addRes.Failed, "err", addRes.FirstErr)
		}
		added = append(added, rb)
		// A root that does not exist is registered anyway —
		// addRecursive's WalkDir swallows the stat error, and
		// adapters return canonical roots regardless of install
		// state — but it is not news. Only an EXISTING root is
		// worth an operator's attention at Info; the rest are
		// bookkeeping and belong at Debug, where they stop
		// drowning the real hot-add events in the journal.
		if info, err := dirStat(root); err == nil && info.IsDir() {
			w.logger.Info("watcher: hot-added watch root",
				"adapter", a.Name(), "root", root)
		} else {
			w.logger.Debug("watcher: hot-added watch root (absent)",
				"adapter", a.Name(), "root", root)
		}
	}
	return added
}

// hotAddRoots registers newly-detected watch roots AND immediately walks
// each one, so a tool installed (or first used, or only now discovered)
// after the daemon started captures the files that were already sitting
// under its store — the New Terminal install→launch premise.
//
// fsnotify only ever reports what happens AFTER a watch is registered,
// so registration alone leaves a newly-appeared root's backlog invisible
// until something else walks it. Before this seam existed that "something
// else" was whatever full Scan the call site happened to run next: at
// Watch startup an immediate one, from RefreshRoots an immediate one, and
// automatically only inside the poller's every-15th-tick branch — which
// is up to 15 poll intervals late and does not run at all when polling is
// disabled. The walk now belongs to the hot-add itself.
//
// The walk is scoped to the new roots (not a full Scan) and goes through
// the same processFile path as the startup walk, so it is idempotent via
// parse_cursors + the (source_file, source_event_id) UNIQUE index, and it
// inherits the identity dedup of watchRoots — the bindings ARE the
// deduped roots, and a root already in byRoot is never re-added.
func (w *Watcher) hotAddRoots(ctx context.Context) int {
	added := w.applyDetectedRoots(ctx)
	prog := w.progress.Load()
	for _, b := range added {
		if ctx.Err() != nil {
			break
		}
		res := w.walkRoot(ctx, b.adapter, b.root, false, prog)
		if res.FilesProcessed > 0 || res.Errors > 0 {
			w.logger.Info("watcher: walked hot-added root",
				"adapter", b.adapter.Name(), "root", b.root,
				"files", res.FilesProcessed, "errors", res.Errors)
		}
	}
	return len(added)
}

// defaultRootDetectInterval is the cadence of Watch's standalone
// re-detection loop when Options.RootDetectInterval is zero. It matches
// the effective cadence of the poller's old full-scan branch (15 ticks ×
// the 2s default poll interval) but costs one detection pass instead of
// a walk of every root.
const defaultRootDetectInterval = 30 * time.Second

// runRootDetector re-runs adapter detection on its own cadence, hot-adds
// any root that appeared, and walks it. Independent of the poller so a
// node with `poll_interval_seconds = 0` still picks up a tool installed
// mid-daemon. Exits with ctx.
func (w *Watcher) runRootDetector(ctx context.Context) {
	if w.rootDetectInterval <= 0 {
		return
	}
	ticker := time.NewTicker(w.rootDetectInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = w.hotAddRoots(ctx)
		}
	}
}

// snapshotByRoot returns a copy of the live root→adapter map for
// lock-free event dispatch.
func (w *Watcher) snapshotByRoot() map[string]adapter.Adapter {
	w.liveMu.Lock()
	defer w.liveMu.Unlock()
	out := make(map[string]adapter.Adapter, len(w.byRoot))
	for k, v := range w.byRoot {
		out[k] = v
	}
	return out
}

// SetCacheEngine wires the per-process cachetrack.Engine through to the
// watcher's store so Tier-2 (transcript) cache observations are recorded.
// The daemon passes the SAME instance the proxy uses (Proxy.CacheEngine)
// so both feed paths advance one shared CacheModel state; cross-tier
// dedup (CacheEventExistsForMessage) keeps a message from being observed
// twice. Until this is called the watcher's store has a nil engine and
// drops every transcript cache observation — which is why non-proxied
// sessions had no cache_entries. Idempotent; nil is a no-op disable.
func (w *Watcher) SetCacheEngine(e *cachetrack.Engine) { w.store.SetCacheEngine(e) }

// SetIngestNotifier installs the daemon's "new rows committed" callback
// (2026-10-02 budget-latency arc, P3): it fires after an ingest that inserted
// at least one token or action row (Ingest's counts, which include an
// idempotent re-write of an existing row), with the two counts, so the org push loop
// and the budget-warning service react to transcript-only tools the way they
// react to proxied turns. The callback must not block. nil disables.
func (w *Watcher) SetIngestNotifier(fn func(tokens, actions int)) {
	if fn == nil {
		w.ingestNotify.Store(nil)
		return
	}
	w.ingestNotify.Store(&fn)
}

// SetCaptureProgress installs the history-capture progress model the
// dashboard's first-run view reads (T-922, internal/captureprogress): the
// initial background scan Watch starts and every hot-added root walk report
// the files they find, read and fail to read. Explicit Scan / Rescan /
// RefreshRoots full scans and the poll scans are not reported (they re-walk
// what the initial scan already counted). Install it before Watch so the
// initial scan is counted from its first file. nil disables.
func (w *Watcher) SetCaptureProgress(t *captureprogress.Tracker) {
	w.progress.Store(t)
}

// SetRootCommitResolver wires the lazy root-commit exec (Project Identity
// Resolver v2, docs/plans/project-identity-resolver-v2-plan-2026-09-06.md
// §3.1) through to the watcher's store. The daemon passes
// git.DefaultRootCommit.
//
// The WATCHER is the deliberate home for this, not the adapters and not
// the hook path. Adapters pass IdentityOptions.RootCommit = nil because
// they run per parsed line; `observer hook` builds a short-lived store per
// tool call, so an exec there would fork git on the agent's critical path.
// The watcher's store is long-lived and its Ingest already runs once per
// batch, where store.RootCommitNeedsCheck's 7-day fence collapses the exec
// to at most one `git rev-list` per project root per week. A session
// captured by the hook still gets its root commit filled in on the
// watcher's next scan of the same project, because the column is written
// backfill-on-touch against the shared projects row.
//
// Idempotent; nil is a no-op disable (the store's own default), which is
// what keeps internal/store's tests from ever shelling out to git.
func (w *Watcher) SetRootCommitResolver(fn store.RootCommitResolverFunc) {
	w.store.SetRootCommitResolver(fn)
}

// SetProjectRootResolver wires the project-root resolver the watcher's
// store applies to every ingested event (store.SetProjectRootResolver): the
// same rule the hook processes use, so an adapter that reports the folder a
// tool opened (Cursor, VS Code Copilot) files its session under the same git
// root the hook path does, and a writer can never move a session between
// two spellings of one repository. nil (the default) resolves nothing.
func (w *Watcher) SetProjectRootResolver(fn store.ProjectRootResolver) {
	w.store.SetProjectRootResolver(fn)
}

// SurfaceSeams exposes the watcher store's two capture-surface seams —
// LoadSessionSurface (found=false on a missing session, never an error
// for that case) and SetSessionSurface — for the daemon-lifetime
// surface enricher (internal/surfaceenrich) that runs beside the
// watcher on the SAME store handle. It deliberately returns two funcs
// rather than the *store.Store, so the enricher cannot grow into a
// second writer of anything else (CLAUDE.md Module Boundaries #2/#4).
func (w *Watcher) SurfaceSeams() (
	load func(ctx context.Context, sessionID string) (models.SessionSurface, bool, error),
	stamp func(ctx context.Context, sf models.SessionSurface) (bool, error),
) {
	load = func(ctx context.Context, sessionID string) (models.SessionSurface, bool, error) {
		sf, err := w.store.LoadSessionSurface(ctx, sessionID)
		if errors.Is(err, sql.ErrNoRows) {
			return models.SessionSurface{}, false, nil
		}
		if err != nil {
			return models.SessionSurface{}, false, err
		}
		return sf, true, nil
	}
	return load, w.store.SetSessionSurface
}

// Scan walks every detected adapter's watch paths once, parsing every
// session file from its saved offset. Returns the total number of newly
// inserted actions + a count of errors (non-fatal).
func (w *Watcher) Scan(ctx context.Context) (ScanResult, error) {
	return w.scan(ctx, false, nil, nil)
}

// Rescan is Scan with the saved cursor ignored — every JSONL is parsed
// from offset 0 again. The (source_file, source_event_id) UNIQUE index
// makes ingest idempotent, so re-walking is safe; rows that already
// exist are no-ops, rows the watcher dropped silently get inserted.
//
// Surfaced via `observer scan --force` and the dashboard's "Run All"
// button. Recovery path for the well-known watcher-falls-behind
// failure mode: parse_cursors stuck at offset N while the JSONL has
// grown past N, and only some action types (typically user_prompts
// via a separate path) get ingested while assistant turns + tool
// calls go missing.
func (w *Watcher) Rescan(ctx context.Context) (ScanResult, error) {
	return w.scan(ctx, true, nil, nil)
}

// ScanFile processes one recognized transcript through the normal ingestion
// and cursor path. It supports bounded recovery without rescanning all history.
func (w *Watcher) ScanFile(ctx context.Context, path string, forceFromZero bool) (ScanResult, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return ScanResult{}, fmt.Errorf("watcher.ScanFile: %w", err)
	}
	for _, a := range w.registry.Detected(w.allow) {
		if !a.IsSessionFile(path) {
			continue
		}
		if err := w.processFile(ctx, a, path, forceFromZero); err != nil {
			return ScanResult{Errors: 1}, err
		}
		return ScanResult{FilesProcessed: 1}, nil
	}
	return ScanResult{}, fmt.Errorf("watcher.ScanFile: no enabled adapter recognizes %s", path)
}

// scan walks every detected adapter's roots and processes their session
// files, interleaving FILES across adapters round-robin (T-412): one file
// of adapter 1, one of adapter 2, ..., then the next file of each. Before
// this, adapters were walked one after another, so a single slow tree
// (166 Claude Code subagent transcripts, 747 MB, at ~1 s per FTS write)
// held every other tool's backlog (Codex, Cursor) for the whole pass, and
// every daemon restart repeated it.
//
// Processing stays SERIAL (one processFile at a time, on this goroutine):
// only the directory walks run ahead, one goroutine per adapter, handing
// paths over a one-slot channel. So the writer concurrency and the
// per-file cursor semantics are exactly the old ones; only the order in
// which files of DIFFERENT adapters are visited changes. Within one
// adapter the walk order is unchanged.
//
// The one slot is what "ready" means to the round-robin below (T-796): a
// lane is ready once its walker has FOUND a file, not only while its
// goroutine happens to be parked on an unbuffered send. Unbuffered, a
// walker that had matched its file but was not yet scheduled onto the
// send looked empty to the non-blocking rotation, so a lane with a ready
// file could be skipped for a whole round; under a loaded scheduler the
// fairness guarantee depended on goroutine timing.
//
// prog, when non-nil, is told about every lane, every file found and every
// file read (the initial scan's history-capture progress, T-922); nil
// records nothing. A nil *Tracker accepts Record, so the calls below need
// no guard.
//
// skip, when non-nil, is asked about every walked file before it is
// processed; a file it accepts is counted in Skipped and not processed
// (the safety-net scan's scanSkipper, scanskip.go). nil processes every
// file.
func (w *Watcher) scan(ctx context.Context, forceFromZero bool, prog *captureprogress.Tracker, skip func(a adapter.Adapter, path string) bool) (ScanResult, error) {
	var res ScanResult
	prog.Record(captureprogress.Event{Kind: captureprogress.ScanStarted})
	defer func() {
		prog.Record(captureprogress.Event{Kind: captureprogress.ScanFinished, Cancelled: ctx.Err() != nil})
	}()
	detected := w.detect()
	if len(detected) == 0 {
		w.logger.Info("watcher.Scan: no adapters detected - nothing to do")
		return res, nil
	}
	walkCtx, cancel := context.WithCancel(ctx)
	var walkers sync.WaitGroup
	defer func() {
		cancel()
		walkers.Wait()
	}()
	type scanLane struct {
		adapter adapter.Adapter
		files   <-chan string
	}
	lanes := make([]scanLane, 0, len(detected))
	for _, a := range detected {
		files := make(chan string, 1)
		lanes = append(lanes, scanLane{adapter: a, files: files})
		prog.Record(captureprogress.Event{Kind: captureprogress.WalkStarted, Tool: a.Name()})
		// The walker's output. Without a progress model it is the lane's
		// one-slot channel itself (the walk runs one file ahead of the
		// reader, as it always did). With one (the initial scan, T-922), a
		// relay sits between them that queues every path the walk finds, so
		// the walk runs to its end at directory speed and the found count
		// becomes the real total the first-run view divides by, while the
		// lane's readiness and order are unchanged (the relay keeps the
		// one-slot channel full while it holds paths). The queue holds paths
		// only, one string per session file.
		var out chan<- string = files
		if prog != nil {
			in := make(chan string)
			out = in
			walkers.Add(1)
			go func() {
				defer walkers.Done()
				relayPaths(walkCtx, in, files)
			}()
		}
		walkers.Add(1)
		go func(a adapter.Adapter, out chan<- string) {
			defer walkers.Done()
			defer close(out)
			defer prog.Record(captureprogress.Event{Kind: captureprogress.WalkFinished, Tool: a.Name()})
			for _, root := range w.watchRoots(a) {
				if walkCtx.Err() != nil {
					return
				}
				w.walkRootFiles(walkCtx, a, root, func(path string) bool {
					prog.Record(captureprogress.Event{Kind: captureprogress.FileFound, Tool: a.Name()})
					select {
					case out <- path:
						return true
					case <-walkCtx.Done():
						return false
					}
				})
			}
		}(a, out)
	}
	// Round-robin over the lanes that HAVE a file ready (P3-40): the lane
	// after the one just served is offered first, but a lane whose walker is
	// still between two matching files (a sparse tree on a slow filesystem)
	// is skipped rather than waited on. Only when no lane is ready does the
	// loop block, and then on every live lane at once.
	next := 0
	for len(lanes) > 0 {
		if ctx.Err() != nil {
			return res, nil
		}
		idx, path, ok, got := -1, "", false, false
		for k := 0; k < len(lanes) && !got; k++ {
			i := (next + k) % len(lanes)
			select {
			case path, ok = <-lanes[i].files:
				idx, got = i, true
			default:
			}
		}
		if !got {
			cases := make([]reflect.SelectCase, 0, len(lanes)+1)
			for _, l := range lanes {
				cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(l.files)})
			}
			cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())})
			chosen, v, recvOK := reflect.Select(cases)
			if chosen == len(lanes) {
				return res, nil
			}
			idx, ok = chosen, recvOK
			if recvOK {
				path = v.String()
			}
		}
		if !ok {
			// This adapter's walk is finished.
			lanes = append(lanes[:idx], lanes[idx+1:]...)
			if len(lanes) > 0 {
				if idx < next {
					next--
				}
				next %= len(lanes)
			}
			continue
		}
		if skip != nil && skip(lanes[idx].adapter, path) {
			res.Skipped++
		} else {
			w.scanOneFile(ctx, lanes[idx].adapter, path, forceFromZero, &res, prog)
		}
		next = (idx + 1) % len(lanes)
	}
	return res, nil
}

// relayPaths forwards every path from in to out in order, queueing as many
// as in delivers so the sender never waits for the reader. It closes out
// once in is closed and the queue is drained, or when ctx ends.
func relayPaths(ctx context.Context, in <-chan string, out chan<- string) {
	defer close(out)
	var queue []string
	for in != nil || len(queue) > 0 {
		var send chan<- string
		var next string
		if len(queue) > 0 {
			send, next = out, queue[0]
		}
		select {
		case p, ok := <-in:
			if !ok {
				in = nil
				continue
			}
			queue = append(queue, p)
		case send <- next:
			queue[0] = ""
			queue = queue[1:]
		case <-ctx.Done():
			return
		}
	}
}

// gatedScan runs one background full scan unless another is already
// running (scanGate), logging the outcome. trigger names the caller for
// the log line.
func (w *Watcher) gatedScan(ctx context.Context, trigger string) {
	if !w.scanGate.TryLock() {
		w.logger.Debug("watcher: full scan already running, trigger dropped", "trigger", trigger)
		return
	}
	defer w.scanGate.Unlock()
	defer w.fullScanDone.Store(true)
	started := time.Now()
	// Only the initial scan is the history-capture work the first-run view
	// reports; the later poll scans re-walk what it already counted.
	var prog *captureprogress.Tracker
	if trigger == "initial" {
		prog = w.progress.Load()
	}
	// Only the safety-net scan leaves files to the poller (scanskip.go).
	var skip func(adapter.Adapter, string) bool
	if trigger == "poll" {
		skip = w.scanSkipper()
	}
	res, err := w.scan(ctx, false, prog, skip)
	if err != nil && ctx.Err() == nil {
		w.logger.Warn("watcher: full scan failed", "trigger", trigger, "err", err)
		return
	}
	if trigger == "poll" && ctx.Err() == nil {
		w.logger.Debug("watcher: safety-net scan complete",
			"files", res.FilesProcessed, "left_to_poller", res.Skipped, "errors", res.Errors,
			"took_ms", time.Since(started).Milliseconds())
	}
	if trigger == "initial" && ctx.Err() == nil {
		w.logger.Info("watcher: initial scan complete",
			"files", res.FilesProcessed, "errors", res.Errors,
			"took_ms", time.Since(started).Milliseconds())
	}
}

// fileBusy reports whether another goroutine is processing path right now
// (its per-file lock is held). The cursor poller skips such a file instead
// of queueing behind it: the holder is already catching that file up, and
// waiting would stall every file after it in the poll pass (T-412). A
// file that frees up a moment later is retried on the next tick.
func (w *Watcher) fileBusy(path string) bool {
	muRaw, ok := w.fileLocks.Load(path)
	if !ok {
		return false
	}
	mu := muRaw.(*sync.Mutex)
	if mu.TryLock() {
		mu.Unlock()
		return false
	}
	return true
}

// scanOneFile is the per-file step shared by every walk: process the file
// and count the outcome. A failure is logged and counted, never fatal to
// the walk. prog (nil: none) is told the outcome.
func (w *Watcher) scanOneFile(ctx context.Context, a adapter.Adapter, path string, forceFromZero bool, res *ScanResult, prog *captureprogress.Tracker) {
	if err := w.processFile(ctx, a, path, forceFromZero); err != nil {
		res.Errors++
		prog.Record(captureprogress.Event{Kind: captureprogress.FileFailed, Tool: a.Name(), Err: err.Error()})
		w.logger.Warn("watcher.Scan: process failed",
			"adapter", a.Name(), "path", path, "err", err)
		return
	}
	res.FilesProcessed++
	prog.Record(captureprogress.Event{Kind: captureprogress.FileProcessed, Tool: a.Name()})
}

// walkRoot walks ONE (adapter, root) pair and processes every session
// file under it, serially. Used by the scoped hot-add walk (hotAddRoots,
// over just the roots that appeared); the full scan uses the same
// walkRootFiles filter and the same scanOneFile step, so a file picked up
// by either path takes the identical processFile route, cursor semantics
// included. prog (nil: none) is told about the walk, the same way the
// initial scan reports each lane.
func (w *Watcher) walkRoot(ctx context.Context, a adapter.Adapter, root string, forceFromZero bool, prog *captureprogress.Tracker) ScanResult {
	var res ScanResult
	prog.Record(captureprogress.Event{Kind: captureprogress.WalkStarted, Tool: a.Name()})
	defer prog.Record(captureprogress.Event{Kind: captureprogress.WalkFinished, Tool: a.Name()})
	w.walkRootFiles(ctx, a, root, func(path string) bool {
		prog.Record(captureprogress.Event{Kind: captureprogress.FileFound, Tool: a.Name()})
		w.scanOneFile(ctx, a, path, forceFromZero, &res, prog)
		return true
	})
	return res
}

// walkRootFiles walks ONE (adapter, root) pair and calls visit for every
// session file the scan should process: a regular entry the adapter
// recognizes and, when SkipModifiedBefore is set, last written inside the
// window. visit returning false stops the walk. This is the single filter
// every scan path shares; the discovery walk applies the same two steps
// (walkSessionFiles, then inModifiedWindow) with its "already known" check
// in between, so a known file costs it no stat.
func (w *Watcher) walkRootFiles(ctx context.Context, a adapter.Adapter, root string, visit func(path string) bool) {
	w.walkSessionFiles(ctx, a, root, nil, func(path string, d fs.DirEntry) bool {
		if !w.inModifiedWindow(path, d) {
			return true
		}
		return visit(path)
	})
}

// walkSessionFiles walks ONE (adapter, root) pair and calls visit for every
// non-directory entry the adapter recognizes as a session file, with the
// entry the walk produced. visit returning false stops the walk. It
// reports whether the root itself could be read: false for a root that does
// not exist (yet).
//
// known (nil: none) names paths the caller already holds as session files
// of this adapter; they are visited without being tested again. The
// discovery walk passes the files its previous walk recorded, so on a slow
// file system a walk of files it has seen costs no adapter check, only the
// listing itself.
func (w *Watcher) walkSessionFiles(ctx context.Context, a adapter.Adapter, root string, known func(path string) bool, visit func(path string, d fs.DirEntry) bool) (rootOK bool) {
	rootOK = true
	// One predicate for the whole walk: an adapter whose IsSessionFile
	// resolves its roots per call (an os.Stat and an EvalSymlinks per root)
	// hands back a matcher that resolves them once (adapter.MatcherFor).
	isSession := adapter.MatcherFor(a)
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// Missing roots are not fatal — skip.
			if path == root {
				rootOK = false
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if (known == nil || !known(path)) && !isSession(path) {
			return nil
		}
		if !visit(path, d) {
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, ctx.Err()) {
		w.logger.Warn("watcher.Scan: walk failed",
			"adapter", a.Name(), "root", root, "err", walkErr)
	}
	return rootOK
}

// inModifiedWindow applies SkipModifiedBefore to one walked session file:
// false when the file's last write predates the window. Always true when
// the option is unset (the daemon's case), at no cost.
func (w *Watcher) inModifiedWindow(path string, d fs.DirEntry) bool {
	if w.skipModifiedBefore.IsZero() {
		return true
	}
	// A file whose last write predates the window cannot contain any
	// in-window rows — skip it without ever opening it. Use the
	// fs.DirEntry info the walk already fetched (no extra os.Stat on the
	// hit path) — EXCEPT for a symlink: WalkDir's DirEntry is built from
	// Lstat, so d.Info() reports the LINK's own mtime, while processFile
	// follows safe symlinks and parses the TARGET. An old symlink pointing
	// at a freshly-updated session file must not be skipped on the link's
	// stale mtime, so for a symlink entry we os.Stat(path) instead, which
	// follows the link to the target's mtime. If either stat errors (e.g.
	// a raced deletion or a broken symlink), fall through and let
	// processFile's own os.Stat/open handle it — fail-open, never
	// fail-skip.
	info, infoErr := d.Info()
	if infoErr == nil && d.Type()&fs.ModeSymlink != 0 {
		info, infoErr = os.Stat(path)
	}
	return infoErr != nil || !info.ModTime().Before(w.skipModifiedBefore)
}

// ScanResult is the summary of a scan invocation.
type ScanResult struct {
	FilesProcessed int
	Errors         int
	// Skipped counts the files a safety-net scan left to the poller because
	// the poller had just found them at their cursor (scanskip.go). Only a
	// poll-triggered scan skips; Scan, Rescan and the initial scan never do.
	Skipped int
}

// Watch starts an fsnotify watch on every detected adapter's roots (plus an
// initial Scan, run in the background alongside the poller and the event
// loop) and keeps ingesting until ctx is cancelled.
//
// Unlike the pre-RefreshRoots idle path, an empty Detected set at start no
// longer parks forever on ctx.Done: the event loop + poller always run so
// RefreshRoots (and the poller's periodic applyDetectedRoots) can hot-add
// roots when a tool is installed after the daemon starts. An empty
// enabled_adapters allow-list still yields nothing to watch — Detected
// stays empty — so ephemeral/benchmark configs that pin `[]` remain safe.
func (w *Watcher) Watch(ctx context.Context) error {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("watcher.Watch: fsnotify.NewWatcher: %w", err)
	}
	defer func() {
		w.liveMu.Lock()
		w.fsw = nil
		w.byRoot = nil
		w.liveMu.Unlock()
		_ = fsw.Close()
	}()

	w.liveMu.Lock()
	w.fsw = fsw
	w.byRoot = map[string]adapter.Adapter{}
	w.liveMu.Unlock()

	// Initial scan, in the BACKGROUND (T-412). It used to run here to
	// completion before the poller and the fsnotify loop below started, so
	// one slow tree held every other tool's live writes until the whole
	// backlog was parsed - for days on a large node, and again on every
	// restart. Now the poller and fsnotify serve live writes while the
	// backlog catches up. Racing them is the same race fsnotify and the
	// poller always had: processFile serializes per file and is idempotent
	// (cursor + the (source_file, source_event_id) UNIQUE index).
	//
	// backgroundScans is joined before Watch returns, so no scan outlives
	// the caller's store.
	//
	// The detector and the poller below are joined before Watch returns
	// (T-553), like the background scans: both can be mid-walk (a hot-add,
	// a poll scan) when the stop lands, and an unjoined walk outlived Watch
	// and kept the watcher's DB handle busy while the daemon closed it.
	// loopCtx also ends them, AND the background scans (P3-35), when Watch
	// returns for a reason other than ctx (fsnotify closing its channels),
	// so the joins cannot wait for a whole scan on an uncancelled context.
	// Deferred in this order so stopLoops runs first, then both joins.
	loopCtx, stopLoops := context.WithCancel(ctx)
	var loops sync.WaitGroup
	defer loops.Wait()
	var backgroundScans sync.WaitGroup
	defer backgroundScans.Wait()
	defer stopLoops()
	startScan := func(trigger string) {
		backgroundScans.Add(1)
		go func() {
			defer backgroundScans.Done()
			w.gatedScan(loopCtx, trigger)
		}()
	}
	startScan("initial")

	// A RefreshRoots signal that arrived before fsw was live is handled by
	// the event loop's refreshCh case below like any later one.

	// Standalone root re-detection. Independent of the poller so a node
	// that disabled polling still hot-adds (and walks) a store that
	// appears after the daemon started.
	loops.Add(1)
	go func() {
		defer loops.Done()
		w.runRootDetector(loopCtx)
	}()

	// Polling fallback. fsnotify is documented to drop events on busy or
	// virtualized filesystems (e.g. WSL2 reading from a Windows NTFS
	// mount, network FUSE mounts). When that happens for a Write, the
	// debounced fire never trips and the watcher silently sits behind a
	// growing JSONL until the user clicks Run All. The poller is the
	// safety net: every tick re-checks the known parse_cursors rows the
	// planner picks (active ones every tick, the rest within 30 s up to
	// 7,680 idle files at the default 2 s tick, later when a pass overruns
	// the tick); a discovery walk every 10 s finds never-seen files
	// (Create-event drops are the same bug class) and hands the poller any
	// walked file it does not cover; and a
	// full scan 5 minutes after the previous one ended,
	// after applyDetectedRoots so a tool installed mid-daemon is
	// eventually fsnotify-wired even without a dashboard kick, catches
	// anything both missed.
	//
	// processFile is idempotent (cursor + the (source_file,
	// source_event_id) UNIQUE index), so racing fsnotify and the poller
	// is safe.
	if w.pollInterval > 0 {
		loops.Add(1)
		go func() {
			defer loops.Done()
			w.runPoller(loopCtx)
		}()
	}

	// Registration only: the initial full Scan above walks every one of
	// these roots anyway, so paying hotAddRoots' scoped walk here would
	// walk the whole tree twice at startup. It runs AFTER the scan and the
	// poller have started (T-413): the recursive fsnotify registration of
	// a slow (DrvFs) tree took about two minutes on the 2026-10-05 node,
	// and nothing was ingested until it finished. Live fsnotify events are
	// served from the loop below once it returns; until then the scan and
	// the poller cover every root.
	if n := len(w.applyDetectedRoots(ctx)); n == 0 {
		w.logger.Info("watcher.Watch: no adapters detected yet - waiting for RefreshRoots / root re-detect")
	}

	type debounceKey struct {
		path string
	}
	var (
		pending       = map[debounceKey]*time.Timer{}
		pendingSettle = map[debounceKey]*time.Timer{}
		pendingMu     sync.Mutex
	)
	fire := func(a adapter.Adapter, path string) {
		if err := w.processFile(ctx, a, path, false); err != nil {
			w.logger.Warn("watcher.Watch: process failed",
				"adapter", a.Name(), "path", path, "err", err)
		}
	}
	// schedule is the one debounced read of a session file: a write or
	// create event for it goes through it.
	schedule := func(a adapter.Adapter, path string) {
		k := debounceKey{path: path}
		pendingMu.Lock()
		defer pendingMu.Unlock()
		if t, ok := pending[k]; ok {
			t.Stop()
		}
		pending[k] = time.AfterFunc(w.debounce, func() {
			pendingMu.Lock()
			delete(pending, k)
			pendingMu.Unlock()
			fire(a, path)
		})
		// The settle pass (settleDelay): one more parse once writes
		// have settled, even if the OS never delivers another event.
		if t, ok := pendingSettle[k]; ok {
			t.Stop()
		}
		pendingSettle[k] = time.AfterFunc(settleDelay, func() {
			pendingMu.Lock()
			delete(pendingSettle, k)
			pendingMu.Unlock()
			fire(a, path)
		})
	}

	// readListed is how readNewDir reads the files it lists: one file at a
	// time across every new folder (newDirReads holds one slot), so a folder
	// of N files restored under a root, or a tree whose subfolders each
	// start their own readNewDir, never starts N reads at once. A read
	// waiting for the slot gives up when the loop stops.
	newDirReads := make(chan struct{}, 1)
	readListed := func(a adapter.Adapter, path string) {
		select {
		case newDirReads <- struct{}{}:
		case <-loopCtx.Done():
			return
		}
		defer func() { <-newDirReads }()
		fire(a, path)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-w.refreshCh:
			_ = w.hotAddRoots(ctx)
			// Off the event loop, so fsnotify events keep draining while
			// it walks; skipped if a full scan is already running.
			startScan("refresh")
		case err, ok := <-fsw.Errors:
			if !ok {
				return nil
			}
			w.logger.Warn("watcher.Watch: fsnotify error", "err", err)
		case ev, ok := <-fsw.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create) == 0 {
				continue
			}
			a := adapterForPath(w.snapshotByRoot(), ev.Name)
			if a != nil && a.IsSessionFile(ev.Name) {
				schedule(a, ev.Name)
				continue
			}
			if ev.Op&fsnotify.Create == 0 {
				continue
			}
			if a == nil {
				// Outside every registered root: watch a new directory,
				// nothing more.
				_ = addIfDir(fsw, ev.Name)
				continue
			}
			// A directory created under a watched root: register it and
			// read what is already in it, off the event loop so events
			// keep draining while a large folder is listed.
			if info, err := dirStat(ev.Name); err == nil && info.IsDir() {
				dir := ev.Name
				loops.Add(1)
				go func() {
					defer loops.Done()
					w.readNewDir(loopCtx, fsw, a, dir, readListed)
				}()
			}
		}
	}
}

// settleDelay is the settle pass of a session-file read. Some tools create
// the session file early, then append the interesting tail (token_count,
// task_complete, tool output) a moment later. On Windows/NTFS those
// follow-up Write events can go missing in practice, leaving the cursor
// stuck at a partial file until the next full rescan. A second, longer
// debounce gives each touched session file one more parse pass after
// writes have settled, even if the OS never delivers another event.
const settleDelay = 2 * time.Second

// readNewDir answers a directory created under a watched root (N6,
// v1.49.2). fsnotify reports only what happens after a watch is
// registered, so a session file written in one burst right after its folder
// appeared (a new Claude Code project folder, a new Codex day folder, and
// every folder `mkdir -p` made with it) raised no event of its own. With
// the poller off (`poll_interval_seconds = 0`) it waited for its next
// write; with the poller on, for the next discovery walk.
//
// readNewDir registers dir and every subdirectory already in it, lists
// every session file already in it, and hands each to read, one at a time,
// in two passes: one now and one settleDelay later (w.newDirSettle), the
// settle pass a write event's debounced read also gets. The registration
// comes first: a file written after the walk listed its folder raises an
// event, and one written before is listed, so none falls between the two.
// A file both listed and reported is read by both paths, and a read is
// idempotent. The walk applies the scans' own session-file filter, uses no
// "already known" shortcut (a new folder holds nothing the watcher has
// recorded) and stops with ctx, as does the wait between the passes.
//
// The reads are serial here, and Watch's read (readListed) admits one at a
// time across every new folder: a folder of N files that appears at once
// (a restore from a backup, a sync tool, a `mv` of an old project folder)
// costs N reads one after another, never N parses at once. Each pass is
// bounded by the files listed. It returns how many files it listed.
func (w *Watcher) readNewDir(ctx context.Context, fsw watchAdder, a adapter.Adapter, dir string, read func(adapter.Adapter, string)) int {
	addRes := addRecursive(cancelAwareAdder{ctx: ctx, next: fsw}, dir)
	if ctx.Err() != nil {
		return 0
	}
	switch {
	case addRes.RootErr != nil:
		// Not watched: its files are still read once below, and the
		// poller (when on) keeps them current.
		w.logger.Warn("watcher.Watch: new directory could not be watched",
			"adapter", a.Name(), "dir", dir, "err", addRes.RootErr)
	case addRes.Failed > 0:
		w.logger.Warn("watcher.Watch: some subdirectories of a new directory could not be watched",
			"adapter", a.Name(), "dir", dir,
			"watched", addRes.Added, "failed", addRes.Failed, "err", addRes.FirstErr)
	}
	var files []string
	w.walkSessionFiles(ctx, a, dir, nil, func(path string, _ fs.DirEntry) bool {
		files = append(files, path)
		return true
	})
	if ctx.Err() != nil {
		return 0
	}
	pass := func() bool {
		for _, path := range files {
			if ctx.Err() != nil {
				return false
			}
			read(a, path)
		}
		return ctx.Err() == nil
	}
	if !pass() || len(files) == 0 {
		return len(files)
	}
	settle := time.NewTimer(w.newDirSettle)
	defer settle.Stop()
	select {
	case <-ctx.Done():
		return len(files)
	case <-settle.C:
	}
	pass()
	return len(files)
}

// processFile reads the saved cursor, parses the file, ingests the events,
// and persists the new cursor — all inside a single logical unit. When
// forceFromZero is true the cursor is ignored (Rescan path) and parsing
// starts at offset 0; the post-parse cursor update still uses MAX(),
// so a re-scan can never regress an advanced cursor.
// symlinkLeafEscapes reports whether path is a symlink whose resolved target
// lies outside every one of roots. Each root is resolved too, so a legitimately
// symlinked watch root still matches its own files. Regular files and symlinks
// that resolve back inside a watch root return false (the fast path); a
// dangling or looping symlink returns true (refuse). The returned string is the
// resolved target, for the skip log.
//
// roots is called only for a symlink, the one case that compares against
// the roots. An adapter's WatchPaths resolves every home and root (stats and
// EvalSymlinks on a slow mount), and the safety-net scan runs this for every
// session file it visits, nearly all of them regular files.
func symlinkLeafEscapes(path string, roots func() []string) (bool, string) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false, "" // regular file (or vanished) — unchanged behaviour.
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true, "" // dangling / looping symlink — refuse.
	}
	for _, r := range roots() {
		if r == "" {
			continue
		}
		resolvedRoot := r
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			resolvedRoot = rr
		}
		if adapter.HasPathPrefix(real, resolvedRoot) {
			return false, real // target stays inside a watch root — allow.
		}
	}
	return true, real
}

func (w *Watcher) processFile(ctx context.Context, a adapter.Adapter, path string, forceFromZero bool) error {
	out, err := w.processFileFrom(ctx, a, path, forceFromZero, false, 0)
	if err != nil || !forceFromZero {
		return err
	}
	return w.rescanRemainingWindows(ctx, a, path, out)
}

// processFileStrict is the reconciliation variant of processFile. It keeps
// the normal watcher fail-open behavior out of the strict status path: skips,
// warnings, retries, parser errors, and panics remain visible to the caller.
func (w *Watcher) processFileStrict(ctx context.Context, a adapter.Adapter, path string) (budgetCaptureFileOutcome, error) {
	before, snapshotErr := strictBudgetFileSnapshot(a, path)
	if snapshotErr != nil {
		return budgetCaptureFileOutcome{
			incomplete:       true,
			incompleteDetail: snapshotErr.Error(),
		}, nil
	}
	// Parse only the tail since the ordinary cursor. Re-reading every source
	// from byte zero on every two-second control cycle cannot finish inside the
	// pass deadline on a real corpus, which made the pass report scan_canceled
	// forever (accounting-readiness correction, 2026-09-14). The events were
	// always ingested idempotently; only the starting offset changes.
	out, err := w.processFileMode(ctx, a, path, false, true)
	out.beforeSnapshot = &before
	after, afterErr := strictBudgetFileSnapshot(a, path)
	if afterErr != nil {
		out.incomplete = true
		out.incompleteDetail = afterErr.Error()
	} else if detail := strictBudgetFileChange(before, after); detail != "" {
		out.incomplete = true
		out.incompleteDetail = detail
	}
	return out, err
}

func (w *Watcher) processFileMode(ctx context.Context, a adapter.Adapter, path string, forceFromZero, strict bool) (out budgetCaptureFileOutcome, err error) {
	return w.processFileFrom(ctx, a, path, forceFromZero, strict, 0)
}

// processFileFrom is processFileMode with a resume offset for a forced
// from-zero pass: resumeAt is where this window starts (0 for the first one).
// It is ignored when forceFromZero is false (the persisted cursor decides).
func (w *Watcher) processFileFrom(ctx context.Context, a adapter.Adapter, path string, forceFromZero, strict bool, resumeAt int64) (out budgetCaptureFileOutcome, err error) {
	skip, readLimit := w.skipProcessFile(ctx, a, path, forceFromZero, strict, &out)
	if skip {
		return out, nil
	}

	// Recover from a panic in adapter parsing. Normal watcher calls preserve
	// the historical fail-open behavior; strict callers receive an outcome.
	defer func() {
		if recovered := recover(); recovered != nil {
			out.parserPanic = true
			if !strict {
				w.logger.Warn("watcher.processFile: recovered from adapter panic",
					"path", path, "adapter", a.Name(), "panic", recovered)
			}
			err = nil
		}
	}()

	mu, lockErr := w.lockProcessFile(ctx, path, strict)
	if lockErr != nil {
		return out, lockErr
	}
	defer mu.Unlock()
	if strict && !strictProcessFileRegular(path, &out) {
		return out, nil
	}

	// A self-contained watermark store whose size and modification time are
	// unchanged since the last successful parse has nothing new: skip the
	// whole-file read (see skipUnchangedStore).
	pre, unchanged := w.skipUnchangedStore(a, path, forceFromZero, strict)
	if unchanged {
		return out, nil
	}

	off := resumeAt
	if !forceFromZero {
		var getErr error
		off, getErr = w.store.GetCursor(ctx, path)
		if getErr != nil {
			if strict {
				out.storeError = getErr
				return out, nil
			}
			return out, getErr
		}
	}
	if strict {
		// Resume from the highest position this daemon has already reconciled
		// for this exact file. The ordinary cursor is the floor (everything
		// before it is ingested, actions included); the strict memo carries the
		// tail this pass already consumed. The ordinary cursor is deliberately
		// NEVER advanced from here: strict ingest is usage-only, so moving it
		// would silently skip action/content capture for those bytes.
		if memo, ok := w.budgetCaptureOffset(a, path); ok && memo > off {
			off = memo
		}
	}
	out.startOffset = off
	res, parseErr := a.ParseSessionFile(adapter.WithParseByteLimit(ctx, readLimit), path, off)
	if parseErr != nil {
		if strict {
			out.parseError = parseErr
			return out, nil
		}
		return out, parseErr
	}
	out.warnings = append([]string(nil), res.Warnings...)
	out.retrySuggested = res.RetrySuggested
	if strict && len(res.Warnings) == 0 && !res.RetrySuggested {
		if complete, detail := strictFileCursorComplete(a, path, res.NewOffset); !complete {
			out.incomplete = true
			out.incompleteDetail = detail
		}
	}
	// Strict reconciliation releases the per-file lock after parsing and lets
	// the caller ingest complete results in batches. Its final file/directory
	// snapshots still reject any source mutation during that interval, and the
	// cursor is advanced by flushBudgetCaptureBatch only after the batch has
	// been ingested - never before, so a dropped batch cannot skip usage.
	if strict {
		out.strictResult = &res
		return out, nil
	}
	if readLimit > 0 {
		w.noteChunkProgress(a, path, off, res)
		out.windowed, out.windowEnd = true, res.NewOffset
	}
	w.logProcessWarnings(a, path, res.Warnings)
	if ingestErr := w.ingestProcessResult(ctx, a, res); ingestErr != nil {
		return out, ingestErr
	}
	out.parsed = true

	// Strict catchup deliberately leaves the ordinary cursor untouched. The
	// full source was parsed and its events were ingested idempotently, but a
	// later ordinary pass owns cursor advancement. This also ensures a strict
	// pass can never advance a cursor past a warning or retry hint.
	// Persist the cursor when:
	//   - the adapter advanced past the prior offset (normal progress), OR
	//   - the adapter explicitly asked to be re-polled (RetrySuggested)
	//     — without writing a cursor row, fresh files with no prior
	//     entry would never be picked up by pollCursors, so the
	//     retry hint would be silently dropped.
	// MAX(off, NewOffset) guards against accidental cursor regression
	// when RetrySuggested is set with NewOffset < off (e.g. an adapter
	// returning fromOffset on a transient miss).
	if setErr := w.persistProcessCursor(ctx, a, path, off, res); setErr != nil {
		return out, setErr
	}
	w.rememberUnchangedStore(a, path, pre, res)
	return out, nil
}

// unchangedSeenMax bounds the memo; a reset only costs one re-parse per file.
const unchangedSeenMax = 4096

// skipUnchangedStore reports whether a NORMAL pass may skip path because it is
// a self-contained watermark store (adapter.FileCursorSemantics.SelfContained)
// whose snapshot (size, modification time, SQLite sidecars) equals the one
// taken before its last successful parse. pre is the snapshot to remember if
// this pass parses successfully; it is taken BEFORE the parse, so a write that
// lands mid-parse changes the next snapshot and forces another pass. Forced
// rescans and the strict budget path never skip.
func (w *Watcher) skipUnchangedStore(a adapter.Adapter, path string, forceFromZero, strict bool) (pre *budgetFileSnapshot, skip bool) {
	if forceFromZero || strict {
		return nil, false
	}
	sem := fileCursorSemantics(a, path)
	if sem.Kind != adapter.CursorWatermark || !sem.SelfContained {
		return nil, false
	}
	snap, err := strictBudgetFileSnapshot(a, path)
	if err != nil {
		return nil, false
	}
	key := budgetCaptureSeenKey(a, path)
	w.unchangedMu.Lock()
	prev, ok := w.unchangedSeen[key]
	w.unchangedMu.Unlock()
	if ok && strictBudgetFileChange(prev, snap) == "" {
		return nil, true
	}
	return &snap, false
}

// rememberUnchangedStore records the pre-parse snapshot after a successful
// parse that asked for no retry, so the next unchanged pass can skip.
func (w *Watcher) rememberUnchangedStore(a adapter.Adapter, path string, pre *budgetFileSnapshot, res adapter.ParseResult) {
	if pre == nil || res.RetrySuggested {
		return
	}
	key := budgetCaptureSeenKey(a, path)
	w.unchangedMu.Lock()
	defer w.unchangedMu.Unlock()
	if w.unchangedSeen == nil || len(w.unchangedSeen) >= unchangedSeenMax {
		w.unchangedSeen = map[string]budgetFileSnapshot{}
	}
	w.unchangedSeen[key] = *pre
}

// skipProcessFile applies the pre-parse safety gates shared by ordinary and
// strict processing. It returns true when the caller must stop before opening
// the source. readLimit > 0 asks the caller to bound the parse to that many
// bytes past the cursor (an over-cap tail read in windows, T-413).
func (w *Watcher) skipProcessFile(ctx context.Context, a adapter.Adapter, path string, forceFromZero, strict bool, out *budgetCaptureFileOutcome) (skip bool, readLimit int64) {
	// Refuse a symlink whose target escapes the watch root before opening it.
	// fsnotify + WalkDir only gate on the path PREFIX (HasPathPrefix does not
	// resolve symlinks, by design — a watch root may itself be a symlink), so a
	// symlink planted under a watched dir (~/.claude/projects/x.jsonl ->
	// /etc/passwd) would otherwise be opened and its contents excerpted into
	// the DB. Regular files and in-tree symlinks take the fast path unchanged.
	if escapes, real := symlinkLeafEscapes(path, a.WatchPaths); escapes {
		out.unsafeSymlink = true
		if !strict {
			w.logger.Warn("watcher.processFile: skipping symlink whose target escapes the watch root",
				"path", path, "resolved", real)
		}
		return true, 0
	}

	// DoS guard: skip a file larger than the configured cap before parsing.
	// A malformed or hostile multi-GB session file in a watch root would
	// otherwise drive the adapter's whole-file read into unbounded allocation.
	//
	// The guard is capability-branched on the file's declared cursor
	// semantics (CursorKind.SizeGateMeaningful), NOT applied uniformly: a
	// watermark SQLite store is queried incrementally through the sql
	// driver — its size never enters the heap in one piece — and gating it
	// turns a normally-growing store into permanent silent capture loss
	// the day it crosses the cap (the 2026-08-27 Windows opencode.db
	// finding). Adapters that don't implement CursorSemantics keep the
	// gate for every file, which is the pre-existing behaviour.
	//
	// For the files that DO stay gated, WHAT is compared against the cap
	// is decided by a SECOND capability the adapter declares:
	// FileCursorSemantics.DeltaGateMeaningful(). An adapter that seeks to
	// the persisted offset and streams forward allocates on the order of
	// the UNREAD TAIL, so the tail is what the guard should bound; gating
	// its total size froze six Codex transcripts on the 2026-09-16 audit
	// box at ~52 MB while the files grew to 85 MB.
	//
	// A byte-offset cursor does NOT imply that, which is why it is a
	// separate flag and not a property of CursorKind: several adapters
	// persist `NewOffset = fi.Size()` while os.ReadFile-ing the whole
	// file on every tick, and for those the TOTAL size is the allocation.
	// The zero value keeps the pre-existing total-size behaviour.
	if w.maxFileBytes <= 0 {
		return false, 0
	}
	fi, statErr := os.Stat(path)
	if statErr != nil || fi.Size() <= w.maxFileBytes {
		return false, 0
	}
	sem := fileCursorSemantics(a, path)
	if !sem.Kind.SizeGateMeaningful() {
		if !strict && w.warningDedup.Allow(a.Name()+"|"+path+"|<oversize-watermark-exempt>") {
			w.logger.Info("watcher.processFile: oversize watermark store exempt from size gate",
				"path", path, "size", fi.Size(), "max", w.maxFileBytes)
		}
		return false, 0
	}
	// A cursor read failure (or a forced from-zero pass) leaves off at 0,
	// so the delta is the whole file and the gate stays closed — the
	// conservative direction for a DoS guard. The cursor is not even read
	// for a whole-file reader: its value cannot change that answer.
	var off int64
	streams := sem.DeltaGateMeaningful()
	if streams && !forceFromZero {
		off, _ = w.store.GetCursor(ctx, path)
	}
	if !OversizeSkipped(fi.Size(), off, w.maxFileBytes, streams) {
		if !strict && w.warningDedup.Allow(a.Name()+"|"+path+"|<oversize-tail-streaming>") {
			w.logger.Info("watcher.processFile: oversize file still streaming from its cursor",
				"path", path, "size", fi.Size(), "cursor", off,
				"unread", OversizeUnreadDelta(fi.Size(), off), "max", w.maxFileBytes)
		}
		return false, 0
	}
	// THE TAIL IS OVER THE CAP (T-413). Skipping it here was permanent
	// capture loss once the watcher fell behind: the tail only grows, so
	// the gate never reopened. An adapter that honours a per-parse read
	// limit (ChunkedTail) instead reads it in windows of the cap, one per
	// pass, so no single parse reads more than before. Strict reconciliation
	// keeps the skip: it needs a complete parse, not a window. A window
	// that made no progress (one record longer than the cap) is remembered
	// and the file falls back to the skip at that offset.
	if !strict && OversizeChunked(sem) && !w.chunkStalledAt(path, off) {
		if w.warningDedup.Allow(a.Name() + "|" + path + "|<oversize-tail-chunked>") {
			w.logger.Info("watcher.processFile: oversize tail read in bounded windows",
				"path", path, "size", fi.Size(), "cursor", off,
				"unread", OversizeUnreadDelta(fi.Size(), off), "window", w.maxFileBytes)
		}
		return false, w.maxFileBytes
	}
	out.oversize = true
	// Deduped per (adapter, path) on the warning TTL: an append-only log
	// that stays past the cap emitted this WARN on every poll tick
	// before (1,146 lines across 6 paths in one audit log sample).
	if !strict && w.warningDedup.Allow(a.Name()+"|"+path+"|<oversize>") {
		w.logger.Warn("watcher.processFile: skipping oversize file",
			"path", path, "size", fi.Size(), "cursor", off,
			"streams_from_cursor", streams, "max", w.maxFileBytes)
	}
	return true, 0
}

// OversizeUnreadDelta returns the byte count a SEEK-AND-STREAM parse of a
// file of size bytes would have to read when its persisted cursor sits
// at off. A missing (<= 0) or impossible (> size, i.e. the file was
// truncated or rotated) cursor means the next parse re-reads the whole
// file, so the delta is the full size.
//
// It is meaningful ONLY for a file whose adapter declared
// StreamsFromCursor; for a whole-file reader one parse allocates the
// file's total size no matter where the cursor sits.
func OversizeUnreadDelta(size, off int64) int64 {
	if off <= 0 || off > size {
		return size
	}
	return size - off
}

// OversizeSkipped reports whether the watcher's MaxFileBytes DoS guard
// skips a gated file of size bytes whose cursor is at off.
//
// streams is the adapter's FileCursorSemantics.DeltaGateMeaningful()
// answer. When false — the default for every adapter that has not
// declared otherwise — the comparison is against the file's TOTAL size,
// which is what a whole-file os.ReadFile actually allocates.
//
// It is the ONE owner of that predicate: the watcher's pre-parse gate
// and `observer doctor`'s oversize check both call it, so the operator
// never reads a different rule than the daemon applies. A non-positive
// maxBytes disables the guard.
func OversizeSkipped(size, off, maxBytes int64, streams bool) bool {
	if maxBytes <= 0 {
		return false
	}
	if !streams {
		return size > maxBytes
	}
	return OversizeUnreadDelta(size, off) > maxBytes
}

// lockProcessFile serializes processing of one source path. Strict callers
// use the context-aware lock so a canceled reconciliation can stop waiting;
// ordinary watcher processing preserves its blocking acquisition.
func (w *Watcher) lockProcessFile(ctx context.Context, path string, strict bool) (*sync.Mutex, error) {
	muRaw, _ := w.fileLocks.LoadOrStore(path, &sync.Mutex{})
	mu := muRaw.(*sync.Mutex)
	if strict {
		if err := lockWatcherFile(ctx, mu); err != nil {
			return nil, err
		}
	} else {
		mu.Lock()
	}
	return mu, nil
}

// strictProcessFileRegular checks the source after the strict lock is held so
// a reconciliation never parses a vanished or non-regular path.
func strictProcessFileRegular(path string, out *budgetCaptureFileOutcome) bool {
	info, statErr := os.Stat(path)
	if statErr != nil {
		out.incomplete = true
		out.incompleteDetail = fmt.Sprintf("stat source %s before parse: %v", path, statErr)
		return false
	}
	if !info.Mode().IsRegular() {
		out.incomplete = true
		out.incompleteDetail = fmt.Sprintf("source %s is not a regular file", path)
		return false
	}
	return true
}

// logProcessWarnings emits ordinary adapter warnings with the watcher's
// existing deduplication policy. Strict reconciliation returns warnings to its
// caller instead of logging them and therefore never calls this helper.
func (w *Watcher) logProcessWarnings(a adapter.Adapter, path string, warnings []string) {
	for _, msg := range warnings {
		// Dedup identical (adapter, path, message) within the TTL — otherwise
		// antigravity's OSCrypt-retrieval warnings (and any other adapter that
		// emits the same warning every poll) flood stderr and drown diagnostics.
		// M4.5 collapses antigravity decrypt failures across paths because the
		// initial scan can produce hundreds of identical lines.
		key := a.Name() + "|" + path + "|" + msg
		if isAntigravityDecryptFailure(a.Name(), msg) {
			key = a.Name() + "|<decrypt-failure-batch>|" + extractDecryptFailureFamily(msg)
		}
		if w.warningDedup.Allow(key) {
			w.logger.Warn("adapter warning", "adapter", a.Name(), "path", path, "msg", msg)
		}
	}
}

// ingestProcessResult sends a parsed result through the ordinary store path.
func (w *Watcher) ingestProcessResult(ctx context.Context, a adapter.Adapter, res adapter.ParseResult) error {
	native := w.nativePredicate[a.Name()]
	if native == nil {
		native = func(string) bool { return false }
	}
	ir, err := w.store.Ingest(ctx, res.ToolEvents, res.TokenEvents, store.IngestOptions{
		IsNativeTool:        native,
		Classifier:          w.classifier,
		RecordFailures:      true,
		Indexer:             w.indexer,
		CacheObservations:   res.CacheObservations,
		SessionProcessSeeds: res.SessionProcessSeeds,
		SessionLineages:     res.SessionLineages,
		SessionSurfaces:     res.SessionSurfaces,
		SessionToolVersions: res.SessionToolVersions,
		SessionExecutions:   res.SessionExecutions,
		OutcomeUpdates:      res.OutcomeUpdates,
		ToolAccounts:        res.ToolAccounts,
	})
	if err == nil && (ir.TokensInserted > 0 || ir.ActionsInserted > 0) {
		if fn := w.ingestNotify.Load(); fn != nil {
			(*fn)(ir.TokensInserted, ir.ActionsInserted)
		}
	}
	return err
}

// persistProcessCursor advances the ordinary watcher cursor without allowing
// a retry response to regress an already stored offset.
func (w *Watcher) persistProcessCursor(ctx context.Context, a adapter.Adapter, path string, off int64, res adapter.ParseResult) error {
	// A rotated-in-place file (RewindsOnTruncate): the persisted cursor
	// points past the end of the NEW file and the parse re-read it from
	// 0, so its lower NewOffset is the truth — store it as-is. Without
	// this the MAX rule pins the stale cursor, the poller never looks at
	// the file again (size <= cursor), and every later pass re-reads it
	// from 0. Gated on the adapter's declaration: such an adapter
	// returns a NewOffset below fromOffset only when it detected the
	// rotation (fromOffset past EOF) itself, and every other file keeps
	// the no-regression rule.
	if res.NewOffset < off && fileCursorSemantics(a, path).RewindMeaningful() {
		return w.store.RewindCursor(ctx, path, res.NewOffset)
	}
	if res.NewOffset <= off && !res.RetrySuggested {
		return nil
	}
	target := res.NewOffset
	if off > target {
		target = off
	}
	return w.store.SetCursor(ctx, path, target)
}

// strictFileCursorComplete checks byte-offset files for a full EOF catchup.
// Watermark stores explicitly opt out because their cursor is not a byte
// count; their parser's monotonic watermark and sidecar/WAL handling remain
// the freshness authority. This avoids using a SQLite main-file mtime as a
// proxy for source health.
func strictFileCursorComplete(a adapter.Adapter, path string, offset int64) (bool, string) {
	if semantics, ok := a.(adapter.CursorSemantics); ok && !semantics.CursorSemanticsFor(path).Kind.LagMeaningful() {
		return true, ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Sprintf("stat source %s after parse: %v", path, err)
	}
	if offset < info.Size() {
		return false, fmt.Sprintf("source %s remained at offset %d of %d bytes", path, offset, info.Size())
	}
	return true, ""
}

// lockWatcherFile waits for one source-file lock without making a strict
// reconciliation immune to context cancellation. The normal watcher keeps
// its historical blocking mutex acquisition; only the bounded catchup path
// needs this context-aware variant.
func lockWatcherFile(ctx context.Context, mu *sync.Mutex) error {
	if ctx == nil {
		mu.Lock()
		return nil
	}
	for {
		if mu.TryLock() {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

const (
	// pollDiscoverEvery is the pause between the end of one discovery walk
	// and the start of the next. A walk lists the watch roots without
	// stat'ing a file (about 1.2 s for 9,300 files over DrvFs), so a new
	// session file is found within about this period plus one walk. A
	// walk that takes longer than this period waits its own duration
	// instead, up to pollDiscoverMaxPause (discoverPause), so a new file is
	// then found within about two walks, and never later than one walk
	// plus pollDiscoverMaxPause.
	pollDiscoverEvery = 10 * time.Second
	// pollDiscoverMaxPause caps the pause after a slow discovery walk
	// (ruling L-500): a walk that took five minutes waits a minute, not
	// another five.
	pollDiscoverMaxPause = 60 * time.Second
	// pollFullScanPeriod is the pause between the end of one safety-net
	// full scan and the start of the next. The scan opens every session
	// file (minutes on a large DrvFs corpus), so it is spaced from its own
	// end: back-to-back scans would keep the disk busy all the time.
	pollFullScanPeriod = 5 * time.Minute
	// pollSlowLogEvery rate-limits the line logged when a poll pass takes
	// longer than the poll interval.
	pollSlowLogEvery = 10 * time.Minute
)

// runPoller drives the polling fallback inside Watch: the planned cursor
// pass on every tick, plus the discovery walk and the safety-net full
// scan on their own wall-clock timers, each in its own goroutine so a slow
// walk or scan never holds the cursor pass. Joins both before returning.
// Exits with ctx.
func (w *Watcher) runPoller(ctx context.Context) {
	var side sync.WaitGroup
	defer side.Wait()
	side.Add(2)
	go func() {
		defer side.Done()
		w.runDiscovery(ctx)
	}()
	go func() {
		defer side.Done()
		w.runSafetyScan(ctx)
	}()

	ticker := time.NewTicker(w.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := w.pollCursors(ctx); err != nil && ctx.Err() == nil {
				w.logger.Warn("watcher.poll: cursor pass failed", "err", err)
			}
		}
	}
}

// runSafetyScan runs the safety-net full scan fullScanEvery after the
// previous one ended (or after the poller started), until ctx ends. Before
// it walks, it hot-adds any roots that appeared since Watch started
// (dashboard install, CLI install of a new tool, ...) - otherwise Scan
// finds files but live fsnotify still misses Create/Write on the new tree.
// Registration only: the full Scan covers the new tree, and
// runRootDetector owns the scoped hot-add walk. gatedScan drops the run
// while another full scan (the initial one) is still going.
func (w *Watcher) runSafetyScan(ctx context.Context) {
	timer := time.NewTimer(w.fullScanEvery)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_ = w.applyDetectedRoots(ctx)
			w.gatedScan(ctx, "poll")
			timer.Reset(w.fullScanEvery)
		}
	}
}

// pollTick is the interval the planner sizes its cold slice by.
func (w *Watcher) pollTick() time.Duration {
	if w.pollInterval > 0 {
		return w.pollInterval
	}
	return pollPlanDefaultTick
}

// now is the poller's clock.
func (w *Watcher) now() time.Time {
	if w.clock != nil {
		return w.clock()
	}
	return time.Now()
}

// statForPoll stats one file for the poller through the pollStat seam.
func (w *Watcher) statForPoll(path string) (fs.FileInfo, error) {
	if w.pollStat != nil {
		return w.pollStat(path)
	}
	return osStat(path)
}

// pollCursors stats the known session files the planner picks for this
// tick and re-runs processFile when one has moved past its saved cursor.
// One query, then a bounded number of stats: the active files, a few
// newly-seen ones and a slice of the rest (pollplan.go). Logs at Info only
// when a poll actually advanced a cursor, or (rate-limited) when the pass
// ran longer than the poll interval, so steady-state polling produces no
// noise.
func (w *Watcher) pollCursors(ctx context.Context) error {
	started := w.now()
	// Only the planner's first load reads last_parsed (its start window);
	// every later tick lists offsets alone.
	list := w.store.ListCursors
	if w.poll.wantsLastParsed() {
		list = w.store.ListCursorsWithLastParsed
	}
	cursors, err := list(ctx)
	if err != nil {
		return err
	}
	tick := w.pollTick()
	plan := w.poll.plan(started, tick, cursors)
	processed := 0
	for _, t := range plan.Targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c := store.CursorEntry{SourceFile: t.Path, ByteOffset: t.Offset}
		fi, statErr := w.statForPoll(c.SourceFile)
		if statErr != nil {
			// File gone or unreadable. Not a poll concern — orphan
			// surfacing lives in the dashboard's health endpoint.
			w.poll.observe(c.SourceFile, time.Time{}, errors.Is(statErr, fs.ErrNotExist), w.now())
			continue
		}
		w.poll.observe(c.SourceFile, fi.ModTime(), false, w.now())
		if fi.Size() == c.ByteOffset {
			if fi.Mode().IsRegular() {
				// The safety-net scan leaves this file to the poller while
				// this finding is fresh (scanskip.go).
				w.poll.noteAtCursor(c.SourceFile, c.ByteOffset, w.now())
			}
			continue
		}
		a := w.adapterFor(c.SourceFile)
		// A file SHORTER than its cursor was truncated or rotated. Only
		// an adapter that declared the file rotates in place
		// (RewindsOnTruncate) gets it re-processed; for every other
		// file the historical rule stands (nothing past the cursor).
		if fi.Size() < c.ByteOffset && (a == nil || !fileCursorSemantics(a, c.SourceFile).RewindMeaningful()) {
			continue
		}
		if a == nil {
			// No current adapter owns this path (orphan
			// parse_cursors row from a tightened IsSessionFile,
			// or a stale row from a removed adapter). Same
			// exclusion rule the health endpoint uses.
			continue
		}
		// Defensive: root-based dispatch picked an adapter, but the
		// adapter's IsSessionFile must also accept the file (this
		// catches stray files placed inside a watch root that
		// shouldn't be ingested — e.g. README.md inside
		// ~/.codex/sessions). Skip + log so the operator sees the
		// mismatch instead of misrouting silently.
		if !a.IsSessionFile(c.SourceFile) {
			w.logger.Warn("watcher.poll: root-matched adapter rejected file shape",
				"adapter", a.Name(), "path", c.SourceFile)
			continue
		}
		if w.fileBusy(c.SourceFile) {
			continue
		}
		sem := fileCursorSemantics(a, c.SourceFile)
		steady := !sem.Kind.LagMeaningful()
		var steadyPre []steadyFile
		if steady {
			// A watermark store: its size never equals its cursor, and only
			// a re-parse shows new rows. It is checked on every tick, as
			// before the planner, and re-parsed when its own files changed
			// or it is not idle (steadyidle.go).
			w.poll.markSteady(c.SourceFile)
			if files, ok := w.steadySnapshot(c.SourceFile, fi); ok {
				parse, pre := w.steady.check(steadyKey(a, c.SourceFile), files, steadyHot(c.SourceFile, t.Class), w.now())
				if !parse {
					continue
				}
				steadyPre = pre
			}
		}
		processed++
		out, err := w.processFileFrom(ctx, a, c.SourceFile, false, false, 0)
		if err != nil {
			if steady {
				w.steady.parsed(steadyKey(a, c.SourceFile), nil, false, false, w.now())
			}
			w.logger.Warn("watcher.poll: process failed",
				"adapter", a.Name(), "path", c.SourceFile, "err", err)
			continue
		}
		// Report a catch-up only when the pass actually moved the cursor.
		// For a watermark store (goose's sessions.db and its -wal/-shm, a
		// messages.id watermark) `size != cursor` holds on EVERY check — the
		// cursor is a row id, not a byte count — so the re-parse above runs
		// each time the file is checked and finds nothing new; logging it
		// unconditionally was a constant-behind_bytes Info line every ~2 s
		// per file forever (live finding D7, node-3: 7,344 lines in about
		// an hour). The re-parse itself stays: it is the only dropped-write
		// safety net a watermark store has between full scans, and it
		// early-returns on an unchanged watermark.
		after, getErr := w.store.GetCursor(ctx, c.SourceFile)
		if steady {
			clean := out.parsed && !out.retrySuggested && getErr == nil
			w.steady.parsed(steadyKey(a, c.SourceFile), steadyPre, clean, after != c.ByteOffset, w.now())
		}
		if getErr != nil || after == c.ByteOffset {
			continue
		}
		attrs := []any{"adapter", a.Name(), "path", c.SourceFile, "cursor_from", c.ByteOffset, "cursor_to", after}
		if sem.Kind.LagMeaningful() {
			// behind_bytes is a real byte lag only for a byte-offset cursor.
			attrs = append(attrs, "behind_bytes", OversizeUnreadDelta(fi.Size(), c.ByteOffset))
		}
		w.logger.Info("watcher.poll: caught up dropped writes", attrs...)
	}
	w.noteSlowPoll(plan, processed, w.now().Sub(started), tick)
	return nil
}

// noteSlowPoll logs one Info line when a pass took longer than the poll
// interval, at most once per pollSlowLogEvery, with what the pass checked.
// A slow pass means ticks are being dropped: on a slow file system the
// stat count per tick, not the file count, is what to look at.
func (w *Watcher) noteSlowPoll(plan pollPlan, processed int, took, tick time.Duration) {
	if took <= tick {
		return
	}
	now := w.now()
	if last := w.slowPollLoggedAt.Load(); last != 0 && now.Sub(time.Unix(0, last)) < pollSlowLogEvery {
		return
	}
	w.slowPollLoggedAt.Store(now.UnixNano())
	w.logger.Info("watcher.poll: pass took longer than the poll interval",
		"checked", len(plan.Targets), "hot", plan.Hot, "steady", plan.Steady, "fresh", plan.Fresh,
		"cold_checked", plan.Cold, "cold_total", plan.ColdTotal,
		"hot_overflow", plan.HotOverflow, "tracked", plan.Tracked,
		"processed", processed, "took_ms", took.Milliseconds(),
		"interval_ms", tick.Milliseconds())
}

// adapterFor returns the adapter whose WatchPaths contain path, or
// nil if none does. Used by the poller to dispatch a per-file
// reprocess without re-walking the watch roots.
//
// Pre-v1.4.51 this iterated registry.Detected(allow) and returned the
// first adapter whose IsSessionFile claimed path — pure shape-based
// dispatch. Because the registry sorts adapters by Name() and
// claude-code's IsSessionFile was a bare `.jsonl` extension match,
// any JSONL file (including Codex rollout-*.jsonl) ended up
// dispatched to claude-code first, silently misrouting + stranding
// token rows whenever fsnotify dropped a write event on WSL2/NTFS.
//
// Post-fix: dispatch uses longest-watched-root prefix — same rule
// the fsnotify event-handler path has always used (adapterForPath).
// Dynamically-added adapters still appear without restarting Watch:
// the map is the last detection pass's (detectsnap.go), and the root
// detector re-detects every rootDetectInterval.
// fileCursorSemantics resolves one adapter's declaration about one file,
// which is what the MaxFileBytes DoS guard branches on: whether the
// guard applies at all (CursorKind.SizeGateMeaningful) and, when it
// does, whether it bounds the unread tail or the whole file
// (FileCursorSemantics.DeltaGateMeaningful). Never the tool name.
//
// An adapter that does not implement CursorSemantics gets the zero
// value: gated, on total size — exactly the pre-interface behaviour.
func fileCursorSemantics(a adapter.Adapter, path string) adapter.FileCursorSemantics {
	if cs, ok := a.(adapter.CursorSemantics); ok {
		return cs.CursorSemanticsFor(path)
	}
	return adapter.FileCursorSemantics{}
}

func (w *Watcher) adapterFor(path string) adapter.Adapter {
	// The last detection pass's map, not a fresh Detected: detecting
	// stats every adapter's watch paths, and this runs for every grown
	// cursor row (detectsnap.go).
	byRoot := w.detectedByRoot()
	// A sandbox run's live projection roots (G27) get the poll safety net
	// too (lane SBX-P3C audit finding 7): they are only in the live map.
	if proj := w.liveProjectionRoots(); len(proj) > 0 {
		merged := make(map[string]adapter.Adapter, len(byRoot)+len(proj))
		for root, a := range byRoot {
			merged[root] = a
		}
		for root, a := range proj {
			merged[root] = a
		}
		byRoot = merged
	}
	return adapterForPath(byRoot, path)
}

// watchRoots is the ONE way the watcher reads an adapter's roots for
// registration / scanning / dispatch mapping: WatchPaths collapsed by
// directory identity.
//
// Adapters return canonical CANDIDATE roots — several spellings of the
// same tree are legitimate (a Windows MSIX install exposes the Claude
// Desktop sessions dir as both `%APPDATA%\Claude\…` and
// `…\Packages\Claude_*\LocalCache\Roaming\Claude\…`, the latter being
// the only spelling a WSL daemon can traverse over DrvFs). Registering
// both walks ONE tree twice and ingests every session file under two
// distinct source_file values — an exact 2x action-row inflation
// (audit finding IDE-01). adapter.DedupRootsByIdentity folds them
// (string spelling → EvalSymlinks → os.SameFile, first occurrence
// wins) while retaining roots that do not exist, so Invariant #48
// still holds and the walk below still skips them.
//
// Deliberately NOT applied to processFile's symlinkLeafEscapes check:
// that one wants every spelling an adapter claims, so a file under a
// symlinked root spelling is still recognised as in-tree.
//
// MEMOIZED. The fold above is filesystem work — os.Stat, EvalSymlinks
// and an os.SameFile sweep for every root — and it runs on every
// detection pass (detectsnap.go), which used to mean on EVERY grown
// cursor row the poller sees (pollCursors), i.e. potentially per file
// per tick. The deduped result
// is therefore cached per adapter, keyed on a fingerprint of the RAW
// WatchPaths slice: the same adapter returning the same roots costs one
// map lookup, while an adapter whose roots CHANGE (a tool installed
// mid-daemon, whose sessions dir only now exists) recomputes on the
// next call. WatchPaths itself is still called every time — it is the
// adapters' own cheap accessor and the only honest way to notice a
// changed root set.
//
// The returned slice is shared with the cache and MUST be treated as
// read-only by callers (every call site ranges over it).
func (w *Watcher) watchRoots(a adapter.Adapter) []string {
	raw := a.WatchPaths()
	// NUL is not a legal path byte on any supported platform, so
	// joining on it cannot alias two distinct slices.
	fingerprint := strings.Join(raw, "\x00")
	name := a.Name()

	w.rootMu.Lock()
	defer w.rootMu.Unlock()
	if e, ok := w.rootCache[name]; ok && e.fingerprint == fingerprint {
		return e.deduped
	}
	fold := w.dedupRoots
	if fold == nil {
		fold = adapter.DedupRootsByIdentity
	}
	deduped := fold(raw)
	if w.rootCache == nil {
		w.rootCache = make(map[string]rootCacheEntry, 8)
	}
	w.rootCache[name] = rootCacheEntry{fingerprint: fingerprint, deduped: deduped}
	return deduped
}

// adapterForPath returns the adapter whose watched root is a prefix of path,
// or nil if none match.
func adapterForPath(byRoot map[string]adapter.Adapter, path string) adapter.Adapter {
	// Prefer the longest matching root.
	var (
		bestRoot string
		best     adapter.Adapter
	)
	for root, a := range byRoot {
		if hasPathPrefix(path, root) && len(root) > len(bestRoot) {
			bestRoot = root
			best = a
		}
	}
	return best
}

// hasPathPrefix delegates to adapter.HasPathPrefix — single source of
// truth for path-prefix semantics shared by the watcher and every
// adapter's IsSessionFile.
func hasPathPrefix(p, prefix string) bool {
	return adapter.HasPathPrefix(p, prefix)
}

// watchAdder is the one fsnotify.Watcher method addRecursive needs.
// Narrowing it to an interface keeps the walk testable with an
// injected failing Add — *fsnotify.Watcher satisfies it unchanged.
type watchAdder interface {
	Add(name string) error
}

// addRecursiveResult summarizes one addRecursive pass over a root.
// Failed/FirstErr describe SUBDIRECTORY watches the OS refused;
// RootErr is the separate, more serious case of the root itself being
// unwatchable.
type addRecursiveResult struct {
	Added    int
	Failed   int
	FirstErr error
	RootErr  error
}

// addRecursive adds root and every subdirectory to the fsnotify watcher.
// A root that is itself a FILE (aider's per-repo transcript paths) is
// watched directly. Non-existent paths add nothing and report no error
// — callers check detection separately.
//
// A per-directory Add failure is COUNTED AND SKIPPED, never propagated:
// returning it from the WalkDir callback aborted the whole root's walk,
// so one inotify watch-limit (ENOSPC) or EACCES on a single nested
// directory left every sibling and descendant unwatched — with the
// watches already added leaked into the fsnotify watcher — and dropped
// the root until the next poller retry. Losing one subdirectory is a
// gap; losing the root's whole subtree is silent capture loss.
//
// The one refusal that DOES end the walk is a cancellation (T-553): the
// adder applyDetectedRoots hands in (cancelAwareAdder) answers every Add with
// the context error once the daemon is stopping, and walking the rest of a
// slow tree to collect refusals is exactly the shutdown stall it exists to
// prevent. The root is then reported unwatched (RootErr) so the caller does
// not record a half-registered tree as live.
func addRecursive(fsw watchAdder, root string) addRecursiveResult {
	var res addRecursiveResult
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		// Only the root itself when it is a file; non-root files are
		// covered by their parent directory's watch as usual.
		if !d.IsDir() && path != root {
			return nil
		}
		if addErr := fsw.Add(path); addErr != nil {
			if errors.Is(addErr, context.Canceled) || errors.Is(addErr, context.DeadlineExceeded) {
				res.RootErr = addErr
				return fs.SkipAll
			}
			if path == root {
				res.RootErr = addErr
			} else {
				res.Failed++
				if res.FirstErr == nil {
					res.FirstErr = addErr
				}
			}
			return nil
		}
		res.Added++
		return nil
	})
	if res.RootErr == nil && walkErr != nil {
		res.RootErr = walkErr
	}
	return res
}

// cancelAwareAdder is the watchAdder applyDetectedRoots hands to the
// recursive registration walk: it refuses every Add with the context error
// once ctx is done, which is what lets addRecursive stop mid-tree (T-553).
type cancelAwareAdder struct {
	ctx  context.Context
	next watchAdder
}

// Add registers name with the wrapped watcher unless ctx is already done.
func (c cancelAwareAdder) Add(name string) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	return c.next.Add(name)
}

func addIfDir(fsw *fsnotify.Watcher, path string) error {
	fi, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	info, err := dirStat(fi)
	if err != nil || !info.IsDir() {
		return err
	}
	return fsw.Add(fi)
}

// dirStat is a wrapper over os.Stat used only so that the call site reads as
// a directory check — kept here to avoid importing os in the main body.
func dirStat(path string) (fs.FileInfo, error) {
	return osStat(path)
}
