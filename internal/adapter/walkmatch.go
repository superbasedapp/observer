package adapter

// SessionFileMatcher is implemented by an adapter whose IsSessionFile
// resolves its watch roots on every call: WatchPaths folds the roots by
// directory identity (DedupRootsByIdentity: an os.Stat and an
// filepath.EvalSymlinks per root). A caller about to test many paths in
// one pass, such as the watcher walking one root, asks for a matcher once
// and tests each path with it, so the roots are resolved once a pass
// instead of once a file. On a slow file system (a WSL2 daemon reading
// Windows files over DrvFs, a few milliseconds a stat) the per-file cost
// made one walk of a few hundred session files take tens of seconds.
//
// The matcher must answer exactly as IsSessionFile would with the roots as
// they stood when the matcher resolved them. It serves one pass: the
// caller asks again for the next pass, so a root that appears or moves is
// seen then. Adapters that do not implement it are tested with
// IsSessionFile, as before (additive, not invasive).
type SessionFileMatcher interface {
	SessionFileMatcher() func(path string) bool
}

// MatcherFor returns the predicate a pass over many paths tests each path
// with: the adapter's own SessionFileMatcher when it implements one,
// IsSessionFile otherwise.
func MatcherFor(a Adapter) func(path string) bool {
	if m, ok := a.(SessionFileMatcher); ok {
		if f := m.SessionFileMatcher(); f != nil {
			return f
		}
	}
	return a.IsSessionFile
}
