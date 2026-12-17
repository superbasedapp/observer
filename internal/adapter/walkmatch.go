package adapter

// SessionFileMatcher is implemented by an adapter whose IsSessionFile
// resolves its watch roots on every call: WatchPaths folds the roots by
// directory identity (DedupRootsByIdentity: an os.Stat and a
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

// CursorSemanticsMatcher is implemented by an adapter whose
// CursorSemanticsFor tests IsSessionFile and so, like it, resolves the
// watch roots on every call. A caller about to read the declaration of many
// paths in one pass (the watcher's safety-net scan) asks for a matcher once,
// so the roots are resolved once a pass instead of once a file. The matcher
// must answer exactly as CursorSemanticsFor would with the roots as they
// stood when it resolved them, and serves one pass, like SessionFileMatcher.
// Adapters that do not implement it are read with CursorSemanticsFor, as
// before (additive, not invasive).
type CursorSemanticsMatcher interface {
	CursorSemanticsMatcher() func(path string) FileCursorSemantics
}

// SemanticsMatcherFor returns the per-path cursor declaration a pass over
// many paths reads: the adapter's own CursorSemanticsMatcher when it
// implements one, CursorSemanticsFor when it implements only that, and the
// zero value (a byte-offset cursor, no capability declared) otherwise.
func SemanticsMatcherFor(a Adapter) func(path string) FileCursorSemantics {
	if m, ok := a.(CursorSemanticsMatcher); ok {
		if f := m.CursorSemanticsMatcher(); f != nil {
			return f
		}
	}
	if cs, ok := a.(CursorSemantics); ok {
		return cs.CursorSemanticsFor
	}
	return func(string) FileCursorSemantics { return FileCursorSemantics{} }
}
