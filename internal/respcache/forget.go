package respcache

import "sync"

// ForgetFunc tells a process's cache about an admin write: drop org's cached
// policies and, when vectors is true (the write purged stored answers), the
// semantic vectors in scope ("" service and key id: every one of org's).
// Service.Forget is one. An alias, so a composition root's own interface
// over ForgetLink (declared where this package may not be imported, in a
// file built without the AI gateway) can name the plain func type.
type ForgetFunc = func(org, service, keyID string, vectors bool)

// ForgetLink is a late-bound ForgetFunc. The cache admin routes are built
// before the gateway composes its extensions, so a composition root hands
// the routes the link's Forget and calls Set once the cache service exists
// (gwext.CacheForget). Until then, and with no cache built at all, Forget
// does nothing: the gateway then sees a write within its policy cache's TTL
// (10 s). Safe for concurrent use; a nil link forgets nothing.
type ForgetLink struct {
	mu sync.RWMutex
	fn ForgetFunc
}

// NewForgetLink returns an unset link.
func NewForgetLink() *ForgetLink { return &ForgetLink{} }

// Set points the link at fn (nil unsets it).
func (l *ForgetLink) Set(fn ForgetFunc) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fn = fn
}

// Forget calls the linked ForgetFunc, if any.
func (l *ForgetLink) Forget(org, service, keyID string, vectors bool) {
	if l == nil {
		return
	}
	l.mu.RLock()
	fn := l.fn
	l.mu.RUnlock()
	if fn != nil {
		fn(org, service, keyID, vectors)
	}
}
