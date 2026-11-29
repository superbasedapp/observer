package respcache

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// memStore is an in-memory Store for the tests.
type memStore struct {
	mu       sync.Mutex
	policies map[policyKey]PolicyRecord
	entries  map[string]Entry // org|keyHash
	writes   []Entry
}

func newMemStore() *memStore {
	return &memStore{policies: map[policyKey]PolicyRecord{}, entries: map[string]Entry{}}
}

func (m *memStore) Policy(_ context.Context, org, service string) (PolicyRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.policies[policyKey{org, service}]; ok {
		return r, true, nil
	}
	r, ok := m.policies[policyKey{org, ""}]
	return r, ok, nil
}

func (m *memStore) Lookup(_ context.Context, org, keyHash string, now time.Time) (Entry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[org+"|"+keyHash]
	if !ok || !now.Before(e.ExpiresAt) {
		return Entry{}, false, nil
	}
	return e, true, nil
}

func (m *memStore) Put(_ context.Context, e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[e.Org+"|"+e.KeyHash] = e
	m.writes = append(m.writes, e)
	return nil
}

func (m *memStore) WritesSince(_ context.Context, org, keyID string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, e := range m.writes {
		if e.Org == org && e.KeyID == keyID && !e.CreatedAt.Before(since) {
			n++
		}
	}
	return n, nil
}

func (m *memStore) DeleteExpired(_ context.Context, org string, now time.Time, limit int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, e := range m.entries {
		if n >= limit {
			break
		}
		if e.Org == org && !now.Before(e.ExpiresAt) {
			delete(m.entries, k)
			n++
		}
	}
	return n, nil
}

// purge deletes org's entries in scope (a test stand-in for the store's).
func (m *memStore) purge(org, service, keyID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, e := range m.entries {
		if e.Org == org && (service == "" || e.Service == service) && (keyID == "" || e.KeyID == keyID) {
			delete(m.entries, k)
			n++
		}
	}
	return n
}

// fakeSealer binds a sealed value to (org, secret id): Open refuses any
// other binding, like the real keystore's associated data.
type fakeSealer struct{}

func (fakeSealer) Seal(org, id string, plain []byte) (string, string, error) {
	return base64.StdEncoding.EncodeToString([]byte(org + "\x00" + id)), base64.StdEncoding.EncodeToString(xor(plain, org+id)), nil
}

func (fakeSealer) Open(org, id, nonce, ciphertext string) ([]byte, error) {
	n, err := base64.StdEncoding.DecodeString(nonce)
	if err != nil || string(n) != org+"\x00"+id {
		return nil, errors.New("fake sealer: binding mismatch")
	}
	c, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return nil, err
	}
	return xor(c, org+id), nil
}

func xor(b []byte, k string) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ k[i%len(k)]
	}
	return out
}

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// putPolicy stores p for (org, service) with a sealed salt.
func (m *memStore) putPolicy(org, service string, p Policy, salt string) {
	n, c, _ := fakeSealer{}.Seal(org, SaltSecretID(service), []byte(salt))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[policyKey{org, service}] = PolicyRecord{Policy: p, Service: service, Version: 1, SaltNonce: n, SaltCipher: c}
}

func flatPrice(_ context.Context, _, model string, u Usage) (float64, bool, error) {
	if model == "unpriced-model" {
		return 0, false, nil
	}
	return float64(u.Billable()) * 1e-6, true, nil
}
