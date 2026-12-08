// Package aeadcache resolves and caches one XChaCha20-Poly1305 AEAD per key
// id of a keyring purpose, derived with a fixed label. It is shared by the
// file layer (aeadvfs) and the value layer (codec).
package aeadcache

import (
	"crypto/cipher"
	"sync"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"golang.org/x/crypto/chacha20poly1305"
)

// Cache holds the AEADs of one purpose and label. It is safe for concurrent
// use. Keys added to the keyring later are picked up on first use.
type Cache struct {
	ring    *keyring.Keyring
	purpose string
	label   string

	mu    sync.Mutex
	aeads map[uint32]cipher.AEAD
}

// New returns a cache for purpose in r, deriving each AEAD key with label.
func New(r *keyring.Keyring, purpose, label string) *Cache {
	return &Cache{ring: r, purpose: purpose, label: label, aeads: map[uint32]cipher.AEAD{}}
}

// Get returns the AEAD of key id.
func (c *Cache) Get(id uint32) (cipher.AEAD, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, ok := c.aeads[id]; ok {
		return a, nil
	}
	key, err := c.ring.Lookup(c.purpose, id)
	if err != nil {
		return nil, err
	}
	sub, err := key.Derive(c.label, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(sub)
	a, err := chacha20poly1305.NewX(sub)
	if err != nil {
		return nil, err
	}
	c.aeads[id] = a
	return a, nil
}

// Active returns the id and AEAD of the active key of the purpose.
func (c *Cache) Active() (uint32, cipher.AEAD, error) {
	id, err := c.ring.ActiveID(c.purpose)
	if err != nil {
		return 0, nil, err
	}
	a, err := c.Get(id)
	return id, a, err
}

// Keyring returns the keyring the cache reads from.
func (c *Cache) Keyring() *keyring.Keyring { return c.ring }

// Purpose returns the keyring purpose of the cache.
func (c *Cache) Purpose() string { return c.purpose }
