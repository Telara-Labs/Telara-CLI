package tlsterm

import (
	"crypto"
	"crypto/x509"
	"sync"
	"time"
)

const (
	leafCacheCap = 512
	leafCacheTTL = 12 * time.Hour
)

// Leaf is one minted certificate and its key. The cache does not store a
// request body.
type Leaf struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

type cachedLeaf struct {
	leaf Leaf
	at   time.Time
}

// Cache keeps at most 512 leaves for 12 hours. The least recently used leaf
// is dropped when a new name does not fit. Evicted counts those drops.
type Cache struct {
	mu      sync.Mutex
	order   []string
	items   map[string]cachedLeaf
	evicted int
}

// Evicted is how many leaves were dropped because the cache was full.
func (c *Cache) Evicted() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evicted
}

// Get returns a leaf stored within the last 12 hours. A hit becomes the most
// recently used. An expired leaf is removed and is not an eviction.
func (c *Cache) Get(sni string, now time.Time) (Leaf, bool) {
	if c == nil {
		return Leaf{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	item, ok := c.items[sni]
	if !ok {
		return Leaf{}, false
	}
	if !now.Before(item.at.Add(leafCacheTTL)) || item.leaf.Cert == nil || !now.Before(item.leaf.Cert.NotAfter) {
		c.delete(sni)
		return Leaf{}, false
	}
	c.touch(sni)
	return item.leaf, true
}

// Put stores a leaf. A new name past 512 drops the least recently used name.
func (c *Cache) Put(sni string, leaf Leaf, now time.Time) {
	if c == nil || sni == "" || leaf.Cert == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = map[string]cachedLeaf{}
	}
	_, exists := c.items[sni]
	if !exists && len(c.items) >= leafCacheCap {
		c.delete(c.order[0])
		c.evicted++
	}
	c.items[sni] = cachedLeaf{leaf: leaf, at: now}
	c.touch(sni)
}

func (c *Cache) delete(sni string) {
	delete(c.items, sni)
	for i, name := range c.order {
		if name == sni {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}

func (c *Cache) touch(sni string) {
	for i, name := range c.order {
		if name == sni {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
	c.order = append(c.order, sni)
}
