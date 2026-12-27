package mail

import (
	"bytes"
	"container/list"
	"context"
	"encoding/gob"
	"sync"
	"time"
)

// Store independent encoded values: callers can't mutate a cached slice, and
// a small MIME field cannot pin a large attachment's backing array.
type liveKey struct {
	account, alias int64
	revision       [32]byte
	validity, uid  uint32
}
type liveEntry struct {
	key   liveKey
	until time.Time
	data  []byte
}
type liveCache struct {
	mu          sync.Mutex
	entries     map[liveKey]*list.Element
	order       list.List
	used, limit int
	watches     map[int64]uint32
	generation  uint32
}

func (c *liveCache) remove(e *list.Element) {
	v := c.order.Remove(e).(liveEntry)
	delete(c.entries, v.key)
	c.used -= len(v.data) + 256
}
func (c *liveCache) get(k liveKey, dst any) bool {
	c.mu.Lock()
	e := c.entries[k]
	if e == nil {
		c.mu.Unlock()
		return false
	}
	v := e.Value.(liveEntry)
	if !time.Now().Before(v.until) {
		c.remove(e)
		c.mu.Unlock()
		return false
	}
	c.order.MoveToFront(e)
	c.mu.Unlock()
	return gob.NewDecoder(bytes.NewReader(v.data)).Decode(dst) == nil
}
func (c *liveCache) put(k liveKey, v any, ttl time.Duration) {
	var buf bytes.Buffer
	if gob.NewEncoder(&buf).Encode(v) != nil {
		return
	}
	cost := buf.Len() + 256
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[k]; e != nil {
		c.remove(e)
	}
	if cost > c.limit {
		return
	}
	for c.used+cost > c.limit {
		c.remove(c.order.Back())
	}
	if c.entries == nil {
		c.entries = make(map[liveKey]*list.Element)
	}
	c.entries[k] = c.order.PushFront(liveEntry{k, time.Now().Add(ttl), bytes.Clone(buf.Bytes())})
	c.used += cost
}

// Called inside the account's IMAP slot, including on ambiguous MOVE errors.
func (c *liveCache) invalidate(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if k.account == id {
			c.remove(e)
		}
	}
}
func (c *liveCache) sweep(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			c.mu.Lock()
			for _, e := range c.entries {
				if !now.Before(e.Value.(liveEntry).until) {
					c.remove(e)
				}
			}
			c.mu.Unlock()
		}
	}
}
