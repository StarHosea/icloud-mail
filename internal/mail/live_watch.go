package mail

import (
	"context"
	"time"

	"icloud-api/internal/domain"
)

type liveWatchKey struct{}

// WatchMailbox shares the fetcher's existing authenticated session with reads.
// IDLE never owns a global fetch slot. On disconnect, ordinary short-lived
// cache entries and on-demand reads take over until the next subscription.
func (l *Live) WatchMailbox(ctx context.Context, account domain.Account, password string, notify func()) error {
	if !liveDirect(account) {
		return domain.ErrReceiveModeUnconfigured
	}
	defer l.cache.changeWatch(account.ID, false)
	ctx = context.WithValue(WithActiveMailboxWatch(ctx), liveWatchKey{}, notify)
	return l.fetcher.WatchMailbox(ctx, account, password, func() {
		l.cache.changeWatch(account.ID, true)
		notify()
	})
}

// The generation occupies the UID slot only for list keys (validity zero).
// Body keys always have nonzero UIDVALIDITY and remain reusable across arrivals.
// A FETCH racing a notification can only publish into the old generation.
func (c *liveCache) listKey(k liveKey) liveKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	k.uid = c.watches[k.account]
	return k
}

func (c *liveCache) changeWatch(accountID int64, connected bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if connected {
		if c.watches == nil {
			c.watches = make(map[int64]uint32)
		}
		c.generation++
		if c.generation == 0 {
			c.generation++
		}
		c.watches[accountID] = c.generation
	} else {
		delete(c.watches, accountID)
	}
	for k, e := range c.entries {
		if k.account == accountID && k.validity == 0 {
			c.remove(e)
		}
	}
}

func (c *liveCache) watching(accountID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.watches[accountID] != 0
}

func (c *liveCache) currentList(k liveKey) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.watches[k.account] == k.uid && c.entries[k] != nil
}

// Bound the age even if the server misses an EXISTS notification.
const watchedListTTL = 5 * time.Minute
