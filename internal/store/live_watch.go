package store

import (
	"context"
	"database/sql"
	"time"

	"icloud-api/internal/domain"
)

// LiveWatchStore restricts IDLE to direct mailboxes with enabled recipients.
// Keep room in the shared connection pool for on-demand reads and management.
type LiveWatchStore struct {
	*Store
	OTPMaxAge time.Duration
}

func (s LiveWatchStore) ListEnabledAccounts(ctx context.Context) ([]domain.Account, error) {
	rows, err := s.queryContext(ctx, "SELECT "+accountLightColumns+" FROM accounts a"+accountExtraJoins+`
		JOIN (
			SELECT account_id, MAX(last_accessed_at) AS last_access
			FROM aliases WHERE enabled AND COALESCE(last_sync_error,'') <> 'APPLE_ALIAS_CONFIRMATION_PENDING'
			GROUP BY account_id
		) active ON active.account_id = a.id
		WHERE a.enabled AND a.receiver_id IS NULL AND a.receive_mode IN ('apple_native','imap')
			AND COALESCE(ams.mailbox_type,'icloud') = 'icloud'
		ORDER BY active.last_access DESC NULLS LAST, a.id LIMIT 64`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []domain.Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		if !domain.UsesForwardedICloudIMAP(a) {
			accounts = append(accounts, a)
		}
	}
	return accounts, rows.Err()
}

// RefreshLiveInbox uses the same recipient verification and read-only PEEK
// path as a foreground read. A notification never triggers one IMAP search
// per configured alias. Other recipients are loaded on their next request.
func (s LiveWatchStore) RefreshLiveInbox(ctx context.Context, accountID int64) error {
	var id int64
	err := s.queryRowContext(ctx, `SELECT id FROM aliases
		WHERE account_id = $1 AND enabled AND COALESCE(last_sync_error,'') <> 'APPLE_ALIAS_CONFIRMATION_PENDING'
			AND last_accessed_at >= $2
		ORDER BY last_accessed_at DESC, id LIMIT 1`, accountID, timestamp(s.now().Add(-24*time.Hour))).Scan(&id)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil {
		// This is speculative work on an already connected mailbox. A stalled
		// FETCH must not consume the entire foreground read budget.
		prefetch, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var after *time.Time
		if s.OTPMaxAge > 0 {
			cutoff := s.now().Add(-s.OTPMaxAge).Add(-time.Nanosecond)
			after = &cutoff
		}
		if _, err := s.Live.ReadAfter(prefetch, id, 5, after); err != nil {
			return err
		}
	}
	s.notifyMailboxChanges(accountID)
	return nil
}
