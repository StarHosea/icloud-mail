package store

import (
	"context"
	"time"

	"icloud-api/internal/domain"
)

// LiveWatchStore restricts IDLE to direct mailboxes with enabled recipients.
// Keep room in the shared connection pool for on-demand reads and management.
type LiveWatchStore struct{ *Store }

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
func (s *Store) RefreshLiveInbox(ctx context.Context, accountID int64) error {
	rows, err := s.queryContext(ctx, `SELECT id FROM aliases
		WHERE account_id = $1 AND enabled AND COALESCE(last_sync_error,'') <> 'APPLE_ALIAS_CONFIRMATION_PENDING'
			AND last_accessed_at >= $2
		ORDER BY last_accessed_at DESC, id LIMIT 2`, accountID, timestamp(s.now().Add(-24*time.Hour)))
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.Live.Read(ctx, id, 5, false); err != nil {
			return err
		}
	}
	s.notifyMailboxChanges(accountID)
	return nil
}
