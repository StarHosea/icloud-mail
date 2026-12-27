package store

import (
	"context"
	"database/sql"
	"errors"

	"icloud-api/internal/netproxy"
)

// Older releases allowed a manual endpoint to be shared until it was
// imported. Keep the earliest binding and pause the others without erasing
// their encrypted settings. The allocator will fill these like missing rows.
func (s *Store) migrateExclusiveAccountProxies(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`ALTER TABLE account_proxy_configs ADD COLUMN IF NOT EXISTS pending BOOLEAN NOT NULL DEFAULT FALSE`,
		`UPDATE account_proxy_configs c SET enabled=FALSE,pending=TRUE,pool_key='',revision=c.revision+1
    WHERE c.enabled AND c.pool_key<>'' AND EXISTS (
       SELECT 1 FROM account_proxy_configs other WHERE other.enabled AND other.pool_key=c.pool_key AND other.account_id<c.account_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS exclusive_account_proxy_key ON account_proxy_configs(pool_key) WHERE enabled AND pool_key<>''`,
	} {
		if _, err := s.txExecContext(ctx, tx, q); err != nil {
			return err
		}
	}
	return nil
}

// AssignMissingProxies runs after the row cipher is installed and when
// capacity becomes available. A disabled config is an explicit opt-out.
func (s *Store) AssignMissingProxies(ctx context.Context) error {
	if s.rowCipher == nil {
		return ErrInvalidAccountProxy
	}
	tx, err := s.beginAddressNamespaceTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return s.assignMissingAndCommit(ctx, tx)
}

// The namespace lock serializes reconciliation with imports and account edits.
// Leave accounts pending when there are no eligible slots.
func (s *Store) assignMissingAndCommit(ctx context.Context, tx *sql.Tx) error {
	if s.rowCipher == nil {
		return ErrInvalidAccountProxy
	}
	if err := s.indexProxyKeysTx(ctx, tx); err != nil {
		return err
	}
	rows, err := s.txQueryContext(ctx, tx, `SELECT a.id, a.enabled FROM accounts a
 WHERE NOT EXISTS (SELECT 1 FROM account_proxy_configs c WHERE c.account_id=a.id AND NOT c.pending)
 AND EXISTS(SELECT 1 FROM proxy_pool p WHERE p.exit_checked_at IS NOT NULL AND p.failures=0
    AND NOT EXISTS(SELECT 1 FROM account_proxy_configs c WHERE c.enabled AND c.pool_key=p.pool_key))
 ORDER BY a.enabled DESC,a.id`)
	if err != nil {
		return err
	}
	var active, inactive []int64
	for rows.Next() {
		var id int64
		var enabled bool
		if err := rows.Scan(&id, &enabled); err != nil {
			rows.Close()
			return err
		}
		if enabled {
			active = append(active, id)
		} else {
			inactive = append(inactive, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var assigned []int64
	for _, group := range [][]int64{active, inactive} {
		// Reserve exact matches before falling back, even if the matching
		// account came later in the queue. Keep enabled accounts first.
		pending := make([]int64, 0, len(group))
		locations := make(map[int64]ProxyLocation, len(group))
		for _, id := range group {
			loc, err := s.proxyLocation(ctx, tx, id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			locations[id] = loc
			pending = append(pending, id)
		}
		for _, exact := range []bool{true, false} {
			next := pending[:0]
			for _, id := range pending {
				loc := locations[id]
				if exact && loc.Country == "" {
					next = append(next, id)
					continue
				}
				version, err := s.lockAccountVersionForUpdate(ctx, tx, id)
				if errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					return err
				}
				err = s.allocateLocatedProxyTx(ctx, tx, id, 0, loc, exact)
				if errors.Is(err, ErrProxyPoolEmpty) {
					if !exact {
						break
					}
					next = append(next, id)
					continue
				}
				if err != nil {
					return err
				}
				if _, err := s.bumpAccountVersionTx(ctx, tx, id, version); err != nil {
					return err
				}
				assigned = append(assigned, id)
			}
			pending = next
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, id := range assigned {
		s.invalidateAccountCache(id)
	}
	return nil
}

// Keep private account credentials out of the reusable pool. The admin view
// also needs accounts with no pool slot, including those waiting for capacity.
type NonPoolAccount struct {
	AccountID int64  `json:"account_id"`
	Account   string `json:"account"`
	Mode      string `json:"mode"`
	Address   string `json:"address,omitempty"`
	Country   string `json:"country,omitempty"`
	ExitIP    string `json:"exit_ip,omitempty"`
}

func (s *Store) ListNonPoolAccounts(ctx context.Context) ([]NonPoolAccount, error) {
	rows, err := s.queryContext(ctx, `SELECT a.id,a.email,
 CASE WHEN c.account_id IS NULL OR c.pending THEN 'pending' WHEN c.enabled THEN 'manual' ELSE 'direct' END AS mode,
 COALESCE(c.endpoint_ciphertext,''),COALESCE(g.exit_ip,''),COALESCE(g.country_code,'')
 FROM accounts a LEFT JOIN account_proxy_configs c ON a.id=c.account_id
 LEFT JOIN proxy_pool p ON c.enabled AND p.pool_key=c.pool_key
 LEFT JOIN account_proxy_egress_profiles g ON c.enabled AND g.account_id=a.id
 WHERE p.id IS NULL ORDER BY COALESCE(c.pending,TRUE) DESC,c.enabled DESC,a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	accounts := []NonPoolAccount{}
	for rows.Next() {
		var a NonPoolAccount
		var ct string
		if err := rows.Scan(&a.AccountID, &a.Account, &a.Mode, &ct, &a.ExitIP, &a.Country); err != nil {
			return nil, err
		}
		if a.Mode == "manual" && s.rowCipher != nil {
			if endpoint, err := s.rowCipher.DecryptAccountProxyValue(a.AccountID, "endpoint", ct); err == nil {
				a.Address = netproxy.MaskProxyEndpoint(endpoint)
			}
		}
		accounts = append(accounts, a)
	}
	return accounts, rows.Err()
}
