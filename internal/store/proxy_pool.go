package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
)

var ErrProxyPoolEmpty = errors.New("no available proxy in pool")
var ErrProxyInUse = errors.New("proxy already assigned")

func (s *Store) migrateProxyPool(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS proxy_pool (
 id BIGSERIAL PRIMARY KEY, pool_key TEXT UNIQUE NOT NULL, endpoint_ciphertext TEXT NOT NULL DEFAULT '',
 address TEXT NOT NULL, fingerprint TEXT NOT NULL, failures INT NOT NULL DEFAULT 0,
 checked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
		`ALTER TABLE account_proxy_configs ADD COLUMN IF NOT EXISTS pool_key TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS account_proxy_pool_idx ON account_proxy_configs(pool_key) WHERE enabled`,
	} {
		if _, err := s.txExecContext(ctx, tx, q); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateProxyPoolExitIP(ctx context.Context, tx *sql.Tx) error {
	_, err := s.txExecContext(ctx, tx, `ALTER TABLE proxy_pool
      ADD COLUMN IF NOT EXISTS exit_ip TEXT NOT NULL DEFAULT '',
      ADD COLUMN IF NOT EXISTS country_code TEXT NOT NULL DEFAULT '',
      ADD COLUMN IF NOT EXISTS exit_checked_at TIMESTAMPTZ`)
	return err
}

// Keep an independent retry schedule for an otherwise healthy proxy whose
// location provider did not return a country. It avoids treating the proxy as
// unavailable while still giving the allocator a chance to improve its match.
func (s *Store) migrateProxyPoolCountryRetry(ctx context.Context, tx *sql.Tx) error {
	_, err := s.txExecContext(ctx, tx, `ALTER TABLE proxy_pool
      ADD COLUMN IF NOT EXISTS country_retry_at TIMESTAMPTZ`)
	return err
}

type ProxyPoolInput struct {
	Endpoint    netproxy.Endpoint
	Fingerprint string
}

type ProxyPoolItem struct {
	ID              int64      `json:"id"`
	Address         string     `json:"address"`
	AccountID       int64      `json:"account_id"`
	Account         string     `json:"account"`
	Revision        int64      `json:"-"`
	ExitIP          string     `json:"exit_ip"`
	Country         string     `json:"country"`
	GeoStatus       string     `json:"geo_status"`
	PendingCheck    bool       `json:"pending_check"`
	CountryRetryDue bool       `json:"country_retry_due"`
	ExitCheckedAt   *time.Time `json:"exit_checked_at"`
	Failures        int        `json:"failures"`
	CheckedAt       *time.Time `json:"checked_at"`
	Risk            string     `json:"risk"`
	Until           *time.Time `json:"until"`
	Enabled         bool       `json:"-"`
}

func (s *Store) proxyPoolKey(id int64, ct string) (string, error) {
	raw, err := s.rowCipher.DecryptAccountProxyValue(id, "endpoint", ct)
	if err != nil {
		return "", err
	}
	e, err := netproxy.Parse(raw)
	if err != nil {
		return "", err
	}
	return e.PoolKey(), nil
}

// Index pre-pool settings before assigning any spares.
func (s *Store) indexProxyKeysTx(ctx context.Context, tx *sql.Tx) error {
	rows, err := s.txQueryContext(ctx, tx, `SELECT account_id,endpoint_ciphertext FROM account_proxy_configs WHERE enabled AND pool_key='' ORDER BY account_id`)
	if err != nil {
		return err
	}
	type legacyKey struct {
		id  int64
		key string
	}
	var keys []legacyKey
	for rows.Next() {
		var id int64
		var ct string
		if err := rows.Scan(&id, &ct); err != nil {
			rows.Close()
			return err
		}
		key, err := s.proxyPoolKey(id, ct)
		if err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, legacyKey{id, key})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, entry := range keys {
		id, key := entry.id, entry.key
		var busy bool
		if err := s.txQueryRowContext(ctx, tx, `SELECT EXISTS(SELECT 1 FROM account_proxy_configs WHERE enabled AND pool_key=?)`, key).Scan(&busy); err != nil {
			return err
		}
		if busy {
			if _, err := s.txExecContext(ctx, tx, `UPDATE account_proxy_configs SET enabled=FALSE,pending=TRUE,revision=revision+1 WHERE account_id=?`, id); err != nil {
				return err
			}
			continue
		}
		if _, err = s.txExecContext(ctx, tx, `UPDATE account_proxy_configs SET pool_key=? WHERE account_id=? AND pool_key=''`, key, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ImportProxyPool(ctx context.Context, items []ProxyPoolInput) (int, error) {
	if s.rowCipher == nil {
		return 0, ErrInvalidAccountProxy
	}
	tx, err := s.beginAddressNamespaceTx(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count := 0
	var encrypted []string
	for _, item := range items {
		var id int64
		err = s.txQueryRowContext(ctx, tx, `INSERT INTO proxy_pool(pool_key,address,fingerprint) VALUES(?,?,?) ON CONFLICT(pool_key) DO NOTHING RETURNING id`, item.Endpoint.PoolKey(), item.Endpoint.String(), item.Fingerprint).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, err
		}
		ct, err := s.rowCipher.EncryptAccountProxyValue(id, "pool", item.Endpoint.URL().String())
		if err != nil {
			return 0, err
		}
		if _, err = s.txExecContext(ctx, tx, `UPDATE proxy_pool SET endpoint_ciphertext=? WHERE id=?`, ct, id); err != nil {
			return 0, err
		}
		encrypted = append(encrypted, ct)
		count++
	}
	if err = s.ensureCiphertextKeyAllowedTx(ctx, tx, encrypted...); err != nil {
		return 0, err
	}
	// The worker probes imported rows outside the write transaction. Until
	// exit_checked_at is set these slots cannot be selected, even after restart.
	return count, tx.Commit()
}

// Keep isolated circuits visible even after a failed onboarding deletes the
// temporary account. A slot in cooldown must not be recycled.
const poolCircuit = ` FROM egress_breaker_states b WHERE b.open_until>NOW()
 AND (b.egress_key=p.fingerprint OR split_part(b.egress_key,'|acct:',1)=p.fingerprint)`

func (s *Store) ListProxyPool(ctx context.Context) ([]ProxyPoolItem, error) {
	rows, err := s.queryContext(ctx, `SELECT p.id,p.address,COALESCE(a.id,0),COALESCE(a.email,''),COALESCE(c.revision,0),
 CASE WHEN g.probed_at IS NULL OR p.exit_checked_at>=g.probed_at THEN p.exit_ip ELSE g.exit_ip END,
 CASE WHEN g.probed_at IS NULL OR p.exit_checked_at>=g.probed_at THEN p.country_code ELSE g.country_code END,
 COALESCE(g.match_status,''),GREATEST(g.probed_at,p.exit_checked_at),
 p.exit_checked_at IS NULL AND COALESCE(c.upstream_ciphertext,'')='',
 p.country_code='' AND p.exit_checked_at IS NOT NULL AND (p.country_retry_at IS NULL OR p.country_retry_at<=NOW()),
 p.failures,p.checked_at,COALESCE(r.state,b.reason,''),COALESCE(r.frozen_until,b.open_until),COALESCE(a.enabled,TRUE)
 FROM proxy_pool p LEFT JOIN account_proxy_configs c ON c.enabled AND c.pool_key=p.pool_key
 LEFT JOIN accounts a ON a.id=c.account_id
 LEFT JOIN account_proxy_egress_profiles g ON g.account_id=a.id AND g.route_fingerprint=p.fingerprint
 LEFT JOIN account_risk_states r ON r.account_id=a.id AND r.state NOT IN ('','healthy') AND (r.frozen_until IS NULL OR r.frozen_until>NOW())
 LEFT JOIN LATERAL (SELECT open_until,CASE WHEN (state_json::jsonb->>'shared_rate_until')::timestamptz>NOW() AND NOT tripped_by_risk THEN 'shared_rate_limit' ELSE COALESCE(NULLIF(state_json::jsonb->>'reason',''),'cooldown') END AS reason`+poolCircuit+` ORDER BY tripped_by_risk DESC,open_until DESC LIMIT 1) b ON TRUE
 ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProxyPoolItem{}
	for rows.Next() {
		var p ProxyPoolItem
		if err := rows.Scan(&p.ID, &p.Address, &p.AccountID, &p.Account, &p.Revision, &p.ExitIP, &p.Country, &p.GeoStatus, &p.ExitCheckedAt, &p.PendingCheck, &p.CountryRetryDue, &p.Failures, &p.CheckedAt, &p.Risk, &p.Until, &p.Enabled); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AccountPoolBinding exposes only this account's assignment, never the list
// of other subscribers or their credentials.
func (s *Store) AccountPoolBinding(ctx context.Context, accountID, revision int64) (ProxyPoolItem, error) {
	var p ProxyPoolItem
	err := s.queryRowContext(ctx, `SELECT p.id,p.exit_ip,p.country_code,p.exit_checked_at
      FROM account_proxy_configs c JOIN proxy_pool p ON p.pool_key=c.pool_key
      WHERE c.account_id=? AND c.revision=? AND c.enabled`, accountID, revision).Scan(&p.ID, &p.ExitIP, &p.Country, &p.ExitCheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ProxyPoolItem{}, nil
	}
	return p, err
}

func (s *Store) DeleteFreeProxy(ctx context.Context, id int64) error {
	tx, err := s.beginAddressNamespaceTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.deleteFreeProxyTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) deleteFreeProxyTx(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := s.txExecContext(ctx, tx, `DELETE FROM proxy_pool p WHERE id=? AND NOT EXISTS(SELECT 1 FROM account_proxy_configs WHERE enabled AND pool_key=p.pool_key)`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrProxyInUse
	}
	return nil
}

func (s *Store) PoolProbeEndpoint(ctx context.Context, id int64) (string, error) {
	var ct string
	var owner int64
	if s.rowCipher == nil {
		return "", ErrInvalidAccountProxy
	}
	// Probe the exact credentials in use, including an administrator's latest password edit.
	if err := s.queryRowContext(ctx, `SELECT COALESCE(c.endpoint_ciphertext,p.endpoint_ciphertext), COALESCE(c.account_id,0)
 FROM proxy_pool p LEFT JOIN account_proxy_configs c ON c.enabled AND c.pool_key=p.pool_key
 WHERE p.id=? AND COALESCE(c.upstream_ciphertext,'')=''`, id).Scan(&ct, &owner); err != nil {
		return "", err
	}
	if owner > 0 {
		return s.rowCipher.DecryptAccountProxyValue(owner, "endpoint", ct)
	}
	return s.rowCipher.DecryptAccountProxyValue(id, "pool", ct)
}

func (s *Store) RecordPoolProbe(ctx context.Context, id int64, ok bool) (int, error) {
	var failures int
	err := s.queryRowContext(ctx, `UPDATE proxy_pool SET failures=CASE WHEN ? THEN 0 ELSE LEAST(2,failures+1) END, checked_at=NOW() WHERE id=? RETURNING failures`, ok, id).Scan(&failures)
	return failures, err
}

// Pending imports are durable. Restarting between the import and probe
// must not permanently strand an unchecked slot.
func (s *Store) HasPendingProxyChecks(ctx context.Context) (bool, error) {
	var pending bool
	err := s.queryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_pool p WHERE p.exit_checked_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM account_proxy_configs c WHERE c.enabled AND c.pool_key=p.pool_key AND c.upstream_ciphertext<>''))`).Scan(&pending)
	return pending, err
}

// A failed country lookup is retried after a short cooling period. This is
// separate from import processing, so an unknown country never blocks a
// usable proxy from being allocated as a final fallback.
func (s *Store) HasDueProxyCountryRetries(ctx context.Context) (bool, error) {
	var pending bool
	err := s.queryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_pool p WHERE p.failures=0
 AND p.exit_checked_at IS NOT NULL AND p.country_code=''
 AND (p.country_retry_at IS NULL OR p.country_retry_at<=NOW())
 AND NOT EXISTS(SELECT 1 FROM account_proxy_configs c WHERE c.enabled AND c.pool_key=p.pool_key AND c.upstream_ciphertext<>''))`).Scan(&pending)
	return pending, err
}

type ProxyImportProbe struct {
	ID          int64
	Online      bool
	IP, Country string
}

// Publish the whole batch together. No account can claim an early fallback
// before a slower proxy in its own country has finished probing.
func (s *Store) CompleteProxyImport(ctx context.Context, results []ProxyImportProbe) error {
	tx, err := s.beginAddressNamespaceTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range results {
		if _, err = s.txExecContext(ctx, tx, `UPDATE proxy_pool SET failures=CASE WHEN ? THEN 0 ELSE 1 END,
    checked_at=NOW(),exit_checked_at=NOW(),exit_ip=?,country_code=?,
    country_retry_at=CASE WHEN ? AND ?='' THEN NOW()+INTERVAL '15 minutes' ELSE NULL END
    WHERE id=? AND exit_checked_at IS NULL`, r.Online, r.IP, r.Country, r.Online, r.Country, r.ID); err != nil {
			return err
		}
	}
	return s.assignMissingAndCommit(ctx, tx)
}

// Manual tests update the IP observation independently of connectivity. A
// failed geo lookup must not count as a connection failure or trigger failover.
func (s *Store) RecordManualPoolProbe(ctx context.Context, id int64, ok bool, ip, country string) (int, error) {
	var failures int
	err := s.queryRowContext(ctx, `UPDATE proxy_pool SET failures=CASE WHEN ? THEN 0 ELSE LEAST(2,failures+1) END,
        checked_at=NOW(),exit_ip=?,country_code=?,exit_checked_at=NOW(),
        country_retry_at=CASE WHEN ? AND ?='' THEN NOW()+INTERVAL '15 minutes' ELSE NULL END
        WHERE id=? RETURNING failures`, ok, ip, country, ok, country, id).Scan(&failures)
	return failures, err
}

// Use the freshest observation for an occupied proxy. Two distinct
// subscriptions may actually lead to the same public IP.
const occupiedExitIPs = `SELECT CASE WHEN g.probed_at IS NULL OR used.exit_checked_at >= g.probed_at
 THEN used.exit_ip ELSE g.exit_ip END AS ip
 FROM account_proxy_configs c
 LEFT JOIN proxy_pool used ON used.pool_key=c.pool_key
 LEFT JOIN account_proxy_egress_profiles g ON g.account_id=c.account_id
 WHERE c.enabled`

// Caller holds the same address namespace transaction as CreateAccount.
// Never fall back to direct when a configured pool runs out of capacity.
func (s *Store) allocateProxyTx(ctx context.Context, tx *sql.Tx, accountID, preferred int64) error {
	if s.rowCipher == nil {
		return ErrInvalidAccountProxy
	}
	var location ProxyLocation
	if preferred == 0 {
		var err error
		location, err = s.proxyLocation(ctx, tx, accountID)
		if err != nil {
			return err
		}
	}
	return s.allocateLocatedProxyTx(ctx, tx, accountID, preferred, location, false)
}

func (s *Store) allocateLocatedProxyTx(ctx context.Context, tx *sql.Tx, accountID, preferred int64, location ProxyLocation, exactOnly bool) error {
	// Policy can tighten after import. A blocked slot must not prevent startup
	// or make other, still-allowed slots unreachable.
	skipped := []int64{}
	var raw string
	for {
		var id int64
		var ct string
		err := s.txQueryRowContext(ctx, tx, `SELECT p.id,p.endpoint_ciphertext FROM proxy_pool p
			WHERE p.failures=0 AND p.exit_checked_at IS NOT NULL AND (?::bigint=0 OR p.id=?) AND NOT (p.id=ANY(?::bigint[]))
			AND (NOT ?::boolean OR p.country_code=?)
			AND NOT EXISTS(SELECT 1 FROM account_proxy_configs WHERE enabled AND pool_key=p.pool_key)
			AND NOT EXISTS(SELECT 1 FROM (`+occupiedExitIPs+`) busy WHERE p.exit_ip<>'' AND busy.ip=p.exit_ip)
			AND NOT EXISTS(SELECT 1`+poolCircuit+`)
			ORDER BY CASE
              WHEN p.country_code='' THEN 3
              WHEN p.country_code=? THEN 0
              WHEN ?='global' AND p.country_code<>'CN' THEN 1
              ELSE 2 END,
              (p.exit_ip<>'') DESC,p.checked_at DESC NULLS LAST,p.id
			LIMIT 1 FOR UPDATE OF p SKIP LOCKED`, preferred, preferred, skipped, exactOnly, location.Country, location.Country, location.Partition).Scan(&id, &ct)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrProxyPoolEmpty
		}
		if err != nil {
			return err
		}
		raw, err = s.rowCipher.DecryptAccountProxyValue(id, "pool", ct)
		if err != nil {
			return err
		}
		if netproxy.DefaultPolicy().CheckEndpoint(raw) == nil {
			break
		}
		skipped = append(skipped, id)
	}
	encrypted, err := s.rowCipher.EncryptAccountProxyValue(accountID, "endpoint", raw)
	if err != nil {
		return err
	}
	return s.saveAccountProxyConfigTx(ctx, tx, accountID, domain.AccountProxyConfig{Enabled: true, EndpointCiphertext: encrypted})
}

// CurrentAccountProxyEndpoint returns the decrypted single-hop proxy endpoint
// and revision currently bound to accountID when enabled.
func (s *Store) CurrentAccountProxyEndpoint(ctx context.Context, accountID int64) (string, int64, bool, error) {
	if s == nil || s.rowCipher == nil || accountID <= 0 {
		return "", 0, false, nil
	}
	var enabled bool
	var endpointCT, upstreamCT string
	var revision int64
	err := s.queryRowContext(ctx, `SELECT enabled, endpoint_ciphertext, upstream_ciphertext, revision
		FROM account_proxy_configs WHERE account_id=?`, accountID).
		Scan(&enabled, &endpointCT, &upstreamCT, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	if !enabled || strings.TrimSpace(endpointCT) == "" || strings.TrimSpace(upstreamCT) != "" {
		return "", revision, false, nil
	}
	raw, err := s.rowCipher.DecryptAccountProxyValue(accountID, "endpoint", endpointCT)
	if err != nil {
		return "", revision, false, err
	}
	return raw, revision, strings.TrimSpace(raw) != "", nil
}

// RecordAccountDialFailure ignores late errors from obsolete account transports.
func (s *Store) RecordAccountDialFailure(ctx context.Context, accountID, revision int64, key string) (int64, error) {
	var id int64
	err := s.queryRowContext(ctx, `UPDATE proxy_pool p SET failures=LEAST(2,p.failures+1), checked_at=NOW()
        FROM account_proxy_configs c WHERE c.enabled AND c.upstream_ciphertext=''
        AND c.account_id=? AND c.revision=? AND c.pool_key=? AND p.pool_key=c.pool_key RETURNING p.id`,
		accountID, revision, key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// Switch after a failed dial and a successful check of a free spare.
// Reject stale observations following an edit, a concurrent switch or recovery.
func (s *Store) ReplaceFailedProxy(ctx context.Context, old ProxyPoolItem, spare int64) error {
	return s.replacePoolProxy(ctx, old, spare, false)
}

// ReplaceAndDeleteProxy moves the account and removes its old slot atomically.
func (s *Store) ReplaceAndDeleteProxy(ctx context.Context, old ProxyPoolItem, spare int64) error {
	return s.replacePoolProxy(ctx, old, spare, true)
}

func (s *Store) replacePoolProxy(ctx context.Context, old ProxyPoolItem, spare int64, remove bool) error {
	if old.AccountID <= 0 || spare <= 0 || old.ID == spare {
		return ErrInvalidAccountProxy
	}
	tx, err := s.beginAddressNamespaceTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	v, err := s.lockAccountVersionForUpdate(ctx, tx, old.AccountID)
	if err != nil {
		return err
	}
	var id int64
	err = s.txQueryRowContext(ctx, tx, `SELECT p.id FROM proxy_pool p JOIN account_proxy_configs c ON c.pool_key=p.pool_key
 JOIN accounts a ON c.account_id=a.id WHERE p.id=? AND c.account_id=? AND c.revision=? AND a.enabled AND c.enabled AND c.upstream_ciphertext=''
 AND (? OR p.failures>0) AND EXISTS(SELECT 1 FROM proxy_pool WHERE id=? AND checked_at>NOW()-INTERVAL '1 minute' AND failures=0)
 AND NOT EXISTS(SELECT 1 FROM account_risk_states WHERE account_id=a.id AND state NOT IN ('','healthy') AND (frozen_until IS NULL OR frozen_until>NOW()))
 AND NOT EXISTS(SELECT 1`+poolCircuit+` AND (tripped_by_risk OR (state_json::jsonb->>'shared_rate_until')::timestamptz>NOW() OR COALESCE(state_json::jsonb->>'reason','')<>'network')) FOR UPDATE OF p,c`, old.ID, old.AccountID, old.Revision, remove, spare).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidAccountProxy
	}
	if err != nil {
		return err
	}
	if err = s.allocateProxyTx(ctx, tx, old.AccountID, spare); err != nil {
		return err
	}
	if remove {
		if err = s.deleteFreeProxyTx(ctx, tx, old.ID); err != nil {
			return err
		}
	}
	if _, err = s.bumpAccountVersionTx(ctx, tx, old.AccountID, v); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.invalidateAccountCache(old.AccountID)
	return nil
}
