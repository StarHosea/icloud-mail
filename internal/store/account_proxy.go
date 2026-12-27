package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"icloud-api/internal/domain"
)

var ErrInvalidAccountProxy = errors.New("invalid account proxy configuration")

func (s *Store) migrateAccountProxy(ctx context.Context, tx *sql.Tx) error {
	_, err := s.txExecContext(ctx, tx, `CREATE TABLE IF NOT EXISTS account_proxy_configs (
		account_id BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
		enabled BOOLEAN NOT NULL DEFAULT FALSE,
		endpoint_ciphertext TEXT NOT NULL DEFAULT '',
		upstream_ciphertext TEXT NOT NULL DEFAULT '',
		revision BIGINT NOT NULL DEFAULT 1,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`)
	if err != nil {
		return fmt.Errorf("create account proxy config: %w", err)
	}
	return nil
}

// The parent account transaction serializes configuration changes with edits.
func (s *Store) saveAccountProxyConfigTx(ctx context.Context, tx *sql.Tx, accountID int64, config domain.AccountProxyConfig) error {
	if config.Enabled && (config.EndpointCiphertext == "" || s.rowCipher == nil) {
		return ErrInvalidAccountProxy
	}
	if endpointCT, _, err := s.upgradeProxyValueV1(accountID, "endpoint", config.EndpointCiphertext); err != nil {
		return err
	} else {
		config.EndpointCiphertext = endpointCT
	}
	if upstreamCT, _, err := s.upgradeProxyValueV1(accountID, "upstream", config.UpstreamCiphertext); err != nil {
		return err
	} else {
		config.UpstreamCiphertext = upstreamCT
	}
	if err := s.ensureCiphertextKeyAllowedTx(ctx, tx, config.EndpointCiphertext, config.UpstreamCiphertext); err != nil {
		return err
	}
	var prior domain.AccountProxyConfig
	var pending bool
	err := s.txQueryRowContext(ctx, tx, `SELECT enabled, endpoint_ciphertext, upstream_ciphertext, revision, pending
		FROM account_proxy_configs WHERE account_id = ?`, accountID).
		Scan(&prior.Enabled, &prior.EndpointCiphertext, &prior.UpstreamCiphertext, &prior.Revision, &pending)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("load account proxy: %w", err)
	}
	if err == nil && !pending && prior.Enabled == config.Enabled && prior.EndpointCiphertext == config.EndpointCiphertext && prior.UpstreamCiphertext == config.UpstreamCiphertext {
		return nil
	}
	key := ""
	if config.Enabled {
		key, err = s.proxyPoolKey(accountID, config.EndpointCiphertext)
		if err != nil {
			return err
		}
		var busy bool
		if err = s.txQueryRowContext(ctx, tx, `SELECT EXISTS(SELECT 1 FROM account_proxy_configs c
 WHERE c.pool_key=? AND c.enabled AND c.account_id<>?)
 OR EXISTS(SELECT 1 FROM proxy_pool p JOIN (`+occupiedExitIPs+` AND c.account_id<>?) busy
 ON busy.ip=p.exit_ip WHERE p.pool_key=? AND p.exit_ip<>'')`, key, accountID, accountID, key).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrProxyInUse
		}
	}
	_, err = s.txExecContext(ctx, tx, `INSERT INTO account_proxy_configs
		(account_id, enabled, endpoint_ciphertext, upstream_ciphertext, revision, updated_at, pool_key)
		VALUES (?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(account_id) DO UPDATE SET pending=FALSE, enabled = excluded.enabled, pool_key=excluded.pool_key,
		endpoint_ciphertext = excluded.endpoint_ciphertext,
		upstream_ciphertext = excluded.upstream_ciphertext,
		revision = account_proxy_configs.revision + 1,
		updated_at = excluded.updated_at`,
		accountID, config.Enabled, config.EndpointCiphertext, config.UpstreamCiphertext, timestamp(s.now()), key)
	if err != nil {
		return fmt.Errorf("save account proxy: %w", err)
	}
	if prior.Revision != 0 || config.Enabled {
		_, err = s.txExecContext(ctx, tx, `DELETE FROM account_proxy_egress_profiles WHERE account_id=?`, accountID)
	}
	return err
}
