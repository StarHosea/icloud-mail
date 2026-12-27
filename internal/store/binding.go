package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"icloud-api/internal/domain"
)

const mailboxIdentityAliasColumns = `
	al.id, al.account_id, ac.email, al.address, al.label,
	al.group_id, '', al.api_key_hash,
	al.api_key_prefix, al.credential_mode, al.credential_ciphertext, al.imap_password_hash,
	al.oauth_client_id, al.refresh_token_hash, al.credential_version,
	al.mailbox_uid_validity, al.mailbox_uid_next,
	al.enabled, al.last_sync_status, al.last_sync_error,
	al.last_synced_at, al.last_accessed_at, al.created_at, al.updated_at,
	NULL, NOT ac.enabled, 0,
	ac.receive_mode, ac.receiver_id`

const mailboxIdentityAccountColumns = `
	a.id, a.receiver_id, a.receiver_migrated, a.name, a.email, a.account_role, a.apple_login_id, a.receive_mode, a.imap_host, a.imap_port, a.imap_username,
	a.password_ciphertext, a.enabled, a.last_sync_status, a.last_sync_error,
	a.last_synced_at, a.created_at, a.updated_at,
	0, 0, 'icloud', '', 0, 0, FALSE, '', '', 0, '', FALSE, 0, '', '[]'`

// Disabled records are returned so the HTTP layer can apply a uniform policy.
func (s *Store) GetMailboxBindingByAPIKeyHash(
	ctx context.Context,
	apiKeyHash []byte,
) (domain.MailboxBinding, error) {
	return s.mailboxByAPIKeyHash(ctx, apiKeyHash, true)
}

// GetMailboxIdentityByAPIKeyHash resolves credentials and ownership without
// loading a message snapshot or aggregating the archive.
func (s *Store) GetMailboxIdentityByAPIKeyHash(ctx context.Context, apiKeyHash []byte) (domain.MailboxBinding, error) {
	return s.mailboxByAPIKeyHash(ctx, apiKeyHash, false)
}

// GetMailboxIdentityByAliasID resolves only the credential and ownership
// fields needed to validate a derived mailbox token. In particular, it avoids
// the administrative alias projection, which also joins mail groups, receive
// revisions, and archived messages that are irrelevant to token validation.
func (s *Store) GetMailboxIdentityByAliasID(ctx context.Context, aliasID int64) (domain.MailboxBinding, error) {
	if aliasID < 1 {
		return domain.MailboxBinding{}, ErrNotFound
	}
	if err := ctx.Err(); err != nil {
		return domain.MailboxBinding{}, err
	}
	return s.readMailboxBinding(ctx, mailboxIdentityByAliasIDQuery, aliasID, false)
}

// GetMailboxPickupIdentityByAliasID reads the minimum stable identity needed
// by public OTP pickup. It deliberately does not decode mailbox counters,
// encrypted credentials, proxy configuration, or administrative projections:
// none participate in derived-token verification or archive reads, and a
// legacy value in one of those fields must not make an otherwise valid pickup
// credential unusable.
func (s *Store) GetMailboxPickupIdentityByAliasID(ctx context.Context, aliasID int64) (domain.MailboxBinding, error) {
	if aliasID < 1 {
		return domain.MailboxBinding{}, ErrNotFound
	}
	return s.readMailboxPickupIdentity(ctx, mailboxPickupIdentityByAliasIDQuery, aliasID)
}

// GetMailboxPickupIdentityByAPIKeyHash rechecks a public pickup credential
// without coupling that recheck to unrelated administrative row fields.
func (s *Store) GetMailboxPickupIdentityByAPIKeyHash(ctx context.Context, apiKeyHash []byte) (domain.MailboxBinding, error) {
	if len(apiKeyHash) == 0 {
		return domain.MailboxBinding{}, ErrNotFound
	}
	return s.readMailboxPickupIdentity(ctx, mailboxPickupIdentityByAPIKeyHashQuery, apiKeyHash)
}

func (s *Store) mailboxByAPIKeyHash(ctx context.Context, apiKeyHash []byte, includeMessage bool) (domain.MailboxBinding, error) {
	if len(apiKeyHash) == 0 {
		return domain.MailboxBinding{}, ErrNotFound
	}
	key := mailboxCacheKey{kind: mailboxIdentityKey, hash: string(apiKeyHash)}
	query := mailboxIdentityQuery
	if includeMessage {
		key.kind = mailboxBindingKey
		query = mailboxBindingQuery
	}
	if err := ctx.Err(); err != nil {
		return domain.MailboxBinding{}, err
	}
	cached, token := s.cachedMailbox(key)
	if cached != nil {
		return copyMailboxBinding(cached.(domain.MailboxBinding)), nil
	}
	binding, err := s.readMailboxBinding(ctx, query, apiKeyHash, includeMessage)
	if err == nil && s.mailboxCache.cacheable(key) && (binding.Message == nil || len(binding.Message.HTMLBody)+len(binding.Message.TextBody) <= 64<<10) {
		s.mailboxCache.put(key, token, copyMailboxBinding(binding))
	}
	return binding, err
}

const mailboxJoin = ` FROM aliases al JOIN accounts a ON a.id = al.account_id`
const mailboxDetailsJoin = mailboxJoin + accountExtraJoins + accountAliasCountJoin +
	` LEFT JOIN mail_groups mg ON mg.id = al.group_id` +
	` LEFT JOIN alias_receive_revisions arr ON arr.alias_id = al.id`

var (
	mailboxIdentityQuery = `SELECT ` +
		strings.ReplaceAll(mailboxIdentityAliasColumns, "ac.", "a.") + ", " + mailboxIdentityAccountColumns +
		mailboxJoin + ` WHERE al.api_key_hash = $1`
	mailboxIdentityByAliasIDQuery = `SELECT ` +
		strings.ReplaceAll(mailboxIdentityAliasColumns, "ac.", "a.") + ", " + mailboxIdentityAccountColumns +
		mailboxJoin + ` WHERE al.id = $1`
	mailboxPickupIdentityColumns = `al.id, al.account_id, al.address, al.api_key_hash, al.credential_mode, al.enabled,
		a.id, a.enabled, a.receive_mode`
	mailboxPickupIdentityByAliasIDQuery    = `SELECT ` + mailboxPickupIdentityColumns + mailboxJoin + ` WHERE al.id = $1`
	mailboxPickupIdentityByAPIKeyHashQuery = `SELECT ` + mailboxPickupIdentityColumns + mailboxJoin + ` WHERE al.api_key_hash = $1`
	mailboxDetailsColumns                  = `SELECT ` +
		strings.ReplaceAll(aliasColumns, "ac.", "a.") + ", " + accountColumns
	mailboxBindingQuery = mailboxDetailsColumns + `,
		COALESCE(l.alias_id,0), COALESCE(l.uid_validity,0), COALESCE(l.uid,0), COALESCE(l.message_id,''),
		COALESCE(l.internal_date,0), l.header_date, COALESCE(l.from_json,'[]'), COALESCE(l.to_json,'[]'),
		COALESCE(l.cc_json,'[]'), COALESCE(l.subject,''), COALESCE(l.text_body,''), COALESCE(l.html_body,''),
		COALESCE(l.attachments_json,'[]'), COALESCE(l.body_truncated,FALSE), COALESCE(l.synced_at,0)` +
		mailboxDetailsJoin + ` LEFT JOIN latest_messages l ON l.alias_id=al.id WHERE al.api_key_hash = $1`
)

// Reuse the message decoders when a query projects extra columns first.
type mailboxRow struct {
	rowScanner
	prefix []any
}

func (s *Store) readMailboxPickupIdentity(ctx context.Context, query string, arg any) (domain.MailboxBinding, error) {
	if err := ctx.Err(); err != nil {
		return domain.MailboxBinding{}, err
	}
	var binding domain.MailboxBinding
	var aliasEnabled, accountEnabled bool
	if err := s.queryRowContext(ctx, query, arg).Scan(
		&binding.Alias.ID, &binding.Alias.AccountID, &binding.Alias.Address, &binding.Alias.APIKeyHash,
		&binding.Alias.CredentialMode, &aliasEnabled,
		&binding.Account.ID, &accountEnabled, &binding.Account.ReceiveMode,
	); err != nil {
		if err == sql.ErrNoRows {
			return domain.MailboxBinding{}, ErrNotFound
		}
		return domain.MailboxBinding{}, fmt.Errorf("scan mailbox pickup identity: %w", err)
	}
	if binding.Alias.ID < 1 || binding.Alias.AccountID < 1 || binding.Account.ID != binding.Alias.AccountID {
		return domain.MailboxBinding{}, fmt.Errorf("scan mailbox pickup identity: invalid ownership")
	}
	binding.Alias.Enabled = aliasEnabled
	binding.Account.Enabled = accountEnabled
	binding.Account.ReceiveMode = domain.NormalizeReceiveMode(binding.Account.ReceiveMode)
	return binding, nil
}

func (r mailboxRow) Scan(dest ...any) error {
	return r.rowScanner.Scan(append(r.prefix, dest...)...)
}

func (s *Store) readMailboxBinding(ctx context.Context, query string, arg any, includeMessage bool) (domain.MailboxBinding, error) {
	var alias aliasRowFields
	var account accountRowFields
	var binding domain.MailboxBinding
	dest := append(alias.destinations(), account.destinations()...)
	row := s.queryRowContext(ctx, query, arg)
	if includeMessage {
		message, err := scanLatestMessage(mailboxRow{row, dest})
		if err != nil {
			return domain.MailboxBinding{}, err
		}
		if message.AliasID != 0 {
			binding.Message = &message
		}
	} else if err := row.Scan(dest...); err != nil {
		return domain.MailboxBinding{}, err
	}
	var err error
	if binding.Alias, err = alias.finish(nil); err != nil {
		return domain.MailboxBinding{}, err
	}
	if binding.Account, err = account.finish(nil); err != nil {
		return domain.MailboxBinding{}, err
	}
	return binding, nil
}

func (s *Store) GetMailboxBindingByOAuthClientID(ctx context.Context, clientID string) (domain.MailboxBinding, error) {
	alias, err := s.GetAliasByOAuthClientID(ctx, clientID)
	if err != nil {
		return domain.MailboxBinding{}, err
	}
	account, err := s.GetAccount(ctx, alias.AccountID)
	if err != nil {
		return domain.MailboxBinding{}, err
	}
	return domain.MailboxBinding{Alias: alias, Account: account}, nil
}

func (s *Store) GetMailboxBindingByIMAPPasswordHash(ctx context.Context, hash []byte) (domain.MailboxBinding, error) {
	alias, err := s.GetAliasByIMAPPasswordHash(ctx, hash)
	if err != nil {
		return domain.MailboxBinding{}, err
	}
	account, err := s.GetAccount(ctx, alias.AccountID)
	if err != nil {
		return domain.MailboxBinding{}, err
	}
	return domain.MailboxBinding{Alias: alias, Account: account}, nil
}

func (s *Store) GetMailboxBindingByAddress(ctx context.Context, address string) (domain.MailboxBinding, error) {
	query := mailboxDetailsColumns + mailboxDetailsJoin + ` WHERE al.address = $1`
	return s.readMailboxBinding(ctx, query, domain.NormalizeEmail(sanitizePostgresText(address)), false)
}

func (s *Store) GetMailboxBindingByAliasID(ctx context.Context, aliasID int64) (domain.MailboxBinding, error) {
	query := mailboxDetailsColumns + mailboxDetailsJoin + ` WHERE al.id = $1`
	return s.readMailboxBinding(ctx, query, aliasID, false)
}
