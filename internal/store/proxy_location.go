package store

import (
	"context"
	"database/sql"
	"strings"

	"icloud-api/internal/domain"
)

// ProxyLocation is a preference, never an eligibility constraint.
type ProxyLocation struct {
	Country   string
	Partition string
}

// Rank mirrors allocateProxyTx for replacement candidates. Never infer a
// specific country from "global".
func (l ProxyLocation) Rank(country string) int {
	if country == "" {
		return 3
	}
	if l.Country == country {
		return 0
	}
	if l.Partition == "global" && country != "CN" {
		return 1
	}
	return 2
}

// ConfigureProxyMarket installs a local-only resolver before workers start.
func (s *Store) ConfigureProxyMarket(resolve func(context.Context, FamilyMarketInput, FamilyOverviewRow) (string, string)) {
	s.proxyMarket = resolve
}

func (s *Store) AccountProxyLocation(ctx context.Context, id int64) (ProxyLocation, error) {
	return s.proxyLocation(ctx, nil, id)
}

// Read through the writer's transaction so a new or edited account's region
// is visible immediately. Only use market evidence for the current login.
func (s *Store) proxyLocation(ctx context.Context, tx *sql.Tx, id int64) (ProxyLocation, error) {
	const q = `SELECT a.id,a.email,a.apple_login_id,a.enabled,COALESCE(m.mailbox_type,'icloud'),
 COALESCE(c.region,''),
 COALESCE(w.apple_id,''),COALESCE(w.authenticated,FALSE),COALESCE(w.region,''),COALESCE(w.session_ciphertext,''),
 COALESCE(i.apple_id,''),COALESCE(i.session_ciphertext,''),COALESCE(i.region,''),
 COALESCE(n.apple_id,''),COALESCE(n.status,''),COALESCE(n.session_ciphertext,''),
 COALESCE(st.store_front,''),COALESCE(st.currency,''),COALESCE(ps.snapshot_json,'')
 FROM accounts a
 LEFT JOIN account_mailbox_settings m ON m.account_id=a.id
 LEFT JOIN account_auto_login_configs c ON c.account_id=a.id
 LEFT JOIN apple_web_sessions w ON w.account_id=a.id AND lower(w.apple_id)=lower(COALESCE(NULLIF(a.apple_login_id,''),a.email))
 LEFT JOIN apple_account_sessions i ON i.account_id=a.id AND lower(i.apple_id)=lower(COALESCE(NULLIF(a.apple_login_id,''),a.email))
 LEFT JOIN apple_native_sessions n ON n.account_id=a.id AND lower(n.apple_id)=lower(COALESCE(NULLIF(a.apple_login_id,''),a.email))
 LEFT JOIN apple_store_sessions st ON st.account_id=a.id AND lower(st.apple_id)=lower(COALESCE(NULLIF(a.apple_login_id,''),a.email))
 LEFT JOIN apple_plus_snapshots ps ON ps.account_id=a.id AND lower(ps.apple_id)=lower(COALESCE(NULLIF(a.apple_login_id,''),a.email))
 WHERE a.id=?`
	var row *sql.Row
	if tx != nil {
		row = s.txQueryRowContext(ctx, tx, q, id)
	} else {
		row = s.queryRowContext(ctx, q, id)
	}
	var data FamilyMarketInput
	var hint FamilyOverviewRow
	var configured, snapshot string
	if err := row.Scan(&data.Account.ID, &data.Account.Email, &data.Account.AppleLoginID, &data.Account.Enabled, &data.Account.MailboxType,
		&configured, &data.Web.AppleID, &data.Web.Authenticated, &data.Web.Region, &data.Web.Ciphertext,
		&data.Identity.AppleID, &data.Identity.Ciphertext, &data.Identity.Region,
		&data.Native.AppleID, &data.Native.Status, &data.Native.SessionCiphertext,
		&hint.StoreFront, &hint.StoreCurrency, &snapshot); err != nil {
		return ProxyLocation{}, err
	}
	if data.Account.MailboxType == domain.MailboxTypeCustom {
		return ProxyLocation{}, nil
	}
	hint.LoginID = data.Account.LoginID()
	hint.PlusCurrency, hint.PlusCountryCode, hint.PlusStoreFrontPrefix = extractOverviewPlusMarket(snapshot)
	if hint.PlusCountryCode == "" {
		// Older snapshots may use three-letter codes.
		hint.PlusCountryCode = autoLoginPlusCountry(snapshot)
	}
	var loc ProxyLocation
	if s.proxyMarket != nil {
		loc.Country, loc.Partition = s.proxyMarket(ctx, data, hint)
	}
	if loc.Country == "" && len(hint.PlusCountryCode) == 2 {
		loc.Country = strings.ToUpper(hint.PlusCountryCode)
	}
	if loc.Partition == "" && data.Web.Authenticated {
		loc.Partition = domain.NormalizeAuthoritativeRegion(data.Web.Region)
	}
	if loc.Partition == "" {
		loc.Partition = domain.NormalizeAuthoritativeRegion(configured)
	}
	if loc.Partition == "" {
		loc.Partition = domain.NormalizeAuthoritativeRegion(data.Identity.Region)
	}
	if loc.Country != "" {
		loc.Partition = domain.RegionForCountry(loc.Country)
	} else if loc.Partition == "cn" {
		loc.Country = "CN"
	}
	return loc, nil
}
