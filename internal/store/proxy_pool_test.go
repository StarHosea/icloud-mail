package store

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
	"icloud-api/internal/secure"
)

func exerciseProxyPool(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	cipher, err := secure.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigureRowCipher(cipher)
	input := []ProxyPoolInput{}
	for i := range 3 {
		ep, err := netproxy.ParsePoolEndpoint(fmt.Sprintf("u-session-%d:pass@proxy.example.com:8000", i), "socks5")
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, ProxyPoolInput{ep, fmt.Sprintf("egress:test%d", i)})
	}
	if n, err := s.ImportProxyPool(ctx, append(input, input[0])); err != nil || n != 3 {
		t.Fatalf("import: %d %v", n, err)
	}
	create := func(id int) (domain.Account, error) {
		email := fmt.Sprintf("test%d@example.com", id)
		return s.CreateAccount(ctx, domain.Account{Name: email, Email: email, Enabled: true, ReceiveMode: domain.ReceiveModeNone, MailboxType: domain.MailboxTypeICloud})
	}
	unchecked, err := s.ListProxyPool(ctx)
	if err != nil || len(unchecked) != 3 {
		t.Fatalf("initial queue: %v", err)
	}
	if _, err := create(9); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("assigned before detection: %v", err)
	}
	results := []ProxyImportProbe{}
	for _, p := range unchecked {
		results = append(results, ProxyImportProbe{ID: p.ID, Online: true})
	}
	if err = s.CompleteProxyImport(ctx, results); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for i := range 2 {
		go func() { _, err := create(i); done <- err }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.ListProxyPool(ctx)
	if err != nil || len(items) != 3 {
		t.Fatalf("list: %v %v", items, err)
	}
	old := items[0]
	if n, err := s.RecordManualPoolProbe(ctx, old.ID, true, "203.0.113.10", "HK"); err != nil || n != 0 {
		t.Fatalf("record healthy: %v", err)
	}
	binding, err := s.AccountPoolBinding(ctx, old.AccountID, old.Revision)
	if err != nil || binding.ID != old.ID || binding.ExitIP != "203.0.113.10" || binding.Country != "HK" || binding.ExitCheckedAt == nil {
		t.Fatalf("missing binding: %+v %v", binding, err)
	}
	if _, err := s.RecordManualPoolProbe(ctx, items[2].ID, true, "203.0.113.11", "SG"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.ListProxyPool(ctx)
	if err != nil || len(snapshot) != 3 || snapshot[2].ExitIP != "203.0.113.11" || snapshot[2].AccountID != 0 {
		t.Fatalf("missing free proxy IP: %v", err)
	}
	if n, err := s.RecordManualPoolProbe(ctx, old.ID, true, "", ""); err != nil || n != 0 {
		t.Fatal("unknown exit IP must not count as a failure")
	}
	if pending, err := s.HasDueProxyCountryRetries(ctx); err != nil || pending {
		t.Fatalf("location retry scheduled too early: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE proxy_pool SET country_retry_at=NOW()-INTERVAL '1 second' WHERE id=$1`, old.ID); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.HasDueProxyCountryRetries(ctx); err != nil || !pending {
		t.Fatalf("location retry not scheduled: %v", err)
	}
	refreshed, err := s.ListProxyPool(ctx)
	if err != nil || !refreshed[0].CountryRetryDue {
		t.Fatalf("missing due location retry: %+v %v", refreshed[0], err)
	}

	for i, item := range items {
		if raw, err := s.PoolProbeEndpoint(ctx, item.ID); err != nil || raw != input[i].Endpoint.URL().String() {
			t.Fatalf("probe credentials %d: %v", i, err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO account_risk_states(account_id,state) VALUES($1,'frozen_locked')`, old.AccountID); err != nil {
		t.Fatal(err)
	}

	if old.AccountID == 0 || items[1].AccountID == 0 || old.AccountID == items[1].AccountID || items[2].AccountID != 0 {
		t.Fatal("leases overlap")
	}
	if !errors.Is(s.DeleteFreeProxy(ctx, old.ID), ErrProxyInUse) {
		t.Fatal("deleted an assigned proxy")
	}
	spare := items[2]
	if id, err := s.RecordAccountDialFailure(ctx, old.AccountID, old.Revision+1, input[0].Endpoint.PoolKey()); err != nil || id != 0 {
		t.Fatalf("accepted stale failure: %d %v", id, err)
	}
	if id, err := s.RecordAccountDialFailure(ctx, old.AccountID, old.Revision, input[0].Endpoint.PoolKey()); err != nil || id != old.ID {
		t.Fatalf("missed dial failure: %d %v", id, err)
	}
	if err = s.ReplaceFailedProxy(ctx, old, spare.ID); !errors.Is(err, ErrInvalidAccountProxy) {
		t.Fatalf("risk hold ignored: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM account_risk_states WHERE account_id=$1`, old.AccountID); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceFailedProxy(ctx, old, spare.ID); err != nil {
		t.Fatal(err)
	}
	replacement, err := s.AccountPoolBinding(ctx, old.AccountID, old.Revision+1)
	if err != nil || replacement.ID != spare.ID {
		t.Fatal("stale assignment")
	}
	if _, err = create(3); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("should not fall back on exhaustion: %v", err)
	}
	a, err := s.GetAccount(ctx, old.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cipher.DecryptAccountProxyValue(a.ID, "endpoint", a.Proxy.EndpointCiphertext)
	if err != nil || raw != input[2].Endpoint.URL().String() || a.Proxy.Revision != old.Revision+1 {
		t.Fatal("wrong replacement")
	}
	if _, err = s.RecordPoolProbe(ctx, old.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, `INSERT INTO egress_breaker_states(egress_key,state_json,open_until,updated_at)VALUES('egress:test0|acct:90','{"reason":"risk_lock_isolated"}',NOW()+interval '1 hour', NOW())`); err != nil {
		t.Fatal(err)
	}
	if _, err = create(4); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("leased isolated slot: %v", err)
	}
	items, err = s.ListProxyPool(ctx)
	if err != nil || items[0].Risk != "risk_lock_isolated" {
		t.Fatalf("missing risk: %v %v", items, err)
	}
	if err = s.ReplaceAndDeleteProxy(ctx, items[1], spare.ID); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("removed with occupied spare: %v", err)
	}
	if err = s.DeleteAccount(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.ReplaceAndDeleteProxy(ctx, items[1], spare.ID); err != nil {
		t.Fatal(err)
	}
	remaining, err := s.ListProxyPool(ctx)
	if err != nil || len(remaining) != 2 || remaining[1].ID != spare.ID || remaining[1].AccountID != items[1].AccountID || remaining[1].Revision != items[1].Revision+1 {
		t.Fatalf("remove did not transfer assignment: %+v %v", remaining, err)
	}
	if _, err = create(5); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("unexpected capacity: %v", err)
	}
}

// The caller provides a fresh, disposable database with no accounts or slots.
func exerciseExclusiveAssignments(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	cipher, err := secure.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigureRowCipher(cipher)
	account := func(name string, proxy *domain.AccountProxyConfig) domain.Account {
		return domain.Account{Name: name, Email: name + "@example.com", Enabled: true, MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNone, Proxy: proxy}
	}
	for _, p := range []*domain.AccountProxyConfig{nil, {PoolMode: "prefer"}, {PoolMode: "auto"}} {
		if _, err := s.CreateAccount(ctx, account("empty", p)); !errors.Is(err, ErrProxyPoolEmpty) {
			t.Fatalf("empty pool: %v", err)
		}
	}
	direct, err := s.CreateAccount(ctx, account("direct", &domain.AccountProxyConfig{}))
	if err != nil || !direct.Proxy.Direct() {
		t.Fatalf("opt out: %v", err)
	}
	legacy, err := s.CreateAccount(ctx, account("legacy", &domain.AccountProxyConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM account_proxy_configs WHERE account_id=$1", legacy.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.AssignMissingProxies(ctx); err != nil {
		t.Fatal(err)
	}
	pending, err := s.GetAccount(ctx, legacy.ID)
	if err != nil || !pending.Proxy.AwaitingProxy() || pending.Proxy.Direct() {
		t.Fatalf("legacy fallback: %v", err)
	}
	manual := func(password string) *domain.AccountProxyConfig {
		ct, err := cipher.Encrypt("http://alice:" + password + "@proxy.example.com:8081")
		if err != nil {
			t.Fatal(err)
		}
		return &domain.AccountProxyConfig{Enabled: true, EndpointCiphertext: ct}
	}
	custom, err := s.CreateAccount(ctx, account("manual", manual("secret")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAccount(ctx, account("duplicate", manual("changed"))); !errors.Is(err, ErrProxyInUse) {
		t.Fatalf("reused manual: %v", err)
	}
	others, err := s.ListNonPoolAccounts(ctx)
	if err != nil || len(others) != 3 || others[0].Mode != "pending" || others[1].Address != "http://***@proxy.example.com:8081" || others[2].Mode != "direct" {
		t.Fatalf("non-pool accounts: %+v %v", others, err)
	}
	inputs := []ProxyPoolInput{}
	for i := 0; i < 2; i++ {
		ep, err := netproxy.ParsePoolEndpoint(fmt.Sprintf("slot%d.example.com:8020", i), "http")
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, ProxyPoolInput{ep, fmt.Sprintf("exclusive%d", i)})
	}
	if _, err := s.ImportProxyPool(ctx, inputs); err != nil {
		t.Fatal(err)
	}
	slots, err := s.ListProxyPool(ctx)
	if err != nil || len(slots) != 2 || slots[0].AccountID != 0 || !slots[0].PendingCheck {
		t.Fatal("import not staged")
	}
	if pending, err := s.HasPendingProxyChecks(ctx); err != nil || !pending {
		t.Fatalf("missing durable check: %v", err)
	}
	if err := s.CompleteProxyImport(ctx, []ProxyImportProbe{{ID: slots[0].ID, Online: true, Country: "HK"}, {ID: slots[1].ID, Online: true, Country: "US"}}); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.HasPendingProxyChecks(ctx); err != nil || pending {
		t.Fatalf("queue did not drain: %v", err)
	}
	slots, err = s.ListProxyPool(ctx)
	if err != nil || len(slots) != 2 || slots[0].AccountID != legacy.ID || slots[1].AccountID != 0 {
		t.Fatalf("backfill: %+v %v", slots, err)
	}
	for _, slot := range slots {
		if _, err := s.RecordManualPoolProbe(ctx, slot.ID, true, "203.0.113.30", "HK"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateAccount(ctx, account("same-ip", nil)); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("shared exit: %v", err)
	}
	if _, err := s.RecordManualPoolProbe(ctx, slots[1].ID, true, "203.0.113.31", "HK"); err != nil {
		t.Fatal(err)
	}
	if _, index, err := s.CreateAccountsAtomic(ctx, []domain.Account{account("one", nil), account("two", nil)}); index != 1 || !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("batch did not roll back: %d %v", index, err)
	}
	direct.Proxy = &domain.AccountProxyConfig{PoolMode: "auto"}
	assigned, err := s.UpdateAccount(ctx, direct)
	if err != nil || !assigned.Proxy.Enabled {
		t.Fatalf("opt in: %v", err)
	}
	if _, err := s.UpdateAccount(ctx, direct); !errors.Is(err, ErrProxyPoolEmpty) {
		t.Fatalf("replacement without spare: %v", err)
	}
	unchanged, err := s.GetAccount(ctx, direct.ID)
	if err != nil || unchanged.Proxy.Revision != assigned.Proxy.Revision || !unchanged.Proxy.Enabled {
		t.Fatal("failed edit lost original binding")
	}
	assigned.Proxy = &domain.AccountProxyConfig{}
	off, err := s.UpdateAccount(ctx, assigned)
	if err != nil || !off.Proxy.Direct() {
		t.Fatalf("turn off: %v", err)
	}
	if err := s.AssignMissingProxies(ctx); err != nil {
		t.Fatal(err)
	}
	slots, err = s.ListProxyPool(ctx)
	if err != nil || slots[1].AccountID != 0 || slots[0].AccountID != legacy.ID {
		t.Fatal("opt-out lost or binding churned")
	}
	// Simulate a pre-pool pair sharing the same manual subscription.
	if _, err = s.db.ExecContext(ctx, "UPDATE account_proxy_configs SET enabled=TRUE,pool_key='',endpoint_ciphertext=$1 WHERE account_id IN ($2,$3)", manual("legacy").EndpointCiphertext, direct.ID, custom.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.AssignMissingProxies(ctx); err != nil {
		t.Fatal(err)
	}
	slots, err = s.ListProxyPool(ctx)
	if err != nil || slots[1].AccountID != custom.ID {
		t.Fatalf("duplicate legacy lease not resolved: %+v %v", slots, err)
	}
	for _, id := range []int64{direct.ID, legacy.ID, custom.ID} {
		if err := s.DeleteAccount(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, slot := range slots {
		if err := s.DeleteFreeProxy(ctx, slot.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func exerciseProxyRegions(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	// Oldest slot has unknown country, and one exact match is offline.
	countries := []string{"", "US", "JP", "CN", "JP"}
	var inputs []ProxyPoolInput
	for i := range countries {
		ep, err := netproxy.ParsePoolEndpoint(fmt.Sprintf("region%d.example.com:8020", i), "http")
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, ProxyPoolInput{ep, fmt.Sprintf("region%d", i)})
	}
	if _, err := s.ImportProxyPool(ctx, inputs); err != nil {
		t.Fatal(err)
	}
	slots, err := s.ListProxyPool(ctx)
	if err != nil || len(slots) != len(countries) {
		t.Fatalf("import: %v", err)
	}
	var probes []ProxyImportProbe
	for i, slot := range slots {
		probes = append(probes, ProxyImportProbe{ID: slot.ID, Online: i != 2, IP: fmt.Sprintf("203.0.113.%d", i+1), Country: countries[i]})
	}
	if err = s.CompleteProxyImport(ctx, probes); err != nil {
		t.Fatal(err)
	}
	s.ConfigureProxyMarket(func(_ context.Context, data FamilyMarketInput, _ FamilyOverviewRow) (string, string) {
		if data.Account.Email == "jp@example.com" {
			return "JP", "global"
		}
		return "", ""
	})
	defer s.ConfigureProxyMarket(nil)
	var ids []int64
	for _, tc := range []struct {
		name, region string
		index        int
	}{
		{"jp", "global", 4}, {"cn", "cn", 3}, {"fallback", "cn", 1}, {"unknown", "cn", 0},
	} {
		a, err := s.CreateAccount(ctx, domain.Account{Name: tc.name, Email: tc.name + "@example.com", Enabled: true, ReceiveMode: domain.ReceiveModeNone, MailboxType: domain.MailboxTypeICloud, AutoLogin: &domain.AccountAutoLoginConfig{Region: tc.region}})
		if err != nil {
			t.Fatalf("%s create: %v", tc.name, err)
		}
		b, err := s.AccountPoolBinding(ctx, a.ID, a.Proxy.Revision)
		if err != nil || b.ID != slots[tc.index].ID {
			t.Fatalf("%s binding: %+v %v", tc.name, b, err)
		}
		ids = append(ids, a.ID)
	}
	if _, err = s.db.ExecContext(ctx, "DELETE FROM account_proxy_configs WHERE account_id IN ($1,$2)", ids[0], ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RecordManualPoolProbe(ctx, slots[4].ID, true, "203.0.113.5", "HK"); err != nil {
		t.Fatal(err)
	}
	// Give the first account a different preference and leave it only
	// one fallback after the second account receives its exact match.
	s.ConfigureProxyMarket(func(_ context.Context, data FamilyMarketInput, _ FamilyOverviewRow) (string, string) {
		if data.Account.ID == ids[0] {
			return "US", "global"
		}
		return "HK", "global"
	})
	if err = s.AssignMissingProxies(ctx); err != nil {
		t.Fatal(err)
	}
	slots, err = s.ListProxyPool(ctx)
	if err != nil || slots[3].AccountID != ids[0] || slots[4].AccountID != ids[1] {
		t.Fatalf("fallback took another account's match: %v", err)
	}
	for _, id := range ids {
		if err = s.DeleteAccount(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, slot := range slots {
		if err = s.DeleteFreeProxy(ctx, slot.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProxyLocationRank(t *testing.T) {
	jp := ProxyLocation{Country: "JP", Partition: "global"}
	for rank, code := range []string{"JP", "US", "CN", ""} {
		if jp.Rank(code) != rank {
			t.Errorf("wrong rank for %q", code)
		}
	}
}
