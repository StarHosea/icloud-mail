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
