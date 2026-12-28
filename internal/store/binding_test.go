package store

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"icloud-api/internal/domain"
)

func TestMailboxPickupIdentityPreservesCredentialMode(t *testing.T) {
	for _, mode := range []string{domain.AliasCredentialModeV2, domain.AliasCredentialModeLegacy} {
		t.Run(mode, func(t *testing.T) {
			hash := make([]byte, 32)
			s := newStubStore(&stubConn{queryFn: func(query string, args []driver.NamedValue) (driver.Rows, error) {
				if !strings.Contains(query, "al.credential_mode") {
					t.Fatal("OTP pickup query omitted the alias credential mode")
				}
				return &stubRows{
					cols: []string{"id", "account_id", "address", "api_key_hash", "credential_mode", "enabled", "id", "enabled", "receive_mode"},
					data: [][]driver.Value{{int64(7), int64(2), "alias@example.com", hash, mode, true, int64(2), true, domain.ReceiveModeIMAP}},
				}, nil
			}}, time.Now())
			defer s.db.Close()

			initial, err := s.GetMailboxPickupIdentityByAliasID(t.Context(), 7)
			if err != nil || initial.Alias.CredentialMode != mode {
				t.Fatalf("alias lookup: mode=%q err=%v", initial.Alias.CredentialMode, err)
			}
			current, err := s.GetMailboxPickupIdentityByAPIKeyHash(t.Context(), hash)
			if err != nil || current.Alias.CredentialMode != mode {
				t.Fatalf("credential recheck: mode=%q err=%v", current.Alias.CredentialMode, err)
			}
		})
	}
}

func TestMailboxPickupColdGateAndCredentialRotation(t *testing.T) {
	hash := []byte{1, 2, 3}
	queries := 0
	s := newStubStore(&stubConn{queryFn: func(query string, args []driver.NamedValue) (driver.Rows, error) {
		queries++
		return &stubRows{
			cols: []string{"id", "account_id", "address", "api_key_hash", "credential_mode", "enabled", "id", "enabled", "receive_mode"},
			data: [][]driver.Value{{int64(7), int64(2), "alias@example.com", hash, domain.AliasCredentialModeV2, true, int64(2), true, domain.ReceiveModeIMAP}},
		}, nil
	}}, time.Now())
	defer s.db.Close()
	listenMailboxTestStore(s)
	gates, releases := 0, 0
	gate := func(context.Context) (func(bool), error) {
		gates++
		return func(failed bool) {
			if failed {
				t.Error("valid pickup counted as a failed credential")
			}
			releases++
		}, nil
	}
	lookup := func() {
		t.Helper()
		if _, err := s.GetMailboxPickupIdentityByAliasIDWithColdGate(t.Context(), 7, gate); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetMailboxPickupIdentityByAPIKeyHashWithColdGate(t.Context(), hash, gate); err != nil {
			t.Fatal(err)
		}
	}
	lookup()
	lookup()
	if queries != 2 || gates != 2 || releases != 2 {
		t.Fatalf("warm lookups should skip admission and SQL: queries=%d gates=%d releases=%d", queries, gates, releases)
	}
	s.InvalidateRotatedAliases([]int64{7}, []int64{2}, [][]byte{hash}, nil)
	lookup()
	if queries != 4 || gates != 4 || releases != 4 {
		t.Fatalf("rotation must invalidate both lookups: queries=%d gates=%d releases=%d", queries, gates, releases)
	}
}
