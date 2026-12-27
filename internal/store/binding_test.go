package store

import (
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
