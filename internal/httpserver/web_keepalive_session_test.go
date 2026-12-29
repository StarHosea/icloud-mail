package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/secure"
	"icloud-api/internal/store"
)

func TestWebKeepaliveReportsIndividualExpiry(t *testing.T) {
	now := time.Now().UTC()
	s := &Server{now: func() time.Time { return now }}
	last, next := now.Add(-time.Minute), now.Add(time.Minute)
	healthy := domain.AppleWebSession{AccountID: 1, Authenticated: true, RefreshState: "healthy", LastValidatedAt: &last, NextRefreshAt: &next}
	expired := domain.AppleWebSession{AccountID: 1, LastValidatedAt: &last, RefreshState: "no_embedded_account"}
	for _, tc := range []struct {
		name         string
		web, managed domain.AppleWebSession
		want         []string
	}{
		{"old trust envelope", expired, healthy, []string{"icloud_web"}},
		{"management rejected", healthy, expired, []string{"apple_account"}},
		{"both", expired, expired, []string{"icloud_web", "apple_account"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.webKeepaliveFromState(store.AccountPageState{NativeAuthenticated: true, Web: tc.web, Account: tc.managed}, webSessionExpiry{})
			if got.Status != "degraded" || !slices.Equal(got.ExpiredChannels, tc.want) || got.NextKeepalive != nil || got.Enabled != (tc.web.Authenticated || tc.managed.Authenticated) {
				t.Fatalf("%+v", got)
			}
		})
	}
	got := s.webKeepaliveFromState(store.AccountPageState{Web: domain.AppleWebSession{AccountID: 1}, Account: healthy}, webSessionExpiry{})
	if got.Status != "active" || got.NextKeepalive == nil || len(got.ExpiredChannels) > 0 {
		t.Fatalf("never authenticated: %+v", got)
	}
	healthy.NextRefreshAt = nil
	got = s.webKeepaliveFromState(store.AccountPageState{Web: healthy}, webSessionExpiry{})
	if got.NextKeepalive != nil {
		t.Fatal("fabricated a renewal schedule")
	}
}

func TestHealthUsesWebCookieAndRefreshableAccountRoot(t *testing.T) {
	now := time.Now().UTC()
	acc := domain.Account{ID: 1, Email: "test@icloud.com", Enabled: true}
	cipher, err := secure.NewCipher(bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cipher: cipher, now: func() time.Time { return now }}
	encrypt := func(channel string, session apple.Session) string {
		t.Helper()
		session.AppleID = acc.Email
		raw, err := json.Marshal(session)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := cipher.EncryptAppleSessionForAccount(1, acc.Email, channel, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	managed := apple.AccountSession{AppleID: acc.Email, APIKey: "key", SCNT: "scnt", SessionToken: "root", AuthenticatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}
	signals := store.AccountHealthSignals{AccountCiphertext: encrypt("account_web", apple.Session{Account: &managed})}
	if got := s.accountHealth(acc, signals, now); got.bucket != "healthy" {
		t.Fatalf("short-lived token hid usable root: %s", got.bucket)
	}
	signals.WebCiphertext = encrypt("icloud_web", apple.Session{DSID: "1", Cookies: []apple.PersistentCookie{{Name: "X-APPLE-WEBAUTH-TOKEN", Domain: ".icloud.com", Value: "test", Expires: now}}})
	got := s.accountHealth(acc, signals, now)
	if got.bucket != "auth_invalid" || !got.expired.web || got.expired.account {
		t.Fatalf("missed Web expiry: %s, %+v", got.bucket, got.expired)
	}
	signals.NativeStatus = "authenticated"
	signals.AliasCreationScheduleEnabled = true
	got = s.accountHealth(acc, signals, now)
	if got.bucket != "healthy" || !got.expired.web || got.expired.account {
		t.Fatalf("native sign-in masked Web expiry or was misclassified: %s, %+v", got.bucket, got.expired)
	}
}

func TestWebExpiryDoesNotConflateBackoffWithLogout(t *testing.T) {
	service := &stubHMEConnectionRetryService{}
	s := &Server{hmeSync: service}
	service.info.State = "retry_wait"
	service.info.Operations.Create = true
	if got := s.effectiveAutoCreateAppleStatus(context.Background(), 1, "expired"); got != "authenticated" {
		t.Fatalf("usable fallback was hidden by backoff: %s", got)
	}
	service.info.Operations.Create = false
	if got := s.effectiveAutoCreateAppleStatus(context.Background(), 1, "expired"); got != "expired" {
		t.Fatalf("missing creation channel reported as %s", got)
	}
}
