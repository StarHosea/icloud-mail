package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"icloud-api/internal/domain"
	"icloud-api/internal/mail"
	"icloud-api/internal/store"
)

func TestOTPDemandSyncDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		live         bool
		parent, want time.Duration
	}{
		{"cold live connection", true, time.Minute, 45 * time.Second},
		{"shorter caller deadline", true, 3 * time.Second, 3 * time.Second},
		{"archive refresh", false, time.Minute, demandMailboxSyncBudget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestLegacyMailServer(t, time.Now(), &fakeLegacyMailStore{})
			s.store = &store.Store{}
			if tc.live {
				s.store.Live = &mail.Live{}
			}
			var deadline time.Time
			s.SetAliasDemandSync(func(ctx context.Context, _ int64) error {
				deadline, _ = ctx.Deadline()
				// Stop at the sync boundary, before any database access.
				return store.ErrAccountDisabled
			})
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), tc.parent)
			defer cancel()
			c.Request = httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/otp", nil)
			binding := domain.MailboxBinding{
				Alias:   domain.Alias{ID: 1, AccountID: 2, Enabled: true, CredentialMode: domain.AliasCredentialModeV2},
				Account: domain.Account{ID: 2, Enabled: true, ReceiveMode: domain.ReceiveModeNative},
			}
			_, ok := s.refreshDemandOTPMailbox(c, binding)
			if ok || w.Code != http.StatusUnauthorized {
				t.Fatalf("disabled account returned status %d, ok=%v", w.Code, ok)
			}
			if deadline.Before(start.Add(tc.want)) || deadline.After(time.Now().Add(tc.want)) {
				t.Fatalf("sync deadline in %v, want %v", deadline.Sub(start), tc.want)
			}
		})
	}
}
