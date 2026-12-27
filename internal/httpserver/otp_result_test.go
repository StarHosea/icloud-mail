package httpserver

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"icloud-api/internal/domain"
)

func TestOTPResult(t *testing.T) {
	now := time.Date(2026, 12, 26, 18, 56, 43, 0, time.UTC)
	const age = 30 * time.Minute
	stale := []domain.OTPRecord{{OTP: "123456", Time: now.Add(-age - time.Second)}}
	fresh := []domain.OTPRecord{{OTP: "654321", Time: now.Add(-age)}, stale[0]}
	const none = "无验证码"
	const newest = `{"otp":"654321","time":"2026-12-26T18:26:43Z"}`
	const old = `{"otp":"123456","time":"2026-12-26T18:26:42Z"}`
	s := &Server{}
	s.cfg.Timezone = time.UTC
	for _, tc := range []struct {
		name          string
		records       []domain.OTPRecord
		latest, final bool
		maxAge        time.Duration
		want          string
	}{
		{"empty", nil, true, true, age, none},
		{"expired", stale, true, true, age, none},
		{"waiting expired", stale, true, false, age, ""},
		{"waiting empty", nil, true, false, age, ""},
		{"boundary", fresh, true, false, age, newest},
		{"disabled", stale, true, true, 0, old},
		{"empty history", nil, false, true, age, "[]"},
		{"history", fresh, false, true, age, "[" + newest + "," + old + "]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("GET", "/api/v1/otp", nil)
			c.Set(requestIDKey, "test-id")
			if tc.name == "expired" {
				c.Request.Header.Set("Accept-Language", "en-US")
			}
			records := selectOTPRecords(tc.records, tc.latest, now, tc.maxAge)
			done := s.writeOTPResult(c, records, tc.latest, tc.final)
			if tc.want == none {
				want := map[string]string{"code": "OTP_NOT_FOUND", "message": "No verification code available", "message_zh": none, "request_id": "test-id"}
				var body map[string]map[string]string
				if !done || w.Code != 404 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 1 || !maps.Equal(body["error"], want) {
					t.Fatalf("done=%v status=%d body=%s", done, w.Code, w.Body.String())
				}
				return
			}
			if done != (tc.want != "") || c.Writer.Written() != done || w.Code != 200 || w.Body.String() != tc.want {
				t.Fatalf("done=%v status=%d body=%s", done, w.Code, w.Body.String())
			}
		})
	}
}

func TestOTPMailboxEnabled(t *testing.T) {
	for _, tc := range []struct {
		name, mode                         string
		aliasEnabled, accountEnabled, want bool
	}{
		{"active", domain.AliasCredentialModeV2, true, true, true},
		{"legacy", domain.AliasCredentialModeLegacy, true, true, false},
		{"missing mode", "", true, true, false},
		{"disabled alias", domain.AliasCredentialModeV2, false, true, false},
		{"disabled account", domain.AliasCredentialModeV2, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var binding domain.MailboxBinding
			binding.Alias.CredentialMode = tc.mode
			binding.Alias.Enabled = tc.aliasEnabled
			binding.Account.Enabled = tc.accountEnabled
			if got := otpMailboxEnabled(binding); got != tc.want {
				t.Fatalf("otpMailboxEnabled = %t, want %t", got, tc.want)
			}
		})
	}
}
