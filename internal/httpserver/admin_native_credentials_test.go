package httpserver

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"icloud-api/internal/applenative"
)

func TestDeviceFirstGSAStatusClassification(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	handlers := map[string]func(*gin.Context, error){
		"device_first": srv.writeDeviceFirstError,
		"aps":          srv.writeAPSError,
	}
	for name, handler := range handlers {
		for _, tc := range []struct {
			name       string
			appleCode  int64
			kind       error
			wrapped    bool
			wantStatus int
			wantCode   string
		}{
			{"invalid_credentials", -22406, applenative.ErrInvalidCredentials, false, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
			{"wrapped_invalid_credentials", -22406, applenative.ErrInvalidCredentials, true, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
			{"invalid_credentials_20101", -20101, applenative.ErrInvalidCredentials, false, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
			{"invalid_credentials_20970", -20970, applenative.ErrInvalidCredentials, false, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var err error = &applenative.GSAStatusError{Code: tc.appleCode, Kind: tc.kind}
				if tc.wrapped {
					err = &applenative.GSAAuthError{
						Stage: "gsa_complete", Endpoint: "/grandslam/GsService2",
						HTTPStatus: http.StatusOK, AppleErrorCode: fmt.Sprint(tc.appleCode),
						Summary: "plist_status_error", Err: err,
					}
				}
				err = fmt.Errorf("device onboarding: %w", err)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, "/admin/api/v1/accounts/device-onboard", nil)
				c.Set(requestIDKey, "native-credentials-test")
				handler(c, err)
				if w.Code != tc.wantStatus {
					t.Fatalf("status=%d want=%d body=%s", w.Code, tc.wantStatus, w.Body.String())
				}
				var body struct {
					Error struct {
						Code      string         `json:"code"`
						MessageZH string         `json:"message_zh"`
						MessageEN string         `json:"message_en"`
						RequestID string         `json:"request_id"`
						Details   map[string]any `json:"details"`
					} `json:"error"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Error.Code != tc.wantCode || body.Error.RequestID != "native-credentials-test" {
					t.Fatalf("unexpected error envelope: %s", w.Body.String())
				}
				if body.Error.Details["apple_error_code"] != fmt.Sprint(tc.appleCode) {
					t.Fatalf("Apple status code lost: %s", w.Body.String())
				}
				if tc.kind == applenative.ErrInvalidCredentials &&
					(body.Error.MessageZH != "Apple ID 密码未通过认证" || body.Error.MessageEN != "Apple ID password authentication failed") {
					t.Fatalf("unexpected credentials message: %s", w.Body.String())
				}
				if tc.wrapped && body.Error.Details["stage"] != "gsa_complete" {
					t.Fatalf("GSA diagnostics lost: %s", w.Body.String())
				}
			})
		}
	}
}
