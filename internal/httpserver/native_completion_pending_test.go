package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"icloud-api/internal/apple"
	"icloud-api/internal/applefamily"
)

func TestNativeCompletionPendingPreservesActionableError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := &Server{}
	err := errors.Join(applefamily.ErrNativeAuthCompletionPending, &apple.Error{Op: "get iCloud terms", Kind: apple.ErrService, Err: context.DeadlineExceeded})
	for _, locale := range []string{"zh-CN", "en-US"} {
		for _, route := range []string{"device_onboard", "native_login"} {
			t.Run(locale+"/"+route, func(t *testing.T) {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, "/admin/api/v1/accounts/16/device-onboard/verify", nil)
				c.Request.Header.Set("Accept-Language", locale)
				if route == "device_onboard" {
					srv.writeDeviceFirstError(c, err)
				} else {
					srv.writeAppleOperationError(c, "native_login", err)
				}
				var body struct {
					Error struct {
						Code    string          `json:"code"`
						Message string          `json:"message"`
						Details map[string]bool `json:"details"`
					} `json:"error"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if w.Code != 503 || body.Error.Code != "NATIVE_AUTH_COMPLETION_PENDING" || !body.Error.Details["verification_completed"] || !body.Error.Details["retry_without_new_code"] {
					t.Fatalf("completion timeout must not become a generic OTP failure: %s", w.Body.String())
				}
				if strings.HasPrefix(locale, "en") && !strings.Contains(body.Error.Message, "accepted") {
					t.Fatalf("missing English recovery instruction: %s", body.Error.Message)
				}
			})
		}
	}
}
