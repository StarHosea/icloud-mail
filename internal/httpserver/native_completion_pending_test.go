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
	"icloud-api/internal/applenative"
)

func TestNativeCompletionPendingDelegateServerProblem(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	err := errors.Join(applefamily.ErrNativeAuthCompletionPending, &applenative.DelegateError{
		Code: "DELEGATE_MOBILEME_STATUS_1", UpstreamReason: "server_blocking_signin", AttemptedOrigin: "setup.icloud.com",
	})
	(&Server{}).writeNativeAuthError(c, "apple_native_verify", err)
	var body struct {
		Error struct {
			Code      string
			Message   string
			MessageZH string `json:"message_zh"`
			Details   map[string]any
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	d := body.Error.Details
	if w.Code != 503 || body.Error.Code != "NATIVE_AUTH_COMPLETION_PENDING" ||
		!strings.Contains(body.Error.MessageZH, "服务器问题") || !strings.Contains(body.Error.Message, "server problem") ||
		d["diagnostic_code"] != "DELEGATE_MOBILEME_STATUS_1" || d["upstream_reason"] != "server_blocking_signin" ||
		d["attempted_origin"] != "setup.icloud.com" || d["retry_without_new_code"] != true {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
}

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

func TestOnboardVerifiedWebRepairExpired(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", nil)
	err := errors.Join(applefamily.ErrNativeAuthCompletionPending, applefamily.ErrNativeRepairStartExpired, apple.ErrInvalidSession)
	(&Server{}).writeDeviceFirstError(c, err)
	var body struct {
		Error struct {
			Code      string
			Message   string
			MessageZH string `json:"message_zh"`
			Details   map[string]any
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 || body.Error.Code != "NATIVE_AUTH_COMPLETION_PENDING" ||
		!strings.Contains(body.Error.MessageZH, "网页会话已失效") || !strings.Contains(body.Error.Message, "web session expired") ||
		body.Error.Details["diagnostic_code"] != "NATIVE_WEB_REPAIR_START_EXPIRED" || body.Error.Details["retry_without_new_code"] != true {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
}
