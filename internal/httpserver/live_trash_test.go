package httpserver

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"icloud-api/internal/mail"
)

func TestWriteTrashResult(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{nil, 200, ""},
		{mail.ErrLiveChanged, 409, "MESSAGE_CHANGED"},
		{mail.ErrTrashUnsupported, 409, "TRASH_UNSUPPORTED"},
		{mail.ErrTrashFolder, 409, "TRASH_FOLDER_UNKNOWN"},
		{mail.ErrTrashUnconfirmed, 409, "TRASH_UNCONFIRMED"},
		{context.DeadlineExceeded, 503, "TRASH_TIMEOUT"},
		{mail.ErrLiveUnavailable, 503, "TRASH_UNAVAILABLE"},
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("POST", "/", nil)
		writeTrashResult(c, tc.err)
		var body struct {
			Data  struct{ Moved bool }
			Error struct {
				Code, Message string
				ZH            string `json:"message_zh"`
			}
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != tc.status ||
			body.Data.Moved != (tc.err == nil) || body.Error.Code != tc.code ||
			tc.err != nil && (body.Error.ZH == "" || body.Error.Message == "" || body.Error.Message == "Request could not be completed") {
			t.Errorf("result for %v: %d %s", tc.err, w.Code, w.Body)
		}
	}
}
