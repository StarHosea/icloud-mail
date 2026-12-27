package httpserver

import (
	"net/http"
	"strings"
	"testing"

	"icloud-api/internal/applenative"
)

func TestFamilyRemovalPrivilegeRejection(t *testing.T) {
	const message = "You do not have the proper privileges to perform this action."
	up := &applenative.FamilyUpstreamError{
		Operation: "removeFamilyMember", HTTPStatus: http.StatusOK, StatusCode: 1,
		StatusMessage: message, ReasonClass: applenative.ClassifyFamilyUpstreamReason(1, message, len(message)),
	}
	details := familyUpstreamDetails(up)
	if details["reason_class"] != "insufficient_privileges" || details["apple_status"] != 1 {
		t.Fatalf("missing rejection context: %v", details)
	}
	if msg := formatFamilyUpstreamRejectionMessage(up); !strings.Contains(msg, "未授权本次移除") || strings.Contains(msg, "暂时") {
		t.Fatalf("unexpected rejection message: %q", msg)
	}
}
