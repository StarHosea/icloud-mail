package autocreate

import (
	"fmt"
	"strings"
	"testing"

	"icloud-api/internal/apple"
)

func TestHMEUnavailableDiagnostic(t *testing.T) {
	err := fmt.Errorf("private detail: %w", apple.ErrHMEUnavailable)
	info := diagnoseAliasCreationError(err)
	if info.code != "APPLE_HME_UNAVAILABLE" || info.class != "apple_upstream" || failureMessage(err) == defaultAliasCreationErrorReason || strings.Contains(failureMessage(err), "private detail") {
		t.Fatalf("unexpected diagnostic: %+v", info)
	}
}
