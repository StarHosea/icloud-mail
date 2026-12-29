package applefamily

import (
	"context"
	"errors"
	"testing"

	"icloud-api/internal/apple"
	"icloud-api/internal/applenative"
	"icloud-api/internal/store"
)

func TestNativeCompletionRetryDoesNotHideTerminalFailures(t *testing.T) {
	for _, terminal := range []error{
		context.Canceled, applenative.ErrAccountLocked, applenative.ErrSignInRestricted,
		applenative.ErrInvalidCredentials, applenative.ErrNativeSessionExpired,
		applenative.ErrRateLimited, applenative.ErrNativeTermsMismatch,
		apple.ErrInvalidSession, apple.ErrAccountLocked, apple.ErrRateLimited,
		store.ErrNativeAccountChanged, ErrChallengeExpired, ErrAccountUnavailable,
	} {
		err := errors.Join(terminal, context.DeadlineExceeded)
		if retryableNativeCompletionError(err) {
			t.Fatalf("terminal failure must not be hidden by a timeout: %v", terminal)
		}
	}
}
