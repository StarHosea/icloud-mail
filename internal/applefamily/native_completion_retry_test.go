package applefamily

import (
	"context"
	"errors"
	"testing"

	"icloud-api/internal/apple"
	"icloud-api/internal/applenative"
	"icloud-api/internal/hmesync"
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

func TestVerifiedRepairStartExpiryCanResume(t *testing.T) {
	for _, expired := range []error{hmesync.ErrSessionExpired, &apple.Error{Kind: apple.ErrInvalidSession}} {
		if !retryableNativeCompletionError(repairStartError(expired, true, "")) || post2FAFailureSummary(expired) != "web_session_expired" {
			t.Fatalf("verified repair start should resume: %v", expired)
		}
		for _, terminal := range []error{
			expired, repairStartError(expired, false, ""), repairStartError(expired, true, "web_authenticated_terms_pending"),
			repairStartError(errors.Join(expired, applenative.ErrNativeSessionExpired), true, ""),
			repairStartError(errors.Join(expired, hmesync.ErrAccountChanged), true, ""),
			repairStartError(errors.Join(expired, apple.ErrAccountLocked), true, ""),
			repairStartError(errors.Join(expired, apple.ErrRateLimited), true, ""),
			repairStartError(errors.Join(expired, hmesync.ErrCredentialsInvalid), true, ""),
		} {
			if retryableNativeCompletionError(terminal) {
				t.Fatalf("unexpected retry: %v", terminal)
			}
		}
	}
}
