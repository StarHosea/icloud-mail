package applefamily

import (
	"errors"
	"fmt"
	"testing"

	"icloud-api/internal/applenative"
)

func TestShouldFallbackRemoveToTargetLeave(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "cannot complete action",
			err:  &applenative.FamilyPreconditionError{Check: "action_cannot_be_completed", StatusCode: 1},
			want: true,
		},
		{
			name: "wrapped cannot complete action",
			err:  fmt.Errorf("family write: %w", &applenative.FamilyPreconditionError{Check: "action_cannot_be_completed"}),
			want: true,
		},
		{
			name: "another precondition",
			err:  &applenative.FamilyPreconditionError{Check: "terms_not_accepted"},
			want: false,
		},
		{
			name: "unclassified upstream rejection",
			err:  &applenative.FamilyUpstreamError{ReasonClass: "action_cannot_be_completed"},
			want: false,
		},
		{
			name: "unrelated error",
			err:  errors.New("network unavailable"),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldFallbackRemoveToTargetLeave(tc.err); got != tc.want {
				t.Fatalf("shouldFallbackRemoveToTargetLeave(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
