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
			name: "matching upstream rejection",
			err: &applenative.FamilyUpstreamError{
				HTTPStatus: 422, StatusCode: 1, ReasonClass: "action_cannot_be_completed",
			},
			want: true,
		},
		{
			name: "matching upstream message without reason class",
			err: &applenative.FamilyUpstreamError{
				HTTPStatus: 422, StatusCode: 1, StatusMessage: "Cannot Complete Action", BodyBytes: 64,
			},
			want: true,
		},
		{
			name: "wrong upstream status code",
			err: &applenative.FamilyUpstreamError{
				HTTPStatus: 422, StatusCode: 2, ReasonClass: "action_cannot_be_completed",
			},
			want: false,
		},
		{
			name: "wrong upstream http status",
			err: &applenative.FamilyUpstreamError{
				HTTPStatus: 500, StatusCode: 1, ReasonClass: "action_cannot_be_completed",
			},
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
