package apple

import (
	"slices"
	"testing"
)

func TestDecodeAccountDirectory(t *testing.T) {
	t.Run("standard_with_relay_filtered", func(t *testing.T) {
		raw := []byte(`{
			"forwardToEmailAddress": "Owner@iCloud.com",
			"privateEmailList": [
				{"id": "hme-1", "emailAddress": "alias1@icloud.com", "label": "Work", "note": "n1", "active": true},
				{"id": "relay-1", "emailAddress": "abc@privaterelay.appleid.com", "active": true}
			],
			"inactivePrivateEmailList": [
				{"id": "hme-2", "emailAddress": "alias2@icloud.com", "active": false}
			]
		}`)
		got, err := decodeAccountDirectory(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.SelectedForwardTo != "owner@icloud.com" || !slices.Equal(got.ForwardToEmails, []string{"owner@icloud.com"}) {
			t.Fatalf("unexpected forwarding: selected=%q emails=%v", got.SelectedForwardTo, got.ForwardToEmails)
		}
		if len(got.Aliases) != 2 {
			t.Fatalf("expected 2 aliases (relay filtered), got %d: %+v", len(got.Aliases), got.Aliases)
		}
		if got.Aliases[0].AnonymousID != "hme-1" || !got.Aliases[0].IsActive || got.Aliases[0].Label != "Work" {
			t.Fatalf("unexpected active alias: %+v", got.Aliases[0])
		}
		if got.Aliases[1].AnonymousID != "hme-2" || got.Aliases[1].IsActive {
			t.Fatalf("unexpected inactive alias: %+v", got.Aliases[1])
		}
	})

	t.Run("zero_alias_uninitialized_forwarding_and_optional_lists", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"null_forward_and_null_inactive", `{"forwardToEmailAddress":null,"privateEmailList":[],"inactivePrivateEmailList":null}`},
			{"empty_forward_and_omitted_inactive", `{"forwardToEmailAddress":"","privateEmailList":[]}`},
			{"omitted_forward_and_only_inactive", `{"inactivePrivateEmailList":[]}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := decodeAccountDirectory([]byte(tc.body))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.SelectedForwardTo != "" || len(got.ForwardToEmails) != 0 {
					t.Fatalf("expected empty forwarding, got selected=%q emails=%v", got.SelectedForwardTo, got.ForwardToEmails)
				}
				if len(got.Aliases) != 0 {
					t.Fatalf("expected 0 aliases, got %d", len(got.Aliases))
				}
			})
		}
	})

	t.Run("unrelated_object_rejected", func(t *testing.T) {
		if _, err := decodeAccountDirectory([]byte(`{"ok":true}`)); err == nil {
			t.Fatal("expected error for unrelated JSON object")
		}
	})

	t.Run("invalid_non_empty_forwarding_rejected", func(t *testing.T) {
		raw := []byte(`{"forwardToEmailAddress":"not-an-email","privateEmailList":[],"inactivePrivateEmailList":[]}`)
		if _, err := decodeAccountDirectory(raw); err == nil {
			t.Fatal("expected error for invalid non-empty forwardToEmailAddress")
		}
	})
}
