package store

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestChallengeCurrentTxLeaseFencingByPurpose(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	challengeCols := strings.Split(authChallengeColumns, ",")
	leaseCols := strings.Split(accountLeaseColumns, ", ")

	makeStore := func(purpose string) (*Store, *int) {
		leaseLookups := 0
		conn := &sliceStubConn{}
		conn.queryFn = func(q string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {
			case strings.Contains(q, "FROM accounts WHERE id"):
				return &stubRows{cols: []string{"updated_at"}, data: [][]driver.Value{{now.UnixMilli()}}}, nil
			case strings.Contains(q, "FROM auth_challenges WHERE challenge_id="):
				return &stubRows{cols: challengeCols, data: [][]driver.Value{{
					"ch-1", int64(7), purpose, "trusted_device", "pending",
					int64(11), int64(0), int64(2), int64(9), nil, `{"proxy_revision":5}`,
					now.Add(10 * time.Minute).UnixMilli(), now.UnixMilli(), nil,
				}}}, nil
			case strings.Contains(q, "FROM account_runtime_leases WHERE account_id"):
				leaseLookups++
				// Lease rolled over to epoch 3.
				return &stubRows{cols: leaseCols, data: [][]driver.Value{{
					int64(7), "node-2", int64(3), now.Add(time.Hour).UnixMilli(), false, nil,
					now.UnixMilli(), now.UnixMilli(),
				}}}, nil
			default:
				return &stubRows{cols: []string{"id"}}, nil
			}
		}
		conn.execFn = func(_ string, _ []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(1), nil
		}
		return newSliceStubStore(conn, now), &leaseLookups
	}

	// Non-APS interactive challenge survives lease rollover on ResolveAuthChallenge and UpdateAuthChallengeVerification.
	s, lookups := makeStore("native_login")
	defer s.db.Close()
	if err := s.ResolveAuthChallenge(context.Background(), "ch-1", 9, "consumed"); err != nil {
		t.Fatalf("expected non-APS ResolveAuthChallenge to ignore lease rollover, got %v", err)
	}
	if *lookups != 0 {
		t.Fatalf("expected no lease lookup for non-APS ResolveAuthChallenge, got %d", *lookups)
	}
	src := AuthChallenge{ChallengeID: "ch-1", AccountID: 7, Purpose: "native_login", InitiatorAdminID: 9, SessionRevision: 11, DeviceGeneration: 0, OwnerEpoch: 2, SummaryJSON: `{"proxy_revision":5}`}
	if err := s.UpdateAuthChallengeVerification(context.Background(), src, `{"proxy_revision":5}`, "trusted_device"); err != nil {
		t.Fatalf("expected non-APS UpdateAuthChallengeVerification to ignore lease rollover, got %v", err)
	}
	if *lookups != 0 {
		t.Fatalf("expected no lease lookup for non-APS UpdateAuthChallengeVerification, got %d", *lookups)
	}

	// APS approval remains strictly fenced by OwnerEpoch.
	apsStore, apsLookups := makeStore("aps_approval")
	defer apsStore.db.Close()
	if err := apsStore.ResolveAuthChallenge(context.Background(), "ch-1", 9, "approved"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected aps_approval ResolveAuthChallenge to fail on lease rollover, got %v", err)
	}
	if *apsLookups != 1 {
		t.Fatalf("expected lease lookup for aps_approval, got %d", *apsLookups)
	}
}

func TestAdvancePendingAuthChallengeProxyRevision(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	var updates []struct {
		id      string
		summary string
	}
	conn := &sliceStubConn{}
	conn.queryFn = func(q string, _ []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM accounts WHERE id"):
			return &stubRows{cols: []string{"updated_at"}, data: [][]driver.Value{{now.UnixMilli()}}}, nil
		case strings.Contains(q, "SELECT challenge_id, summary_json FROM auth_challenges"):
			return &stubRows{cols: []string{"challenge_id", "summary_json"}, data: [][]driver.Value{
				{"ch-match", `{"system_initiated":true,"proxy_revision":5,"method":"trusted_device"}`},
				{"ch-other", `{"system_initiated":true,"proxy_revision":3,"method":"sms"}`},
			}}, nil
		default:
			return &stubRows{cols: []string{"id"}}, nil
		}
	}
	conn.execFn = func(q string, args []driver.NamedValue) (driver.Result, error) {
		if strings.Contains(q, "UPDATE auth_challenges SET summary_json=") {
			updates = append(updates, struct {
				id      string
				summary string
			}{
				id:      args[1].Value.(string),
				summary: args[0].Value.(string),
			})
		}
		return driver.RowsAffected(1), nil
	}
	s := newSliceStubStore(conn, now)
	defer s.db.Close()

	if err := s.AdvancePendingAuthChallengeProxyRevision(context.Background(), 7, 5, 6); err != nil {
		t.Fatalf("AdvancePendingAuthChallengeProxyRevision: %v", err)
	}
	if len(updates) != 1 || updates[0].id != "ch-match" {
		t.Fatalf("unexpected updates: %+v", updates)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(updates[0].summary), &decoded); err != nil {
		t.Fatalf("unmarshal updated summary: %v", err)
	}
	if decoded["proxy_revision"] != float64(6) {
		t.Fatalf("expected proxy_revision=6, got %#v", decoded["proxy_revision"])
	}
}
