package httpserver

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/hmesync"
)

type recoveryStubHME struct {
	HMESyncService
	mu          sync.Mutex
	info        domain.HMEConnectionInfo
	reconnCalls int
	reconnDone  chan struct{}
	probeFn     func(ctx context.Context, accountID int64, channel string) (domain.Alias, error)
}

func (r *recoveryStubHME) ProbeAliasWithChannel(ctx context.Context, accountID int64, channel string) (domain.Alias, error) {
	return r.probeFn(ctx, accountID, channel)
}
func (r *recoveryStubHME) GetHMEConnection(context.Context, int64) (domain.HMEConnectionInfo, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.info, nil
}
func (r *recoveryStubHME) RequestHMEConnection(context.Context, int64, int64, domain.HMEConnectionIntent) (domain.HMEConnectionInfo, error) {
	r.mu.Lock()
	r.reconnCalls++
	r.info.State = "ready"
	r.info.Channels.AppleAccount.Status = hmesync.StatusAuthenticated
	done := r.reconnDone
	info := r.info
	r.mu.Unlock()
	if done != nil {
		select {
		case done <- struct{}{}:
		default:
		}
	}
	return info, nil
}

func TestProbeAliasWithSessionRecovery(t *testing.T) {
	t.Run("auto_falls_back_to_authenticated_icloud_web", func(t *testing.T) {
		var channels []string
		stub := &recoveryStubHME{
			reconnDone: make(chan struct{}, 1),
			info: domain.HMEConnectionInfo{
				AccountID:          17,
				State:              "partial",
				AutoConnectCapable: true,
				LocalDeviceReady:   true,
				Channels: domain.HMEConnectionChannels{
					AppleAccount: domain.HMEAppleAccountConnection{Status: "retry_wait"},
					ICloudWeb:    domain.HMEICloudWebConnection{Status: hmesync.StatusAuthenticated},
				},
			},
			probeFn: func(_ context.Context, accountID int64, channel string) (domain.Alias, error) {
				channels = append(channels, channel)
				if channel == "auto" {
					return domain.Alias{}, codedSessionExpiredError{}
				}
				return domain.Alias{ID: 99, AccountID: accountID, Address: "web@icloud.com", Enabled: true}, nil
			},
		}
		s := &Server{hmeSync: stub}

		got, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, "auto")
		if err != nil {
			t.Fatalf("expected web fallback success, got err=%v", err)
		}
		if got.ID != 99 || len(channels) != 2 || channels[0] != "auto" || channels[1] != domain.AutoLoginChannelICloudWeb {
			t.Fatalf("unexpected result: alias=%+v channels=%v", got, channels)
		}
		select {
		case <-stub.reconnDone:
		case <-time.After(time.Second):
			t.Fatal("expected background reconnect to be triggered")
		}
	})

	t.Run("explicit_channel_reconnects_and_retries", func(t *testing.T) {
		attempts := 0
		stub := &recoveryStubHME{
			info: domain.HMEConnectionInfo{
				AccountID:          17,
				State:              "partial",
				AutoConnectCapable: true,
				LocalDeviceReady:   true,
				Channels: domain.HMEConnectionChannels{
					AppleAccount: domain.HMEAppleAccountConnection{Status: "retry_wait"},
					ICloudWeb:    domain.HMEICloudWebConnection{Status: hmesync.StatusAuthenticated},
				},
			},
			probeFn: func(_ context.Context, accountID int64, channel string) (domain.Alias, error) {
				attempts++
				if channel != domain.AutoLoginChannelAppleAccount {
					t.Fatalf("expected explicit channel apple_account, got %q", channel)
				}
				if attempts == 1 {
					return domain.Alias{}, codedSessionExpiredError{}
				}
				return domain.Alias{ID: 100, AccountID: accountID, Address: "acct@icloud.com", Enabled: true}, nil
			},
		}
		s := &Server{hmeSync: stub}

		got, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, domain.AutoLoginChannelAppleAccount)
		if err != nil {
			t.Fatalf("expected reconnect retry success, got err=%v", err)
		}
		if got.ID != 100 || attempts != 2 || stub.reconnCalls != 1 {
			t.Fatalf("unexpected state: alias=%+v attempts=%d reconnCalls=%d", got, attempts, stub.reconnCalls)
		}
	})

	t.Run("auto_generic_412_falls_back_to_icloud_web", func(t *testing.T) {
		var channels []string
		generic412 := &apple.Error{
			Op:         "account generate",
			Kind:       apple.ErrCreationNotAllowed,
			StatusCode: http.StatusPreconditionFailed,
			AccountFailure: &apple.AccountFailureDiagnostics{
				UpstreamStatus: http.StatusPreconditionFailed,
				Category:       "creation_not_allowed",
				Evidence:       "account_creation_rejected",
			},
		}
		stub := &recoveryStubHME{
			info: domain.HMEConnectionInfo{
				AccountID: 17,
				State:     "ready",
				Channels: domain.HMEConnectionChannels{
					AppleAccount: domain.HMEAppleAccountConnection{Status: hmesync.StatusAuthenticated},
					ICloudWeb:    domain.HMEICloudWebConnection{Status: hmesync.StatusAuthenticated},
				},
			},
			probeFn: func(_ context.Context, accountID int64, channel string) (domain.Alias, error) {
				channels = append(channels, channel)
				if channel == "auto" {
					return domain.Alias{}, generic412
				}
				return domain.Alias{ID: 101, AccountID: accountID, Address: "web412@icloud.com", Enabled: true}, nil
			},
		}
		s := &Server{hmeSync: stub}

		got, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, "auto")
		if err != nil {
			t.Fatalf("expected web fallback on generic 412, got err=%v", err)
		}
		if got.ID != 101 || len(channels) != 2 || channels[0] != "auto" || channels[1] != domain.AutoLoginChannelICloudWeb {
			t.Fatalf("unexpected result: alias=%+v channels=%v", got, channels)
		}
	})

	t.Run("auto_entitlement_412_does_not_fallback", func(t *testing.T) {
		var channels []string
		entitlement412 := &apple.Error{
			Op:         "account generate",
			Kind:       apple.ErrCreationNotAllowed,
			StatusCode: http.StatusPreconditionFailed,
			AccountFailure: &apple.AccountFailureDiagnostics{
				UpstreamStatus: http.StatusPreconditionFailed,
				Category:       "entitlement",
				Evidence:       "icloud_plus_required",
			},
		}
		stub := &recoveryStubHME{
			info: domain.HMEConnectionInfo{
				AccountID: 17,
				State:     "ready",
				Channels: domain.HMEConnectionChannels{
					AppleAccount: domain.HMEAppleAccountConnection{Status: hmesync.StatusAuthenticated},
					ICloudWeb:    domain.HMEICloudWebConnection{Status: hmesync.StatusAuthenticated},
				},
			},
			probeFn: func(_ context.Context, _ int64, channel string) (domain.Alias, error) {
				channels = append(channels, channel)
				return domain.Alias{}, entitlement412
			},
		}
		s := &Server{hmeSync: stub}

		if _, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, "auto"); err == nil {
			t.Fatal("expected entitlement 412 to propagate without fallback")
		}
		if len(channels) != 1 || channels[0] != "auto" {
			t.Fatalf("expected no fallback on entitlement 412, got channels=%v", channels)
		}
	})
}

type codedSessionExpiredError struct{}

func (codedSessionExpiredError) Error() string { return "account session expired" }
func (codedSessionExpiredError) Code() string  { return hmesync.CodeAccountSessionExpired }
func (codedSessionExpiredError) Unwrap() error { return hmesync.ErrSessionExpired }

type uncertainWebReservation struct{}

func (uncertainWebReservation) Error() string                  { return "web reserve response lost" }
func (uncertainWebReservation) Unwrap() error                  { return hmesync.ErrSessionExpired }
func (uncertainWebReservation) RemoteSideEffectPossible() bool { return true }

func TestAliasRecoveryWaitsForActualChannel(t *testing.T) {
	stub := &recoveryStubHME{info: domain.HMEConnectionInfo{
		LocalDeviceReady: true, State: "ready", Operations: domain.HMEConnectionOperations{Create: true},
		Channels: domain.HMEConnectionChannels{AppleNative: domain.HMEAppleNativeConnection{Status: hmesync.StatusAuthenticated}},
	}}
	calls := 0
	stub.probeFn = func(context.Context, int64, string) (domain.Alias, error) {
		calls++
		return domain.Alias{}, hmesync.ErrLoginRequired
	}
	s := &Server{hmeSync: stub}
	_, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, domain.AutoLoginChannelICloudWeb)
	if !errors.Is(err, hmesync.ErrHMEConnectionRetryWait) || calls != 1 {
		t.Fatalf("native and account readiness must not replay web reservation: calls=%d err=%v", calls, err)
	}
}

func TestAliasRecoveryNeverReplaysUncertainWebFallback(t *testing.T) {
	stub := &recoveryStubHME{info: domain.HMEConnectionInfo{LocalDeviceReady: true}}
	stub.info.Channels.ICloudWeb.Status = hmesync.StatusAuthenticated
	calls := 0
	stub.probeFn = func(context.Context, int64, string) (domain.Alias, error) {
		calls++
		if calls == 1 {
			return domain.Alias{}, codedSessionExpiredError{}
		}
		return domain.Alias{}, uncertainWebReservation{}
	}
	s := &Server{hmeSync: stub}
	_, err := s.probeAliasWithSessionRecovery(context.Background(), stub, 17, "auto")
	if !errors.Is(err, uncertainWebReservation{}) || calls != 2 || stub.reconnCalls != 0 {
		t.Fatalf("uncertain reserve replayed: calls=%d reconnects=%d err=%v", calls, stub.reconnCalls, err)
	}
}
