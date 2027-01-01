package httpserver

import (
	"context"
	"sync"
	"testing"
	"time"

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
}

type codedSessionExpiredError struct{}

func (codedSessionExpiredError) Error() string { return "account session expired" }
func (codedSessionExpiredError) Code() string  { return hmesync.CodeAccountSessionExpired }
func (codedSessionExpiredError) Unwrap() error { return hmesync.ErrSessionExpired }
