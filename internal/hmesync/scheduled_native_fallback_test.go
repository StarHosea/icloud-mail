package hmesync

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/store"
)

type scheduledFallbackRepo struct {
	*channelBudgetMidFlightRepo
	web domain.AppleWebSession
}

func (r *scheduledFallbackRepo) GetNativeSession(context.Context, int64) (domain.NativeSession, error) {
	return domain.NativeSession{AccountID: r.account.ID, AppleID: r.account.Email, Status: "authenticated"}, nil
}

func (r *scheduledFallbackRepo) GetAppleWebSession(context.Context, int64) (domain.AppleWebSession, error) {
	if !r.web.Authenticated {
		return domain.AppleWebSession{}, store.ErrNotFound
	}
	return r.web, nil
}

func (r *scheduledFallbackRepo) UpsertAppleWebSession(_ context.Context, web domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.web = web
	return web, nil
}

func (r *scheduledFallbackRepo) CreateAliasWithPendingAPIKey(_ context.Context, web domain.AppleWebSession, alias domain.Alias, _ string) (domain.Alias, domain.AppleWebSession, error) {
	alias.Enabled = true
	return alias, web, nil
}

type scheduledFallbackClient struct{ *dualChannelMidFlightClient }

func (c *scheduledFallbackClient) Validate(_ context.Context, web apple.Session) (apple.Session, error) {
	return web, nil
}

func (c *scheduledFallbackClient) ListAliases(_ context.Context, web apple.Session) (apple.ListResult, apple.Session, error) {
	return apple.ListResult{SelectedForwardTo: web.AppleID, ForwardToEmails: []string{web.AppleID}}, web, nil
}

type scheduledFallbackCipher struct{ plainSessionCipher }

func (scheduledFallbackCipher) EncryptPendingAliasAPIKey(raw string) (string, error) {
	return "key:" + raw, nil
}

func TestScheduledNativeDirectoryFallback(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		slot                         int
		listErr                      error
		noWeb, pending, shouldCreate bool
	}{
		{name: "account slot with web only", slot: 10, listErr: apple.ErrHMEUnavailable, shouldCreate: true},
		{name: "web slot", slot: 11, listErr: apple.ErrHMEUnavailable, shouldCreate: true},
		{name: "no web session", slot: 10, listErr: apple.ErrHMEUnavailable, noWeb: true},
		{name: "pending native alias", slot: 10, listErr: apple.ErrHMEUnavailable, pending: true},
		{name: "authentication", slot: 10, listErr: apple.ErrHMEAuthentication},
		{name: "rate limit", slot: 10, listErr: apple.ErrRateLimited},
		{name: "ambiguous error", slot: 10, listErr: errors.Join(apple.ErrHMEUnavailable, errors.New("transport error"))},
		{name: "failure during generation", slot: 10},
		{name: "unscheduled create", slot: -1, listErr: apple.ErrHMEUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := domain.Account{ID: 6, Email: "user@example.com", Enabled: true, MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNative}
			raw, err := json.Marshal(apple.Session{AppleID: account.Email, DSID: "123", Region: apple.RegionGlobal})
			if err != nil {
				t.Fatal(err)
			}
			base := &midFlightNativeRepo{selfHealGuardedCreationRepo: &selfHealGuardedCreationRepo{
				stubAutoLoginRepo: &stubAutoLoginRepo{account: account}, selfHealState: "healthy",
			}}
			if tc.pending {
				base.pending = &domain.PendingAliasAPIKey{Alias: domain.Alias{AccountID: 6, CreationChannel: domain.ReceiveModeNative, Address: "pending@icloud.com"}}
			}
			repo := &scheduledFallbackRepo{
				channelBudgetMidFlightRepo: &channelBudgetMidFlightRepo{midFlightNativeRepo: base},
				web: domain.AppleWebSession{
					AccountID: account.ID, AppleID: account.Email, Region: string(apple.RegionGlobal),
					Authenticated: !tc.noWeb, Ciphertext: string(raw),
				},
			}
			backend := &midFlightNativeBackend{onList: func() (apple.ListResult, error) {
				return apple.ListResult{SelectedForwardTo: account.Email, ForwardToEmails: []string{account.Email}}, tc.listErr
			}, onGenerate: func() (apple.Alias, error) { return apple.Alias{}, apple.ErrHMEUnavailable }}
			client := &scheduledFallbackClient{&dualChannelMidFlightClient{onWebCreate: func() (apple.Alias, error) {
				return apple.Alias{HME: "created@icloud.com", IsActive: true, ForwardToEmail: account.Email}, nil
			}}}
			svc, err := New(repo, scheduledFallbackCipher{}, client, stubLocker{})
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			svc.SetNativeHMEBackend(backend)
			ctx := context.Background()
			if tc.slot >= 0 {
				ctx = domain.WithScheduledCreationSlot(ctx, tc.slot)
			}
			var lastStage domain.AliasCreationPhase
			ctx = domain.WithAliasCreationProgressReporter(ctx, func(update domain.AliasCreationProgressUpdate) {
				if update.Phase != domain.AliasCreationPhaseFailed {
					lastStage = update.Phase
				}
			})
			alias, err := svc.CreateAutoAlias(ctx, account.ID)
			if tc.shouldCreate {
				if err != nil || alias.Address != "created@icloud.com" || !alias.Enabled || client.webCalls != 1 || backend.generateCalls != 0 || repo.scheduledClaims != 1 || repo.channelClaims != 1 {
					t.Fatalf("err=%v enabled=%v web=%d generate=%d claims=%d/%d", err, alias.Enabled, client.webCalls, backend.generateCalls, repo.scheduledClaims, repo.channelClaims)
				}
			} else if err == nil || client.webCalls != 0 || client.accountCalls != 0 || repo.channelClaims != 0 {
				t.Fatalf("unexpected fallback: err=%v web=%d account=%d", err, client.webCalls, client.accountCalls)
			}
			if tc.noWeb && (Code(err) != CodeHMEUnavailable || lastStage != domain.AliasCreationPhaseCheckingForwarding) {
				t.Fatalf("missing directory reported as %q at %q", Code(err), lastStage)
			}
			if tc.listErr == nil && backend.generateCalls != 1 {
				t.Fatal("test did not reach native generation")
			}
		})
	}
}

func TestScheduledRejectedWebExchange(t *testing.T) {
	repo := &stubAutoLoginRepo{cfg: domain.AccountAutoLoginConfig{AccountID: 6, Enabled: true, CodeSource: domain.AutoLoginCodeSourceTrustedDeviceLocal}}
	run := aliasCreationRun{s: &Service{repo: repo}, accountID: 6}
	ctx := domain.WithScheduledCreationSlot(context.Background(), 10)
	web := apple.Session{TrustToken: "trust", SessionToken: "session"}
	rejected := &apple.Error{Op: "exchange Apple session token", StatusCode: 421, Kind: apple.ErrService}
	if !run.rejectedWebExchange(ctx, web, rejected) {
		t.Fatal("trusted exchange rejection should wake device login")
	}
	for _, err := range []error{&apple.Error{Op: "validate Apple session", StatusCode: 421, Kind: apple.ErrService}, &apple.Error{Op: rejected.Op, StatusCode: 503, Kind: apple.ErrService}, errors.Join(rejected, context.Canceled)} {
		if run.rejectedWebExchange(ctx, web, err) {
			t.Fatal("unconfirmed rejection must preserve the session")
		}
	}
	if run.rejectedWebExchange(context.Background(), web, rejected) {
		t.Fatal("unscheduled login")
	}
	repo.cfg.Enabled = false
	if run.rejectedWebExchange(ctx, web, rejected) {
		t.Fatal("login disabled")
	}
}
