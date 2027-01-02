package applefamily

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"icloud-api/internal/config"
	"icloud-api/internal/domain"
	"icloud-api/internal/store"
)

type challengeExpiryTestRepo struct {
	*w2aStoreTestRepo
	mu             sync.Mutex
	lease          store.AccountRuntimeLease
	leaseErr       error
	failFirstSave  bool
	saveCalls      int
	expiredIDs     []string
	activeGen      store.DeviceGeneration
	latestGen      store.DeviceGeneration
	genErr         error
	lastSavedProxy int64
}

func newChallengeExpiryTestRepo(now time.Time) *challengeExpiryTestRepo {
	base := newW2AStoreTestRepo()
	base.leaseUntil = now.Add(time.Hour)
	return &challengeExpiryTestRepo{
		w2aStoreTestRepo: base,
		lease: store.AccountRuntimeLease{
			AccountID:  1,
			OwnerID:    "node-1",
			OwnerEpoch: 3,
			LeaseUntil: now.Add(time.Hour),
		},
	}
}

func (r *challengeExpiryTestRepo) GetAccountLease(_ context.Context, _ int64) (store.AccountRuntimeLease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.leaseErr != nil {
		return store.AccountRuntimeLease{}, r.leaseErr
	}
	return r.lease, nil
}

func (r *challengeExpiryTestRepo) SaveAuthChallenge(ctx context.Context, row store.AuthChallenge) error {
	r.mu.Lock()
	r.saveCalls++
	shouldFail := r.failFirstSave && r.saveCalls == 1
	r.mu.Unlock()
	if shouldFail {
		return store.ErrNotFound
	}
	return r.w2aStoreTestRepo.SaveAuthChallenge(ctx, row)
}

func (r *challengeExpiryTestRepo) ExpireStaleChallenge(_ context.Context, row store.AuthChallenge) error {
	r.mu.Lock()
	r.expiredIDs = append(r.expiredIDs, row.ChallengeID)
	r.mu.Unlock()
	return r.ResolveAuthChallenge(context.Background(), row.ChallengeID, row.InitiatorAdminID, "expired")
}

func (r *challengeExpiryTestRepo) GetActiveDeviceGeneration(_ context.Context, _ int64) (store.DeviceGeneration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.genErr != nil {
		return store.DeviceGeneration{}, r.genErr
	}
	if r.activeGen.GenerationNo == 0 {
		return store.DeviceGeneration{}, store.ErrNotFound
	}
	return r.activeGen, nil
}

func (r *challengeExpiryTestRepo) GetLatestDeviceGeneration(_ context.Context, _ int64) (store.DeviceGeneration, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.genErr != nil {
		return store.DeviceGeneration{}, r.genErr
	}
	if r.latestGen.GenerationNo == 0 {
		return store.DeviceGeneration{}, store.ErrNotFound
	}
	return r.latestGen, nil
}

func (r *challengeExpiryTestRepo) SaveNativeSessionForAccount(_ context.Context, row domain.NativeSession, proxyRev int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastSavedProxy = proxyRev
	r.sessions[row.AccountID] = row
	return nil
}

func newChallengeExpiryTestService(now time.Time, repo *challengeExpiryTestRepo) *Service {
	svc := New(repo, nil, config.Config{}, nil)
	svc.now = func() time.Time { return now }
	return svc
}

func TestRegisterSystemChallengeAllowsReleasedAndDrainingLease(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	account := domain.Account{
		ID:          1,
		Email:       "user@icloud.com",
		MailboxType: domain.MailboxTypeICloud,
		Enabled:     true,
		Proxy:       &domain.AccountProxyConfig{Enabled: true, Revision: 5},
	}

	cases := []struct {
		name      string
		lease     store.AccountRuntimeLease
		wantEpoch int64
	}{
		{
			name: "released_tombstone",
			lease: store.AccountRuntimeLease{
				AccountID:   1,
				OwnerID:     "",
				OwnerEpoch:  4,
				LeaseUntil:  time.Time{},
				ClosedAckAt: now.Add(-time.Minute),
			},
			wantEpoch: 0,
		},
		{
			name: "draining_lease",
			lease: store.AccountRuntimeLease{
				AccountID:  1,
				OwnerID:    "node-1",
				OwnerEpoch: 4,
				Draining:   true,
				LeaseUntil: now.Add(time.Minute),
			},
			wantEpoch: 0,
		},
		{
			name: "expired_lease",
			lease: store.AccountRuntimeLease{
				AccountID:  1,
				OwnerID:    "node-1",
				OwnerEpoch: 4,
				LeaseUntil: now.Add(-time.Second),
			},
			wantEpoch: 0,
		},
		{
			name: "active_lease",
			lease: store.AccountRuntimeLease{
				AccountID:  1,
				OwnerID:    "node-1",
				OwnerEpoch: 7,
				LeaseUntil: now.Add(time.Minute),
			},
			wantEpoch: 7,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newChallengeExpiryTestRepo(now)
			repo.accounts[1] = account
			repo.lease = tc.lease
			svc := newChallengeExpiryTestService(now, repo)

			row, err := svc.RegisterSystemChallenge(context.Background(), "ch-"+tc.name, 1, 9, "native_login", "trusted_device", now.Add(10*time.Minute))
			if err != nil {
				t.Fatalf("RegisterSystemChallenge failed: %v", err)
			}
			if row.OwnerEpoch != tc.wantEpoch {
				t.Fatalf("OwnerEpoch=%d, want %d", row.OwnerEpoch, tc.wantEpoch)
			}
		})
	}

	t.Run("retries_once_without_epoch_on_concurrent_lease_race", func(t *testing.T) {
		repo := newChallengeExpiryTestRepo(now)
		repo.accounts[1] = account
		repo.failFirstSave = true
		svc := newChallengeExpiryTestService(now, repo)

		row, err := svc.RegisterSystemChallenge(context.Background(), "ch-race", 1, 9, "native_login", "trusted_device", now.Add(10*time.Minute))
		if err != nil {
			t.Fatalf("expected retry without OwnerEpoch to succeed, got %v", err)
		}
		if row.OwnerEpoch != 0 || repo.saveCalls != 2 {
			t.Fatalf("got OwnerEpoch=%d saveCalls=%d, want 0 and 2", row.OwnerEpoch, repo.saveCalls)
		}
	})
}

func TestRegisteredChallengeIgnoresLeaseRolloverForInteractivePurposes(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	account := domain.Account{
		ID:          1,
		Email:       "user@icloud.com",
		MailboxType: domain.MailboxTypeICloud,
		Enabled:     true,
		Proxy:       &domain.AccountProxyConfig{Enabled: true, Revision: 5},
	}

	for _, purpose := range []string{"native_login", "store_login", "device_onboard"} {
		t.Run(purpose, func(t *testing.T) {
			repo := newChallengeExpiryTestRepo(now)
			repo.accounts[1] = account
			if purpose == "device_onboard" {
				repo.latestGen = store.DeviceGeneration{GenerationNo: 1, Status: "candidate"}
			}
			svc := newChallengeExpiryTestService(now, repo)

			row, err := svc.RegisterSystemChallenge(context.Background(), "ch-"+purpose, 1, 9, purpose, "trusted_device", now.Add(10*time.Minute))
			if err != nil {
				t.Fatalf("RegisterSystemChallenge: %v", err)
			}
			// Simulate runtime lease rollover / release.
			repo.lease = store.AccountRuntimeLease{AccountID: 1, OwnerID: "node-2", OwnerEpoch: row.OwnerEpoch + 1, LeaseUntil: now.Add(time.Hour)}

			if _, _, err := svc.registeredChallenge(context.Background(), row.ChallengeID, 9); err != nil {
				t.Fatalf("expected interactive %s challenge to survive lease rollover, got %v", purpose, err)
			}
			if _, err := svc.WaitLocalCode(context.Background(), 1, row.ChallengeID, row.SessionRevision, row.OwnerEpoch); !errors.Is(err, ErrLocalCodeUnavailable) {
				t.Fatalf("expected WaitLocalCode to return ErrLocalCodeUnavailable on lease rollover, got %v", err)
			}
		})
	}

	t.Run("aps_approval_still_expires_on_lease_rollover", func(t *testing.T) {
		repo := newChallengeExpiryTestRepo(now)
		repo.accounts[1] = account
		svc := newChallengeExpiryTestService(now, repo)

		row, err := svc.RegisterSystemChallenge(context.Background(), "ch-aps", 1, 9, "aps_approval", "aps", now.Add(10*time.Minute))
		if err != nil {
			t.Fatalf("RegisterSystemChallenge: %v", err)
		}
		repo.lease = store.AccountRuntimeLease{AccountID: 1, OwnerID: "node-2", OwnerEpoch: row.OwnerEpoch + 1, LeaseUntil: now.Add(time.Hour)}

		if _, _, err := svc.registeredChallenge(context.Background(), row.ChallengeID, 9); !errors.Is(err, ErrChallengeExpired) {
			t.Fatalf("expected aps_approval to expire on lease rollover, got %v", err)
		}
	})
}

func TestAutomaticProxyFailoverPreservesChallengesWhileManualEvictClearsThem(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	repo := newChallengeExpiryTestRepo(now)
	accountRev5 := domain.Account{
		ID:          1,
		Email:       "user@icloud.com",
		MailboxType: domain.MailboxTypeICloud,
		Enabled:     true,
		Proxy:       &domain.AccountProxyConfig{Enabled: true, Revision: 5},
	}
	repo.accounts[1] = accountRev5
	repo.sessions[1] = domain.NativeSession{
		AccountID:         1,
		AppleID:           "user@icloud.com",
		Status:            "authenticated",
		SessionCiphertext: "ans1.old",
	}
	svc := newChallengeExpiryTestService(now, repo)

	ch := &nativeChallenge{
		id:        "ch-failover",
		adminID:   9,
		account:   accountRev5,
		source:    repo.sessions[1],
		expiresAt: now.Add(10 * time.Minute),
	}
	if err := svc.keepChallenge(ch, false); err != nil {
		t.Fatalf("keepChallenge: %v", err)
	}
	nativeLifetime := ch.lifetime
	storeCh := &storeChallenge{
		id:      "st-failover",
		adminID: 9,
		account: accountRev5,
		expires: now.Add(10 * time.Minute),
	}
	if err := svc.keepStoreChallenge(storeCh); err != nil {
		t.Fatalf("keepStoreChallenge: %v", err)
	}
	storeLifetime := storeCh.lifetime

	row, err := svc.RegisterSystemChallenge(context.Background(), ch.id, 1, 9, "native_login", "trusted_device", ch.expiresAt)
	if err != nil {
		t.Fatalf("RegisterSystemChallenge: %v", err)
	}

	// Simulate multi-hop automatic proxy failover: rev 5 -> 6 -> 7.
	svc.RecordAutomaticProxyFailover(1, 5, 6)
	svc.RecordAutomaticProxyFailover(1, 6, 7)
	accountRev7 := accountRev5
	accountRev7.Proxy = &domain.AccountProxyConfig{Enabled: true, Revision: 7}
	repo.accounts[1] = accountRev7

	// Also simulate AdvancePendingAuthChallengeProxyRevision result in summary JSON.
	var summary map[string]any
	if err := json.Unmarshal([]byte(row.SummaryJSON), &summary); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if _, _, err := svc.registeredChallenge(context.Background(), row.ChallengeID, 9); err != nil {
		t.Fatalf("expected registeredChallenge to survive automatic failover 5->7, got %v", err)
	}

	svc.EvictAccountTransportForFailover(1)
	if err := svc.checkNativeAuthSource(context.Background(), ch); err != nil {
		t.Fatalf("expected checkNativeAuthSource to survive automatic failover 5->7, got %v", err)
	}
	if got := svc.effectiveProxyRevision(ch.account); got != 7 {
		t.Fatalf("effectiveProxyRevision=%d, want 7", got)
	}
	if err := svc.publishNativeLoginSession(context.Background(), ch, domain.NativeSession{
		AccountID:         1,
		AccountEmail:      accountRev5.Email,
		AppleID:           accountRev5.Email,
		Status:            "authenticated",
		SessionCiphertext: "ans1.new",
	}); err != nil {
		t.Fatalf("publishNativeLoginSession after failover: %v", err)
	}
	if repo.lastSavedProxy != 7 {
		t.Fatalf("expected SaveNativeSessionForAccount proxyRev=7, got %d", repo.lastSavedProxy)
	}
	if nativeLifetime.Err() != nil || storeLifetime.Err() != nil {
		t.Fatal("EvictAccountTransportForFailover must not cancel live interactive challenges")
	}

	// Unrelated revision 8 must still be rejected.
	accountRev8 := accountRev5
	accountRev8.Proxy = &domain.AccountProxyConfig{Enabled: true, Revision: 8}
	if svc.sameNativeAccountAllowingFailover(accountRev5, accountRev8) {
		t.Fatal("expected unrelated proxy revision 8 to be rejected")
	}

	// Manual eviction must clear failover tracking and cancel active challenges.
	svc.EvictAccountTransport(1)
	if svc.isAutomaticProxyFailover(1, 5, 7) {
		t.Fatal("expected manual EvictAccountTransport to clear failover map")
	}
	if nativeLifetime.Err() == nil || storeLifetime.Err() == nil {
		t.Fatal("expected manual EvictAccountTransport to cancel challenges on stale proxy revision")
	}
}

func TestCheckNativeAuthSourceAllowsSessionExpiryDecayWithSameCiphertext(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	repo := newChallengeExpiryTestRepo(now)
	account := domain.Account{
		ID:          1,
		Email:       "user@icloud.com",
		MailboxType: domain.MailboxTypeICloud,
		Enabled:     true,
		Proxy:       &domain.AccountProxyConfig{Enabled: true, Revision: 2},
	}
	repo.accounts[1] = account
	repo.sessions[1] = domain.NativeSession{
		AccountID:         1,
		AppleID:           "user@icloud.com",
		Status:            "authenticated",
		SessionCiphertext: "ans1.same",
	}
	svc := newChallengeExpiryTestService(now, repo)

	ch := &nativeChallenge{
		id:        "ch-decay",
		adminID:   9,
		account:   account,
		source:    repo.sessions[1],
		expiresAt: now.Add(10 * time.Minute),
	}
	if err := svc.keepChallenge(ch, false); err != nil {
		t.Fatalf("keepChallenge: %v", err)
	}

	// Background recovery marks the same ciphertext as expired.
	repo.sessions[1] = domain.NativeSession{
		AccountID:         1,
		AppleID:           "user@icloud.com",
		Status:            "expired",
		SessionCiphertext: "ans1.same",
	}
	if err := svc.checkNativeAuthSource(context.Background(), ch); err != nil {
		t.Fatalf("expected status decay to expired with same ciphertext to pass, got %v", err)
	}

	// Replacing ciphertext must still fail.
	repo.sessions[1] = domain.NativeSession{
		AccountID:         1,
		AppleID:           "user@icloud.com",
		Status:            "authenticated",
		SessionCiphertext: "ans1.replaced",
	}
	if err := svc.checkNativeAuthSource(context.Background(), ch); !errors.Is(err, store.ErrNativeAccountChanged) {
		t.Fatalf("expected replaced ciphertext to return ErrNativeAccountChanged, got %v", err)
	}
}
