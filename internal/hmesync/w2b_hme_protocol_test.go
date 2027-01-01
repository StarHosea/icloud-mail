package hmesync

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/applenative"
	"icloud-api/internal/domain"
	"icloud-api/internal/store"
)

func TestW2BRenewalDemandWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	repo := &nativeFirstRenewalRepo{
		account:       domain.Account{ID: 1, Enabled: true, Email: "user@example.com", MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNative},
		nativeSession: domain.NativeSession{AccountID: 1, Status: "authenticated", HasMMEToken: true}, hasNative: true,
		autoCfg: domain.AccountAutoLoginConfig{AccountID: 1, Enabled: true, Revision: 1, CredentialsCiphertext: "encrypted", CodeSource: domain.AutoLoginCodeSourceTrustedDeviceLocal}, hasAutoCfg: true,
		autoStates: map[string]domain.AccountAutoLoginState{},
	}
	s, err := New(repo, plainSessionCipher{}, stubAppleClient{}, stubLocker{}, WithLocalCodeCoordinator(readyLocalCodeCoordinator{}))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	for _, channel := range []string{domain.AutoLoginChannelAppleAccount, domain.AutoLoginChannelICloudWeb} {
		at := now
		repo.autoStates[channel] = domain.AccountAutoLoginState{AccountID: 1, ConfigRevision: 1, Channel: channel, DemandedAt: &at}
		if ok, err := s.backgroundRenewalAllowed(ctx, 1, channel); err != nil || !ok {
			t.Fatalf("fresh %s: %v %v", channel, ok, err)
		}
		now = at.Add(10 * time.Minute)
		s.healStandbyWebAccount(ctx, 1, nil)
		if ok, err := s.backgroundRenewalAllowed(ctx, 1, channel); err != nil || ok || !repo.autoStates[channel].DemandedAt.Equal(at) {
			t.Fatalf("expired %s: %v %v", channel, ok, err)
		}
	}
	repo.account.ReceiveMode = domain.ReceiveModeWebmail
	if ok, err := s.accountEligibleForBackgroundWebRenewal(ctx, 1); err != nil || !ok {
		t.Fatalf("webmail: %v %v", ok, err)
	}
	if ok, err := s.accountEligibleForBackgroundAccountRenewal(ctx, 1); err != nil || ok {
		t.Fatalf("management: %v %v", ok, err)
	}
}

func TestW2BLoginFlightsShareAccount(t *testing.T) {
	s := &Service{}
	account := keepAliveRecoveryKey{accountID: 1, channel: domain.AutoLoginChannelAppleAccount}
	web := keepAliveRecoveryKey{accountID: 1, channel: domain.AutoLoginChannelICloudWeb}
	first, owner := s.automaticLoginFlight(account, true)
	if !owner || !s.markLoginFlightStarted(account, first) {
		t.Fatal("missing owner")
	}
	if wait, owner := s.automaticLoginFlight(web, true); owner || wait != first {
		t.Fatal("cross-channel overlap")
	}
	other := keepAliveRecoveryKey{accountID: 2, channel: web.channel}
	second, owner := s.automaticLoginFlight(other, true)
	if !owner {
		t.Fatal("unrelated account blocked")
	}
	s.finishAutomaticLoginFlight(other, second)
	s.finishAutomaticLoginFlight(account, first)
	next, owner := s.automaticLoginFlight(web, true)
	if !owner {
		t.Fatal("web flight still blocked")
	}
	s.finishAutomaticLoginFlight(web, next)
}

type w2bForwardRepo struct{ *fakeForwardingRepo }

func (r w2bForwardRepo) GetNativeSession(context.Context, int64) (domain.NativeSession, error) {
	return domain.NativeSession{AccountID: 1, Status: "authenticated"}, nil
}

type w2bNative struct {
	*fakeNativeForwardingBackend
	version string
	ready   bool
}

func (n *w2bNative) NativeHMESessionVersion(context.Context, int64) (string, error) {
	return n.version, nil
}
func (n *w2bNative) NativeHMEDirectReady(context.Context, int64) (bool, error) { return n.ready, nil }

func TestW2BForwardingFallback(t *testing.T) {
	for _, stage := range []string{"url", "list", "write", "timeout", "locked"} {
		t.Run(stage, func(t *testing.T) {
			ctx := context.Background()
			const target = "alt@example.com"
			list := apple.ListResult{SelectedForwardTo: "user@icloud.com", ForwardToEmails: []string{"user@icloud.com", target}}
			nativeReads, webWrites := 0, 0
			client := &fakeForwardingWebClient{
				listFn: func(_ context.Context, s apple.Session) (apple.ListResult, apple.Session, error) { return list, s, nil },
				updateFn: func(_ context.Context, s apple.Session, v string) (apple.Session, error) {
					webWrites++
					list.SelectedForwardTo = v
					return s, nil
				},
			}
			s, repo := newTestForwardingWebService(t, time.Now, client)
			s.repo = w2bForwardRepo{repo}
			native := &w2bNative{version: "v1", ready: stage != "url", fakeNativeForwardingBackend: &fakeNativeForwardingBackend{
				listFn: func(context.Context, int64) (apple.ListResult, error) {
					nativeReads++
					if stage == "list" || stage == "timeout" && nativeReads > 1 {
						return apple.ListResult{}, applenative.ErrNativeHMEUnavailable
					}
					return list, nil
				},
				updateFn: func(context.Context, int64, string) error {
					if stage == "timeout" {
						return context.DeadlineExceeded
					}
					if stage == "locked" {
						return apple.ErrAccountLocked
					}
					return applenative.ErrNativeHMEUnavailable
				},
			}}
			s.SetNativeHMEBackend(native)
			if stage == "list" {
				if _, _, err := s.LoadForwardingTargets(ctx, 1); err != nil {
					t.Fatal(err)
				}
			}
			err := s.UpdateAccountForwardTo(ctx, 1, target)
			if stage == "timeout" || stage == "locked" {
				if err == nil || webWrites != 0 {
					t.Fatalf("unsafe replay: %v writes=%d", err, webWrites)
				}
				return
			}
			if err != nil || webWrites != 1 || repo.snapshot.SelectedForwardTo != target {
				t.Fatalf("err=%v writes=%d snapshot=%+v", err, webWrites, repo.snapshot)
			}
			if stage != "url" {
				if ready, err := s.HasNativeHME(ctx, 1); err != nil || ready || nativeReads != 1 {
					t.Fatalf("cache missed: ready=%t reads=%d err=%v", ready, nativeReads, err)
				}
				native.version = "v2"
				if ready, err := s.HasNativeHME(ctx, 1); err != nil || !ready {
					t.Fatalf("version change: %v %v", ready, err)
				}
			} else if nativeReads != 0 {
				t.Fatal("native request without service URL")
			}
		})
	}
}

func TestW2BAliasChannelSelection(t *testing.T) {
	r := aliasCreationRun{channel: "auto", requestedChannel: "auto", activeChannel: "apple_account", accountOnly: true}
	rejected := &apple.Error{Kind: apple.ErrCreationNotAllowed, StatusCode: 412}
	if !r.canTryWebCreation(rejected) || !r.canTryWebCreation(apple.ErrInvalidSession) {
		t.Fatal("safe fallback missing")
	}
	for _, err := range []error{apple.ErrTermsRequired, apple.ErrAliasCapacity, apple.ErrRateLimited, errors.Join(rejected, context.DeadlineExceeded), markRemoteSideEffectPossible(rejected), &apple.Error{Kind: apple.ErrCreationNotAllowed, StatusCode: 412, AccountFailure: &apple.AccountFailureDiagnostics{Category: "entitlement"}}} {
		if r.canTryWebCreation(err) {
			t.Fatalf("unsafe fallback: %v", err)
		}
	}
	r.requestedChannel = "apple_account"
	if r.canTryWebCreation(rejected) {
		t.Fatal("explicit channel changed")
	}
	r.requestedChannel = "auto"
	if !r.canTryWebCreationOnDirectoryFailure(apple.ErrInvalidResponse) {
		t.Fatal("expected read-only directory invalid response fallback under auto + accountOnly")
	}
	if r.canTryWebCreationOnDirectoryFailure(markRemoteSideEffectPossible(apple.ErrInvalidResponse)) {
		t.Fatal("unsafe directory fallback when remote side effect possible")
	}
	r.probe = true
	if r.canTryWebCreationOnDirectoryFailure(apple.ErrInvalidResponse) {
		t.Fatal("unsafe directory fallback during probe")
	}
	r.probe = false
	r.requestedChannel = "apple_account"
	if r.canTryWebCreationOnDirectoryFailure(apple.ErrInvalidResponse) {
		t.Fatal("explicit channel changed on directory failure")
	}
	r.requestedChannel = "auto"
	r.useWebCreation(aliasCreationContext{Session: apple.Session{DSID: "123"}})
	if r.channel != "auto" || r.requestedChannel != "auto" || r.activeChannel != "icloud_web" || r.accountOnly || r.trustedDSID != "123" {
		t.Fatal("incorrect Web checkpoint")
	}
}

func TestW2BChannelDemandTTLExpiresEventScheduler(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	at := now
	repo := &nativeFirstRenewalRepo{
		account:       domain.Account{ID: 1, Enabled: true, Email: "user@example.com", MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNative},
		nativeSession: domain.NativeSession{AccountID: 1, Status: "authenticated", HasMMEToken: true}, hasNative: true,
		autoCfg: domain.AccountAutoLoginConfig{AccountID: 1, Enabled: true, Revision: 1, CredentialsCiphertext: "encrypted", CodeSource: domain.AutoLoginCodeSourceTrustedDeviceLocal}, hasAutoCfg: true,
		autoStates: map[string]domain.AccountAutoLoginState{
			domain.AutoLoginChannelAppleAccount: {
				AccountID:      1,
				ConfigRevision: 1,
				Channel:        domain.AutoLoginChannelAppleAccount,
				Status:         "retry_wait",
				DemandedAt:     &at,
			},
		},
	}
	s, err := New(repo, plainSessionCipher{}, stubAppleClient{}, stubLocker{}, WithLocalCodeCoordinator(readyLocalCodeCoordinator{}))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }

	st := repo.autoStates[domain.AutoLoginChannelAppleAccount]
	if !s.channelDemandPending(ctx, repo.autoCfg, domain.AutoLoginChannelAppleAccount, st, nil) {
		t.Fatal("fresh demand must be pending")
	}
	if enabled, err := s.automaticWebChannelEnabled(ctx, repo.account, repo.autoCfg, domain.AutoLoginChannelAppleAccount); err != nil || !enabled {
		t.Fatalf("fresh demand must enable event scheduler, got (%v, %v)", enabled, err)
	}

	now = at.Add(channelDemandTTL)
	if s.channelDemandPending(ctx, repo.autoCfg, domain.AutoLoginChannelAppleAccount, st, nil) {
		t.Fatal("expired demand must not stay pending")
	}
	if enabled, err := s.automaticWebChannelEnabled(ctx, repo.account, repo.autoCfg, domain.AutoLoginChannelAppleAccount); err != nil || enabled {
		t.Fatalf("expired demand must not re-trigger event scheduler, got (%v, %v)", enabled, err)
	}
}

type w2bStage2Client struct {
	*fakeForwardingWebClient
	listAccountFn func(context.Context, apple.AccountSession) (apple.ListResult, apple.AccountSession, error)
}

func (c *w2bStage2Client) ListAccountAliases(ctx context.Context, s apple.AccountSession) (apple.ListResult, apple.AccountSession, error) {
	return c.listAccountFn(ctx, s)
}

type w2bStage2Repo struct {
	*fakeForwardingRepo
	accountSess domain.AppleWebSession
	savedAcct   *domain.AppleWebSession
}

func (r *w2bStage2Repo) GetAppleAccountSession(context.Context, int64) (domain.AppleWebSession, error) {
	return r.accountSess, nil
}

func (r *w2bStage2Repo) UpsertAppleAccountSession(_ context.Context, s domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.accountSess = s
	cp := s
	r.savedAcct = &cp
	return s, nil
}

func (r *w2bStage2Repo) DeleteAppleAccountSession(context.Context, int64) error { return nil }

func (r *w2bStage2Repo) CreateAliasWithPendingAPIKeyForChannel(context.Context, string, domain.AppleWebSession, domain.Alias, string) (domain.Alias, domain.AppleWebSession, error) {
	return domain.Alias{}, domain.AppleWebSession{}, nil
}

func (r *w2bStage2Repo) ConfirmPendingAutoAliasForChannel(context.Context, string, domain.AppleWebSession, int64) (domain.Alias, domain.AppleWebSession, error) {
	return domain.Alias{}, domain.AppleWebSession{}, nil
}

func (r *w2bStage2Repo) ListAliasesByAccount(context.Context, int64) ([]domain.Alias, error) {
	return nil, nil
}

func TestW2BStage2WebFallbackWithoutAccountOrThirdPartyEmail(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	const (
		thirdPartyAppleID = "owner@gmail.com"
		icloudForwardTo   = "mailbox@icloud.com"
	)
	webSess := apple.Session{
		AppleID: thirdPartyAppleID,
		DSID:    "987654",
		Region:  apple.RegionGlobal,
	}
	rawWebSess, err := json.Marshal(webSess)
	if err != nil {
		t.Fatal(err)
	}
	acctSess := apple.AccountSession{
		AppleID:         thirdPartyAppleID,
		Region:          apple.RegionGlobal,
		APIKey:          "api-key-1",
		SCNT:            "scnt-1",
		SessionID:       "sess-1",
		TrustToken:      "trust-1",
		AuthenticatedAt: now,
		ExpiresAt:       now.Add(time.Hour),
		UpdatedAt:       now,
		Cookies:         []apple.PersistentCookie{{Name: "myacinfo", Value: "tok", Domain: ".apple.com", Path: "/"}},
	}
	rawAcctSess, err := json.Marshal(apple.Session{
		AppleID: thirdPartyAppleID,
		Region:  apple.RegionGlobal,
		Account: &acctSess,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeEnv := func(listAccountErr error) (*Service, *w2bStage2Repo) {
		baseRepo := &fakeForwardingRepo{
			account: domain.Account{
				ID:          1,
				Email:       thirdPartyAppleID,
				MailboxType: domain.MailboxTypeICloud,
				Enabled:     true,
			},
			session: domain.AppleWebSession{
				AccountID:     1,
				AppleID:       thirdPartyAppleID,
				Region:        string(apple.RegionGlobal),
				Authenticated: true,
				Ciphertext:    string(rawWebSess),
			},
		}
		repo := &w2bStage2Repo{
			fakeForwardingRepo: baseRepo,
			accountSess: domain.AppleWebSession{
				AccountID:     1,
				AppleID:       thirdPartyAppleID,
				Region:        string(apple.RegionGlobal),
				Authenticated: true,
				Ciphertext:    string(rawAcctSess),
			},
		}
		webClient := &fakeForwardingWebClient{
			validateFn: func(_ context.Context, s apple.Session) (apple.Session, error) { return s, nil },
			listFn: func(_ context.Context, s apple.Session) (apple.ListResult, apple.Session, error) {
				return apple.ListResult{
					SelectedForwardTo: icloudForwardTo,
					ForwardToEmails:   []string{icloudForwardTo},
				}, s, nil
			},
		}
		client := &w2bStage2Client{
			fakeForwardingWebClient: webClient,
			listAccountFn: func(_ context.Context, _ apple.AccountSession) (apple.ListResult, apple.AccountSession, error) {
				return apple.ListResult{}, apple.AccountSession{}, listAccountErr
			},
		}
		svc, err := New(repo, plainSessionCipher{}, client, stubLocker{})
		if err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return now }
		return svc, repo
	}

	t.Run("third_party_email_412_falls_back_to_web_and_resolves_icloud_forward", func(t *testing.T) {
		svc, repo := makeEnv(&apple.Error{Kind: apple.ErrCreationNotAllowed, StatusCode: 412})
		run := &aliasCreationRun{
			s:                svc,
			appleCtx:         ctx,
			accountID:        1,
			channel:          "auto",
			requestedChannel: "auto",
			ops: autoCreateRepoOps{
				countEnabled: func(context.Context, int64) (int, error) { return 0, nil },
				getPending: func(context.Context, int64) (domain.PendingAliasAPIKey, error) {
					return domain.PendingAliasAPIKey{}, store.ErrNotFound
				},
			},
		}
		if err := run.loadAndValidateSession(ctx); err != nil {
			t.Fatalf("loadAndValidateSession failed on 412 fallback for third-party AppleID: %v", err)
		}
		if run.activeChannel != domain.AutoLoginChannelICloudWeb || run.accountOnly {
			t.Fatalf("expected icloud_web fallback, got activeChannel=%q accountOnly=%v", run.activeChannel, run.accountOnly)
		}
		if run.forwardTarget != icloudForwardTo {
			t.Fatalf("forwardTarget = %q, want %q", run.forwardTarget, icloudForwardTo)
		}
		if repo.savedAcct == nil {
			t.Fatal("expected apple_account checkpoint before fallback")
		}
	})

	t.Run("invalid_session_marks_refresh_rejected_and_falls_back", func(t *testing.T) {
		svc, repo := makeEnv(apple.ErrInvalidSession)
		run := &aliasCreationRun{
			s:                svc,
			appleCtx:         ctx,
			accountID:        1,
			channel:          "auto",
			requestedChannel: "auto",
			ops: autoCreateRepoOps{
				countEnabled: func(context.Context, int64) (int, error) { return 0, nil },
				getPending: func(context.Context, int64) (domain.PendingAliasAPIKey, error) {
					return domain.PendingAliasAPIKey{}, store.ErrNotFound
				},
			},
		}
		if err := run.loadAndValidateSession(ctx); err != nil {
			t.Fatalf("loadAndValidateSession failed on ErrInvalidSession fallback: %v", err)
		}
		if run.activeChannel != domain.AutoLoginChannelICloudWeb || run.accountOnly {
			t.Fatalf("expected icloud_web fallback, got activeChannel=%q accountOnly=%v", run.activeChannel, run.accountOnly)
		}
		if repo.savedAcct == nil {
			t.Fatal("expected RefreshRejected checkpoint to be saved")
		}
		var saved apple.Session
		if err := json.Unmarshal([]byte(repo.savedAcct.Ciphertext), &saved); err != nil {
			t.Fatalf("unmarshal saved account session: %v", err)
		}
		if saved.Account == nil || !saved.Account.RefreshRejected {
			t.Fatal("expected RefreshRejected=true after ErrInvalidSession")
		}
	})

	t.Run("prepareWebCreationFallback_skips_empty_forward_but_validates_explicit_target", func(t *testing.T) {
		svc, repo := makeEnv(apple.ErrInvalidSession)
		if _, _, err := svc.prepareWebCreationFallback(ctx, repo.account, "", false); err != nil {
			t.Fatalf("empty forwardTarget should defer forwarding check: %v", err)
		}
		if _, _, err := svc.prepareWebCreationFallback(ctx, repo.account, thirdPartyAppleID, false); !errors.Is(err, ErrAccountMismatch) {
			t.Fatalf("mismatched explicit forwardTarget err = %v, want ErrAccountMismatch", err)
		}
		if _, _, err := svc.prepareWebCreationFallback(ctx, repo.account, icloudForwardTo, false); err != nil {
			t.Fatalf("matching explicit forwardTarget failed: %v", err)
		}
	})
}

type zeroAlias26115Cipher struct{ plainSessionCipher }

func (zeroAlias26115Cipher) EncryptPendingAliasAPIKey(raw string) (string, error) {
	return "key:" + raw, nil
}

type zeroAlias26115Repo struct {
	*fakeForwardingRepo
	progress        store.MailSetupProgress
	finishedStatus  string
	accountSess     domain.AppleWebSession
	aliases         map[int64]domain.Alias
	nextAliasID     int64
	hasNative       bool
	hasAccountSess  bool
	hasWebSess      bool
	nativeSessState string
}

func (r *zeroAlias26115Repo) GetNativeSession(context.Context, int64) (domain.NativeSession, error) {
	if !r.hasNative {
		return domain.NativeSession{}, store.ErrNotFound
	}
	status := r.nativeSessState
	if status == "" {
		status = "authenticated"
	}
	return domain.NativeSession{AccountID: r.account.ID, Status: status, HasMMEToken: true}, nil
}

func (r *zeroAlias26115Repo) GetAppleAccountSession(context.Context, int64) (domain.AppleWebSession, error) {
	if !r.hasAccountSess {
		return domain.AppleWebSession{}, store.ErrNotFound
	}
	return r.accountSess, nil
}

func (r *zeroAlias26115Repo) UpsertAppleAccountSession(_ context.Context, s domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.accountSess = s
	r.hasAccountSess = true
	return s, nil
}

func (r *zeroAlias26115Repo) DeleteAppleAccountSession(context.Context, int64) error {
	r.hasAccountSess = false
	return nil
}

func (r *zeroAlias26115Repo) GetAppleWebSession(context.Context, int64) (domain.AppleWebSession, error) {
	if !r.hasWebSess {
		return domain.AppleWebSession{}, store.ErrNotFound
	}
	return r.session, nil
}

func (r *zeroAlias26115Repo) UpsertAppleWebSession(_ context.Context, s domain.AppleWebSession) (domain.AppleWebSession, error) {
	r.session = s
	r.hasWebSess = true
	return s, nil
}

func (r *zeroAlias26115Repo) GetMailSetupProgress(context.Context, domain.Account) (store.MailSetupProgress, error) {
	return r.progress, nil
}

func (r *zeroAlias26115Repo) FinishMailForwardIntent(_ context.Context, _ domain.Account, id, status string) (bool, error) {
	if r.progress.ForwardID != id {
		return false, nil
	}
	r.progress.ForwardStatus = status
	r.finishedStatus = status
	return true, nil
}

func (r *zeroAlias26115Repo) GetPendingAutoAliasConfirmation(context.Context, int64) (domain.PendingAliasAPIKey, error) {
	return domain.PendingAliasAPIKey{}, store.ErrNotFound
}

func (r *zeroAlias26115Repo) GetPendingAutoAliasConfirmationForChannel(context.Context, int64, string) (domain.PendingAliasAPIKey, error) {
	return domain.PendingAliasAPIKey{}, store.ErrNotFound
}

func (r *zeroAlias26115Repo) CountEnabledAliasesByAccount(context.Context, int64) (int, error) {
	return 0, nil
}

func (r *zeroAlias26115Repo) CountAliasCreationOccupancy(context.Context, int64) (int, error) {
	return 0, nil
}

func (r *zeroAlias26115Repo) CreateNativeAliasCandidate(_ context.Context, _ domain.Account, alias domain.Alias, _ string) (domain.Alias, error) {
	return r.createCandidate(alias), nil
}

func (r *zeroAlias26115Repo) ConfirmNativeAliasCandidate(_ context.Context, _ domain.Account, id int64) (domain.Alias, error) {
	return r.confirmCandidate(id), nil
}

func (r *zeroAlias26115Repo) CreateAliasWithPendingAPIKey(_ context.Context, sess domain.AppleWebSession, alias domain.Alias, _ string) (domain.Alias, domain.AppleWebSession, error) {
	return r.createCandidate(alias), sess, nil
}

func (r *zeroAlias26115Repo) ConfirmPendingAutoAlias(_ context.Context, sess domain.AppleWebSession, id int64) (domain.Alias, domain.AppleWebSession, error) {
	return r.confirmCandidate(id), sess, nil
}

func (r *zeroAlias26115Repo) CreateAliasWithPendingAPIKeyForChannel(_ context.Context, _ string, sess domain.AppleWebSession, alias domain.Alias, _ string) (domain.Alias, domain.AppleWebSession, error) {
	return r.createCandidate(alias), sess, nil
}

func (r *zeroAlias26115Repo) ConfirmPendingAutoAliasForChannel(_ context.Context, _ string, sess domain.AppleWebSession, id int64) (domain.Alias, domain.AppleWebSession, error) {
	return r.confirmCandidate(id), sess, nil
}

func (r *zeroAlias26115Repo) SaveAliasCreationCandidateDetail(context.Context, int64, int64, string, string) error {
	return nil
}

func (r *zeroAlias26115Repo) createCandidate(alias domain.Alias) domain.Alias {
	r.nextAliasID++
	alias.ID = r.nextAliasID
	alias.LastSyncError = domain.AppleAliasConfirmationPending
	if r.aliases == nil {
		r.aliases = make(map[int64]domain.Alias)
	}
	r.aliases[alias.ID] = alias
	return alias
}

func (r *zeroAlias26115Repo) confirmCandidate(id int64) domain.Alias {
	alias := r.aliases[id]
	alias.Enabled = true
	alias.LastSyncError = ""
	r.aliases[id] = alias
	return alias
}

type zeroAlias26115NativeBackend struct {
	*fakeNativeForwardingBackend
	generateFn     func(context.Context, int64) (apple.Alias, error)
	reserveFn      func(context.Context, int64, string, string, string) (apple.Alias, error)
	reconcileCalls int
	reconcileFn    func(context.Context, domain.Account) error
}

func (b *zeroAlias26115NativeBackend) NativeHMEGenerate(ctx context.Context, id int64) (apple.Alias, error) {
	return b.generateFn(ctx, id)
}

func (b *zeroAlias26115NativeBackend) NativeHMEReserve(ctx context.Context, id int64, address, label, note string) (apple.Alias, error) {
	return b.reserveFn(ctx, id, address, label, note)
}

func (b *zeroAlias26115NativeBackend) ReconcileFirstAliasForwarding(ctx context.Context, account domain.Account) error {
	b.reconcileCalls++
	if b.reconcileFn != nil {
		return b.reconcileFn(ctx, account)
	}
	return nil
}

type zeroAlias26115WebClient struct {
	*fakeForwardingWebClient
	accountClient
	createAliasFn        func(context.Context, apple.Session, string, string) (apple.Alias, apple.Session, error)
	listAccountAliasesFn func(context.Context, apple.AccountSession) (apple.ListResult, apple.AccountSession, error)
	createAccountAliasFn func(context.Context, apple.AccountSession, string, string) (apple.Alias, apple.AccountSession, error)
	getAccountAliasFn    func(context.Context, apple.AccountSession, apple.Alias) (apple.Alias, apple.AccountSession, error)
}

func (c *zeroAlias26115WebClient) CreateAlias(ctx context.Context, s apple.Session, label, note string) (apple.Alias, apple.Session, error) {
	return c.createAliasFn(ctx, s, label, note)
}

func (c *zeroAlias26115WebClient) ListAccountAliases(ctx context.Context, s apple.AccountSession) (apple.ListResult, apple.AccountSession, error) {
	return c.listAccountAliasesFn(ctx, s)
}

func (c *zeroAlias26115WebClient) CreateAccountAlias(ctx context.Context, s apple.AccountSession, label, note string) (apple.Alias, apple.AccountSession, error) {
	return c.createAccountAliasFn(ctx, s, label, note)
}

func (c *zeroAlias26115WebClient) GetAccountAlias(ctx context.Context, s apple.AccountSession, alias apple.Alias) (apple.Alias, apple.AccountSession, error) {
	return c.getAccountAliasFn(ctx, s, alias)
}

func TestZeroAliasCreationProceedsOn26115AndReconcilesForwarding(t *testing.T) {
	const (
		origEmail   = "owner@qq.com"
		icloudEmail = "owner@icloud.com"
		firstAlias  = "first-alias@icloud.com"
	)
	err26115 := &apple.Error{
		Kind:        apple.ErrService,
		Op:          "update Hide My Email forwarding target",
		StatusCode:  http.StatusOK,
		ServiceCode: "-26115",
	}

	t.Run("native_26115_creates_first_alias_promotes_intent_and_reconciles", func(t *testing.T) {
		ctx := context.Background()
		repo := &zeroAlias26115Repo{
			fakeForwardingRepo: &fakeForwardingRepo{
				account: domain.Account{
					ID:          5,
					Email:       origEmail,
					MailboxType: domain.MailboxTypeICloud,
					ReceiveMode: domain.ReceiveModeNative,
					Enabled:     true,
				},
			},
			hasNative: true,
			progress: store.MailSetupProgress{
				State:          "ready",
				CandidateEmail: icloudEmail,
				ForwardID:      "fwd-1",
				ForwardStatus:  "pending",
				TargetEmail:    icloudEmail,
			},
		}
		var (
			updateCalls []string
			reserved    bool
			selected    string
		)
		native := &zeroAlias26115NativeBackend{
			fakeNativeForwardingBackend: &fakeNativeForwardingBackend{
				listFn: func(context.Context, int64) (apple.ListResult, error) {
					res := apple.ListResult{
						SelectedForwardTo: selected,
						ForwardToEmails:   []string{origEmail, icloudEmail},
					}
					if reserved {
						fwd := origEmail
						if selected != "" {
							fwd = selected
						}
						res.Aliases = []apple.Alias{{
							HME:            firstAlias,
							AnonymousID:    "anon-1",
							ForwardToEmail: fwd,
							IsActive:       true,
						}}
					}
					return res, nil
				},
				updateFn: func(_ context.Context, _ int64, target string) error {
					updateCalls = append(updateCalls, target)
					if !reserved {
						return err26115
					}
					selected = target
					return nil
				},
			},
		}
		native.generateFn = func(context.Context, int64) (apple.Alias, error) {
			return apple.Alias{HME: firstAlias, AnonymousID: "anon-1", IsActive: true}, nil
		}
		native.reserveFn = func(context.Context, int64, string, string, string) (apple.Alias, error) {
			reserved = true
			return apple.Alias{HME: firstAlias, AnonymousID: "anon-1", ForwardToEmail: origEmail, IsActive: true}, nil
		}
		svc, err := New(repo, selfHealTestCipher{}, stubAppleClient{}, stubLocker{})
		if err != nil {
			t.Fatal(err)
		}
		svc.SetNativeHMEBackend(native)

		created, err := svc.ProbeAliasWithChannel(ctx, 5, "auto")
		if err != nil {
			t.Fatalf("native zero-alias -26115 failed: %v", err)
		}
		if !created.Enabled || created.Address != firstAlias {
			t.Fatalf("unexpected created alias: %+v", created)
		}
		if len(updateCalls) != 2 || updateCalls[0] != icloudEmail || updateCalls[1] != icloudEmail {
			t.Fatalf("expected pre-create (-26115) and post-create forwarding updates to %q, got %v", icloudEmail, updateCalls)
		}
		if repo.finishedStatus != "pending_first_alias" {
			t.Fatalf("expected pending intent promoted to pending_first_alias, got %q", repo.finishedStatus)
		}
		if native.reconcileCalls != 1 {
			t.Fatalf("expected ReconcileFirstAliasForwarding called once, got %d", native.reconcileCalls)
		}
		if !repo.hasSnap || repo.snapshot.SelectedForwardTo != icloudEmail {
			t.Fatalf("expected forwarding snapshot updated to %q, got %+v", icloudEmail, repo.snapshot)
		}
	})

	t.Run("web_26115_creates_first_alias_and_reconciles_and_rejects_foreign_target", func(t *testing.T) {
		ctx := context.Background()
		for _, tc := range []struct {
			name        string
			returnedFwd string
			wantErr     error
		}{
			{name: "defaults_to_original_then_reconciles", returnedFwd: origEmail},
			{name: "rejects_foreign_target", returnedFwd: "foreign@evil.example", wantErr: ErrAccountMismatch},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rawWebSess, err := json.Marshal(apple.Session{
					AppleID: origEmail,
					DSID:    "555111",
					Region:  apple.RegionGlobal,
				})
				if err != nil {
					t.Fatal(err)
				}
				repo := &zeroAlias26115Repo{
					fakeForwardingRepo: &fakeForwardingRepo{
						account: domain.Account{
							ID:          5,
							Email:       origEmail,
							MailboxType: domain.MailboxTypeICloud,
							Enabled:     true,
						},
						session: domain.AppleWebSession{
							AccountID:     5,
							AppleID:       origEmail,
							Region:        string(apple.RegionGlobal),
							Authenticated: true,
							Ciphertext:    string(rawWebSess),
						},
					},
					hasWebSess: true,
					progress: store.MailSetupProgress{
						State:          "ready",
						CandidateEmail: icloudEmail,
						ForwardID:      "fwd-web",
						ForwardStatus:  "pending",
						TargetEmail:    icloudEmail,
					},
				}
				var (
					reserved    bool
					selected    string
					updateCalls []string
				)
				client := &zeroAlias26115WebClient{
					fakeForwardingWebClient: &fakeForwardingWebClient{
						validateFn: func(_ context.Context, s apple.Session) (apple.Session, error) { return s, nil },
						listFn: func(_ context.Context, s apple.Session) (apple.ListResult, apple.Session, error) {
							res := apple.ListResult{
								SelectedForwardTo: selected,
								ForwardToEmails:   []string{origEmail, icloudEmail},
							}
							if reserved {
								res.Aliases = []apple.Alias{{
									HME:            firstAlias,
									AnonymousID:    "anon-web",
									ForwardToEmail: tc.returnedFwd,
									IsActive:       true,
								}}
							}
							return res, s, nil
						},
						updateFn: func(_ context.Context, s apple.Session, target string) (apple.Session, error) {
							updateCalls = append(updateCalls, target)
							if !reserved {
								return s, err26115
							}
							selected = target
							return s, nil
						},
					},
					createAliasFn: func(_ context.Context, s apple.Session, label, _ string) (apple.Alias, apple.Session, error) {
						reserved = true
						return apple.Alias{
							HME:            firstAlias,
							AnonymousID:    "anon-web",
							Label:          label,
							ForwardToEmail: tc.returnedFwd,
							IsActive:       true,
						}, s, nil
					},
				}
				svc, err := New(repo, zeroAlias26115Cipher{}, client, stubLocker{})
				if err != nil {
					t.Fatal(err)
				}
				created, err := svc.ProbeAliasWithChannel(ctx, 5, domain.AutoLoginChannelICloudWeb)
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("expected err=%v, got %v", tc.wantErr, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("web zero-alias -26115 failed: %v", err)
				}
				if !created.Enabled || created.Address != firstAlias {
					t.Fatalf("unexpected created alias: %+v", created)
				}
				if len(updateCalls) != 2 || updateCalls[0] != icloudEmail || updateCalls[1] != icloudEmail {
					t.Fatalf("expected pre- and post-create web UpdateForwardTo calls to %q, got %v", icloudEmail, updateCalls)
				}
				if !repo.hasSnap || repo.snapshot.SelectedForwardTo != icloudEmail {
					t.Fatalf("expected snapshot updated to %q, got %+v", icloudEmail, repo.snapshot)
				}
			})
		}
	})

	t.Run("apple_account_probe_auto_zero_alias_proceeds_without_selected_forward", func(t *testing.T) {
		ctx := context.Background()
		now := time.Now().UTC()
		acctSess := apple.AccountSession{
			AppleID:         origEmail,
			Region:          apple.RegionGlobal,
			APIKey:          "api-key",
			SCNT:            "scnt",
			SessionID:       "sid",
			TrustToken:      "trust",
			AuthenticatedAt: now,
			ExpiresAt:       now.Add(time.Hour),
			UpdatedAt:       now,
			Cookies:         []apple.PersistentCookie{{Name: "myacinfo", Value: "tok", Domain: ".apple.com", Path: "/"}},
		}
		rawAcctSess, err := json.Marshal(apple.Session{
			AppleID: origEmail,
			Region:  apple.RegionGlobal,
			Account: &acctSess,
		})
		if err != nil {
			t.Fatal(err)
		}
		repo := &zeroAlias26115Repo{
			fakeForwardingRepo: &fakeForwardingRepo{
				account: domain.Account{
					ID:          5,
					Email:       origEmail,
					MailboxType: domain.MailboxTypeICloud,
					Enabled:     true,
				},
			},
			hasAccountSess: true,
			accountSess: domain.AppleWebSession{
				AccountID:     5,
				AppleID:       origEmail,
				Region:        string(apple.RegionGlobal),
				Authenticated: true,
				Ciphertext:    string(rawAcctSess),
			},
		}
		client := &zeroAlias26115WebClient{
			fakeForwardingWebClient: &fakeForwardingWebClient{},
			listAccountAliasesFn: func(_ context.Context, s apple.AccountSession) (apple.ListResult, apple.AccountSession, error) {
				return apple.ListResult{
					SelectedForwardTo: "",
					ForwardToEmails:   []string{origEmail, icloudEmail},
				}, s, nil
			},
			createAccountAliasFn: func(_ context.Context, s apple.AccountSession, label, _ string) (apple.Alias, apple.AccountSession, error) {
				return apple.Alias{
					HME:            firstAlias,
					AnonymousID:    "anon-acct",
					Label:          label,
					Origin:         "APPLE_ACCOUNT",
					ForwardToEmail: origEmail,
					IsActive:       true,
				}, s, nil
			},
			getAccountAliasFn: func(_ context.Context, s apple.AccountSession, a apple.Alias) (apple.Alias, apple.AccountSession, error) {
				a.ForwardToEmail = origEmail
				a.IsActive = true
				return a, s, nil
			},
		}
		svc, err := New(repo, zeroAlias26115Cipher{}, client, stubLocker{})
		if err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return now }

		created, err := svc.ProbeAliasWithChannel(ctx, 5, "auto")
		if err != nil {
			t.Fatalf("apple_account zero-alias probe failed: %v", err)
		}
		if !created.Enabled || created.Address != firstAlias {
			t.Fatalf("unexpected created alias: %+v", created)
		}
	})
}
