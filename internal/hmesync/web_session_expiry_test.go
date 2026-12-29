package hmesync

import (
	"context"
	"errors"
	"testing"
	"time"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/secure"
)

func TestWebExpiryConsistentWithCreationAndConnection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	repo := newTrackC3Repo()
	acc := domain.Account{ID: 1, Email: "web@icloud.com", Enabled: true, MailboxType: domain.MailboxTypeICloud}
	repo.accounts[1] = acc
	svc, err := New(repo, plainSessionCipher{}, stubAppleClient{}, stubLocker{}, func(s *Service) { s.now = func() time.Time { return now } })
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	for _, tc := range []struct {
		name    string
		session apple.Session
		state   string
		want    string
	}{
		{"missing DSID", apple.Session{}, "", StatusExpired},
		{"challenge", apple.Session{DSID: "1", HSAChallengeRequired: true}, "", StatusExpired},
		{"expired token", apple.Session{DSID: "1", Cookies: []apple.PersistentCookie{{Name: "X-APPLE-WEBAUTH-TOKEN", Domain: ".icloud.com", Value: "test", Expires: now}}}, "", StatusExpired},
		{"revoked", apple.Session{DSID: "1"}, "revoked", StatusExpired},
		{"independent Web", apple.Session{DSID: "1"}, "login_required", StatusAuthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.session.AppleID, tc.session.Region = acc.Email, apple.RegionGlobal
			repo.webSess[1] = domain.AppleWebSession{AccountID: 1, AppleID: acc.Email, Region: string(apple.RegionGlobal), Authenticated: true, RefreshState: tc.state, Ciphertext: encodeTrackC3WebSession(t, tc.session)}
			info, err := svc.GetSession(ctx, 1)
			if err != nil || info.Status != tc.want {
				t.Fatalf("session %+v, %v", info, err)
			}
			ready := tc.want == StatusAuthenticated
			channels, err := svc.CreationChannelAvailability(ctx, 1)
			if err != nil || channels.ICloudWeb != ready {
				t.Fatalf("creation %+v, %v", channels, err)
			}
			conn, err := svc.GetHMEConnection(ctx, 1)
			if err != nil || conn.Channels.ICloudWeb.Status != tc.want || conn.Operations.Create != ready {
				t.Fatalf("connection %+v, %v", conn, err)
			}
		})
	}
}

func TestWorkingWebChannelRecoversAfterDemandTTL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	old := now.Add(-channelDemandTTL - time.Minute)
	const ch = domain.AutoLoginChannelICloudWeb
	repo := newTrackC3Repo()
	repo.accounts[1] = domain.Account{ID: 1, Email: "worker@icloud.com", Enabled: true, MailboxType: domain.MailboxTypeICloud, ReceiveMode: domain.ReceiveModeNative}
	repo.nativeSessions[1] = domain.NativeSession{AccountID: 1, Status: "authenticated"}
	repo.schedules[1] = domain.AliasCreationSchedule{AccountID: 1, Enabled: true}
	cfg := domain.AccountAutoLoginConfig{AccountID: 1, Enabled: true, Revision: 1, CredentialsCiphertext: "enc", CodeSource: domain.AutoLoginCodeSourceURL}
	repo.autoCfgs[1] = cfg
	state := domain.AccountAutoLoginState{AccountID: 1, Channel: ch, ConfigRevision: 1, Status: "idle", DemandedAt: &old}
	repo.autoStates[1] = map[string]domain.AccountAutoLoginState{ch: state}
	repo.webSess[1] = domain.AppleWebSession{AccountID: 1, AppleID: repo.accounts[1].Email, Region: string(apple.RegionGlobal), RefreshState: StatusExpired, LastValidatedAt: &old, Ciphertext: encodeTrackC3WebSession(t, apple.Session{AppleID: repo.accounts[1].Email, Region: apple.RegionGlobal})}
	svc, err := New(repo, stubAutoLoginCipher{creds: secure.AccountAutoLoginCredentials{Password: "test", CodeURL: "https://code.example.com/c"}}, stubAppleClient{}, stubLocker{}, func(s *Service) {
		s.now = func() time.Time { return now }
		s.nativeHME = &trackC3NativeBackend{available: true, omitted: true}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if !svc.automaticChannelDue(ctx, cfg, ch) {
		t.Fatal("native sign-in hid the expired working Web session")
	}
	info, err := svc.GetHMEConnection(ctx, 1)
	if err != nil || info.Channels.ICloudWeb.Status != StatusExpired {
		t.Fatalf("old demand must not report connecting: %+v, %v", info, err)
	}
	retry := now.Add(time.Minute)
	state.Status, state.NextAttemptAt = "retry_wait", &retry
	repo.autoStates[1][ch] = state
	if svc.automaticChannelDue(ctx, cfg, ch) {
		t.Fatal("recovery bypassed backoff")
	}
	now = retry
	if !svc.automaticChannelDue(ctx, cfg, ch) {
		t.Fatal("recovery did not resume after backoff")
	}
	delete(repo.schedules, 1)
	if svc.automaticChannelDue(ctx, cfg, ch) {
		t.Fatal("idle standby must stay silent")
	}
}

func TestWebKeepaliveDoesNotPublishInvalidValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		validationErr error
		wantExpired   bool
	}{
		{"success without DSID", nil, true},
		{"transient outage", errors.New("network error"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newTrackC3Repo()
			acc := domain.Account{ID: 1, Email: "web@icloud.com", Enabled: true, ReceiveMode: domain.ReceiveModeWebmail}
			repo.accounts[1] = acc
			old := now.Add(-48 * time.Hour)
			web := apple.Session{AppleID: acc.Email, Region: apple.RegionGlobal, DSID: "1", SessionToken: "not-reusable", Cookies: []apple.PersistentCookie{{Name: "test", Value: "private"}}}
			repo.webSess[1] = domain.AppleWebSession{AccountID: 1, AppleID: acc.Email, Region: string(apple.RegionGlobal), Authenticated: true, LastValidatedAt: &old, Ciphertext: encodeTrackC3WebSession(t, web)}
			client := &trackC3AppleClient{validateFn: func(_ context.Context, s apple.Session) (apple.Session, error) {
				s.DSID = ""
				return s, tc.validationErr
			}}
			svc, err := New(repo, plainSessionCipher{}, client, stubLocker{}, func(s *Service) { s.now = func() time.Time { return now } })
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			err = svc.keepAliveICloudWebSession(ctx, 1, nil)
			if (err != nil) != (tc.validationErr != nil) {
				t.Fatalf("keepalive: %v", err)
			}
			row := repo.webSess[1]
			if row.Authenticated == tc.wantExpired || row.LastValidatedAt == nil || !row.LastValidatedAt.Equal(old) {
				t.Fatalf("incorrect checkpoint, authenticated=%t", row.Authenticated)
			}
			if tc.wantExpired {
				clean, err := svc.decryptSessionForChannel(ctx, row, LocalCodePurposeICloudWeb)
				if err != nil || clean.SessionToken != "" || len(clean.Cookies) != 0 || row.RefreshState != StatusExpired {
					t.Fatal("failed to sanitize rejected session")
				}
				if len(svc.takeAutomaticLoginEvents()) == 0 {
					t.Fatal("missing wakeup")
				}
			} else if len(svc.takeAutomaticLoginEvents()) != 0 {
				t.Fatal("transient failure woke login")
			}
		})
	}
}

func TestWebExpiryPreservesIndependentAccountCheckpoint(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	repo := newTrackC3Repo()
	const email = "worker@icloud.com"
	repo.accounts[1] = domain.Account{ID: 1, Email: email, Enabled: true}
	svc, err := New(repo, plainSessionCipher{}, stubAppleClient{}, stubLocker{}, func(s *Service) { s.now = func() time.Time { return now } })
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	older, newer := now.Add(-time.Hour), now.Add(-time.Minute)
	managed := apple.AccountSession{AppleID: email, Region: apple.RegionGlobal, APIKey: "key", AuthenticatedAt: older, UpdatedAt: older}
	web := apple.Session{AppleID: email, Region: apple.RegionGlobal, DSID: "1", Account: &managed}
	for _, tc := range []struct{ at, want time.Time }{{older, older}, {newer, newer}, {older, newer}} {
		managed.RefreshedAt, managed.UpdatedAt = tc.at, tc.at
		repo.webSess[1] = domain.AppleWebSession{AccountID: 1, AppleID: email, Region: "global", Authenticated: true, Ciphertext: encodeTrackC3WebSession(t, web)}
		if err := svc.expireWebSessionPreservingTrust(ctx, 1); err != nil {
			t.Fatal(err)
		}
		saved := repo.accountSess[1]
		if !saved.Authenticated || saved.LastValidatedAt == nil || !saved.LastValidatedAt.Equal(tc.want) {
			t.Fatalf("incorrect Account checkpoint after Web expiry: %v", saved.LastValidatedAt)
		}
	}
}
