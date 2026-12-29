package applefamily

import (
	"context"
	"errors"
	"testing"
	"time"

	"icloud-api/internal/config"
	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
	"icloud-api/internal/store"
)

var errOnboardDeviceSetupReached = errors.New("test device setup reached")

type onboardProxyTestRepo struct {
	*liveDTestRepo
	proxyEgressProfileRepository
	assigned       domain.AccountProxyConfig
	deviceReads    int
	autoAllocation bool
}

func (r *onboardProxyTestRepo) CreateAccount(ctx context.Context, account domain.Account) (domain.Account, error) {
	r.autoAllocation = account.Proxy.AwaitingProxy()
	account.Proxy = &r.assigned
	return r.liveDTestRepo.CreateAccount(ctx, account)
}

func (r *onboardProxyTestRepo) GetNativeDevice(context.Context, int64) (domain.NativeDevice, error) {
	r.deviceReads++
	// Stop before device provisioning or Apple traffic. Reaching this point
	// proves the real onboarding entry passed its proxy preflight.
	return domain.NativeDevice{}, errOnboardDeviceSetupReached
}

func TestStartDeviceOnboardProbesAllocatedProxyBeforeDeviceSetup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		resume     bool
		role       string
		country    string
		org        string
		probeFails bool
		wantErr    error
	}{
		{name: "new_member", role: domain.AccountRoleMember, country: "US", org: "Comcast", wantErr: errOnboardDeviceSetupReached},
		{name: "new_primary", role: domain.AccountRolePrimary, country: "US", org: "Comcast", wantErr: errOnboardDeviceSetupReached},
		{name: "resume_member", resume: true, role: domain.AccountRoleMember, country: "US", org: "Comcast", wantErr: errOnboardDeviceSetupReached},
		{name: "probe_unavailable", role: domain.AccountRoleMember, probeFails: true, wantErr: ErrProxyGeoNotReady},
		{name: "cross_region", role: domain.AccountRoleMember, country: "CN", org: "Comcast", wantErr: ErrCrossRegionSensitiveBlocked},
		{name: "datacenter", role: domain.AccountRoleMember, country: "US", org: "Amazon AWS", wantErr: ErrDatacenterSensitiveBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
			cipher := newRefinementCipher(t)
			const endpoint = "http://127.0.0.1:18080"
			ciphertext, err := cipher.EncryptAccountProxyValue(101, "endpoint", endpoint)
			if err != nil {
				t.Fatal(err)
			}
			repo := &onboardProxyTestRepo{
				liveDTestRepo:                newLiveDTestRepo(func() time.Time { return now }),
				proxyEgressProfileRepository: newFakePhase2Repo(),
				assigned:                     domain.AccountProxyConfig{AccountID: 101, Enabled: true, EndpointCiphertext: ciphertext, Revision: 1},
			}
			svc := New(repo, cipher, config.Config{AnisetteServers: []string{"https://anisette.example.com"}}, stubHeadersProvider{})
			svc.now = func() time.Time { return now }
			defer svc.Close()
			policy := domain.DefaultAntiBanPolicy()
			policy.BlockCrossRegionSensitive, policy.BlockDatacenterSensitive = true, true
			if _, err := svc.UpdateAntiBanPolicy(context.Background(), policy, "test"); err != nil {
				t.Fatal(err)
			}
			calls := 0
			svc.SetProxyGeoProbeHooks([]string{"https://geo.test/"}, func(_ context.Context, proxy netproxy.Config, _ string) (int, []byte, error) {
				calls++
				if proxy.Endpoint != endpoint {
					t.Fatal("must probe the allocated saved proxy")
				}
				if tc.probeFails {
					return 503, nil, nil
				}
				return 200, []byte(`{"ip":"203.0.113.71","country_code":"` + tc.country + `","connection":{"org":"` + tc.org + `"}}`), nil
			})
			input := DeviceOnboardInput{AccountRole: tc.role, AppleLoginID: "onboard@example.com", Password: []byte("test-password"),
				DeviceName: "Work MacBook Pro", Region: "global", EnableAutoLogin: true, Proxy: &domain.AccountProxyConfig{PoolMode: "auto"}}
			ctx := netproxy.WithManualEgress(context.Background())
			if tc.resume {
				account, err := repo.CreateAccount(ctx, domain.Account{Email: input.AppleLoginID, AppleLoginID: input.AppleLoginID, Enabled: true,
					AccountRole: tc.role, Proxy: input.Proxy, AutoLogin: &domain.AccountAutoLoginConfig{Region: "global"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := repo.CreateDeviceGeneration(ctx, store.DeviceGeneration{AccountID: account.ID, Status: "candidate"}); err != nil {
					t.Fatal(err)
				}
			}
			result, err := svc.StartDeviceOnboard(ctx, 1, input)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("onboarding error = %v, want %v", err, tc.wantErr)
			}
			if calls != 1 || !repo.autoAllocation {
				t.Fatalf("automatic proxy must be probed once: calls=%d auto=%v", calls, repo.autoAllocation)
			}
			if errors.Is(err, errOnboardDeviceSetupReached) {
				if repo.deviceReads == 0 {
					t.Fatal("onboarding did not progress to device setup")
				}
				if err := svc.CheckAntiBanGuard(ctx, result.Account, true); err != nil {
					t.Fatalf("saved profile must pass subsequent APS/login guards: %v", err)
				}
			} else if repo.deviceReads != 0 {
				t.Fatal("proxy rejection must stop before device setup")
			}
		})
	}
}
