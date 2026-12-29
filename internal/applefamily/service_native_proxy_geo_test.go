package applefamily

import (
	"context"
	"errors"
	"testing"

	"icloud-api/internal/config"
	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
)

func TestNativeEgressRefreshesMissingProxyProfileForManualWrites(t *testing.T) {
	for _, tc := range []struct {
		name         string
		background   bool
		readOnly     bool
		defaultProxy bool
		staleRoute   bool
		existing     bool
		panicStop    bool
		probeFails   bool
		cancelProbe  bool
		country      string
		org          string
		wantErr      error
		wantCalls    int
	}{
		{name: "missing_profile", wantCalls: 1},
		{name: "default_proxy", defaultProxy: true, wantCalls: 1},
		{name: "changed_proxy", staleRoute: true, wantCalls: 1},
		{name: "background_stays_blocked", background: true, wantErr: ErrProxyGeoNotReady},
		{name: "read_only_needs_no_probe", readOnly: true},
		{name: "failed_probe_stays_blocked", probeFails: true, wantErr: ErrProxyGeoNotReady, wantCalls: 1},
		{name: "canceled_probe", cancelProbe: true, wantErr: context.Canceled, wantCalls: 1},
		{name: "cross_region_stays_blocked", country: "CN", wantErr: ErrCrossRegionSensitiveBlocked, wantCalls: 1},
		{name: "datacenter_stays_blocked", org: "Amazon AWS", wantErr: ErrDatacenterSensitiveBlocked, wantCalls: 1},
		{name: "current_profile_needs_no_probe", existing: true},
		{name: "known_cross_region_is_not_retried", existing: true, country: "CN", wantErr: ErrCrossRegionSensitiveBlocked},
		{name: "known_datacenter_is_not_retried", existing: true, org: "Amazon AWS", wantErr: ErrDatacenterSensitiveBlocked},
		{name: "panic_stop_never_probes", panicStop: true, wantErr: ErrAntiBanPanicStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newRefinementAntiBanRepo()
			cipher := newRefinementCipher(t)
			svc := New(repo, cipher, config.Config{}, nil)
			defer svc.Close()
			proxy := netproxy.Config{Endpoint: "http://127.0.0.1:18080"}
			ciphertext, err := cipher.EncryptAccountProxyValue(71, "endpoint", proxy.Endpoint)
			if err != nil {
				t.Fatal(err)
			}
			account := domain.Account{ID: 71, Email: "organizer@example.com", Enabled: true,
				Proxy: &domain.AccountProxyConfig{AccountID: 71, Enabled: true, EndpointCiphertext: ciphertext, Revision: 9}}
			if tc.defaultProxy {
				previous := netproxy.DefaultEgress()
				netproxy.SetDefaultEgress(proxy)
				defer netproxy.SetDefaultEgress(previous)
				account.Proxy = nil
			}
			repo.accounts[account.ID] = account
			repo.autoLoginCfg[account.ID] = domain.AccountAutoLoginConfig{AccountID: account.ID, Region: "global"}
			policy := domain.DefaultAntiBanPolicy()
			policy.BlockCrossRegionSensitive, policy.BlockDatacenterSensitive = true, true
			policy.PanicStop = tc.panicStop
			if _, err := svc.UpdateAntiBanPolicy(context.Background(), policy, "test"); err != nil {
				t.Fatal(err)
			}
			country, org := tc.country, tc.org
			if country == "" {
				country = "US"
			}
			if org == "" {
				org = "Comcast"
			}
			if tc.existing || tc.staleRoute {
				identity, err := accountEgressIdentity(proxy)
				if err != nil {
					t.Fatal(err)
				}
				profile := domain.ProxyEgressProfile{AccountID: account.ID, RouteFingerprint: identity.Fingerprint(),
					CountryCode: country, ASOrg: org, IPType: classifyProxyIPType(org, "", ""), ProbedAt: svc.clock()}
				profile.MatchStatus, profile.MatchDetail = reconcileProxyEgressProfile(profile, "global", "")
				if tc.staleRoute {
					profile.RouteFingerprint = "egress:previous-proxy"
				}
				repo.profiles[account.ID] = profile
			}
			ctx, cancel := context.WithCancel(netproxy.WithManualEgress(context.Background()))
			defer cancel()
			if tc.background {
				ctx = netproxy.WithoutManualEgress(ctx)
			}
			calls := 0
			svc.SetProxyGeoProbeHooks([]string{"https://geo.test/"}, func(_ context.Context, got netproxy.Config, _ string) (int, []byte, error) {
				calls++
				if !sameProxyGeoConfig(got, proxy) {
					t.Fatal("probe must use the account's current saved route")
				}
				if tc.cancelProbe {
					cancel()
					return 0, nil, context.Canceled
				}
				if tc.probeFails {
					return 503, nil, nil
				}
				return 200, []byte(`{"ip":"203.0.113.71","country_code":"` + country + `","connection":{"org":"` + org + `"}}`), nil
			})
			_, finish, err := svc.guardAccountEgressWithMode(ctx, account.ID, !tc.readOnly)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("guard error = %v, want %v", err, tc.wantErr)
			}
			if finish != nil {
				defer finish(nil)
			} else if err == nil {
				t.Fatal("successful guard must grant an egress permit")
			}
			if calls != tc.wantCalls {
				t.Fatalf("probe calls = %d, want %d", calls, tc.wantCalls)
			}
			if err == nil && !tc.readOnly {
				if err := svc.CheckAntiBanGuard(ctx, account, true); err != nil {
					t.Fatalf("persisted profile must pass policy: %v", err)
				}
			}
		})
	}
}
