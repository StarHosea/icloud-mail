package hmesync

import (
	"context"
	"testing"

	"icloud-api/internal/apple"
	"icloud-api/internal/domain"
	"icloud-api/internal/netproxy"
)

type stubAccountProxyCipher struct {
	SessionCipher
	values map[string]string
}

func (s stubAccountProxyCipher) Decrypt(ciphertext string) (string, error) {
	return s.values[ciphertext], nil
}

func TestAccountProxyForAccountUsesDefaultEgressAndPrefersDedicated(t *testing.T) {
	prev := netproxy.DefaultEgress()
	prevPolicy := netproxy.DefaultPolicy()
	t.Cleanup(func() {
		netproxy.SetDefaultEgress(prev)
		netproxy.SetDefaultPolicy(prevPolicy)
	})
	netproxy.SetDefaultPolicy(netproxy.Policy{BlockPrivate: false})
	netproxy.SetDefaultEgress(netproxy.Config{
		Endpoint: "http://host.docker.internal:17902",
	})

	svc := &Service{
		cipher: stubAccountProxyCipher{
			values: map[string]string{
				"enc-dedicated": "socks5://203.0.113.55:1080",
			},
		},
	}

	// Account without dedicated proxy falls back to process-wide DefaultEgress.
	ctx, err := svc.accountProxyForAccount(context.Background(), domain.Account{
		ID:      10,
		Email:   "fallback@icloud.com",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("accountProxyForAccount fallback: %v", err)
	}
	got, ok := apple.ProxyConfigFromContext(ctx)
	if !ok || got.Endpoint != "http://host.docker.internal:17902" {
		t.Fatalf("expected default fallback proxy, got ok=%v cfg=%+v", ok, got)
	}

	// Account with dedicated proxy always overrides DefaultEgress.
	dedicatedCtx, err := svc.accountProxyForAccount(context.Background(), domain.Account{
		ID:      11,
		Email:   "dedicated@icloud.com",
		Enabled: true,
		Proxy: &domain.AccountProxyConfig{
			AccountID:          11,
			Enabled:            true,
			EndpointCiphertext: "enc-dedicated",
		},
	})
	if err != nil {
		t.Fatalf("accountProxyForAccount dedicated: %v", err)
	}
	dedicated, ok := apple.ProxyConfigFromContext(dedicatedCtx)
	if !ok || dedicated.Endpoint != "socks5://203.0.113.55:1080" {
		t.Fatalf("expected dedicated proxy override, got ok=%v cfg=%+v", ok, dedicated)
	}
}

func TestStoredProxyStatesNeverInheritDefault(t *testing.T) {
	prev := netproxy.DefaultEgress()
	t.Cleanup(func() { netproxy.SetDefaultEgress(prev) })
	netproxy.SetDefaultEgress(netproxy.Config{Endpoint: "http://proxy.example.com:8080"})
	svc := &Service{}
	account := domain.Account{ID: 10, Proxy: &domain.AccountProxyConfig{PoolMode: "auto"}}
	if _, err := svc.accountProxyForAccount(context.Background(), account); err == nil {
		t.Fatal("pending account connected")
	}
	account.Proxy = &domain.AccountProxyConfig{Revision: 1}
	ctx, err := svc.accountProxyForAccount(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := apple.ProxyConfigFromContext(ctx); ok {
		t.Fatal("direct account inherited fallback")
	}
}

func TestFailoverAccountProxyOnUpstreamFailure(t *testing.T) {
	netproxy.ResetAccountRouteOverrides()
	defer netproxy.ResetAccountRouteOverrides()

	var seen []struct {
		accountID int64
		revision  int64
		target    string
	}
	netproxy.SetAccountDialFailoverHandler(func(_ context.Context, accountID, revision int64, _ string, target string) (netproxy.Config, bool) {
		seen = append(seen, struct {
			accountID int64
			revision  int64
			target    string
		}{accountID: accountID, revision: revision, target: target})
		return netproxy.AccountConfig("socks5://203.0.113.99:1080", "", accountID, revision+1), true
	})
	defer netproxy.SetAccountDialFailoverHandler(nil)

	svc := &Service{
		cipher: stubAccountProxyCipher{
			values: map[string]string{
				"enc-p9": "socks5://203.0.113.9:1080",
			},
		},
	}

	if svc.failoverAccountProxyOnUpstreamFailure(context.Background(), domain.Account{ID: 17}, domain.AutoLoginChannelAppleAccount) {
		t.Fatal("expected false when account has no proxy configured")
	}

	account := domain.Account{
		ID: 17,
		Proxy: &domain.AccountProxyConfig{
			AccountID:          17,
			Enabled:            true,
			Revision:           3,
			EndpointCiphertext: "enc-p9",
		},
	}
	if !svc.failoverAccountProxyOnUpstreamFailure(context.Background(), account, domain.AutoLoginChannelAppleAccount) {
		t.Fatal("expected failover to return true for apple_account")
	}
	netproxy.ClearAccountRouteOverride(17)
	if !svc.failoverAccountProxyOnUpstreamFailure(context.Background(), account, domain.AutoLoginChannelICloudWeb) {
		t.Fatal("expected failover to return true for icloud_web")
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 failover calls, got %+v", seen)
	}
	if seen[0].accountID != 17 || seen[0].revision != 3 || seen[0].target != "account.apple.com:443" {
		t.Fatalf("unexpected first failover call: %+v", seen[0])
	}
	if seen[1].accountID != 17 || seen[1].revision != 3 || seen[1].target != "idmsa.apple.com:443" {
		t.Fatalf("unexpected second failover call: %+v", seen[1])
	}
}
