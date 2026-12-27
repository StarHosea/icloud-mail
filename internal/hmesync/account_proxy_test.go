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
