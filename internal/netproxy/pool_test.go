package netproxy

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestProxyPoolSessions(t *testing.T) {
	parse := func(line string) Endpoint {
		t.Helper()
		e, err := ParsePoolEndpoint(line, "socks5")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	a := parse("user-region-HK-session-123-sessTime-180:secret@proxy.example.com:10000")
	b := parse("socks5://user-region-HK-session-124-sessTime-180:secret@proxy.example.com:10000")
	c := parse("user-region-HK-session-123-sessTime-180:newpass@proxy.example.com:10000")
	if a.String() != "socks5://proxy.example.com:10000" || strings.Contains(a.RouteIdentity(), "user") || a.RouteIdentity() == b.RouteIdentity() || a.RouteIdentity() != c.RouteIdentity() {
		t.Fatal("incorrect session isolation")
	}
	if parse("https://example.com:443").String() != "https://example.com:443" {
		t.Fatal("explicit protocol was lost")
	}
	for _, raw := range []string{"user-session-124-sessAuto-", "host:65536", "http://user@host:80", "ftp://example.com:10", "127.0.0.1:80"} {
		if _, err := ParsePoolEndpoint(raw, "socks5"); err == nil {
			t.Errorf("accepted invalid proxy %q", raw)
		}
	}
}

func TestOnlySavedAccountDialFailuresNotify(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + listener.Addr().String()
	listener.Close()
	ep, err := Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ParsePolicy("", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	SetAccountDialFailureHandler(func(id, revision int64, key string) {
		calls++
		if id != 7 || revision != 3 || key != ep.PoolKey() {
			t.Error("wrong route")
		}
	})
	defer SetAccountDialFailureHandler(nil)
	cfg := AccountConfig(endpoint, "", 7, 3)
	cfg.Policy = &policy
	dial := func(ctx context.Context, c Config) {
		t.Helper()
		if conn, err := c.DialContext(ctx, "tcp", "www.icloud.com:443"); err == nil {
			conn.Close()
			t.Fatal("expected dial failure")
		}
	}
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	dial(canceled, cfg)
	dial(ctx, cfg.ForProbe())
	blocked := cfg
	blocked.Policy = &Policy{}
	dial(ctx, blocked)
	chained := cfg
	chained.Upstream = endpoint
	dial(ctx, chained)
	if calls != 0 {
		t.Fatalf("unexpected reports: %d", calls)
	}
	dial(ctx, cfg)
	if calls != 1 {
		t.Fatalf("reports: %d", calls)
	}
}
