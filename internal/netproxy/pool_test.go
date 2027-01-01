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

func TestAccountDialFailoverSwitchesAndRetries(t *testing.T) {
	// Dead proxy listeners (closed immediately so dials fail fast)
	dead1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead1URL := "http://" + dead1.Addr().String()
	dead1.Close()

	dead2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead2URL := "http://" + dead2.Addr().String()
	dead2.Close()

	// Healthy HTTP CONNECT proxy that accepts CONNECT and echoes back "ok"
	healthyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer healthyLn.Close()
	healthyURL := "http://" + healthyLn.Addr().String()
	go func() {
		for {
			c, acceptErr := healthyLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			}(c)
		}
	}()

	policy, err := ParsePolicy("", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ResetAccountRouteOverrides()
	defer ResetAccountRouteOverrides()

	var attempts []int64
	SetAccountDialFailoverHandler(func(_ context.Context, accountID, revision int64, _ string, target string) (Config, bool) {
		if accountID != 17 || target != "setup.icloud.com.cn:443" {
			t.Errorf("unexpected failover args: acct=%d target=%q", accountID, target)
			return Config{}, false
		}
		attempts = append(attempts, revision)
		switch revision {
		case 1:
			return AccountConfig(dead2URL, "", accountID, 2), true
		case 2:
			return AccountConfig(healthyURL, "", accountID, 3), true
		default:
			return Config{}, false
		}
	})
	defer SetAccountDialFailoverHandler(nil)

	cfg := AccountConfig(dead1URL, "", 17, 1)
	cfg.Policy = &policy
	conn, err := cfg.DialContext(context.Background(), "tcp", "setup.icloud.com.cn:443")
	if err != nil {
		t.Fatalf("expected failover to reach healthy proxy, got err=%v", err)
	}
	conn.Close()
	if len(attempts) != 2 || attempts[0] != 1 || attempts[1] != 2 {
		t.Fatalf("unexpected failover sequence: %v", attempts)
	}

	// Subsequent call using original stale Config must reuse healthy override without calling failover.
	conn2, err := cfg.DialContext(context.Background(), "tcp", "setup.icloud.com.cn:443")
	if err != nil {
		t.Fatalf("expected cached route override to succeed, got err=%v", err)
	}
	conn2.Close()
	if len(attempts) != 2 {
		t.Fatalf("override should prevent re-dialing dead proxy, attempts=%v", attempts)
	}

	ClearAccountRouteOverride(17)
	if _, err := cfg.DialContext(context.Background(), "tcp", "setup.icloud.com.cn:443"); err != nil {
		t.Fatalf("expected failover after clear override to succeed, got err=%v", err)
	}
}
