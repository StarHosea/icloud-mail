package netproxy

import (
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
