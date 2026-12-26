package netproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// PoolKey identifies a subscription slot independently of its password.
// Different sticky sessions can share the same proxy host and port.
func (e Endpoint) PoolKey() string {
	sum := sha256.Sum256([]byte(strings.ToLower(e.String()) + "\x00" + e.username))
	return hex.EncodeToString(sum[:])
}

// RouteIdentity preserves shared gateway limits for ordinary credentials.
// A provider's explicit sticky-session selector is part of the route.
func (e Endpoint) RouteIdentity() string {
	_, suffix, ok := strings.Cut(strings.ToLower(e.username), "-session-")
	if !ok || strings.HasPrefix(suffix, "-") || suffix == "" {
		return e.String()
	}
	return e.String() + "#" + e.PoolKey()
}

func ParsePoolEndpoint(raw, protocol string) (Endpoint, error) {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol != "socks5" && protocol != "https" && protocol != "http" {
		return Endpoint{}, errors.New("invalid proxy protocol")
	}
	raw = strings.TrimSpace(raw)
	if len(raw) > 2048 {
		return Endpoint{}, errors.New("proxy endpoint too long")
	}
	e, err := Parse(raw)
	if err != nil {
		return Endpoint{}, err
	}
	if !strings.Contains(raw, "://") {
		e.scheme = protocol
	}
	if err := DefaultPolicy().CheckEndpoint(e.URL().String()); err != nil {
		return Endpoint{}, err
	}
	return e, nil
}
