package httpserver

import (
	"encoding/json"
	"testing"

	"icloud-api/internal/domain"
)

func TestAccountProxyAllocationIntent(t *testing.T) {
	s := &Server{}
	pending := domain.Account{ID: 9, Proxy: &domain.AccountProxyConfig{PoolMode: "auto"}}
	bound := domain.Account{ID: 8, Proxy: &domain.AccountProxyConfig{Enabled: true, Revision: 1, EndpointCiphertext: "saved"}}
	for _, tc := range []struct {
		raw  string
		prev domain.Account
		want string
	}{
		{"{}", domain.Account{}, "auto"},
		{"null", domain.Account{}, "auto"},
		{`{"pool_mode":"prefer"}`, domain.Account{}, "auto"},
		{`{"pool_mode":"auto"}`, bound, "auto"},
		{`{"enabled":false}`, pending, "direct"},
		{`{"enabled":false}`, bound, "direct"},
		{`{"pool_mode":"auto","enabled":false}`, bound, "invalid"},
		{"null", bound, "keep"},
		{"null", pending, "auto"},
	} {
		var input *adminAPIProxyInput
		if err := json.Unmarshal([]byte(tc.raw), &input); err != nil {
			t.Fatal(err)
		}
		cfg, msg, err := s.prepareAccountProxy(input, tc.prev)
		if err != nil {
			t.Fatal(err)
		}
		got := "invalid"
		switch {
		case msg != "":
		case cfg == nil:
			got = "keep"
		case cfg.AwaitingProxy():
			got = cfg.PoolMode
		case !cfg.Enabled:
			got = "direct"
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.raw, got, tc.want)
		}
	}
	if !adminAPIAccountProxyFromDomain(pending).Pending {
		t.Fatal("pending state missing")
	}
}
