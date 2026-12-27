package applenative

import (
	"context"
	"errors"
	"icloud-api/internal/domain"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHMEReplyOnlySettings(t *testing.T) {
	const reply = "https://p01-maildomainws.icloud.com.cn/v1/hme/mail/getReplyTo"
	calls := 0
	client := NewHMEClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/setup/get_account_settings" {
			t.Fatalf("unexpected request to %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"com.apple.Dataclass.PremiumMailSettings":{"customDomainEnabled":true,"hmeGetReplyToAddress":"` + reply + `"}}`))}, nil
	}), time.Second, domain.NativeSessionSecrets{DSID: "12345", ADSID: "123", MMEAuthToken: "test"}, nil)
	defer client.Close()
	_, err := client.ListAliases(context.Background())
	if !errors.Is(err, ErrNativeHMEUnavailable) || calls != 1 || !client.ServiceUnavailable() || client.ServiceDataURLs()["nativeHMEReplyOnly"] != "1" {
		t.Fatalf("err=%v calls=%d replyOnly=%v", err, calls, client.ServiceDataURLs()["nativeHMEReplyOnly"])
	}
}

func TestHMESettingsPreferValidDirectory(t *testing.T) {
	const valid = "https://p02-maildomainws.icloud.com"
	settings := nativeSettingsCache(map[string]any{
		"premiumMailSettingsURL": "https://untrusted.invalid",
		"com.apple.Dataclass.PremiumMailSettings": map[string]any{
			"hmeGetReplyToAddress": valid + "/v1/hme/mail/getReplyTo",
			"url":                  "https://$partition.icloud.com",
			"serviceURL":           valid,
		},
	})
	if settings["premiumMailSettingsURL"] != valid || settings["nativeHMEReplyOnly"] != "" {
		t.Fatal("an invalid hint shadowed the advertised directory")
	}
}
