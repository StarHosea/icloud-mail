package applenative

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDelegateFreshHeadersAcrossPartitions(t *testing.T) {
	for _, mode := range []string{"v1", "v2", "prefpane"} {
		t.Run(mode, func(t *testing.T) {
			minted, calls := 0, 0
			input := DelegateV2Input{
				Email: "user@example.com", AltDSID: "1", PET: "pet", Region: "global",
				Headers: map[string]string{"X-Apple-I-MD": "stale", "x-apple-md": "stale-alias", "X-Mme-Device-Id": "device"},
				HeaderSource: func(context.Context) (map[string]string, error) {
					minted++
					return map[string]string{"x-apple-i-md": fmt.Sprintf("otp-%d", minted)}, nil
				},
				Transport: nacDelegateTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					want := fmt.Sprintf("otp-%d", calls)
					if r.Header.Get("X-Apple-I-MD") != want || r.Header.Get("X-Apple-MD") != want || r.Header.Get("X-Mme-Device-Id") != "device" {
						t.Fatalf("attempt %d did not receive fresh OTP aliases and stable device identity", calls)
					}
					status, body := http.StatusUnauthorized, "unauthorized"
					if calls == 2 {
						status = http.StatusOK
						body = `<plist version="1.0"><dict><key>dsid</key><string>123</string><key>delegates</key><dict><key>com.apple.mobileme</key><dict><key>service-data</key><dict><key>tokens</key><dict><key>mmeAuthToken</key><string>test-mme</string></dict></dict></dict></dict></dict></plist>`
					}
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
				}),
			}
			var tokens DelegateTokens
			var err error
			switch mode {
			case "v1":
				tokens, err = LoginDelegatesWithRegion(t.Context(), input.Transport, 0, input.Region, input.Headers, input.Email, input.AltDSID, input.PET, input.HeaderSource)
			case "v2":
				tokens, err = LoginDelegatesV2(t.Context(), input)
			case "prefpane":
				tokens, err = LoginDelegatesPrefpane(t.Context(), input)
			}
			if err != nil || tokens.MMEAuthToken != "test-mme" || calls != 2 || minted != 2 {
				t.Fatalf("exchange failed: err=%v calls=%d minted=%d", err, calls, minted)
			}
		})
	}
}

func TestNativeTermsFreshHeadersForPrepareAndAccept(t *testing.T) {
	minted, calls := 0, 0
	input := NativeAccountTermsInput{
		AppleID: "user@example.com", ADSID: "1", PET: "pet", Region: "global",
		Headers: map[string]string{"X-Apple-I-MD": "stale", "X-Apple-MD": "stale-alias"},
		HeaderSource: func(context.Context) (map[string]string, error) {
			minted++
			return map[string]string{"X-Apple-I-MD": fmt.Sprintf("otp-%d", minted)}, nil
		},
		Transport: nacDelegateTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			want := fmt.Sprintf("otp-%d", calls)
			if r.Header.Get("X-Apple-I-MD") != want || r.Header.Get("X-Apple-MD") != want {
				t.Fatalf("terms request %d reused stale OTP", calls)
			}
			status, body := http.StatusOK, `<input name="setuptoken_field" value="test-setup">`
			if calls == 1 {
				status, body = http.StatusUnauthorized, "unauthorized"
			} else if calls == 3 {
				status, body = http.StatusNoContent, ""
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}),
	}
	plan, err := PrepareNativeAccountTerms(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	result, err := AcceptNativeAccountTerms(t.Context(), plan, input)
	if err != nil || !result.Success || calls != 3 || minted != 3 {
		t.Fatalf("terms failed: err=%v calls=%d minted=%d", err, calls, minted)
	}
}

func TestNativeHeaderSourceFailureNeverSendsStaleHeaders(t *testing.T) {
	for _, failure := range []error{ErrAnisetteFailed, ErrRateLimited, context.Canceled} {
		for _, mode := range []string{"v1", "v2", "prefpane", "terms_prepare", "terms_accept"} {
			t.Run(mode+"/"+failure.Error(), func(t *testing.T) {
				source := func(context.Context) (map[string]string, error) { return nil, failure }
				transport := nacDelegateTransport(func(*http.Request) (*http.Response, error) {
					t.Fatal("request sent after header source failed")
					return nil, nil
				})
				input := DelegateV2Input{Email: "user@example.com", AltDSID: "1", PET: "pet", HeaderSource: source, Transport: transport}
				terms := NativeAccountTermsInput{AppleID: input.Email, ADSID: "1", PET: "pet", HeaderSource: source, Transport: transport}
				var err error
				switch mode {
				case "v1":
					_, err = LoginDelegatesWithRegion(t.Context(), transport, 0, "global", nil, input.Email, input.AltDSID, input.PET, source)
				case "v2":
					_, err = LoginDelegatesV2(t.Context(), input)
				case "prefpane":
					_, err = LoginDelegatesPrefpane(t.Context(), input)
				case "terms_prepare":
					_, err = PrepareNativeAccountTerms(t.Context(), terms)
				case "terms_accept":
					_, err = AcceptNativeAccountTerms(t.Context(), &NativeAccountTermsPlan{Origin: "https://setup.icloud.com", SetupToken: "test-setup"}, terms)
				}
				if !errors.Is(err, failure) {
					t.Fatalf("header source failure lost: %v", err)
				}
			})
		}
	}
}
